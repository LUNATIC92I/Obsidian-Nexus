"""Indicator lifecycle: upsert, history, expiry, correlation with events, enrichment."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from onx.core.events import hub
from onx.core.tenancy import tenant_of
from onx.intelligence import ioc as iocmod
from onx.models import Alert, Indicator, IndicatorSighting, SecurityEvent, utcnow

EVENT_FIELDS_BY_TYPE = {
    "ipv4": ["src_ip", "dst_ip"], "ipv6": ["src_ip", "dst_ip"], "domain": ["domain"], "url": ["url"],
    "md5": ["file_hash"], "sha1": ["file_hash"], "sha256": ["file_hash"],
}


def _aware(d: datetime | None) -> datetime | None:
    return d if d is None or d.tzinfo else d.replace(tzinfo=UTC)


def upsert(db: Session, items: list[dict], source: str, default_ttl_days: int = 365, tlp: str = "amber",
           is_demo: bool = False, actor: str = "system") -> dict:
    created = updated = 0
    now = utcnow()
    seen: set[tuple[str, str]] = set()
    for it in items:
        try:
            typ, val = iocmod.normalize(it["value"], it.get("type"))
        except ValueError:
            continue
        if (typ, val) in seen:
            continue
        seen.add((typ, val))
        ind = db.execute(select(Indicator).where(Indicator.ioc_type == typ, Indicator.value == val)).scalar_one_or_none()
        valid_until = it.get("valid_until") or now + timedelta(days=default_ttl_days)
        if ind is None:
            ind = Indicator(ioc_type=typ, value=val, confidence=int(it.get("confidence", 50)), tlp=tlp, sources=[source],
                            tags=list(dict.fromkeys(it.get("tags") or [])), threat_actor=it.get("threat_actor", "") or "",
                            campaign=it.get("campaign", "") or "", malware_family=it.get("malware_family", "") or "",
                            mitre_techniques=list(dict.fromkeys(it.get("mitre_techniques") or [])),
                            description=(it.get("description") or "")[:4000], first_seen=it.get("first_seen") or now,
                            last_seen=now, valid_until=valid_until, is_demo=is_demo,
                            enrichment={"local": iocmod.local_analysis(typ, val)},
                            history=[{"ts": now.isoformat(), "event": "created", "source": source, "by": actor}])
            db.add(ind)
            created += 1
        else:
            ind.last_seen = now
            if source not in ind.sources:
                ind.sources = [*ind.sources, source]
            ind.tags = list(dict.fromkeys([*(ind.tags or []), *(it.get("tags") or [])]))
            ind.confidence = max(ind.confidence, int(it.get("confidence", 0)))
            for f in ["threat_actor", "campaign", "malware_family"]:
                if it.get(f) and not getattr(ind, f):
                    setattr(ind, f, it[f])
            if it.get("mitre_techniques"):
                ind.mitre_techniques = list(dict.fromkeys([*(ind.mitre_techniques or []), *it["mitre_techniques"]]))
            cur = _aware(ind.valid_until)
            if cur is None or _aware(valid_until) > cur:
                ind.valid_until = valid_until
            if ind.status == "expired":
                ind.status = "active"
            ind.history = [*(ind.history or []), {"ts": now.isoformat(), "event": "seen_again", "source": source, "by": actor}][-50:]
            updated += 1
        rescore(ind)
    db.commit()
    hub.publish("intel", {"created": created, "updated": updated, "source": source}, tenant=tenant_of(db))
    return {"created": created, "updated": updated}


def rescore(ind: Indicator) -> None:
    ind.risk_score = iocmod.risk_score(ind.ioc_type, ind.value, ind.confidence, ind.sources or [], ind.enrichment or {}, ind.sighting_count)
    ind.severity = iocmod.severity_for(ind.risk_score)


def expire_indicators(db: Session) -> int:
    now = utcnow()
    rows = db.execute(select(Indicator).where(Indicator.status == "active", Indicator.valid_until.is_not(None))).scalars().all()
    n = 0
    for ind in rows:
        if _aware(ind.valid_until) < now:
            ind.status = "expired"
            ind.history = [*(ind.history or []), {"ts": now.isoformat(), "event": "expired"}][-50:]
            n += 1
    db.commit()
    return n


def correlate(db: Session, since: datetime | None = None, create_alerts: bool = True, limit_events: int = 50000) -> dict:
    """Match active indicators against stored events; record sightings and raise alerts."""
    since = since or (utcnow() - timedelta(days=30))
    active = db.execute(select(Indicator).where(Indicator.status == "active")).scalars().all()
    index: dict[str, dict[str, Indicator]] = {}
    cidrs = []
    for ind in active:
        if ind.ioc_type == "cidr":
            import ipaddress
            cidrs.append((ipaddress.ip_network(ind.value), ind))
        index.setdefault(ind.ioc_type, {})[ind.value] = ind
    events = db.execute(select(SecurityEvent).where(SecurityEvent.ts >= since).order_by(SecurityEvent.ts).limit(limit_events)).scalars().all()
    new_sightings = 0
    hits: dict[int, list[tuple[Indicator, str]]] = {}
    for ev in events:
        candidates: list[tuple[str, str, str]] = []
        for f in ["src_ip", "dst_ip"]:
            v = getattr(ev, f)
            if v:
                candidates.append(("ipv6" if ":" in v else "ipv4", v, f))
        if ev.domain:
            d = ev.domain.lower().rstrip(".")
            parts = d.split(".")
            for i in range(len(parts) - 1):  # parent-domain matching
                candidates.append(("domain", ".".join(parts[i:]), "domain"))
        if ev.url:
            candidates.append(("url", ev.url, "url"))
        if ev.file_hash:
            h = ev.file_hash.lower()
            candidates.append((iocmod.HASH_LEN.get(len(h), "sha256"), h, "file_hash"))
        for typ, val, field in candidates:
            ind = index.get(typ, {}).get(val)
            if ind is not None:
                hits.setdefault(ev.id, []).append((ind, field))
        if cidrs:
            import ipaddress
            for f in ["src_ip", "dst_ip"]:
                v = getattr(ev, f)
                if not v:
                    continue
                try:
                    ip = ipaddress.ip_address(v)
                except ValueError:
                    continue
                for net, ind in cidrs:
                    if ip.version == net.version and ip in net:
                        hits.setdefault(ev.id, []).append((ind, f))
    ev_by_id = {e.id: e for e in events}
    alerts_created = 0
    for ev_id, matches in hits.items():
        ev = ev_by_id[ev_id]
        for ind, field in matches:
            exists = db.execute(select(IndicatorSighting.id).where(IndicatorSighting.indicator_id == ind.id,
                                IndicatorSighting.event_id == ev.id, IndicatorSighting.matched_field == field)).first()
            if exists:
                continue
            db.add(IndicatorSighting(indicator_id=ind.id, event_id=ev.id, matched_field=field, ts=ev.ts))
            ind.sighting_count += 1
            ind.last_seen = utcnow()
            rescore(ind)
            new_sightings += 1
            if create_alerts:
                key = f"ioc:{ind.id}:{ev.host or ev.src_ip}"
                alert = db.execute(select(Alert).where(Alert.dedup_key == key, Alert.status.in_(["new", "triaged", "in_progress"]))).scalar_one_or_none()
                if alert is None:
                    alert = Alert(title=f"IOC match: {ind.ioc_type} {ind.value}", severity=ind.severity if ind.severity != "low" else "medium",
                                  description=f"Event {ev.id} ({ev.source}/{ev.category}) matched indicator #{ind.id} on field {field}. "
                                              f"Sources: {', '.join(ind.sources)}. {ind.description}"[:4000],
                                  source="ioc_match", host=ev.host, user=ev.user, mitre_techniques=ind.mitre_techniques or [],
                                  event_ids=[ev.id], indicator_ids=[ind.id], first_event_at=ev.ts, dedup_key=key, is_demo=ev.is_demo and ind.is_demo)
                    db.add(alert)
                    db.flush()
                    alerts_created += 1
                else:
                    alert.event_ids = list(dict.fromkeys([*alert.event_ids, ev.id]))[-500:]
    db.commit()
    if new_sightings:
        hub.publish("intel", {"sightings": new_sightings, "alerts": alerts_created}, tenant=tenant_of(db))
    return {"events_scanned": len(events), "indicators": len(active), "new_sightings": new_sightings, "alerts_created": alerts_created}


def search(db: Session, q: str | None = None, ioc_type: str | None = None, status: str | None = None,
           min_score: int | None = None, limit: int = 200, offset: int = 0):
    stmt = select(Indicator)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(Indicator.value.ilike(like), Indicator.threat_actor.ilike(like), Indicator.malware_family.ilike(like),
                              Indicator.campaign.ilike(like)))
    if ioc_type:
        stmt = stmt.where(Indicator.ioc_type == ioc_type)
    if status:
        stmt = stmt.where(Indicator.status == status)
    if min_score is not None:
        stmt = stmt.where(Indicator.risk_score >= min_score)
    return db.execute(stmt.order_by(Indicator.risk_score.desc(), Indicator.id.desc()).offset(offset).limit(limit)).scalars().all()


def trends(db: Session, days: int = 30) -> dict:
    since = utcnow() - timedelta(days=days)
    rows = db.execute(select(Indicator.created_at, Indicator.ioc_type, Indicator.threat_actor,
                             Indicator.malware_family).where(Indicator.created_at >= since)).all()
    per_day: dict[str, dict[str, int]] = {}
    actors: dict[str, int] = {}
    families: dict[str, int] = {}
    for created, typ, actor, fam in rows:
        day = created.date().isoformat()
        per_day.setdefault(day, {}).setdefault(typ, 0)
        per_day[day][typ] += 1
        if actor:
            actors[actor] = actors.get(actor, 0) + 1
        if fam:
            families[fam] = families.get(fam, 0) + 1
    sightings = db.execute(select(IndicatorSighting.ts).where(IndicatorSighting.ts >= since)).scalars().all()
    s_day: dict[str, int] = {}
    for ts in sightings:
        s_day[ts.date().isoformat()] = s_day.get(ts.date().isoformat(), 0) + 1
    return {"new_by_day": [{"day": d, **v} for d, v in sorted(per_day.items())],
            "sightings_by_day": [{"day": d, "count": c} for d, c in sorted(s_day.items())],
            "top_actors": sorted(actors.items(), key=lambda x: -x[1])[:10],
            "top_families": sorted(families.items(), key=lambda x: -x[1])[:10]}


def suspicious_infrastructure(db: Session, limit: int = 50) -> list[dict]:
    """New infrastructure heuristics: recently seen domains/IPs with DGA traits or shared actor clusters."""
    since = utcnow() - timedelta(days=14)
    rows = db.execute(select(Indicator).where(Indicator.ioc_type.in_(["domain", "ipv4", "url"]), Indicator.first_seen >= since,
                                              Indicator.status == "active")).scalars().all()
    out = []
    for ind in rows:
        local = (ind.enrichment or {}).get("local", {})
        reasons = []
        if local.get("dga_likelihood", 0) >= 55:
            reasons.append(f"DGA-like name (score {local['dga_likelihood']})")
        if local.get("suspicious_tld"):
            reasons.append(f"high abuse TLD .{local.get('tld')}")
        if local.get("punycode"):
            reasons.append("punycode / homograph risk")
        if local.get("uses_ip_host"):
            reasons.append("URL served from bare IP")
        if ind.sighting_count:
            reasons.append(f"{ind.sighting_count} sightings in own telemetry")
        if reasons:
            out.append({"id": ind.id, "type": ind.ioc_type, "value": ind.value, "risk_score": ind.risk_score,
                        "first_seen": ind.first_seen, "reasons": reasons, "threat_actor": ind.threat_actor})
    return sorted(out, key=lambda x: -x["risk_score"])[:limit]
