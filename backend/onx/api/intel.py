from __future__ import annotations

import json

import httpx
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from onx.api.common import get_or_404, to_dict
from onx.api.deps import Principal, require
from onx.core import audit, netguard
from onx.core.control import get_setting
from onx.db import get_db
from onx.intelligence import formats
from onx.intelligence import ioc as iocmod
from onx.intelligence.kql import iocs_to_kql
from onx.intelligence.service import correlate, expire_indicators, rescore, search, suspicious_infrastructure, trends, upsert
from onx.models import Indicator, IndicatorSighting, IntelFeed, SecurityEvent, utcnow

router = APIRouter(prefix="/intel", tags=["threat intelligence"])
MAX_IMPORT = 20 * 1024 * 1024


class IndicatorIn(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    type: str | None = None
    confidence: int = Field(50, ge=0, le=100)
    tags: list[str] = []
    description: str = ""
    threat_actor: str = ""
    malware_family: str = ""
    campaign: str = ""
    mitre_techniques: list[str] = []
    ttl_days: int | None = Field(None, ge=1, le=3650)
    tlp: str = Field("amber", pattern="^(clear|white|green|amber|amber\\+strict|red)$")


class IndicatorPatch(BaseModel):
    status: str | None = Field(None, pattern="^(active|revoked|whitelisted|expired)$")
    confidence: int | None = Field(None, ge=0, le=100)
    tags: list[str] | None = None
    description: str | None = None
    threat_actor: str | None = None


def _ttl(db) -> int:
    return get_setting(db, "intel", {"default_ttl_days": 365}).get("default_ttl_days", 365)


@router.get("/indicators")
def list_indicators(p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db), q: str | None = None,
                    type: str | None = None, status: str | None = None, min_score: int | None = None,
                    limit: int = Query(200, le=2000), offset: int = 0):
    return [to_dict(i, {"history"}) for i in search(db, q, type, status, min_score, limit, offset)]


@router.post("/indicators", status_code=201)
def create_indicator(body: IndicatorIn, p: Principal = Depends(require("intel:write")), db: Session = Depends(get_db)):
    try:
        typ, val = iocmod.normalize(body.value, body.type)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    item = {"type": typ, "value": val, **body.model_dump(exclude={"value", "type", "ttl_days", "tlp"})}
    upsert(db, [item], f"manual:{p.name}", body.ttl_days or _ttl(db), body.tlp, actor=p.name)
    ind = db.execute(select(Indicator).where(Indicator.ioc_type == typ, Indicator.value == val)).scalar_one()
    audit.record(db, p.name, "intel.indicator_created", f"indicator:{ind.id}", ip=p.ip)
    return to_dict(ind)


@router.get("/indicators/{iid}")
def get_indicator(iid: int, p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    ind = get_or_404(db, Indicator, iid)
    sightings = db.execute(select(IndicatorSighting, SecurityEvent).join(SecurityEvent, SecurityEvent.id == IndicatorSighting.event_id)
                           .where(IndicatorSighting.indicator_id == iid).order_by(IndicatorSighting.ts.desc()).limit(200)).all()
    return {**to_dict(ind), "sightings": [{"ts": s.ts, "field": s.matched_field, "event_id": e.id, "host": e.host, "user": e.user,
                                           "source": e.source, "category": e.category} for s, e in sightings],
            "kql": iocs_to_kql([{"type": ind.ioc_type, "value": ind.value}])}


@router.patch("/indicators/{iid}")
def patch_indicator(iid: int, body: IndicatorPatch, p: Principal = Depends(require("intel:write")), db: Session = Depends(get_db)):
    ind = get_or_404(db, Indicator, iid)
    ch = body.model_dump(exclude_none=True)
    for k, v in ch.items():
        setattr(ind, k, v)
    ind.history = [*(ind.history or []), {"ts": utcnow().isoformat(), "event": "updated", "by": p.name, "changes": list(ch)}][-50:]
    rescore(ind)
    db.commit()
    audit.record(db, p.name, "intel.indicator_updated", f"indicator:{iid}", details=ch, ip=p.ip)
    return to_dict(ind)


@router.post("/indicators/{iid}/enrich")
def enrich(iid: int, p: Principal = Depends(require("intel:execute")), db: Session = Depends(get_db)):
    from onx.integrations.service import enrich_indicator
    ind = get_or_404(db, Indicator, iid)
    r = enrich_indicator(db, ind)
    audit.record(db, p.name, "intel.enriched", f"indicator:{iid}", details=r, ip=p.ip)
    return {**r, "indicator": to_dict(ind)}


class AnalyzeIn(BaseModel):
    value: str = Field(min_length=1, max_length=4096)


@router.post("/analyze")
def analyze(body: AnalyzeIn, p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    """Instant analysis of an IP / domain / URL / hash without storing it."""
    try:
        typ, val = iocmod.normalize(body.value)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    known = db.execute(select(Indicator).where(Indicator.ioc_type == typ, Indicator.value == val)).scalar_one_or_none()
    local = iocmod.local_analysis(typ, val)
    col = {"ipv4": [SecurityEvent.src_ip, SecurityEvent.dst_ip], "ipv6": [SecurityEvent.src_ip, SecurityEvent.dst_ip], "domain": [SecurityEvent.domain],
           "url": [SecurityEvent.url], "md5": [SecurityEvent.file_hash], "sha1": [SecurityEvent.file_hash], "sha256": [SecurityEvent.file_hash]}.get(typ, [])
    from sqlalchemy import or_
    conds = [c == val for c in col] + ([SecurityEvent.domain.ilike(f"%.{val}")] if typ == "domain" else [])
    seen = db.execute(select(SecurityEvent).where(or_(*conds)).order_by(SecurityEvent.ts.desc()).limit(50)).scalars().all() if col else []
    return {"type": typ, "value": val, "defanged": iocmod.defang(val), "local_analysis": local,
            "heuristic_score": iocmod.risk_score(typ, val, known.confidence if known else 30, known.sources if known else [], {"local": local}, len(seen)),
            "known_indicator": to_dict(known, {"history"}) if known else None,
            "telemetry_hits": [{"id": e.id, "ts": e.ts, "host": e.host, "user": e.user, "source": e.source, "category": e.category} for e in seen],
            "kql": iocs_to_kql([{"type": typ, "value": val}]), "note": "heuristic score is a hypothesis unless corroborated by intel sources or sightings"}


class TextIn(BaseModel):
    text: str = Field(min_length=1, max_length=2_000_000)
    source: str = "manual_text"
    import_: bool = Field(False, alias="import")


@router.post("/extract")
def extract(body: TextIn, p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    items = iocmod.extract(body.text)
    res = None
    if body.import_:
        from onx.core.rbac import has_permission
        if not has_permission(p.permissions, "intel:write"):
            raise HTTPException(403, "intel:write required to import")
        res = upsert(db, [{**i, "confidence": 40} for i in items], body.source, _ttl(db), actor=p.name)
    return {"indicators": items, "imported": res}


@router.post("/import")
def import_file(fmt: str = Query(..., pattern="^(stix|misp|csv|text)$"), source: str = Query("upload", max_length=64),
                      file: UploadFile = File(...), p: Principal = Depends(require("intel:write")), db: Session = Depends(get_db)):
    raw = file.file.read(MAX_IMPORT + 1)  # sync endpoint: runs in the thread pool, like its database work
    if len(raw) > MAX_IMPORT:
        raise HTTPException(413, "file too large")
    text = raw.decode("utf-8", "replace")
    try:
        items = {"stix": formats.import_stix, "misp": formats.import_misp, "csv": formats.import_csv, "text": formats.import_text}[fmt](text)
    except (ValueError, json.JSONDecodeError) as e:
        raise HTTPException(422, f"could not parse {fmt}: {e}") from e
    res = upsert(db, items, f"{fmt}:{source}", _ttl(db), actor=p.name)
    audit.record(db, p.name, "intel.imported", details={"format": fmt, "source": source, "parsed": len(items), **res}, ip=p.ip)
    return {"parsed": len(items), **res}


@router.get("/export")
def export(fmt: str = Query("stix", pattern="^(stix|csv|json)$"), min_score: int = 0, status: str = "active",
           p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    rows = search(db, None, None, status, min_score, 50000, 0)
    audit.record(db, p.name, "intel.exported", details={"format": fmt, "count": len(rows)}, ip=p.ip)
    if fmt == "stix":
        return Response(json.dumps(formats.export_stix(rows), indent=1), media_type="application/json",
                        headers={"Content-Disposition": "attachment; filename=onx-indicators.stix.json"})
    if fmt == "csv":
        return Response(formats.export_csv(rows), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=onx-indicators.csv"})
    return [to_dict(r, {"history"}) for r in rows]


class KqlIn(BaseModel):
    indicator_ids: list[int] = []
    values: list[str] = []
    platform: str = Field("defender", pattern="^(defender|sentinel)$")
    lookback: str = Field("7d", pattern=r"^\d{1,3}[dhm]$")


@router.post("/kql")
def kql(body: KqlIn, p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    items = [{"type": i.ioc_type, "value": i.value} for i in db.execute(select(Indicator).where(Indicator.id.in_(body.indicator_ids))).scalars()]
    for v in body.values:
        try:
            t, val = iocmod.normalize(v)
            items.append({"type": t, "value": val})
        except ValueError:
            continue
    if not items:
        raise HTTPException(422, "no valid indicators")
    return {"queries": iocs_to_kql(items, body.platform, body.lookback)}


@router.post("/correlate")
def run_correlate(days: int = Query(30, ge=1, le=365), p: Principal = Depends(require("intel:execute")), db: Session = Depends(get_db)):
    from datetime import timedelta
    r = correlate(db, utcnow() - timedelta(days=days))
    audit.record(db, p.name, "intel.correlated", details=r, ip=p.ip)
    return r


@router.post("/expire")
def run_expire(p: Principal = Depends(require("intel:write")), db: Session = Depends(get_db)):
    return {"expired": expire_indicators(db)}


@router.get("/trends")
def get_trends(days: int = Query(30, ge=1, le=365), p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    return trends(db, days)


@router.get("/infrastructure")
def infra(p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    return suspicious_infrastructure(db)


# ---------------------------------------------------------------------------- feeds
class FeedIn(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    feed_type: str = Field(pattern="^(stix|csv|text|misp)$")
    url: str | None = Field(None, max_length=1024, pattern="^https://")
    enabled: bool = True
    default_confidence: int = Field(50, ge=0, le=100)
    default_ttl_days: int = Field(365, ge=1, le=3650)
    tlp: str = "amber"


@router.get("/feeds")
def feeds(p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)):
    return [to_dict(f) for f in db.execute(select(IntelFeed).order_by(IntelFeed.id)).scalars()]


@router.post("/feeds", status_code=201)
def create_feed(body: FeedIn, p: Principal = Depends(require("intel:write")), db: Session = Depends(get_db)):
    if body.url:
        try:
            netguard.check_url(body.url)
        except netguard.BlockedDestination as e:
            raise HTTPException(422, str(e)) from e
    f = IntelFeed(**body.model_dump())
    db.add(f)
    db.commit()
    audit.record(db, p.name, "intel.feed_created", f"feed:{f.id}", ip=p.ip)
    return to_dict(f)


@router.delete("/feeds/{fid}")
def delete_feed(fid: int, p: Principal = Depends(require("intel:write")), db: Session = Depends(get_db)):
    db.delete(get_or_404(db, IntelFeed, fid))
    db.commit()
    return {"ok": True}


@router.post("/feeds/{fid}/pull")
def pull_feed(fid: int, p: Principal = Depends(require("intel:execute")), db: Session = Depends(get_db)):
    f = get_or_404(db, IntelFeed, fid)
    if not f.url:
        raise HTTPException(422, "feed has no URL")
    try:
        r = netguard.fetch(f.url, MAX_IMPORT)  # checked again: what the name resolves to can change after creation
        items = {"stix": formats.import_stix, "misp": formats.import_misp, "csv": formats.import_csv, "text": formats.import_text}[f.feed_type](r.text)
        for it in items:
            it["confidence"] = it.get("confidence") or f.default_confidence
        res = upsert(db, items, f"feed:{f.name}", f.default_ttl_days, f.tlp, actor=p.name)
        f.last_status, f.indicator_count = f"ok: {res['created']} new, {res['updated']} updated", f.indicator_count + res["created"]
    except (httpx.HTTPError, ValueError, json.JSONDecodeError) as e:  # BlockedDestination is a ValueError
        f.last_status, res = f"error: {e}"[:255], {"error": str(e)}
    f.last_pull = utcnow()
    db.commit()
    return {"feed": to_dict(f), "result": res}
