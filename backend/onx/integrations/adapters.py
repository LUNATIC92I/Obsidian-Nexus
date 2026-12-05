"""Vendor adapters. See base.py for implementation levels."""
from __future__ import annotations

import base64
import shlex
import time
from datetime import UTC, datetime
from typing import ClassVar

from onx.integrations.base import Adapter, ConnectorError, Field, azure_token, http, raw

AZ_FIELDS = [Field("tenant_id", "Tenant ID"), Field("client_id", "Application (client) ID"), Field("client_secret", "Client secret", secret=True)]
SEV_MAP = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


# ----------------------------------------------------------------------------- threat intel enrichment
class VirusTotal(Adapter):
    def test(self, c, s):
        http("GET", "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8", headers={"x-apikey": s["api_key"]})
        return {"ok": True}

    def enrich(self, c, s, t, v):
        path = {"ipv4": "ip_addresses", "ipv6": "ip_addresses", "domain": "domains", "md5": "files", "sha1": "files", "sha256": "files"}.get(t)
        if t == "url":
            path, v = "urls", base64.urlsafe_b64encode(v.encode()).decode().strip("=")
        if not path:
            return None
        r = http("GET", f"https://www.virustotal.com/api/v3/{path}/{v}", headers={"x-apikey": s["api_key"]})
        a = r.json()["data"]["attributes"]
        st = a.get("last_analysis_stats", {})
        total = sum(st.values()) or 1
        return {"malicious": st.get("malicious", 0), "suspicious": st.get("suspicious", 0), "engines": total,
                "malicious_score": round(100 * (st.get("malicious", 0) + 0.5 * st.get("suspicious", 0)) / total),
                "country": a.get("country"), "as_owner": a.get("as_owner"), "reputation": a.get("reputation")}


class AbuseIPDB(Adapter):
    def test(self, c, s):
        self.enrich(c, s, "ipv4", "8.8.8.8")
        return {"ok": True}

    def enrich(self, c, s, t, v):
        if t not in {"ipv4", "ipv6"}:
            return None
        r = http("GET", "https://api.abuseipdb.com/api/v2/check", params={"ipAddress": v, "maxAgeInDays": 90},
                 headers={"Key": s["api_key"], "Accept": "application/json"})
        d = r.json()["data"]
        return {"malicious_score": d.get("abuseConfidenceScore", 0), "reports": d.get("totalReports"), "country": d.get("countryCode"),
                "isp": d.get("isp"), "usage_type": d.get("usageType"), "is_tor": d.get("isTor")}


class OTX(Adapter):
    def test(self, c, s):
        http("GET", "https://otx.alienvault.com/api/v1/users/me", headers={"X-OTX-API-KEY": s["api_key"]})
        return {"ok": True}

    def enrich(self, c, s, t, v):
        sec = {"ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "url": "url", "md5": "file", "sha1": "file", "sha256": "file"}.get(t)
        if not sec:
            return None
        d = http("GET", f"https://otx.alienvault.com/api/v1/indicators/{sec}/{v}/general", headers={"X-OTX-API-KEY": s["api_key"]}).json()
        pulses = (d.get("pulse_info") or {}).get("count", 0)
        return {"pulses": pulses, "malicious_score": min(100, pulses * 10),
                "tags": sorted({t for p in (d.get("pulse_info") or {}).get("pulses", [])[:10] for t in p.get("tags", [])})[:20]}

    def pull_indicators(self, c, s, since):
        d = http("GET", "https://otx.alienvault.com/api/v1/pulses/subscribed", params={"modified_since": since.isoformat(), "limit": 20},
                 headers={"X-OTX-API-KEY": s["api_key"]}).json()
        m = {"IPv4": "ipv4", "domain": "domain", "hostname": "domain", "URL": "url", "FileHash-MD5": "md5", "FileHash-SHA1": "sha1", "FileHash-SHA256": "sha256"}
        return [{"type": m[i["type"]], "value": i["indicator"], "confidence": 60, "description": p.get("name", ""), "tags": p.get("tags", [])}
                for p in d.get("results", []) for i in p.get("indicators", []) if i.get("type") in m]


class Shodan(Adapter):
    def test(self, c, s):
        http("GET", "https://api.shodan.io/api-info", params={"key": s["api_key"]})
        return {"ok": True}

    def enrich(self, c, s, t, v):
        if t != "ipv4":
            return None
        try:
            d = http("GET", f"https://api.shodan.io/shodan/host/{v}", params={"key": s["api_key"]}).json()
        except ConnectorError as e:
            if "404" in str(e):
                return {"found": False}
            raise
        return {"ports": d.get("ports", []), "vulns": sorted(d.get("vulns", []))[:30], "org": d.get("org"), "country": d.get("country_code"),
                "hostnames": d.get("hostnames", [])}


# ----------------------------------------------------------------------------- vuln intel
class NVD(Adapter):
    def test(self, c, s):
        self.cve(c, s, "CVE-2021-44228")
        return {"ok": True}

    def cve(self, c, s, cve_id):
        h = {"apiKey": s["api_key"]} if s.get("api_key") else {}
        d = http("GET", "https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": cve_id}, headers=h).json()
        if not d.get("vulnerabilities"):
            return None
        cve = d["vulnerabilities"][0]["cve"]
        metrics = cve.get("metrics", {})
        m = (metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or [{}])[0].get("cvssData", {})
        return {"id": cve["id"], "description": next((x["value"] for x in cve.get("descriptions", []) if x["lang"] == "en"), ""),
                "cvss_score": m.get("baseScore"), "cvss_vector": m.get("vectorString"), "published": cve.get("published"),
                "cwe": sorted({dd["value"] for w in cve.get("weaknesses", []) for dd in w.get("description", []) if dd["value"].startswith("CWE")}),
                "references": [r["url"] for r in cve.get("references", [])][:20]}


class CisaKEV(Adapter):
    URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def test(self, c, s):
        return {"ok": True, "count": len(self.catalog())}

    def catalog(self) -> set[str]:
        return {v["cveID"] for v in http("GET", self.URL).json().get("vulnerabilities", [])}


class EPSS(Adapter):
    def test(self, c, s):
        self.score("CVE-2021-44228")
        return {"ok": True}

    def score(self, cve_id: str) -> float | None:
        d = http("GET", "https://api.first.org/data/v1/epss", params={"cve": cve_id}).json().get("data", [])
        return float(d[0]["epss"]) if d else None


# ----------------------------------------------------------------------------- TI platforms
class MISP(Adapter):
    def _h(self, s):
        return {"Authorization": s["api_key"], "Accept": "application/json", "Content-Type": "application/json"}

    def test(self, c, s):
        d = http("GET", f"{c['url'].rstrip('/')}/servers/getVersion", headers=self._h(s), verify=c.get("verify_tls", "true") != "false").json()
        return {"ok": True, "version": d.get("version")}

    def pull_indicators(self, c, s, since):
        from onx.intelligence.formats import import_misp
        d = http("POST", f"{c['url'].rstrip('/')}/events/restSearch", headers=self._h(s), verify=c.get("verify_tls", "true") != "false",
                 json={"returnFormat": "json", "timestamp": int(since.timestamp()), "to_ids": True, "limit": 200}).json()
        return import_misp(d.get("response", d))


class TAXII(Adapter):
    def _h(self):
        return {"Accept": "application/taxii+json;version=2.1"}

    def test(self, c, s):
        http("GET", c["api_root"].rstrip("/") + "/collections/", headers=self._h(), auth=(s.get("username", ""), s.get("password", "")))
        return {"ok": True}

    def pull_indicators(self, c, s, since):
        from onx.intelligence.formats import import_stix
        url = f"{c['api_root'].rstrip('/')}/collections/{c['collection_id']}/objects/"
        d = http("GET", url, headers=self._h(), params={"added_after": since.strftime("%Y-%m-%dT%H:%M:%SZ"), "match[type]": "indicator,relationship,malware,threat-actor"},
                 auth=(s.get("username", ""), s.get("password", ""))).json()
        return import_stix({"objects": d.get("objects", [])})


# ----------------------------------------------------------------------------- Microsoft
class Sentinel(Adapter):
    def _token(self, s, c, scope):
        return azure_token(c["tenant_id"], c["client_id"], s["client_secret"], scope)

    def test(self, c, s):
        self.query(c, s, "print ok = 1")
        return {"ok": True}

    def query(self, c, s, q):
        tok = self._token(s, c, "https://api.loganalytics.io/.default")
        d = http("POST", f"https://api.loganalytics.io/v1/workspaces/{c['workspace_id']}/query", headers={"Authorization": f"Bearer {tok}"},
                 json={"query": q, "timespan": c.get("timespan", "P1D")}).json()
        t = d["tables"][0]
        cols = [x["name"] for x in t["columns"]]
        return [dict(zip(cols, row, strict=False)) for row in t["rows"]]

    def pull_alerts(self, c, s, since):
        rows = self.query(c, s, f"SecurityAlert | where TimeGenerated > datetime({since.strftime('%Y-%m-%dT%H:%M:%SZ')}) | take 500")
        return [{"external_id": r.get("SystemAlertId"), "title": r.get("AlertName") or r.get("DisplayName"), "severity": SEV_MAP.get(str(r.get("AlertSeverity", "")).lower(), "medium"),
                 "description": r.get("Description", ""), "host": r.get("CompromisedEntity"), "ts": r.get("TimeGenerated"),
                 "techniques": [t for t in str(r.get("Techniques") or "").replace("[", "").replace("]", "").replace('"', "").split(",") if t]} for r in rows]


class DefenderXDR(Adapter):
    def test(self, c, s):
        self.query(c, s, "DeviceInfo | take 1")
        return {"ok": True}

    def _tok(self, c, s):
        return azure_token(c["tenant_id"], c["client_id"], s["client_secret"], "https://graph.microsoft.com/.default")

    def query(self, c, s, q):
        d = http("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", headers={"Authorization": f"Bearer {self._tok(c, s)}"},
                 json={"Query": q}).json()
        return d.get("results", [])

    def pull_alerts(self, c, s, since):
        d = http("GET", "https://graph.microsoft.com/v1.0/security/alerts_v2", headers={"Authorization": f"Bearer {self._tok(c, s)}"},
                 params={"$filter": f"createdDateTime ge {since.strftime('%Y-%m-%dT%H:%M:%SZ')}", "$top": 200}).json()
        out = []
        for a in d.get("value", []):
            dev = next((e.get("deviceDnsName") for e in a.get("evidence", []) if e.get("deviceDnsName")), None)
            out.append({"external_id": a["id"], "title": a.get("title"), "severity": SEV_MAP.get(a.get("severity", ""), "medium"),
                        "description": a.get("description", ""), "host": dev, "ts": a.get("createdDateTime"),
                        "techniques": a.get("mitreTechniques", [])})
        return out


class EntraID(Adapter):
    def test(self, c, s):
        self._get(c, s, "/auditLogs/signIns", {"$top": 1})
        return {"ok": True}

    def _get(self, c, s, path, params):
        tok = azure_token(c["tenant_id"], c["client_id"], s["client_secret"], "https://graph.microsoft.com/.default")
        return http("GET", f"https://graph.microsoft.com/v1.0{path}", headers={"Authorization": f"Bearer {tok}"}, params=params).json()

    def pull_events(self, c, s, since):
        d = self._get(c, s, "/auditLogs/signIns", {"$filter": f"createdDateTime ge {since.strftime('%Y-%m-%dT%H:%M:%SZ')}", "$top": 500})
        return [{"ts": x["createdDateTime"], "source": "entra_id", "category": "logon",
                 "action": "signin_success" if (x.get("status") or {}).get("errorCode", 0) == 0 else "signin_failure",
                 "user": x.get("userPrincipalName"), "src_ip": x.get("ipAddress"), "host": x.get("appDisplayName"),
                 "severity": "info" if x.get("riskLevelDuringSignIn") in (None, "none") else "medium", "raw": x} for x in d.get("value", [])]

    def pull_alerts(self, c, s, since):
        d = self._get(c, s, "/identityProtection/riskDetections", {"$filter": f"detectedDateTime ge {since.strftime('%Y-%m-%dT%H:%M:%SZ')}"})
        return [{"external_id": x["id"], "title": f"Entra ID risk: {x.get('riskEventType')}", "severity": {"high": "high", "medium": "medium"}.get(x.get("riskLevel"), "low"),
                 "user": x.get("userPrincipalName"), "ts": x.get("detectedDateTime"), "description": f"IP {x.get('ipAddress')}", "techniques": ["T1078"]}
                for x in d.get("value", [])]


# ----------------------------------------------------------------------------- EDR / SIEM / SOAR
class CrowdStrike(Adapter):
    def _tok(self, c, s):
        base = c.get("base_url", "https://api.crowdstrike.com").rstrip("/")
        return base, http("POST", f"{base}/oauth2/token", data={"client_id": c["client_id"], "client_secret": s["client_secret"]}).json()["access_token"]

    def test(self, c, s):
        self._tok(c, s)
        return {"ok": True}

    def pull_alerts(self, c, s, since):
        base, tok = self._tok(c, s)
        h = {"Authorization": f"Bearer {tok}"}
        ids = http("GET", f"{base}/alerts/queries/alerts/v2", headers=h,
                   params={"filter": f"created_timestamp:>'{since.strftime('%Y-%m-%dT%H:%M:%SZ')}'", "limit": 200}).json().get("resources", [])
        if not ids:
            return []
        res = http("POST", f"{base}/alerts/entities/alerts/v2", headers=h, json={"composite_ids": ids}).json().get("resources", [])
        sev = lambda n: "critical" if n >= 90 else "high" if n >= 70 else "medium" if n >= 40 else "low"  # noqa: E731
        return [{"external_id": a.get("composite_id"), "title": a.get("display_name") or a.get("name"), "severity": sev(int(a.get("severity", 0))),
                 "description": a.get("description", ""), "host": (a.get("device") or {}).get("hostname"), "user": a.get("user_name"),
                 "ts": a.get("created_timestamp"), "techniques": [a["technique_id"]] if a.get("technique_id") else []} for a in res]


class Wazuh(Adapter):
    def test(self, c, s):
        http("GET", f"{c['indexer_url'].rstrip('/')}/", auth=(s["username"], s["password"]), verify=c.get("verify_tls", "true") != "false")
        return {"ok": True}

    def pull_alerts(self, c, s, since):
        body = {"size": 500, "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": since.isoformat()}}},
                                                           {"range": {"rule.level": {"gte": int(c.get("min_level", 7))}}}]}}}
        d = http("POST", f"{c['indexer_url'].rstrip('/')}/wazuh-alerts-*/_search", json=body, auth=(s["username"], s["password"]),
                 verify=c.get("verify_tls", "true") != "false").json()
        out = []
        for h in d.get("hits", {}).get("hits", []):
            a = h["_source"]
            lvl = int(a.get("rule", {}).get("level", 0))
            out.append({"external_id": h["_id"], "title": a.get("rule", {}).get("description"), "severity": "critical" if lvl >= 13 else "high" if lvl >= 10 else "medium" if lvl >= 7 else "low",
                        "host": (a.get("agent") or {}).get("name"), "ts": a.get("timestamp"), "description": a.get("full_log", "")[:2000],
                        "techniques": ((a.get("rule") or {}).get("mitre") or {}).get("id", [])})
        return out


class TheHive(Adapter):
    def _h(self, s):
        return {"Authorization": f"Bearer {s['api_key']}"}

    def test(self, c, s):
        http("GET", f"{c['url'].rstrip('/')}/api/v1/user/current", headers=self._h(s))
        return {"ok": True}

    def push_case(self, c, s, case):
        sev = {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(case.get("severity"), 2)
        d = http("POST", f"{c['url'].rstrip('/')}/api/v1/case", headers=self._h(s),
                 json={"title": case["title"], "description": case.get("description") or case["title"], "severity": sev, "tlp": 2, "pap": 2,
                       "tags": ["obsidian-nexus", *case.get("techniques", [])]}).json()
        return {"external_id": d.get("_id"), "number": d.get("number")}


class Cortex(Adapter):
    """Cortex 3 analyzers: run every analyzer enabled for the observable's data type (or the configured ones),
    wait for each report (`waitreport`, bounded) and keep the taxonomies as the verdict."""
    DATA_TYPES: ClassVar = {"ipv4": "ip", "ipv6": "ip", "domain": "domain", "url": "url", "md5": "hash", "sha1": "hash", "sha256": "hash",
                  "email": "mail", "fqdn": "fqdn"}
    LEVEL_SCORE: ClassVar = {"malicious": 100, "suspicious": 60, "safe": 0}

    def _h(self, s):
        return {"Authorization": f"Bearer {s['api_key']}"}

    def test(self, c, s):
        http("GET", f"{c['url'].rstrip('/')}/api/analyzer", headers=self._h(s))
        return {"ok": True}

    def enrich(self, c, s, t, v):
        dt = self.DATA_TYPES.get(t)
        if dt is None:
            return None
        base, h = c["url"].rstrip("/"), self._h(s)
        configured = c.get(f"analyzer_{t}") or c.get("analyzer_default")
        if configured:
            analyzers = [{"id": a.strip(), "name": a.strip()} for a in configured.split(",") if a.strip()]
        else:
            analyzers = http("GET", f"{base}/api/analyzer/type/{dt}", headers=h).json() or []
        analyzers = analyzers[: int(c.get("max_analyzers") or 3)]
        if not analyzers:
            return None
        wait = int(c.get("wait_seconds") or 60)
        results, worst = [], None
        for a in analyzers:
            job = http("POST", f"{base}/api/analyzer/{a['id']}/run", headers=h, json={"data": v, "dataType": dt, "tlp": 2, "pap": 2}).json()
            rep = http("GET", f"{base}/api/job/{job['id']}/waitreport", headers=h, params={"atMost": f"{wait}seconds"}).json()
            status = rep.get("status", "Unknown")
            body = rep.get("report") or {}
            taxonomies = [{k: x.get(k) for k in ("level", "namespace", "predicate", "value")}
                          for x in ((body.get("summary") or {}).get("taxonomies") or [])]
            for x in taxonomies:
                lvl = str(x.get("level") or "").lower()
                if lvl in self.LEVEL_SCORE and (worst is None or self.LEVEL_SCORE[lvl] > self.LEVEL_SCORE[worst]):
                    worst = lvl
            results.append({"analyzer": a.get("name") or a["id"], "job_id": job["id"], "status": status, "taxonomies": taxonomies,
                            "error": body.get("errorMessage") if status == "Failure" else None})
        out = {"analyzers": results, "verdict": worst or "none"}
        if worst is not None:  # only a verdict an analyzer actually gave contributes to the risk score
            out["malicious_score"] = self.LEVEL_SCORE[worst]
        return out


class Cloudflare(Adapter):
    def test(self, c, s):
        http("GET", "https://api.cloudflare.com/client/v4/user/tokens/verify", headers={"Authorization": f"Bearer {s['api_token']}"})
        return {"ok": True}

    def pull_events(self, c, s, since):
        q = """query($zone:String!,$since:Time!){viewer{zones(filter:{zoneTag:$zone}){firewallEventsAdaptive(limit:500,
        filter:{datetime_gt:$since},orderBy:[datetime_DESC]){action clientIP clientCountryName clientRequestHTTPHost clientRequestPath datetime ruleId source userAgent}}}}"""
        d = http("POST", "https://api.cloudflare.com/client/v4/graphql", headers={"Authorization": f"Bearer {s['api_token']}"},
                 json={"query": q, "variables": {"zone": c["zone_id"], "since": since.strftime("%Y-%m-%dT%H:%M:%SZ")}}).json()
        zones = (((d.get("data") or {}).get("viewer") or {}).get("zones")) or [{}]
        return [{"ts": e["datetime"], "source": "cloudflare", "category": "network", "action": f"waf_{e['action']}", "src_ip": e["clientIP"],
                 "domain": e["clientRequestHTTPHost"], "url": f"https://{e['clientRequestHTTPHost']}{e['clientRequestPath']}",
                 "severity": "low" if e["action"] in {"block", "challenge", "managed_challenge"} else "info", "raw": e}
                for e in zones[0].get("firewallEventsAdaptive", [])]


class Mimecast(Adapter):
    """Mimecast API 2.0 (OAuth client credentials): Targeted Threat Protection URL, attachment and impersonation logs,
    paginated with meta.pagination.next. A log becomes an alert when Mimecast reported a malicious verdict
    (URL click / attachment sandbox) or an impersonation hit."""
    LOGS: ClassVar = {"url": ("/api/ttp/url/get-logs", "clickLogs"), "attachment": ("/api/ttp/attachment/get-logs", "attachmentLogs"),
            "impersonation": ("/api/ttp/impersonation/get-logs", "impersonationLogs")}
    MAX_PAGES = 20

    def _base(self, c):
        return (c.get("base_url") or "https://api.services.mimecast.com").rstrip("/")

    def _tok(self, c, s):
        return http("POST", f"{self._base(c)}/oauth/token",
                    data={"client_id": c["client_id"], "client_secret": s["client_secret"], "grant_type": "client_credentials"}).json()["access_token"]

    def test(self, c, s):
        self._tok(c, s)
        return {"ok": True}

    def _logs(self, c, tok, kind, since, until):
        path, key = self.LOGS[kind]
        token, out = "", []
        for _ in range(self.MAX_PAGES):
            d = http("POST", self._base(c) + path, headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"},
                     json={"meta": {"pagination": {"pageSize": 500, "pageToken": token}},
                           "data": [{"from": since.strftime("%Y-%m-%dT%H:%M:%SZ"), "to": until.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                     "oldestFirst": True}]}).json()
            fails = d.get("fail") or []
            if fails:
                errs = [e.get("message") or e.get("code") for f in fails for e in (f.get("errors") or [])]
                raise ConnectorError(f"Mimecast {kind} logs refused: {'; '.join(str(x) for x in errs) or fails}")
            out += (d.get("data") or [{}])[0].get(key) or []
            token = ((d.get("meta") or {}).get("pagination") or {}).get("next")
            if not token:
                break
        return out

    @staticmethod
    def _malicious(value) -> bool:
        return "malicious" in str(value or "").lower()

    def pull_alerts(self, c, s, since):
        tok, until = self._tok(c, s), datetime.now(UTC)
        kinds = [k.strip() for k in (c.get("log_types") or "url,attachment,impersonation").split(",") if k.strip() in self.LOGS]
        alerts = []
        for kind in kinds:
            for log in self._logs(c, tok, kind, since, until):
                if kind == "url" and self._malicious(log.get("scanResult")):
                    alerts.append({"external_id": f"mimecast:url:{log.get('messageId') or log.get('date')}:{log.get('userEmailAddress')}:{log.get('url')}",
                                   "title": "Malicious URL clicked (Mimecast URL Protect)", "severity": "high", "user": log.get("userEmailAddress"),
                                   "ts": log.get("date"), "techniques": ["T1566.002", "T1204.001"],
                                   "description": f"url={log.get('url')} action={log.get('action')} category={log.get('category')} "
                                                  f"sender={log.get('fromUserEmailAddress')} subject={log.get('subject')}"})
                elif kind == "attachment" and self._malicious(log.get("result")):
                    alerts.append({"external_id": f"mimecast:att:{log.get('messageId')}:{log.get('fileHash')}",
                                   "title": "Malicious attachment (Mimecast Attachment Protect)", "severity": "high",
                                   "user": log.get("recipientAddress"), "ts": log.get("date") or log.get("Date"), "techniques": ["T1566.001"],
                                   "description": f"file={log.get('fileName')} type={log.get('fileType')} sha256={log.get('fileHash')} "
                                                  f"action={log.get('actionTriggered')} sender={log.get('senderAddress')} subject={log.get('subject')}"})
                elif kind == "impersonation" and (log.get("hits") or log.get("taggedMalicious")):
                    alerts.append({"external_id": f"mimecast:imp:{log.get('id') or log.get('messageId')}",
                                   "title": "Impersonation attempt (Mimecast Impersonation Protect)",
                                   "severity": "high" if log.get("taggedMalicious") else "medium", "user": log.get("recipientAddress"),
                                   "ts": log.get("eventTime"), "techniques": ["T1566", "T1656"],
                                   "description": f"sender={log.get('senderAddress')} ip={log.get('senderIpAddress')} action={log.get('action')} "
                                                  f"identifiers={','.join(log.get('identifiers') or [])} subject={log.get('subject')}"})
        return alerts


class CiscoFMC(Adapter):
    """Firepower Management Center REST API: token authentication and managed device inventory (synchronised as
    assets). The FMC REST API does not serve intrusion or connection events: those reach ONX as syslog/CEF."""
    def _session(self, c, s):
        r = http("POST", f"{c['url'].rstrip('/')}/api/fmc_platform/v1/auth/generatetoken", auth=(s["username"], s["password"]),
                 verify=c.get("verify_tls", "true") != "false")
        tok, domain = r.headers.get("X-auth-access-token"), r.headers.get("DOMAIN_UUID")
        if not tok or not domain:
            raise ConnectorError("FMC answered without an access token or domain")
        return tok, domain

    def _devices(self, c, s):
        tok, domain = self._session(c, s)
        out, offset = [], 0
        while True:
            d = http("GET", f"{c['url'].rstrip('/')}/api/fmc_config/v1/domain/{domain}/devices/devicerecords",
                     headers={"X-auth-access-token": tok}, params={"expanded": "true", "limit": 100, "offset": offset},
                     verify=c.get("verify_tls", "true") != "false").json()
            items = d.get("items") or []
            out += items
            offset += len(items)
            if not items or offset >= int((d.get("paging") or {}).get("count") or 0):
                return out

    def test(self, c, s):
        _, domain = self._session(c, s)
        return {"ok": True, "domain_uuid": domain}

    def pull_assets(self, c, s, since):
        return [{"name": d.get("name"), "hostname": d.get("hostName"), "asset_type": "network", "os": f"{d.get('model', '')} {d.get('sw_version', '')}".strip(),
                 "external_id": d.get("id"), "attributes": {"fmc_health": d.get("healthStatus"), "fmc_model": d.get("model"),
                                                             "fmc_access_policy": (d.get("accessPolicy") or {}).get("name")}}
                for d in self._devices(c, s) if d.get("name")]


class ForcepointDLP(Adapter):
    """Forcepoint DLP REST API (v9.0+): refresh token from the application administrator's credentials, short-lived
    access token, then the incidents endpoint over the elapsed time window. HTTP 420 means no incident."""
    SEV: ClassVar = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}

    def _base(self, c):
        return f"{c['url'].rstrip('/')}/dlp/rest/v1"

    def _verify(self, c):
        return c.get("verify_tls", "true") != "false"

    def _access(self, c, s):
        r = http("POST", f"{self._base(c)}/auth/refresh-token", headers={"username": s["username"], "password": s["password"]},
                 verify=self._verify(c)).json()
        a = http("POST", f"{self._base(c)}/auth/access-token", headers={"refresh-token": f"Bearer {r['refresh_token']}"},
                 verify=self._verify(c)).json()
        return a["access_token"]

    def test(self, c, s):
        self._access(c, s)
        return {"ok": True}

    def pull_alerts(self, c, s, since):
        tok = self._access(c, s)
        fmt = "%d/%m/%Y %H:%M:%S"
        r = raw("POST", f"{self._base(c)}/incidents/", headers={"Authorization": f"Bearer {tok}"}, timeout=60,
                verify=self._verify(c), json={"type": "INCIDENTS", "from_date": since.astimezone(UTC).strftime(fmt),
                                              "to_date": datetime.now(UTC).strftime(fmt)})
        if r.status_code == 420:  # Forcepoint: no incident matches the filter
            return []
        if r.status_code in (401, 403):
            raise ConnectorError(f"authentication refused (HTTP {r.status_code})")
        if r.status_code >= 400:
            raise ConnectorError(f"HTTP {r.status_code}: {r.text[:200]}")
        out = []
        for i in r.json().get("incidents") or []:
            src = i.get("source") or {}
            policies = i.get("policies") or ""
            out.append({"external_id": f"forcepoint:{i.get('id')}", "title": f"DLP incident: {policies or i.get('channel') or 'policy match'}"[:500],
                        "severity": self.SEV.get(str(i.get("severity", "")).upper(), "medium"),
                        "user": src.get("login_name") or src.get("email_address") or src.get("manager"), "host": src.get("host_name"),
                        "ts": i.get("event_time") or i.get("incident_time"), "techniques": ["T1048"] if i.get("action") != "BLOCKED" else [],
                        "description": f"channel={i.get('channel')} action={i.get('action')} status={i.get('status')} "
                                       f"destination={i.get('destination')} file={i.get('file_name')} matches={i.get('maximum_matches')} "
                                       f"details={i.get('details')}"})
        return out


class VaronisSaaS(Adapter):
    """Varonis SaaS API: API key exchanged for a bearer token, then a Data Query search over alerts in the elapsed
    window (create the search, then read its result rows)."""
    COLUMNS: ClassVar = ["Alert.ID", "Alert.Rule.Name", "Alert.Rule.Severity.Name", "Alert.Rule.Category.Name", "Alert.TimeUTC", "Alert.Status.Name",
               "Alert.User.Name", "Alert.User.SamAccountName", "Alert.Device.HostName", "Alert.Asset.Path", "Alert.Location.CountryName",
               "Alert.Rule.MitreTactics.Name"]
    SEV: ClassVar = {"high": "high", "medium": "medium", "low": "low", "informational": "info"}

    def _base(self, c):
        return c["url"].rstrip("/")

    def _auth(self, c, s):
        d = http("POST", f"{self._base(c)}/api/authentication/api_keys/token", headers={"x-api-key": s["api_key"]},
                 data={"grant_type": "varonis_custom"}).json()
        return {"authorization": f"{d.get('token_type', 'Bearer')} {d['access_token']}"}

    def test(self, c, s):
        self._auth(c, s)
        return {"ok": True}

    def pull_alerts(self, c, s, since):
        h = self._auth(c, s)
        iso = "%Y-%m-%dT%H:%M:%S"
        body = {"query": {"entityName": "Alert", "filter": {"filterOperator": 0, "filters": [
                    {"path": "Alert.TimeUTC", "operator": "Between",
                     "values": [{"Alert.TimeUTC": since.astimezone(UTC).strftime(iso), "Alert.TimeUTC0": datetime.now(UTC).strftime(iso)}]},
                    {"path": "Alert.AggregationFilter", "operator": "Equals", "values": [{"Alert.AggregationFilter": 1}]}]}},
                "rows": {"columns": self.COLUMNS, "filter": [], "grouping": "", "ordering": [{"path": "Alert.TimeUTC", "sortOrder": "Asc"}]},
                "requestParams": {"searchSource": 1, "searchSourceName": "MainTab"}}
        created = http("POST", f"{self._base(c)}/app/dataquery/api/search/v2/search", headers=h, json=body).json()
        location = (created[0] if isinstance(created, list) and created else {}).get("location")
        if not location:
            raise ConnectorError("Varonis did not return a search location")
        result = None
        for _ in range(int(c.get("poll_attempts") or 10)):
            r = raw("GET", f"{self._base(c)}/app/dataquery/api/search/{location}", headers=h, params={"from": 0, "to": 999}, timeout=60)
            if r.status_code in (206, 304, 405):  # search still running
                time.sleep(float(c.get("poll_interval") or 2))
                continue
            if r.status_code >= 400:
                raise ConnectorError(f"HTTP {r.status_code}: {r.text[:200]}")
            result = r.json()
            break
        if result is None:
            raise ConnectorError("Varonis search did not complete in time")
        cols = result.get("columns") or []
        out = []
        for row in result.get("rows") or []:
            a = dict(zip(cols, row, strict=False))
            tactics = a.get("Alert.Rule.MitreTactics.Name")
            out.append({"external_id": f"varonis:{a.get('Alert.ID')}", "title": f"Varonis: {a.get('Alert.Rule.Name') or 'alert'}"[:500],
                        "severity": self.SEV.get(str(a.get("Alert.Rule.Severity.Name") or "").lower(), "medium"),
                        "user": a.get("Alert.User.SamAccountName") or a.get("Alert.User.Name"), "host": a.get("Alert.Device.HostName"),
                        "ts": a.get("Alert.TimeUTC"),
                        "description": f"category={a.get('Alert.Rule.Category.Name')} status={a.get('Alert.Status.Name')} "
                                       f"asset={a.get('Alert.Asset.Path')} country={a.get('Alert.Location.CountryName')} tactics={tactics}"})
        return out


class GenericWebhook(Adapter):
    def test(self, c, s):
        http("POST", c["url"], json={"text": "OBSIDIAN NEXUS connectivity test"})
        return {"ok": True}


class HexStrike(Adapter):
    """HexStrike AI server as an alternative executor for four ONX tools.

    ONX keeps every control: the run has already passed the ToolGateway (permission, engagement scope, rules of
    engagement, approval) and is re-checked at execution time; only the arguments ONX built and validated are sent.
    HexStrike assembles a shell command from the request fields, so every token is shell-quoted here, its defaults
    are overridden (no "-T4 -Pn", no "-sCV") and its recovery mode, which may change the command, is disabled.
    HexStrike has no authentication of its own: reach it only on a private network."""
    SUPPORTED = ("nmap", "nuclei", "subfinder", "amass")

    def _url(self, c):
        return c["url"].rstrip("/")

    def test(self, c, s):
        d = http("GET", f"{self._url(c)}/health").json()
        return {"ok": True, "status": d.get("status"), "tools": d.get("tools_status") and len(d["tools_status"])}

    @staticmethod
    def request_for(tool: str, argv: list[str], target: str) -> tuple[str, dict]:
        """The HexStrike endpoint and body reproducing the ONX argv exactly (pure function, unit-tested)."""
        q = shlex.quote
        if tool == "nmap":  # nmap {scan_type} {additional_args} {target}
            if argv[-2:] != ["--", target]:
                raise ConnectorError("unexpected nmap argument list")
            return "/api/tools/nmap", {"target": q(target), "scan_type": shlex.join(argv[1:-2]), "ports": "", "additional_args": "--",
                                       "use_recovery": False}
        if tool == "nuclei":  # nuclei -u {target} {additional_args}; the ONX template volume path does not exist there
            rest, i = [], 1
            while i < len(argv):
                if argv[i] in ("-u", "-ud"):
                    i += 2
                    continue
                rest.append(argv[i])
                i += 1
            return "/api/tools/nuclei", {"target": q(target), "severity": "", "tags": "", "template": "", "additional_args": shlex.join(rest),
                                         "use_recovery": False}
        if tool == "subfinder":  # subfinder -d {domain} [-silent] {additional_args}
            extra = [a for a in argv[1:] if a not in ("-silent", "-d", target)]
            return "/api/tools/subfinder", {"domain": q(target), "silent": True, "all_sources": False, "additional_args": shlex.join(extra)}
        if tool == "amass":  # amass {mode} -d {domain} {additional_args}
            extra = [a for a in argv[2:] if a not in ("-d", target)]
            return "/api/tools/amass", {"domain": q(target), "mode": "enum", "additional_args": shlex.join(extra)}
        raise ConnectorError(f"{tool} is not delegated to HexStrike")

    def run_tool(self, c, s, tool: str, argv: list[str], target: str, timeout: int) -> dict:
        path, body = self.request_for(tool, argv, target)
        r = http("POST", self._url(c) + path, json=body, timeout=timeout + 30)
        d = r.json()
        if d.get("error") and "stdout" not in d:
            raise ConnectorError(f"HexStrike refused the run: {d['error']}")
        code = d.get("return_code")
        if d.get("timed_out"):
            code = -9
        return {"exit_code": int(code) if code is not None else -1, "stdout": d.get("stdout") or "", "stderr": d.get("stderr") or "",
                "duration_s": float(d.get("execution_time") or 0), "partial": bool(d.get("partial_results"))}


class PentAGI(Adapter):
    """PentAGI GraphQL API (`/api/v1/graphql`, bearer API token): create a flow, follow its status, read its tasks,
    stop it. Used only by the `pentagi_flow` tool, which goes through the ToolGateway (engagement scope, rules of
    engagement, mandatory human approval) and is stopped as soon as the engagement or the emergency stop says so.
    PentAGI runs its own agents and containers: ONX cannot confine their network traffic, the PentAGI deployment
    must only reach the authorised lab or scope."""
    FINAL: ClassVar = {"finished", "failed", "waiting"}

    def _gql(self, c, s, query: str, variables: dict | None = None) -> dict:
        d = http("POST", f"{c['url'].rstrip('/')}/api/v1/graphql", headers={"Authorization": f"Bearer {s['api_token']}"},
                 json={"query": query, "variables": variables or {}}, verify=c.get("verify_tls", "true") != "false").json()
        if d.get("errors"):
            raise ConnectorError("PentAGI: " + "; ".join(str(e.get("message")) for e in d["errors"]))
        return d.get("data") or {}

    def test(self, c, s):
        d = self._gql(c, s, "query { providers { name type } }")
        return {"ok": True, "providers": [p["name"] for p in d.get("providers") or []]}

    def create_flow(self, c, s, text: str) -> dict:
        provider = c.get("provider")
        if not provider:
            raise ConnectorError("set the PentAGI model provider in the connector configuration")
        return self._gql(c, s, "mutation($p:String!,$i:String!){ createFlow(modelProvider:$p, input:$i){ id title status } }",
                         {"p": provider, "i": text})["createFlow"]

    def flow_status(self, c, s, flow_id: str) -> str:
        return self._gql(c, s, "query($f:ID!){ flow(flowId:$f){ status } }", {"f": flow_id})["flow"]["status"]

    def tasks(self, c, s, flow_id: str) -> list[dict]:
        d = self._gql(c, s, "query($f:ID!){ tasks(flowId:$f){ id title status result subtasks { id title status result } } }",
                      {"f": flow_id})
        return d.get("tasks") or []

    def stop_flow(self, c, s, flow_id: str) -> None:
        self._gql(c, s, "mutation($f:ID!){ stopFlow(flowId:$f) }", {"f": flow_id})


class Planned(Adapter):
    def test(self, c, s):
        raise ConnectorError("this connector is an extension point and is not implemented yet")


ADAPTERS: dict[str, Adapter] = {a.key: a for a in [
    VirusTotal("virustotal", "VirusTotal", "threat_intel", "implemented", "https://docs.virustotal.com/reference/overview",
               [Field("api_key", "API key", secret=True)], ["enrich"]),
    AbuseIPDB("abuseipdb", "AbuseIPDB", "threat_intel", "implemented", "https://docs.abuseipdb.com/", [Field("api_key", "API key", secret=True)], ["enrich"]),
    OTX("otx", "AlienVault OTX", "threat_intel", "implemented", "https://otx.alienvault.com/api", [Field("api_key", "API key", secret=True)],
        ["enrich", "pull_indicators"]),
    Shodan("shodan", "Shodan", "threat_intel", "implemented", "https://developer.shodan.io/api", [Field("api_key", "API key", secret=True)], ["enrich"]),
    NVD("nvd", "NIST NVD (CVE API 2.0)", "vuln_intel", "implemented", "https://nvd.nist.gov/developers/vulnerabilities",
        [Field("api_key", "API key (optional, raises rate limits)", secret=True, required=False)], ["cve"]),
    CisaKEV("cisa_kev", "CISA Known Exploited Vulnerabilities", "vuln_intel", "implemented",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", [], ["cve"]),
    EPSS("epss", "FIRST EPSS", "vuln_intel", "implemented", "https://www.first.org/epss/api", [], ["cve"]),
    MISP("misp", "MISP", "threat_intel", "implemented", "https://www.misp-project.org/openapi/",
         [Field("url", "MISP URL"), Field("api_key", "Auth key", secret=True), Field("verify_tls", "Verify TLS", required=False, default="true")],
         ["pull_indicators"]),
    TAXII("taxii", "TAXII 2.1 server", "threat_intel", "implemented", "https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html",
          [Field("api_root", "API root URL"), Field("collection_id", "Collection ID"), Field("username", "Username", secret=True, required=False),
           Field("password", "Password", secret=True, required=False)], ["pull_indicators"]),
    Sentinel("sentinel", "Microsoft Sentinel", "siem", "implemented", "https://learn.microsoft.com/azure/azure-monitor/logs/api/overview",
             [*AZ_FIELDS, Field("workspace_id", "Log Analytics workspace ID")], ["query", "pull_alerts"]),
    DefenderXDR("defender_xdr", "Microsoft Defender XDR", "edr", "implemented",
                "https://learn.microsoft.com/graph/api/security-security-runhuntingquery", AZ_FIELDS, ["query", "pull_alerts"]),
    EntraID("entra_id", "Microsoft Entra ID", "identity", "implemented", "https://learn.microsoft.com/graph/api/signin-list", AZ_FIELDS,
            ["pull_alerts", "pull_events"]),
    CrowdStrike("crowdstrike", "CrowdStrike Falcon", "edr", "implemented", "https://falcon.crowdstrike.com/documentation (Alerts API v2)",
                [Field("client_id", "Client ID"), Field("client_secret", "Client secret", secret=True),
                 Field("base_url", "API base URL", required=False, default="https://api.crowdstrike.com")], ["pull_alerts"]),
    Wazuh("wazuh", "Wazuh (indexer)", "siem", "implemented", "https://documentation.wazuh.com/current/user-manual/indexer-api/",
          [Field("indexer_url", "Indexer URL (https://host:9200)"), Field("username", "Username", secret=True), Field("password", "Password", secret=True),
           Field("min_level", "Minimum rule level", required=False, default="7"), Field("verify_tls", "Verify TLS", required=False, default="true")],
          ["pull_alerts"]),
    TheHive("thehive", "TheHive 5", "soar", "implemented", "https://docs.strangebee.com/thehive/api-docs/",
            [Field("url", "TheHive URL"), Field("api_key", "API key", secret=True)], ["push_case"]),
    Cortex("cortex", "Cortex", "soar", "implemented", "https://github.com/TheHive-Project/Cortex4py (Cortex REST API client)",
           [Field("url", "Cortex URL"), Field("api_key", "API key", secret=True),
            Field("analyzer_default", "Analyzer IDs (comma separated; empty = every analyzer enabled for the data type)", required=False),
            Field("max_analyzers", "Maximum analyzers per indicator", required=False, default="3"),
            Field("wait_seconds", "Wait for each report (seconds)", required=False, default="60")],
           ["enrich"], "Runs the analyzers, waits for their reports and records the taxonomies; a malicious or suspicious "
                       "taxonomy raises the indicator's risk score. A report still running after the wait is recorded as such."),
    Cloudflare("cloudflare", "Cloudflare (WAF events)", "network", "implemented", "https://developers.cloudflare.com/analytics/graphql-api/",
               [Field("api_token", "API token", secret=True), Field("zone_id", "Zone ID")], ["pull_events"]),
    Mimecast("mimecast", "Mimecast (API 2.0, Targeted Threat Protection)", "email", "implemented", "https://developer.services.mimecast.com/",
             [Field("client_id", "Client ID"), Field("client_secret", "Client secret", secret=True),
              Field("base_url", "API base URL", required=False, default="https://api.services.mimecast.com"),
              Field("log_types", "Log types", required=False, default="url,attachment,impersonation")], ["pull_alerts"],
             "URL Protect clicks with a malicious verdict, Attachment Protect malicious results and Impersonation Protect hits "
             "become alerts. Other Mimecast logs (audit, DLP, receipt) can be forwarded as syslog."),
    CiscoFMC("cisco_ftd", "Cisco Firepower (FMC)", "network", "implemented", "https://www.cisco.com/c/en/us/td/docs/security/firepower/api/REST/",
             [Field("url", "FMC URL"), Field("username", "API user", secret=True), Field("password", "Password", secret=True),
              Field("verify_tls", "Verify TLS", required=False, default="true")], ["pull_assets"],
             "Managed devices are synchronised as assets. The FMC REST API does not serve intrusion or connection events: "
             "send them as syslog/CEF to /api/events/ingest?format=cef."),
    ForcepointDLP("forcepoint", "Forcepoint DLP", "casb", "implemented",
                  "https://help.forcepoint.com/dlp/90/restapi/ (Forcepoint DLP REST API)",
                  [Field("url", "DLP management server URL (https://host:9443)"), Field("username", "Application administrator", secret=True),
                   Field("password", "Password", secret=True), Field("verify_tls", "Verify TLS", required=False, default="true")], ["pull_alerts"],
                  "DLP incidents become alerts. Forcepoint web and CASB logs: forward them as CEF syslog to /api/events/ingest?format=cef."),
    VaronisSaaS("varonis", "Varonis SaaS", "casb", "implemented", "Varonis SaaS API (API key from the Varonis web console)",
                [Field("url", "Varonis SaaS URL (https://<tenant>.varonis.io)"), Field("api_key", "API key", secret=True),
                 Field("poll_attempts", "Search polls", required=False, default="10"), Field("poll_interval", "Seconds between polls", required=False, default="2")],
                ["pull_alerts"], "Alerts are read with a Data Query search over the elapsed window. Self-hosted DatAlert: forward as CEF syslog."),
    GenericWebhook("webhook", "Outgoing webhook (Slack/Teams/other)", "notification", "implemented", "Any endpoint accepting JSON POST",
                   [Field("url", "Webhook URL")], ["notify"]),
    HexStrike("hexstrike", "HexStrike AI server", "offensive", "implemented", "https://github.com/0x4m4/hexstrike-ai",
              [Field("url", "HexStrike server URL (e.g. http://hexstrike:8888)"),
               Field("delegate", "Run nmap, nuclei, subfinder and amass through HexStrike (true/false)", required=False, default="false")],
              ["run_tool"], "Alternative executor for nmap, nuclei, subfinder and amass once enabled with delegate=true. Every run still "
                            "passes the ToolGateway (scope, rules of engagement, approval); only ONX-built, shell-quoted arguments are sent. "
                            "HexStrike has no authentication: keep it on a private network that only reaches the lab or scope."),
    PentAGI("pentagi", "PentAGI", "offensive", "implemented", "https://github.com/vxcontrol/pentagi (GraphQL API /api/v1/graphql)",
            [Field("url", "PentAGI URL"), Field("api_token", "API token", secret=True), Field("provider", "Model provider name (as configured in PentAGI)"),
             Field("verify_tls", "Verify TLS", required=False, default="true")],
            ["run_flow"], "Flows are started with the pentagi_flow tool inside an active engagement and always after human approval; "
                          "ONX stops the flow when the engagement leaves its window or the emergency stop is engaged. PentAGI's own "
                          "containers are not confined by ONX: restrict the PentAGI network to the authorised scope."),
    Planned("cairn", "CAIRN (Cisco Talos)", "threat_intel", "planned", "https://aicybr.com/blog/cisco-talos-cairn-ai-malware-hunting", [], [],
            "Native equivalent: AI-artefact detector in Malware Analysis. Adapter reserved for importing CAIRN rule packs."),
]}
