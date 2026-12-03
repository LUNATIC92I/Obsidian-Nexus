"""Vendor adapters. See base.py for implementation levels."""
from __future__ import annotations

import base64
from datetime import datetime

from onx.integrations.base import Adapter, ConnectorError, Field, azure_token, http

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
        return [dict(zip(cols, row)) for row in t["rows"]]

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
    def test(self, c, s):
        http("GET", f"{c['url'].rstrip('/')}/api/analyzer", headers={"Authorization": f"Bearer {s['api_key']}"})
        return {"ok": True}

    def enrich(self, c, s, t, v):
        analyzer = c.get(f"analyzer_{t}") or c.get("analyzer_default")
        if not analyzer:
            return None
        dt = {"ipv4": "ip", "ipv6": "ip", "domain": "domain", "url": "url", "md5": "hash", "sha1": "hash", "sha256": "hash"}.get(t)
        job = http("POST", f"{c['url'].rstrip('/')}/api/analyzer/{analyzer}/run", headers={"Authorization": f"Bearer {s['api_key']}"},
                   json={"data": v, "dataType": dt, "tlp": 2}).json()
        return {"cortex_job": job.get("id"), "status": job.get("status")}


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
    def _tok(self, c, s):
        return http("POST", "https://api.services.mimecast.com/oauth/token",
                    data={"client_id": c["client_id"], "client_secret": s["client_secret"], "grant_type": "client_credentials"}).json()["access_token"]

    def test(self, c, s):
        self._tok(c, s)
        return {"ok": True}

    def pull_alerts(self, c, s, since):
        tok = self._tok(c, s)
        d = http("POST", "https://api.services.mimecast.com/api/ttp/url/get-logs", headers={"Authorization": f"Bearer {tok}"},
                 json={"data": [{"from": since.strftime("%Y-%m-%dT%H:%M:%S+0000"), "scanResult": "malicious"}]}).json()
        logs = (d.get("data") or [{}])[0].get("clickLogs", [])
        return [{"external_id": f"mimecast:{l.get('date')}:{l.get('userEmailAddress')}", "title": "Malicious URL click (Mimecast TTP)",
                 "severity": "high", "user": l.get("userEmailAddress"), "ts": l.get("date"), "description": l.get("url", ""), "techniques": ["T1566.002"]}
                for l in logs]


class CiscoFMC(Adapter):
    def test(self, c, s):
        r = http("POST", f"{c['url'].rstrip('/')}/api/fmc_platform/v1/auth/generatetoken", auth=(s["username"], s["password"]),
                 verify=c.get("verify_tls", "true") != "false")
        return {"ok": bool(r.headers.get("X-auth-access-token")), "domain_uuid": r.headers.get("DOMAIN_UUID")}


class GenericWebhook(Adapter):
    def test(self, c, s):
        http("POST", c["url"], json={"text": "OBSIDIAN NEXUS connectivity test"})
        return {"ok": True}


class HexStrike(Adapter):
    def test(self, c, s):
        d = http("GET", f"{c['url'].rstrip('/')}/health").json()
        return {"ok": True, "status": d.get("status"), "tools": d.get("tools_status") and len(d["tools_status"])}


class PentAGI(Adapter):
    def test(self, c, s):
        http("GET", c["url"].rstrip("/") + "/", headers={"Authorization": f"Bearer {s.get('api_token', '')}"}, verify=c.get("verify_tls", "true") != "false")
        return {"ok": True}


class IngestOnly(Adapter):
    def test(self, c, s):
        return {"ok": True, "mode": "ingest", "endpoint": "/api/events/ingest?format=cef"}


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
    Cortex("cortex", "Cortex", "soar", "partial", "https://github.com/TheHive-Project/CortexDocs/blob/master/api/api-guide.md",
           [Field("url", "Cortex URL"), Field("api_key", "API key", secret=True), Field("analyzer_default", "Default analyzer ID", required=False)],
           ["enrich"], "Analyzer jobs are submitted; results are retrieved in Cortex (job polling pending)."),
    Cloudflare("cloudflare", "Cloudflare (WAF events)", "network", "implemented", "https://developers.cloudflare.com/analytics/graphql-api/",
               [Field("api_token", "API token", secret=True), Field("zone_id", "Zone ID")], ["pull_events"]),
    Mimecast("mimecast", "Mimecast (API 2.0, TTP URL logs)", "email", "partial", "https://developer.services.mimecast.com/",
             [Field("client_id", "Client ID"), Field("client_secret", "Client secret", secret=True)], ["pull_alerts"],
             "Only URL Protect click logs are pulled; other Mimecast log types to be added."),
    CiscoFMC("cisco_ftd", "Cisco Firepower (FMC)", "network", "partial", "https://www.cisco.com/c/en/us/td/docs/security/firepower/api/REST/",
             [Field("url", "FMC URL"), Field("username", "API user", secret=True), Field("password", "Password", secret=True),
              Field("verify_tls", "Verify TLS", required=False, default="true")], [],
             "Authentication implemented; intrusion events should be sent as syslog/CEF to /api/events/ingest?format=cef."),
    IngestOnly("forcepoint", "Forcepoint", "casb", "ingest_only", "https://www.websense.com/content/support/library/",
            [], [], "Forward Forcepoint logs as CEF syslog to /api/events/ingest?format=cef (parsed natively)."),
    IngestOnly("varonis", "Varonis", "casb", "ingest_only", "Varonis DatAlert syslog/CEF forwarding documentation",
            [], [], "Varonis has no public pull API; forward DatAlert alerts as CEF syslog to /api/events/ingest?format=cef."),
    GenericWebhook("webhook", "Outgoing webhook (Slack/Teams/other)", "notification", "implemented", "Any endpoint accepting JSON POST",
                   [Field("url", "Webhook URL")], ["notify"]),
    HexStrike("hexstrike", "HexStrike AI server", "offensive", "partial", "https://github.com/0x4m4/hexstrike-ai",
              [Field("url", "HexStrike server URL (e.g. http://hexstrike:8888)")], ["run_tool"],
              "Health check implemented. Tool forwarding is disabled until validated against your HexStrike version; ONX native tools are used instead."),
    PentAGI("pentagi", "PentAGI", "offensive", "partial", "https://github.com/vxcontrol/pentagi",
            [Field("url", "PentAGI URL"), Field("api_token", "API token", secret=True, required=False), Field("verify_tls", "Verify TLS", required=False, default="true")],
            [], "Reachability check only. Flow submission pending validation against the PentAGI API."),
    Planned("cairn", "CAIRN (Cisco Talos)", "threat_intel", "planned", "https://aicybr.com/blog/cisco-talos-cairn-ai-malware-hunting", [], [],
            "Native equivalent: AI-artefact detector in Malware Analysis. Adapter reserved for importing CAIRN rule packs."),
]}
