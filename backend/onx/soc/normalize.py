"""Normalisation of raw telemetry into the ONX event schema.

Supported inputs: ONX JSON, Sysmon / Windows Security (EVTX exported as JSON), Microsoft Defender advanced
hunting rows (Device*Events), Sentinel rows (SigninLogs, DnsEvents, CommonSecurityLog), Zeek conn/dns JSON,
CEF syslog lines (Forcepoint, Cisco FTD, Varonis, many appliances), AWS CloudTrail records.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

SYSMON_CATEGORY = {1: "process", 3: "network", 7: "image_load", 8: "process", 10: "process", 11: "file", 12: "registry",
                   13: "registry", 14: "registry", 15: "file", 22: "dns", 23: "file", 25: "process"}
WINSEC_CATEGORY = {4624: "logon", 4625: "logon", 4634: "logon", 4648: "logon", 4672: "logon", 4688: "process",
                   4697: "service", 4698: "scheduled_task", 4720: "account", 4728: "account", 4732: "account",
                   4768: "kerberos", 4769: "kerberos", 4776: "logon", 7045: "service", 1102: "audit", 4104: "powershell"}
_CEF = re.compile(r"CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$")
_CEF_KV = re.compile(r"(\w+)=((?:[^=\\]|\\.)*?)(?=\s+\w+=|$)")
_SEV_CEF = {range(0, 4): "low", range(4, 7): "medium", range(7, 9): "high", range(9, 11): "critical"}


def parse_ts(v: Any) -> datetime:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v / 1000 if v > 1e11 else v, tz=timezone.utc)
    if isinstance(v, str) and v:
        s = v.strip().replace("Z", "+00:00")
        s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # trim >6 fractional digits
        try:
            d = datetime.fromisoformat(s)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
        for fmt in ("%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%b %d %Y %H:%M:%S"):
            try:
                return datetime.strptime(v, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return datetime.now(timezone.utc)


def _first(d: dict, *keys: str) -> Any:
    for k in keys:
        if k in d and d[k] not in (None, "", "-"):
            return d[k]
    return None


def _int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _basename(p: str | None) -> str | None:
    if not p:
        return p
    return re.split(r"[\\/]", p)[-1]


def detect_format(rec: dict) -> str:
    if "EventID" in rec or "EventId" in rec or "event_id" in rec:
        ch = str(rec.get("Channel", rec.get("channel", ""))).lower()
        return "sysmon" if "sysmon" in ch or rec.get("source") == "sysmon" else "windows"
    if "ActionType" in rec and ("DeviceName" in rec or "Timestamp" in rec):
        return "defender"
    if "TimeGenerated" in rec:
        return "sentinel"
    if "eventSource" in rec and "eventName" in rec:
        return "cloudtrail"
    if "id.orig_h" in rec or "uid" in rec and "ts" in rec:
        return "zeek"
    return "onx"


def normalize_record(rec: dict, fmt: str | None = None) -> dict:
    fmt = fmt or detect_format(rec)
    fn = {"sysmon": _sysmon, "windows": _windows, "defender": _defender, "sentinel": _sentinel,
          "cloudtrail": _cloudtrail, "zeek": _zeek}.get(fmt, _onx)
    ev = fn(rec)
    ev.setdefault("raw", rec)
    ev["ts"] = parse_ts(ev.get("ts"))
    for k in ["host", "user", "domain"]:
        if ev.get(k):
            ev[k] = str(ev[k])[:255].lower() if k != "user" else str(ev[k])[:255]
    if ev.get("dst_port") is not None:
        ev["dst_port"] = _int(ev["dst_port"])
    return ev


def _onx(r: dict) -> dict:
    keys = ["ts", "source", "category", "action", "host", "user", "src_ip", "dst_ip", "dst_port", "domain", "url",
            "process_name", "command_line", "parent_process", "file_hash", "file_path", "severity"]
    ev = {k: r.get(k) for k in keys if r.get(k) is not None}
    ev.setdefault("source", "generic")
    ev.setdefault("category", "other")
    ev.setdefault("ts", r.get("timestamp") or r.get("@timestamp"))
    return ev


def _sysmon(r: dict) -> dict:
    d = {**r, **(r.get("EventData") or {})}
    eid = _int(_first(d, "EventID", "EventId", "event_id")) or 0
    hashes = str(d.get("Hashes", ""))
    m = re.search(r"SHA256=([A-Fa-f0-9]{64})", hashes) or re.search(r"MD5=([A-Fa-f0-9]{32})", hashes)
    return {"ts": _first(d, "UtcTime", "TimeCreated", "@timestamp"), "source": "sysmon",
            "category": SYSMON_CATEGORY.get(eid, "other"), "action": f"sysmon_{eid}",
            "host": _first(d, "Computer", "Hostname"), "user": _first(d, "User"),
            "src_ip": _first(d, "SourceIp"), "dst_ip": _first(d, "DestinationIp"), "dst_port": _first(d, "DestinationPort"),
            "domain": _first(d, "QueryName", "DestinationHostname"),
            "process_name": _basename(_first(d, "Image")), "command_line": _first(d, "CommandLine"),
            "parent_process": _basename(_first(d, "ParentImage")), "file_hash": m.group(1).lower() if m else None,
            "file_path": _first(d, "TargetFilename", "TargetObject", "ImageLoaded")}


def _windows(r: dict) -> dict:
    d = {**r, **(r.get("EventData") or {})}
    eid = _int(_first(d, "EventID", "EventId", "event_id")) or 0
    user = _first(d, "TargetUserName", "SubjectUserName", "AccountName")
    dom = _first(d, "TargetDomainName")
    action = f"winsec_{eid}"
    if eid in (4624, 4625):
        action += f"_type{_first(d, 'LogonType') or ''}"
    return {"ts": _first(d, "TimeCreated", "SystemTime", "@timestamp"), "source": "windows",
            "category": WINSEC_CATEGORY.get(eid, "other"), "action": action,
            "host": _first(d, "Computer", "WorkstationName"), "user": f"{dom}\\{user}" if dom and user and dom != "-" else user,
            "src_ip": _first(d, "IpAddress"), "process_name": _basename(_first(d, "NewProcessName", "ProcessName")),
            "command_line": _first(d, "CommandLine", "ScriptBlockText", "ServiceFileName", "TaskContent"),
            "parent_process": _basename(_first(d, "ParentProcessName")),
            "severity": "medium" if eid in (4625, 1102, 7045, 4698, 4720) else "info"}


def _defender(r: dict) -> dict:
    cat = {"DeviceProcessEvents": "process", "DeviceNetworkEvents": "network", "DeviceFileEvents": "file",
           "DeviceRegistryEvents": "registry", "DeviceLogonEvents": "logon", "DeviceEvents": "other"}
    table = r.get("Type") or r.get("$table") or ""
    category = cat.get(table) or ("network" if "RemoteIP" in r else "process" if "ProcessCommandLine" in r
                                  else "logon" if "LogonType" in r else "file" if "FolderPath" in r else "other")
    if r.get("ActionType") == "PowerShellCommand":
        category = "powershell"
    return {"ts": _first(r, "Timestamp", "TimeGenerated"), "source": "defender", "category": category,
            "action": r.get("ActionType", ""), "host": r.get("DeviceName"),
            "user": _first(r, "AccountName", "InitiatingProcessAccountName"),
            "src_ip": _first(r, "LocalIP", "RemoteIP") if category == "logon" else r.get("LocalIP"),
            "dst_ip": r.get("RemoteIP") if category != "logon" else None, "dst_port": r.get("RemotePort"),
            "domain": _host_from_url(r.get("RemoteUrl")), "url": r.get("RemoteUrl") if str(r.get("RemoteUrl", "")).startswith("http") else None,
            "process_name": _first(r, "FileName", "InitiatingProcessFileName") if category == "process" else r.get("InitiatingProcessFileName"),
            "command_line": _first(r, "ProcessCommandLine", "InitiatingProcessCommandLine"),
            "parent_process": r.get("InitiatingProcessFileName") if category == "process" else r.get("InitiatingProcessParentFileName"),
            "file_hash": (_first(r, "SHA256", "SHA1", "MD5") or "").lower() or None, "file_path": r.get("FolderPath")}


def _sentinel(r: dict) -> dict:
    t = r.get("Type", "")
    if t == "SigninLogs":
        ok = str(r.get("ResultType", "0")) == "0"
        return {"ts": r["TimeGenerated"], "source": "entra_id", "category": "logon", "action": "signin_success" if ok else "signin_failure",
                "user": r.get("UserPrincipalName"), "src_ip": r.get("IPAddress"), "host": r.get("AppDisplayName"),
                "severity": "info" if ok else "low"}
    if t == "DnsEvents":
        return {"ts": r["TimeGenerated"], "source": "dns", "category": "dns", "action": "query", "host": r.get("Computer"),
                "src_ip": r.get("ClientIP"), "domain": r.get("Name"), "dst_ip": (str(r.get("IPAddresses") or "").split(",")[0] or None)}
    if t == "CommonSecurityLog":
        return {"ts": r["TimeGenerated"], "source": str(r.get("DeviceVendor", "cef")).lower(), "category": "network",
                "action": r.get("DeviceAction", r.get("Activity", "")), "src_ip": r.get("SourceIP"), "dst_ip": r.get("DestinationIP"),
                "dst_port": r.get("DestinationPort"), "url": r.get("RequestURL"), "user": r.get("SourceUserName"),
                "host": r.get("DeviceName") or r.get("Computer")}
    ev = _defender(r) if "ActionType" in r else _onx(r)
    ev["ts"] = r["TimeGenerated"]
    ev["source"] = "sentinel"
    return ev


def _cloudtrail(r: dict) -> dict:
    ui = r.get("userIdentity") or {}
    err = r.get("errorCode")
    return {"ts": r.get("eventTime"), "source": "cloudtrail", "category": "cloud", "action": f"{r.get('eventSource')}:{r.get('eventName')}",
            "user": ui.get("arn") or ui.get("userName") or ui.get("principalId"), "src_ip": r.get("sourceIPAddress"),
            "host": r.get("awsRegion"), "severity": "low" if err else "info"}


def _zeek(r: dict) -> dict:
    if "query" in r:
        return {"ts": r.get("ts"), "source": "zeek", "category": "dns", "action": "dns_query", "src_ip": r.get("id.orig_h"),
                "dst_ip": r.get("id.resp_h"), "dst_port": r.get("id.resp_p"), "domain": r.get("query")}
    return {"ts": r.get("ts"), "source": "zeek", "category": "network", "action": r.get("conn_state", "conn"),
            "src_ip": r.get("id.orig_h"), "dst_ip": r.get("id.resp_h"), "dst_port": r.get("id.resp_p"),
            "raw": {**r, "bytes_out": r.get("orig_bytes"), "bytes_in": r.get("resp_bytes"), "duration": r.get("duration")}}


def _host_from_url(u: str | None) -> str | None:
    if not u:
        return None
    u = u if "://" in u else "http://" + u
    from urllib.parse import urlparse
    return urlparse(u).hostname


def parse_cef(line: str, vendor_hint: str | None = None) -> dict | None:
    i = line.find("CEF:")
    if i < 0:
        return None
    m = _CEF.match(line[i:].strip())
    if not m:
        return None
    _, vendor, product, _ver, sig, name, sev, ext = m.groups()
    kv = {k: v.replace("\\=", "=").replace("\\\\", "\\").strip() for k, v in _CEF_KV.findall(ext)}
    sev_i = _int(sev) or 0
    severity = next((s for r, s in _SEV_CEF.items() if sev_i in r), "low")
    ts = kv.get("rt") or kv.get("end") or kv.get("start")
    return {"ts": _int(ts) if ts and ts.isdigit() else ts, "source": (vendor_hint or vendor or "cef").lower().replace(" ", "_"),
            "category": "network" if kv.get("dst") or kv.get("dpt") else "other", "action": f"{name} ({sig})"[:128],
            "src_ip": kv.get("src"), "dst_ip": kv.get("dst"), "dst_port": kv.get("dpt"), "user": kv.get("suser") or kv.get("duser"),
            "host": kv.get("dhost") or kv.get("shost") or kv.get("dvchost"), "url": kv.get("request"), "file_path": kv.get("fname"),
            "file_hash": kv.get("fileHash"), "severity": severity, "raw": {"vendor": vendor, "product": product, **kv}}


def parse_payload(body: str | bytes, fmt: str | None = None) -> list[dict]:
    """Accept JSON array, JSON object, NDJSON, or CEF lines."""
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    text = text.strip()
    records: list[dict] = []
    if fmt == "cef" or (text.startswith("CEF:") or "CEF:0|" in text[:300]) and not text.startswith(("[", "{")):
        for line in text.splitlines():
            ev = parse_cef(line)
            if ev:
                ev["ts"] = parse_ts(ev.get("ts"))
                records.append(ev)
        return records
    try:
        doc = json.loads(text)
        items = doc if isinstance(doc, list) else doc.get("events") or doc.get("Records") or doc.get("value") or [doc]
    except json.JSONDecodeError:
        items = [json.loads(line) for line in text.splitlines() if line.strip()]
    return [normalize_record(r, fmt) for r in items if isinstance(r, dict)]
