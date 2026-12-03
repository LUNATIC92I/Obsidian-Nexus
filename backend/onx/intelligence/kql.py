"""KQL query generation for Microsoft Sentinel and Defender XDR advanced hunting."""
from __future__ import annotations

from collections import defaultdict


def _q(v: str) -> str:
    # KQL string literal escaping (verbatim strings would allow backslashes; we escape both quote types)
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _dyn(values: list[str]) -> str:
    return "dynamic([" + ", ".join(_q(v) for v in sorted(set(values))) + "])"


def iocs_to_kql(iocs: list[dict], platform: str = "defender", lookback: str = "7d") -> dict[str, str]:
    """Return a dict {name: query}. platform = defender | sentinel."""
    by_type: dict[str, list[str]] = defaultdict(list)
    for i in iocs:
        by_type[i["type"] if "type" in i else i["ioc_type"]].append(i["value"])
    ips = by_type["ipv4"] + by_type["ipv6"]
    domains = by_type["domain"]
    urls = by_type["url"]
    hashes = {k: by_type[k] for k in ["md5", "sha1", "sha256"] if by_type[k]}
    out: dict[str, str] = {}
    if platform == "defender":
        if ips:
            out["network_ip"] = (f"let iocs = {_dyn(ips)};\nDeviceNetworkEvents\n| where Timestamp > ago({lookback})\n"
                                 "| where RemoteIP in (iocs)\n| project Timestamp, DeviceName, InitiatingProcessAccountName, "
                                 "InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort, RemoteUrl, ActionType\n"
                                 "| order by Timestamp desc")
        if domains or urls:
            vals = domains + urls
            out["network_domain_url"] = (f"let iocs = {_dyn(vals)};\nDeviceNetworkEvents\n| where Timestamp > ago({lookback})\n"
                                         "| where RemoteUrl has_any (iocs)\n| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP, RemotePort\n"
                                         "| order by Timestamp desc")
            if domains:
                out["email_urls"] = (f"let iocs = {_dyn(domains)};\nEmailUrlInfo\n| where Timestamp > ago({lookback})\n"
                                     "| where UrlDomain in~ (iocs)\n| join kind=inner EmailEvents on NetworkMessageId\n"
                                     "| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, Url, DeliveryAction")
        for algo, vals in hashes.items():
            col = {"md5": "MD5", "sha1": "SHA1", "sha256": "SHA256"}[algo]
            out[f"file_{algo}"] = (f"let iocs = {_dyn(vals)};\nunion DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents\n"
                                   f"| where Timestamp > ago({lookback})\n| where {col} in~ (iocs) or InitiatingProcess{col} in~ (iocs)\n"
                                   f"| project Timestamp, DeviceName, ActionType, FileName, FolderPath, {col}, InitiatingProcessFileName, AccountName")
    else:  # sentinel
        if ips:
            out["network_ip"] = (f"let iocs = {_dyn(ips)};\nunion isfuzzy=true CommonSecurityLog, AzureDiagnostics, DeviceNetworkEvents, SigninLogs\n"
                                 f"| where TimeGenerated > ago({lookback})\n"
                                 "| extend _ip = coalesce(DestinationIP, SourceIP, RemoteIP, IPAddress, column_ifexists(\"clientIP_s\", \"\"))\n"
                                 "| where _ip in (iocs) or SourceIP in (iocs) or DestinationIP in (iocs)\n"
                                 "| project TimeGenerated, Type, _ip, SourceIP, DestinationIP, DeviceName, UserPrincipalName, Activity")
        if domains:
            out["dns"] = (f"let iocs = {_dyn(domains)};\nunion isfuzzy=true DnsEvents, DeviceNetworkEvents, ASimDnsActivityLogs\n"
                          f"| where TimeGenerated > ago({lookback})\n"
                          "| extend _q = tolower(coalesce(Name, RemoteUrl, column_ifexists(\"DnsQuery\", \"\")))\n"
                          "| where _q has_any (iocs)\n| project TimeGenerated, Type, Computer, DeviceName, ClientIP, _q")
        if urls:
            out["url"] = (f"let iocs = {_dyn(urls)};\nunion isfuzzy=true CommonSecurityLog, DeviceNetworkEvents, UrlClickEvents\n"
                          f"| where TimeGenerated > ago({lookback})\n| extend _u = coalesce(RequestURL, RemoteUrl, Url)\n"
                          "| where _u has_any (iocs)\n| project TimeGenerated, Type, _u, SourceIP, DeviceName, AccountUpn")
        for algo, vals in hashes.items():
            col = {"md5": "MD5", "sha1": "SHA1", "sha256": "SHA256"}[algo]
            out[f"file_{algo}"] = (f"let iocs = {_dyn(vals)};\nunion isfuzzy=true DeviceFileEvents, DeviceProcessEvents, SecurityEvent\n"
                                   f"| where TimeGenerated > ago({lookback})\n| where {col} in~ (iocs) or column_ifexists(\"FileHash\", \"\") in~ (iocs)\n"
                                   f"| project TimeGenerated, Type, DeviceName, Computer, FileName, FolderPath, {col}")
    return out
