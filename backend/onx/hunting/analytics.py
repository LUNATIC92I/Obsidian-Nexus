"""Threat hunting analytics over normalised events.

Each analytic returns findings: {analytic, title, technique_ids, host, user, ts, event_ids, confidence, kind, detail}.
`kind` is "fact" when the matched behaviour is directly observed and unambiguous, otherwise "hypothesis".
"""
from __future__ import annotations

import re
import statistics
from collections import defaultdict
from collections.abc import Callable
from itertools import pairwise

from onx.intelligence.ioc import shannon_entropy

ANALYTICS: dict[str, dict] = {}


def analytic(key: str, title: str, techniques: list[str], description: str):
    def deco(fn: Callable[[list[dict]], list[dict]]):
        ANALYTICS[key] = {"key": key, "title": title, "techniques": techniques, "description": description, "fn": fn}
        return fn
    return deco


def _f(a: str, e: dict, conf: int, detail: str, kind: str = "hypothesis", ids: list | None = None, **kw) -> dict:
    meta = ANALYTICS[a]
    return {"analytic": a, "title": meta["title"], "technique_ids": kw.pop("techniques", meta["techniques"]), "host": e.get("host"),
            "user": e.get("user"), "ts": e.get("ts"), "event_ids": ids or [e.get("id")], "confidence": conf, "kind": kind,
            "detail": detail, **kw}


def _cmd(e: dict) -> str:
    return (e.get("command_line") or "").lower()


def _proc(e: dict) -> str:
    return (e.get("process_name") or "").lower().split("\\")[-1]


SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "bash", "sh"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe"}


@analytic("encoded_powershell", "Encoded or obfuscated PowerShell", ["T1059.001", "T1027"],
          "PowerShell started with -EncodedCommand / -enc or heavy obfuscation markers.")
def _encoded_ps(evs):
    out = []
    rx = re.compile(r"\s-(e|en|enc|enco|encodedcommand)\s+[a-z0-9+/=]{16,}", re.I)
    for e in evs:
        if _proc(e) in {"powershell.exe", "pwsh.exe"} or e.get("category") == "powershell":
            c = _cmd(e)
            if rx.search(c):
                out.append(_f("encoded_powershell", e, 80, "Base64 encoded command passed to PowerShell", "fact"))
            elif c.count("`") > 5 or c.count("+'") > 5 or "frombase64string" in c:
                out.append(_f("encoded_powershell", e, 60, "Obfuscation markers in PowerShell command line"))
    return out


@analytic("powershell_download_cradle", "PowerShell download cradle", ["T1059.001", "T1105"],
          "IEX / DownloadString / Invoke-WebRequest / BITS used to fetch and run remote content.")
def _ps_cradle(evs):
    out = []
    marks = ["downloadstring(", "downloadfile(", "invoke-webrequest", "iwr ", "net.webclient", "start-bitstransfer", "invoke-expression", "iex(", "iex "]
    for e in evs:
        c = _cmd(e)
        if (_proc(e) in {"powershell.exe", "pwsh.exe"} or e.get("category") == "powershell") and sum(m in c for m in marks) >= 2:
            hidden = "-w hidden" in c or "-windowstyle hidden" in c
            out.append(_f("powershell_download_cradle", e, 85 if hidden else 70, "Download-and-execute pattern" + (" with hidden window" if hidden else ""), "fact"))
    return out


@analytic("office_child_shell", "Office application spawning a shell", ["T1566.001", "T1204"],
          "Word/Excel/Outlook launching a script interpreter: typical of malicious macros.")
def _office_child(evs):
    return [_f("office_child_shell", e, 85, f"{e.get('parent_process')} -> {e.get('process_name')}", "fact")
            for e in evs if (e.get("parent_process") or "").lower() in OFFICE and _proc(e) in SHELLS]


@analytic("lolbin_abuse", "Living-off-the-land binary abuse", ["T1218", "T1105"],
          "certutil/mshta/rundll32/regsvr32/bitsadmin used with network or script arguments.")
def _lolbins(evs):
    out = []
    checks = [("certutil.exe", ["urlcache", "-decode", "verifyctl"], "T1105"), ("mshta.exe", ["http", "javascript:", "vbscript:"], "T1218.005"),
              ("rundll32.exe", ["javascript:", "http", "comsvcs", "shell32.dll,shellexec_rundll"], "T1218.011"),
              ("regsvr32.exe", ["/i:http", "scrobj", "/i:\\\\"], "T1218.010"), ("bitsadmin.exe", ["/transfer", "/addfile"], "T1105"),
              ("msiexec.exe", ["/q", "http"], "T1218")]
    for e in evs:
        p, c = _proc(e), _cmd(e)
        for binary, markers, tid in checks:
            if p == binary and any(m in c for m in markers):
                out.append(_f("lolbin_abuse", e, 70, f"{binary} with suspicious arguments", techniques=[tid]))
    return out


@analytic("credential_dumping", "Credential dumping", ["T1003.001", "T1003"],
          "LSASS memory access through procdump/comsvcs MiniDump, mimikatz keywords, SAM/NTDS extraction.")
def _cred(evs):
    out = []
    for e in evs:
        c, p = _cmd(e), _proc(e)
        if ("lsass" in c and ("procdump" in p or "procdump" in c or "minidump" in c or "comsvcs" in c)) or \
           any(k in c for k in ["sekurlsa::", "lsadump::", "privilege::debug", "invoke-mimikatz"]) or \
           ("reg" in p and "save" in c and ("hklm\\sam" in c or "hklm\\security" in c)) or ("ntdsutil" in c and "ifm" in c):
            out.append(_f("credential_dumping", e, 90, "Credential theft tooling or technique observed", "fact"))
    return out


@analytic("persistence_run_keys", "Registry Run key persistence", ["T1547.001"],
          "Writes to Run/RunOnce keys or Startup folder.")
def _run_keys(evs):
    out = []
    for e in evs:
        path = (e.get("file_path") or "").lower()
        c = _cmd(e)
        if ("\\currentversion\\run" in path or "\\start menu\\programs\\startup" in path) or \
           ("reg" in _proc(e) and " add " in c and "\\currentversion\\run" in c):
            out.append(_f("persistence_run_keys", e, 65, f"Autostart location modified: {path or c[:120]}", "fact"))
    return out


@analytic("persistence_scheduled_task", "Scheduled task creation", ["T1053.005"], "schtasks /create or event 4698.")
def _schtasks(evs):
    return [_f("persistence_scheduled_task", e, 55, (e.get("command_line") or "task created")[:200], "fact")
            for e in evs if ("schtasks" in _proc(e) and "/create" in _cmd(e)) or "4698" in (e.get("action") or "")]


@analytic("persistence_service", "New service installation", ["T1543.003", "T1569.002"], "sc create / New-Service / events 7045, 4697.")
def _service(evs):
    out = []
    for e in evs:
        a, c = e.get("action") or "", _cmd(e)
        if "7045" in a or "4697" in a or (_proc(e) == "sc.exe" and " create " in c) or "new-service" in c:
            susp = any(k in c for k in ["\\temp\\", "\\appdata\\", "powershell", "cmd /c", "%comspec%"])
            out.append(_f("persistence_service", e, 75 if susp else 45, "Service installed" + (" from suspicious path/command" if susp else ""),
                          "fact" if susp else "hypothesis"))
    return out


@analytic("lateral_movement", "Lateral movement fan-out", ["T1021", "T1021.002", "T1021.006", "T1047"],
          "An account authenticating remotely (logon type 3/10) to many hosts in a short window, or remote execution tools.")
def _lateral(evs, window_s: int = 3600, threshold: int = 4):
    out = []
    by_user: dict[str, list] = defaultdict(list)
    for e in evs:
        a = e.get("action") or ""
        if e.get("category") == "logon" and ("type3" in a or "type10" in a or "network" in a.lower()) and "4625" not in a and e.get("user"):
            by_user[e["user"]].append(e)
        c = _cmd(e)
        if any(k in c for k in ["psexec", "wmic /node:", "invoke-command -computername", "enter-pssession", "winrs -r:"]) or _proc(e) in {"psexec.exe", "psexesvc.exe"}:
            out.append(_f("lateral_movement", e, 70, f"Remote execution tooling: {c[:140]}", "fact"))
    for user, items in by_user.items():
        items.sort(key=lambda x: x["ts"])
        for i, start in enumerate(items):
            win = [x for x in items[i:] if (x["ts"] - start["ts"]).total_seconds() <= window_s]
            hosts = {x.get("host") for x in win if x.get("host")}
            if len(hosts) >= threshold:
                out.append(_f("lateral_movement", start, 75, f"{user} logged on remotely to {len(hosts)} hosts within {window_s // 60} min: {', '.join(sorted(hosts))[:200]}",
                              ids=[x["id"] for x in win], hosts=sorted(hosts)))
                break
    return out


@analytic("log_clearing", "Security log clearing", ["T1070.001"], "Event 1102 or wevtutil cl / Clear-EventLog.")
def _logclear(evs):
    return [_f("log_clearing", e, 90, "Audit log cleared", "fact") for e in evs
            if "1102" in (e.get("action") or "") or ("wevtutil" in _cmd(e) and " cl " in _cmd(e) + " ") or "clear-eventlog" in _cmd(e)]


@analytic("recon_burst", "Discovery command burst", ["T1087", "T1082", "T1016", "T1069", "T1482"],
          "Several discovery commands executed on one host within 10 minutes.")
def _recon(evs):
    cmds = ["whoami", "net user", "net group", "net localgroup", "nltest", "ipconfig", "systeminfo", "quser", "arp -a",
            "net view", "dsquery", "adfind", "get-aduser", "route print", "netstat -an"]
    by_host: dict[str, list] = defaultdict(list)
    for e in evs:
        c = _cmd(e)
        if any(k in c for k in cmds):
            by_host[e.get("host") or "?"].append(e)
    out = []
    for items in by_host.values():
        items.sort(key=lambda x: x["ts"])
        for i, s in enumerate(items):
            win = [x for x in items[i:] if (x["ts"] - s["ts"]).total_seconds() <= 600]
            distinct = {next((k for k in cmds if k in _cmd(x)), "") for x in win}
            if len(distinct) >= 4:
                out.append(_f("recon_burst", s, 65, f"{len(distinct)} distinct discovery commands: {', '.join(sorted(distinct))}", ids=[x["id"] for x in win]))
                break
    return out


@analytic("inhibit_recovery", "Shadow copy / backup deletion", ["T1490", "T1486"], "vssadmin/wbadmin/bcdedit used to destroy recovery options.")
def _ransom(evs):
    out = []
    for e in evs:
        c = _cmd(e)
        if ("vssadmin" in c and "delete" in c and "shadows" in c) or ("wmic" in c and "shadowcopy" in c and "delete" in c) or \
           ("bcdedit" in c and "recoveryenabled no" in c) or ("wbadmin" in c and "delete catalog" in c):
            out.append(_f("inhibit_recovery", e, 95, "Recovery inhibition command (common ransomware precursor)", "fact"))
    return out


@analytic("dns_tunneling", "DNS tunnelling / exfiltration", ["T1071.004", "T1572", "T1048"],
          "Many long, high-entropy subdomains under a single parent domain.")
def _dns_tunnel(evs):
    by_parent: dict[str, list] = defaultdict(list)
    for e in evs:
        d = (e.get("domain") or "").lower()
        if e.get("category") in {"dns", "network"} and d.count(".") >= 2:
            parent = ".".join(d.split(".")[-2:])
            sub = d[: -len(parent) - 1]
            if len(sub) >= 25 and shannon_entropy(sub.replace(".", "")) >= 3.5:
                by_parent[parent].append(e)
    out = []
    for parent, items in by_parent.items():
        uniq = {x["domain"] for x in items}
        if len(uniq) >= 10:
            e = items[0]
            out.append(_f("dns_tunneling", e, 80, f"{len(uniq)} high-entropy subdomains of {parent}", ids=[x["id"] for x in items][:200], domain=parent))
    return out


@analytic("dga_domains", "Algorithmically generated domains", ["T1568.002"], "Resolution of domains with DGA characteristics.")
def _dga(evs):
    from onx.intelligence.ioc import analyze_domain
    out, seen = [], set()
    for e in evs:
        d = (e.get("domain") or "").lower()
        if not d or d in seen or d.count(".") < 1:
            continue
        seen.add(d)
        a = analyze_domain(d)
        if a["dga_likelihood"] >= 75:
            out.append(_f("dga_domains", e, a["dga_likelihood"] - 15, f"{d}: entropy {a['entropy']}, vowels {a['vowel_ratio']}"))
    return out


@analytic("beaconing", "C2 beaconing", ["T1071.001", "T1573"],
          "Connections from a host to the same destination at highly regular intervals (low jitter).")
def _beacon(evs, min_conns: int = 8, max_cv: float = 0.15):
    pairs: dict[tuple, list] = defaultdict(list)
    for e in evs:
        if e.get("category") == "network" and (e.get("dst_ip") or e.get("domain")):
            pairs[(e.get("host") or e.get("src_ip"), e.get("domain") or e.get("dst_ip"))].append(e)
    out = []
    for (src, dst), items in pairs.items():
        if len(items) < min_conns:
            continue
        items.sort(key=lambda x: x["ts"])
        deltas = [(b["ts"] - a["ts"]).total_seconds() for a, b in pairwise(items) if (b["ts"] - a["ts"]).total_seconds() > 0]
        if len(deltas) < min_conns - 1:
            continue
        mean = statistics.mean(deltas)
        cv = statistics.pstdev(deltas) / mean if mean else 1
        if cv <= max_cv and mean >= 10:
            out.append(_f("beaconing", items[0], 75 if cv < 0.08 else 60,
                          f"{src} -> {dst}: {len(items)} connections, interval {mean:.0f}s, jitter {cv * 100:.1f}%",
                          ids=[x["id"] for x in items][:200], interval_s=round(mean, 1), jitter=round(cv, 3)))
    return out


@analytic("password_spraying", "Password spraying", ["T1110.003"], "One source failing authentication against many accounts.")
def _spray(evs):
    by_src: dict[str, list] = defaultdict(list)
    for e in evs:
        a = (e.get("action") or "").lower()
        if e.get("category") == "logon" and ("4625" in a or "failure" in a) and e.get("src_ip"):
            by_src[e["src_ip"]].append(e)
    out = []
    for src, items in by_src.items():
        users = {x.get("user") for x in items if x.get("user")}
        if len(users) >= 8:
            out.append(_f("password_spraying", items[0], 80, f"{src} failed against {len(users)} accounts", "fact", ids=[x["id"] for x in items][:300]))
    return out


def run(events: list[dict], keys: list[str] | None = None) -> list[dict]:
    findings = []
    for k in keys or list(ANALYTICS):
        if k in ANALYTICS:
            findings.extend(ANALYTICS[k]["fn"](events))
    return sorted(findings, key=lambda f: (-f["confidence"], str(f.get("ts"))))


def suspicious_hosts(findings: list[dict]) -> list[dict]:
    score: dict[str, dict] = {}
    for f in findings:
        for h in f.get("hosts") or [f.get("host")]:
            if not h:
                continue
            s = score.setdefault(h, {"host": h, "score": 0, "analytics": set(), "techniques": set()})
            s["score"] += f["confidence"] * (1.5 if f["kind"] == "fact" else 1)
            s["analytics"].add(f["analytic"])
            s["techniques"].update(f["technique_ids"])
    ranked = sorted(score.values(), key=lambda x: -x["score"])
    return [{**r, "score": round(min(100, r["score"] / 3)), "analytics": sorted(r["analytics"]), "techniques": sorted(r["techniques"])} for r in ranked]


def hunt_kql(keys: list[str]) -> str:
    """Defender advanced hunting starting points for selected analytics."""
    q = {
        "encoded_powershell": 'DeviceProcessEvents\n| where FileName in~ ("powershell.exe","pwsh.exe")\n| where ProcessCommandLine matches regex @"(?i)\\s-(e|en|enc|encodedcommand)\\s+[A-Za-z0-9+/=]{16,}"',
        "powershell_download_cradle": 'DeviceProcessEvents\n| where FileName in~ ("powershell.exe","pwsh.exe")\n| where ProcessCommandLine has_any ("DownloadString","DownloadFile","Invoke-WebRequest","Net.WebClient","Start-BitsTransfer") and ProcessCommandLine has_any ("IEX","Invoke-Expression")',
        "office_child_shell": 'DeviceProcessEvents\n| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","powerpnt.exe","outlook.exe")\n| where FileName in~ ("cmd.exe","powershell.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe")',
        "credential_dumping": 'DeviceProcessEvents\n| where ProcessCommandLine has "lsass" and (ProcessCommandLine has_any ("procdump","MiniDump","comsvcs"))\n   or ProcessCommandLine has_any ("sekurlsa::","lsadump::","Invoke-Mimikatz")',
        "lateral_movement": 'DeviceLogonEvents\n| where LogonType in ("Network","RemoteInteractive") and ActionType == "LogonSuccess"\n| summarize Hosts = dcount(DeviceName), HostList = make_set(DeviceName) by AccountName, bin(Timestamp, 1h)\n| where Hosts >= 4',
        "inhibit_recovery": 'DeviceProcessEvents\n| where ProcessCommandLine has_all ("vssadmin","delete","shadows") or ProcessCommandLine has_all ("bcdedit","recoveryenabled","no")',
        "log_clearing": 'DeviceProcessEvents\n| where ProcessCommandLine has_all ("wevtutil"," cl ") or ProcessCommandLine has "Clear-EventLog"',
        "persistence_run_keys": 'DeviceRegistryEvents\n| where RegistryKey has @"\\CurrentVersion\\Run" and ActionType == "RegistryValueSet"',
        "persistence_scheduled_task": 'DeviceProcessEvents\n| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"',
        "persistence_service": 'DeviceEvents\n| where ActionType == "ServiceInstalled"',
        "beaconing": 'DeviceNetworkEvents\n| where RemoteIPType == "Public"\n| summarize Times = make_list(Timestamp), N = count() by DeviceName, RemoteIP\n| where N >= 8\n| extend Deltas = series_subtract(array_slice(Times,1,N-1), array_slice(Times,0,N-2))',
        "dns_tunneling": 'DeviceNetworkEvents\n| where isnotempty(RemoteUrl)\n| extend Parent = strcat_array(array_slice(split(RemoteUrl,"."),-2,-1),".")\n| where strlen(RemoteUrl) > 50\n| summarize Subdomains = dcount(RemoteUrl) by Parent, DeviceName\n| where Subdomains >= 10',
        "password_spraying": 'IdentityLogonEvents\n| where ActionType == "LogonFailed"\n| summarize Accounts = dcount(AccountUpn) by IPAddress, bin(Timestamp, 1h)\n| where Accounts >= 8',
        "recon_burst": 'DeviceProcessEvents\n| where ProcessCommandLine has_any ("whoami","net user","net group","nltest","systeminfo","ipconfig","quser","AdFind")\n| summarize Cmds = dcount(ProcessCommandLine) by DeviceName, bin(Timestamp, 10m)\n| where Cmds >= 4',
        "lolbin_abuse": 'DeviceProcessEvents\n| where (FileName =~ "certutil.exe" and ProcessCommandLine has_any ("urlcache","-decode"))\n   or (FileName =~ "mshta.exe" and ProcessCommandLine has_any ("http","javascript:"))\n   or (FileName =~ "regsvr32.exe" and ProcessCommandLine has "/i:http")',
        "dga_domains": 'DeviceNetworkEvents\n| where isnotempty(RemoteUrl)\n| extend Label = tostring(split(RemoteUrl,".")[-2])\n| where strlen(Label) >= 12 and countof(Label, "[aeiou]", "regex") * 1.0 / strlen(Label) < 0.25',
    }
    return "\n\n".join(f"// {ANALYTICS[k]['title']} ({', '.join(ANALYTICS[k]['techniques'])})\n{q[k]}" for k in keys if k in q)
