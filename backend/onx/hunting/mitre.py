"""Curated MITRE ATT&CK (Enterprise) technique catalogue used for mapping. Not exhaustive:
extend by importing the official enterprise-attack STIX bundle through /api/hunting/mitre/import."""
from __future__ import annotations

TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
           "defense-evasion", "credential-access", "discovery", "lateral-movement", "collection", "command-and-control",
           "exfiltration", "impact"]

TECHNIQUES: dict[str, tuple[str, list[str]]] = {
    "T1595": ("Active Scanning", ["reconnaissance"]), "T1592": ("Gather Victim Host Information", ["reconnaissance"]),
    "T1190": ("Exploit Public-Facing Application", ["initial-access"]), "T1133": ("External Remote Services", ["initial-access", "persistence"]),
    "T1566": ("Phishing", ["initial-access"]), "T1566.001": ("Spearphishing Attachment", ["initial-access"]),
    "T1566.002": ("Spearphishing Link", ["initial-access"]), "T1078": ("Valid Accounts", ["initial-access", "persistence", "privilege-escalation", "defense-evasion"]),
    "T1059": ("Command and Scripting Interpreter", ["execution"]), "T1059.001": ("PowerShell", ["execution"]),
    "T1059.003": ("Windows Command Shell", ["execution"]), "T1059.005": ("Visual Basic", ["execution"]),
    "T1059.004": ("Unix Shell", ["execution"]), "T1047": ("Windows Management Instrumentation", ["execution"]),
    "T1053.005": ("Scheduled Task", ["execution", "persistence", "privilege-escalation"]), "T1204": ("User Execution", ["execution"]),
    "T1569.002": ("Service Execution", ["execution"]), "T1543.003": ("Windows Service", ["persistence", "privilege-escalation"]),
    "T1547.001": ("Registry Run Keys / Startup Folder", ["persistence", "privilege-escalation"]),
    "T1546.003": ("WMI Event Subscription", ["persistence", "privilege-escalation"]), "T1136": ("Create Account", ["persistence"]),
    "T1098": ("Account Manipulation", ["persistence", "privilege-escalation"]), "T1505.003": ("Web Shell", ["persistence"]),
    "T1548.002": ("Bypass User Account Control", ["privilege-escalation", "defense-evasion"]),
    "T1055": ("Process Injection", ["defense-evasion", "privilege-escalation"]), "T1027": ("Obfuscated Files or Information", ["defense-evasion"]),
    "T1140": ("Deobfuscate/Decode Files or Information", ["defense-evasion"]), "T1070.001": ("Clear Windows Event Logs", ["defense-evasion"]),
    "T1562.001": ("Disable or Modify Tools", ["defense-evasion"]), "T1218": ("System Binary Proxy Execution", ["defense-evasion"]),
    "T1218.011": ("Rundll32", ["defense-evasion"]), "T1218.005": ("Mshta", ["defense-evasion"]), "T1218.010": ("Regsvr32", ["defense-evasion"]),
    "T1036": ("Masquerading", ["defense-evasion"]), "T1003": ("OS Credential Dumping", ["credential-access"]),
    "T1003.001": ("LSASS Memory", ["credential-access"]), "T1110": ("Brute Force", ["credential-access"]),
    "T1110.003": ("Password Spraying", ["credential-access"]), "T1558.003": ("Kerberoasting", ["credential-access"]),
    "T1552": ("Unsecured Credentials", ["credential-access"]), "T1087": ("Account Discovery", ["discovery"]),
    "T1082": ("System Information Discovery", ["discovery"]), "T1016": ("System Network Configuration Discovery", ["discovery"]),
    "T1018": ("Remote System Discovery", ["discovery"]), "T1046": ("Network Service Discovery", ["discovery"]),
    "T1069": ("Permission Groups Discovery", ["discovery"]), "T1482": ("Domain Trust Discovery", ["discovery"]),
    "T1021": ("Remote Services", ["lateral-movement"]), "T1021.001": ("Remote Desktop Protocol", ["lateral-movement"]),
    "T1021.002": ("SMB/Windows Admin Shares", ["lateral-movement"]), "T1021.006": ("Windows Remote Management", ["lateral-movement"]),
    "T1570": ("Lateral Tool Transfer", ["lateral-movement"]), "T1550.002": ("Pass the Hash", ["lateral-movement", "defense-evasion"]),
    "T1560": ("Archive Collected Data", ["collection"]), "T1005": ("Data from Local System", ["collection"]),
    "T1114": ("Email Collection", ["collection"]), "T1071": ("Application Layer Protocol", ["command-and-control"]),
    "T1071.001": ("Web Protocols", ["command-and-control"]), "T1071.004": ("DNS", ["command-and-control"]),
    "T1105": ("Ingress Tool Transfer", ["command-and-control"]), "T1572": ("Protocol Tunneling", ["command-and-control"]),
    "T1573": ("Encrypted Channel", ["command-and-control"]), "T1090": ("Proxy", ["command-and-control"]),
    "T1568.002": ("Domain Generation Algorithms", ["command-and-control"]), "T1219": ("Remote Access Software", ["command-and-control"]),
    "T1041": ("Exfiltration Over C2 Channel", ["exfiltration"]), "T1048": ("Exfiltration Over Alternative Protocol", ["exfiltration"]),
    "T1567": ("Exfiltration Over Web Service", ["exfiltration"]), "T1486": ("Data Encrypted for Impact", ["impact"]),
    "T1490": ("Inhibit System Recovery", ["impact"]), "T1489": ("Service Stop", ["impact"]), "T1531": ("Account Access Removal", ["impact"]),
    "T1499": ("Endpoint Denial of Service", ["impact"]),
}

# OWASP Top 10 (2021) mapping for web findings
OWASP_2021 = {
    "A01": "Broken Access Control", "A02": "Cryptographic Failures", "A03": "Injection", "A04": "Insecure Design",
    "A05": "Security Misconfiguration", "A06": "Vulnerable and Outdated Components", "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures", "A09": "Security Logging and Monitoring Failures", "A10": "Server-Side Request Forgery",
}
CWE_TO_OWASP = {
    "CWE-22": "A01", "CWE-284": "A01", "CWE-285": "A01", "CWE-639": "A01", "CWE-352": "A01", "CWE-200": "A01",
    "CWE-327": "A02", "CWE-319": "A02", "CWE-326": "A02", "CWE-311": "A02",
    "CWE-79": "A03", "CWE-89": "A03", "CWE-78": "A03", "CWE-77": "A03", "CWE-94": "A03", "CWE-917": "A03", "CWE-611": "A05",
    "CWE-16": "A05", "CWE-1104": "A06", "CWE-937": "A06", "CWE-287": "A07", "CWE-798": "A07", "CWE-307": "A07", "CWE-384": "A07",
    "CWE-502": "A08", "CWE-494": "A08", "CWE-778": "A09", "CWE-918": "A10",
}
KEYWORD_TO_OWASP = [("sqli", "A03"), ("sql injection", "A03"), ("xss", "A03"), ("cross-site scripting", "A03"), ("rce", "A03"),
                    ("command injection", "A03"), ("ssti", "A03"), ("lfi", "A01"), ("path traversal", "A01"), ("idor", "A01"),
                    ("open redirect", "A01"), ("cors", "A05"), ("misconfig", "A05"), ("exposure", "A05"), ("default login", "A07"),
                    ("default-login", "A07"), ("weak password", "A07"), ("ssl", "A02"), ("tls", "A02"), ("outdated", "A06"),
                    ("cve-", "A06"), ("deserializ", "A08"), ("ssrf", "A10"), ("xxe", "A05"), ("directory listing", "A05")]


def technique(tid: str) -> dict:
    tid = tid.upper()
    name, tactics = TECHNIQUES.get(tid, TECHNIQUES.get(tid.split(".")[0], ("Unknown technique", [])))
    return {"id": tid, "name": name, "tactics": tactics, "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"}


def coverage(technique_ids: list[str]) -> dict:
    by_tactic = {t: [] for t in TACTICS}
    for tid in set(technique_ids):
        for tac in technique(tid)["tactics"]:
            by_tactic[tac].append(tid)
    return {t: sorted(v) for t, v in by_tactic.items()}


def owasp_for(text: str, cwes: list[str] | None = None) -> list[str]:
    out = {CWE_TO_OWASP[c] for c in cwes or [] if c in CWE_TO_OWASP}
    low = text.lower()
    out |= {cat for kw, cat in KEYWORD_TO_OWASP if kw in low}
    return sorted(f"{c}:2021 {OWASP_2021[c]}" for c in out)
