"""Static file analysis for forensics and malware triage. Never executes the sample."""
from __future__ import annotations

import hashlib
import math
import re
import struct
from collections import Counter
from datetime import datetime, timezone

from onx.intelligence.ioc import extract

MAGIC = [(b"MZ", "application/x-dosexec", "PE/DOS executable"), (b"\x7fELF", "application/x-elf", "ELF executable"),
         (b"%PDF", "application/pdf", "PDF document"), (b"PK\x03\x04", "application/zip", "ZIP / OOXML container"),
         (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage", "OLE2 (legacy Office, MSI)"),
         (b"\x1f\x8b", "application/gzip", "GZIP"), (b"Rar!", "application/x-rar", "RAR"), (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed", "7-Zip"),
         (b"\xca\xfe\xba\xbe", "application/x-mach-binary", "Mach-O universal"), (b"\xcf\xfa\xed\xfe", "application/x-mach-binary", "Mach-O 64"),
         (b"{\\rtf", "application/rtf", "RTF document"), (b"\x89PNG", "image/png", "PNG image"), (b"\xff\xd8\xff", "image/jpeg", "JPEG image"),
         (b"L\x00\x00\x00\x01\x14\x02\x00", "application/x-ms-shortcut", "Windows shortcut (LNK)"), (b"evtx", "application/x-evtx", "Windows event log")]
SUSPICIOUS_APIS = ["VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
                   "SetWindowsHookEx", "GetAsyncKeyState", "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "URLDownloadToFile",
                   "WinExec", "ShellExecute", "InternetOpenUrl", "CryptEncrypt", "AdjustTokenPrivileges", "MiniDumpWriteDump",
                   "RegSetValueEx", "CreateService", "LoadLibrary", "GetProcAddress"]
SUSPICIOUS_STRINGS = ["powershell", "cmd.exe /c", "-enc", "vssadmin delete shadows", "schtasks /create", "currentversion\\run",
                      "mimikatz", "sekurlsa", "bitcoin", "your files have been encrypted", "AutoOpen", "Document_Open", "Shell(",
                      "WScript.Shell", "CreateObject", "/bin/sh", "chmod +x", "curl ", "wget "]
# CAIRN (Cisco Talos) inspired: artefacts of AI-integrated malware
AI_ARTIFACTS = {
    "llm_endpoints": [r"api\.openai\.com", r"api\.anthropic\.com", r"generativelanguage\.googleapis\.com", r"api\.mistral\.ai",
                      r"api\.groq\.com", r"api\.together\.xyz", r"openrouter\.ai/api", r"api\.deepseek\.com", r"localhost:11434/api",
                      r"\.openai\.azure\.com", r"api\.cohere\.(ai|com)", r"huggingface\.co/api/inference"],
    "api_key_prefixes": [r"\bsk-[A-Za-z0-9_-]{20,}", r"\bsk-ant-[A-Za-z0-9_-]{20,}", r"\bAIza[0-9A-Za-z_-]{35}\b", r"\bgsk_[A-Za-z0-9]{20,}",
                         r"\bhf_[A-Za-z0-9]{30,}", r"\bxai-[A-Za-z0-9]{20,}"],
    "prompt_markers": [r"you are an? (helpful|expert|advanced) (assistant|ai|hacker|agent)", r"ignore (all )?previous instructions",
                       r"\"role\"\s*:\s*\"(system|user|assistant)\"", r"<\|im_start\|>", r"\[INST\]", r"respond only with (json|code)"],
    "tool_call_syntax": [r"\"tool_calls\"", r"\"function_call\"", r"\"tool_use\"", r"\"tools\"\s*:\s*\[", r"\"parameters\"\s*:\s*\{\s*\"type\"\s*:\s*\"object\""],
}


def hashes(data: bytes) -> dict:
    return {"md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest()}  # noqa: S324


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return round(-sum(v / n * math.log2(v / n) for v in c.values()), 4)


def file_type(data: bytes) -> dict:
    for magic, mime, desc in MAGIC:
        if data.startswith(magic):
            if mime == "application/zip" and b"word/" in data[:4000]:
                return {"mime": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "description": "Word OOXML"}
            if mime == "application/zip" and b"xl/" in data[:4000]:
                return {"mime": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "description": "Excel OOXML"}
            return {"mime": mime, "description": desc}
    sample = data[:4096]
    if sample and all(32 <= b < 127 or b in (9, 10, 13) for b in sample):
        return {"mime": "text/plain", "description": "ASCII text"}
    return {"mime": "application/octet-stream", "description": "unknown binary"}


def strings(data: bytes, min_len: int = 5, limit: int = 20000) -> list[str]:
    ascii_s = re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)
    wide = re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data)
    out = [s.decode("ascii", "ignore") for s in ascii_s] + [w.decode("utf-16le", "ignore") for w in wide]
    return out[:limit]


def parse_pe(data: bytes) -> dict | None:
    try:
        if data[:2] != b"MZ":
            return None
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return None
        machine, nsec, ts = struct.unpack_from("<HHI", data, pe_off + 4)
        opt_size, chars = struct.unpack_from("<HH", data, pe_off + 20)
        magic = struct.unpack_from("<H", data, pe_off + 24)[0]
        sec_off = pe_off + 24 + opt_size
        sections = []
        for i in range(min(nsec, 64)):
            o = sec_off + i * 40
            name = data[o:o + 8].rstrip(b"\x00").decode("ascii", "replace")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
            sflags = struct.unpack_from("<I", data, o + 36)[0]
            body = data[rptr:rptr + rsize]
            sections.append({"name": name, "virtual_size": vsize, "raw_size": rsize, "entropy": entropy(body),
                             "executable": bool(sflags & 0x20000000), "writable": bool(sflags & 0x80000000)})
        return {"machine": {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64"}.get(machine, hex(machine)),
                "compile_time": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if ts else None,
                "is_dll": bool(chars & 0x2000), "pe32_plus": magic == 0x20B, "sections": sections,
                "packed_suspect": any(s["entropy"] > 7.2 for s in sections) or any(s["name"].upper().startswith("UPX") for s in sections),
                "wx_sections": [s["name"] for s in sections if s["executable"] and s["writable"]]}
    except (struct.error, ValueError, OverflowError):
        return {"error": "malformed PE header"}


def ai_artifacts(text: str) -> dict:
    found: dict[str, list[str]] = {}
    for cat, patterns in AI_ARTIFACTS.items():
        hits = set()
        for p in patterns:
            for m in re.finditer(p, text, re.I):
                v = m.group(0)
                hits.add(v[:8] + "…" if cat == "api_key_prefixes" else v[:120])  # never store full keys
        if hits:
            found[cat] = sorted(hits)[:20]
    return found


def yara_scan(data: bytes) -> list[str] | None:
    try:
        import yara  # optional
    except ImportError:
        return None
    from pathlib import Path
    rules_dir = Path(__file__).parent / "yara"
    files = {p.stem: str(p) for p in rules_dir.glob("*.yar")}
    if not files:
        return []
    return [m.rule for m in yara.compile(filepaths=files).match(data=data)]


def analyze(data: bytes, filename: str = "") -> dict:
    h = hashes(data)
    ft = file_type(data)
    strs = strings(data)
    blob = "\n".join(strs)
    lower = blob.lower()
    iocs = [i for i in extract(blob) if not (i["type"] == "domain" and i["value"].endswith((".dll", ".pdb")))][:300]
    sus_api = [a for a in SUSPICIOUS_APIS if a in blob]
    sus_str = [s for s in SUSPICIOUS_STRINGS if s.lower() in lower]
    ai = ai_artifacts(blob)
    pe = parse_pe(data)
    ent = entropy(data)
    yara_hits = yara_scan(data)
    score = 0
    reasons = []
    if pe and pe.get("packed_suspect"):
        score += 20
        reasons.append("high-entropy or UPX sections (packing)")
    if pe and pe.get("wx_sections"):
        score += 10
        reasons.append("writable+executable sections")
    if len(sus_api) >= 4:
        score += 20
        reasons.append(f"{len(sus_api)} injection/execution related APIs")
    if sus_str:
        score += min(len(sus_str) * 8, 30)
        reasons.append(f"suspicious strings: {', '.join(sus_str[:5])}")
    if ai:
        score += 15 + 10 * len(ai)
        reasons.append(f"AI integration artefacts: {', '.join(ai)}")
    if yara_hits:
        score += 30
        reasons.append(f"YARA: {', '.join(yara_hits)}")
    if ent > 7.5 and ft["mime"] not in {"application/zip", "application/gzip", "application/x-7z-compressed", "application/x-rar", "image/png", "image/jpeg"}:
        score += 10
        reasons.append("overall entropy suggests encryption/packing")
    score = min(score, 100)
    return {"filename": filename, "size": len(data), **h, "type": ft, "entropy": ent, "pe": pe, "strings_count": len(strs),
            "strings_sample": [s for s in strs if len(s) >= 8][:200], "iocs": iocs, "suspicious_apis": sus_api,
            "suspicious_strings": sus_str, "ai_artifacts": ai, "yara": yara_hits, "score": score,
            "verdict": "likely_malicious" if score >= 60 else "suspicious" if score >= 30 else "no_strong_indicators",
            "reasons": reasons, "analysis_note": "Static analysis only; a verdict is a hypothesis until confirmed by dynamic analysis or intel."}
