"""Sigma rule evaluation engine (subset of the Sigma specification) and Sigma -> KQL conversion.

Supported: detection maps/lists, field modifiers contains|startswith|endswith|re|all|cidr|gt|gte|lt|lte|base64offset(no),
wildcards * and ?, null values, keyword lists, conditions with and/or/not/parentheses, `1 of x*`, `all of x*`,
`1 of them`, `all of them`, and the `| count() by field > N` aggregation (timeframe aware).
Field names are mapped from Sigma/Windows taxonomy onto ONX event fields.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import yaml

FIELD_MAP = {
    "image": "process_name", "originalfilename": "process_name", "newprocessname": "process_name", "filename": "process_name",
    "commandline": "command_line", "processcommandline": "command_line", "scriptblocktext": "command_line",
    "parentimage": "parent_process", "parentprocessname": "parent_process", "initiatingprocessfilename": "parent_process",
    "parentcommandline": "raw.ParentCommandLine",
    "user": "user", "targetusername": "user", "subjectusername": "user", "accountname": "user",
    "computer": "host", "computername": "host", "devicename": "host", "hostname": "host",
    "sourceip": "src_ip", "ipaddress": "src_ip", "src_ip": "src_ip", "clientip": "src_ip",
    "destinationip": "dst_ip", "remoteip": "dst_ip", "dst_ip": "dst_ip",
    "destinationport": "dst_port", "remoteport": "dst_port", "dst_port": "dst_port",
    "queryname": "domain", "destinationhostname": "domain", "query": "domain", "remoteurl": "domain",
    "targetfilename": "file_path", "targetobject": "file_path", "folderpath": "file_path", "imageloaded": "file_path",
    "hashes": "file_hash", "sha256": "file_hash", "md5": "file_hash", "sha1": "file_hash",
    "eventid": "raw.EventID", "logontype": "raw.LogonType", "actiontype": "action",
    "c-uri": "url", "cs-uri": "url", "url": "url",
}
# Process name fields: Sigma uses full paths with endswith; we store basenames, so endswith still works.
KQL_FIELD_MAP = {
    "process_name": "FileName", "command_line": "ProcessCommandLine", "parent_process": "InitiatingProcessFileName",
    "user": "AccountName", "host": "DeviceName", "src_ip": "LocalIP", "dst_ip": "RemoteIP", "dst_port": "RemotePort",
    "domain": "RemoteUrl", "file_path": "FolderPath", "file_hash": "SHA256", "url": "RemoteUrl", "action": "ActionType",
}
CATEGORY_TABLE = {"process_creation": "DeviceProcessEvents", "network_connection": "DeviceNetworkEvents",
                  "dns_query": "DeviceNetworkEvents", "file_event": "DeviceFileEvents", "registry_event": "DeviceRegistryEvents",
                  "registry_set": "DeviceRegistryEvents", "image_load": "DeviceImageLoadEvents", "ps_script": "DeviceEvents"}
LOGSOURCE_CATEGORY = {"process_creation": {"process"}, "network_connection": {"network"}, "dns_query": {"dns", "network"},
                      "dns": {"dns"}, "file_event": {"file"}, "registry_event": {"registry"}, "registry_set": {"registry"},
                      "ps_script": {"powershell"}, "ps_module": {"powershell"}, "authentication": {"logon"}, "image_load": {"image_load"}}


class SigmaError(ValueError):
    pass


@dataclass
class SigmaRule:
    title: str
    detection: dict
    condition: str
    logsource: dict
    level: str
    tags: list[str]
    raw: dict

    @property
    def mitre(self) -> list[str]:
        return sorted({t.split(".", 1)[1].upper() for t in self.tags if re.match(r"attack\.t\d{4}", t)})


def parse_rule(content: str) -> SigmaRule:
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError as e:
        raise SigmaError(f"invalid YAML: {e}") from e
    if not isinstance(doc, dict) or "detection" not in doc:
        raise SigmaError("rule must be a mapping with a 'detection' section")
    det = dict(doc["detection"])
    cond = det.pop("condition", None)
    if not cond:
        raise SigmaError("detection.condition is required")
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    det.pop("timeframe", None)
    if not det:
        raise SigmaError("detection needs at least one selection")
    rule = SigmaRule(title=str(doc.get("title", "untitled")), detection=det, condition=str(cond),
                     logsource=doc.get("logsource") or {}, level=str(doc.get("level", "medium")),
                     tags=[str(t).lower() for t in doc.get("tags") or []], raw=doc)
    _Cond(rule.condition.split("|")[0], list(det)).parse()  # validate condition syntax
    return rule


# ----------------------------------------------------------------------------- value matching
def _get(event: dict, field: str) -> Any:
    key = FIELD_MAP.get(field.lower(), field)
    if key.startswith("raw."):
        raw = event.get("raw") or {}
        sub = key[4:]
        if sub in raw:
            return raw[sub]
        ed = raw.get("EventData") or {}
        return ed.get(sub, raw.get(field))
    if key in event:
        return event[key]
    raw = event.get("raw") or {}
    return raw.get(field, (raw.get("EventData") or {}).get(field))


def _wild(pattern: str, value: str) -> bool:
    return fnmatch.fnmatchcase(value.lower(), pattern.lower())


def _match_value(actual: Any, expected: Any, mods: list[str]) -> bool:
    if expected is None:
        return actual in (None, "")
    if actual is None:
        return False
    if any(m in mods for m in ("gt", "gte", "lt", "lte")):
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[next(m for m in mods if m in ("gt", "gte", "lt", "lte"))]
    a = str(actual)
    e = str(expected)
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(a) in ipaddress.ip_network(e, strict=False)
        except ValueError:
            return False
    if "re" in mods:
        try:
            return re.search(e, a, re.I if "i" in mods else 0) is not None
        except re.error:
            return False
    if "contains" in mods:
        return _wild(f"*{e}*", a)
    if "startswith" in mods:
        return _wild(f"{e}*", a)
    if "endswith" in mods:
        # stored process names are basenames; Sigma often uses '\\proc.exe'
        e2 = e.lstrip("\\/")
        return _wild(f"*{e}", a) or (e != e2 and _wild(e2, a))
    if isinstance(expected, (int, float)) and not isinstance(expected, bool):
        try:
            return float(a) == float(expected)
        except ValueError:
            return False
    if e.lstrip("\\/") != e and "\\" not in a and "/" not in a:  # path vs basename
        return _wild(e.lstrip("\\/").split("\\")[-1], a)
    return _wild(e, a)


def _match_field(event: dict, key: str, expected: Any) -> bool:
    parts = key.split("|")
    field, mods = parts[0], [m.lower() for m in parts[1:]]
    actual = _get(event, field)
    values = expected if isinstance(expected, list) else [expected]
    if "all" in mods:
        return all(_match_value(actual, v, mods) for v in values)
    return any(_match_value(actual, v, mods) for v in values)


def _match_selection(event: dict, sel: Any) -> bool:
    if isinstance(sel, dict):
        return all(_match_field(event, k, v) for k, v in sel.items())
    if isinstance(sel, list):
        if all(isinstance(s, dict) for s in sel):
            return any(_match_selection(event, s) for s in sel)
        # keyword search across text fields
        blob = " ".join(str(event.get(f) or "") for f in ["command_line", "process_name", "url", "domain", "file_path", "action"]).lower()
        return any(_wild(f"*{str(k).lower()}*", blob) for k in sel)
    if isinstance(sel, str):
        blob = " ".join(str(event.get(f) or "") for f in ["command_line", "process_name", "url", "domain", "file_path", "action"]).lower()
        return _wild(f"*{sel.lower()}*", blob)
    return False


# ----------------------------------------------------------------------------- condition parser
_TOKEN = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|\b1 of\b|\ball of\b|[A-Za-z0-9_*]+)\s*", re.I)


class _Cond:
    def __init__(self, text: str, names: list[str]):
        self.tokens = [t.lower() if t.lower() in {"and", "or", "not", "1 of", "all of"} else t for t in _TOKEN.findall(text)]
        joined = "".join(_TOKEN.findall(text)).replace(" ", "")
        if joined != text.replace(" ", ""):
            raise SigmaError(f"unsupported condition syntax: {text}")
        self.names = names
        self.i = 0

    def parse(self):
        node = self._or()
        if self.i != len(self.tokens):
            raise SigmaError("trailing tokens in condition")
        return node

    def _peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def _take(self):
        t = self._peek()
        self.i += 1
        return t

    def _or(self):
        node = self._and()
        while self._peek() == "or":
            self._take()
            node = ("or", node, self._and())
        return node

    def _and(self):
        node = self._not()
        while self._peek() == "and":
            self._take()
            node = ("and", node, self._not())
        return node

    def _not(self):
        if self._peek() == "not":
            self._take()
            return ("not", self._not())
        return self._atom()

    def _atom(self):
        t = self._take()
        if t is None:
            raise SigmaError("unexpected end of condition")
        if t == "(":
            node = self._or()
            if self._take() != ")":
                raise SigmaError("missing ')'")
            return node
        if t in {"1 of", "all of"}:
            pat = self._take()
            if pat is None:
                raise SigmaError("missing pattern after quantifier")
            names = self.names if pat == "them" else [n for n in self.names if fnmatch.fnmatchcase(n, pat)]
            if not names:
                raise SigmaError(f"no selection matches '{pat}'")
            return ("any" if t == "1 of" else "all", names)
        if t not in self.names:
            raise SigmaError(f"unknown selection '{t}'")
        return ("sel", t)


def _eval(node, event: dict, det: dict) -> bool:
    op = node[0]
    if op == "sel":
        return _match_selection(event, det[node[1]])
    if op == "not":
        return not _eval(node[1], event, det)
    if op == "and":
        return _eval(node[1], event, det) and _eval(node[2], event, det)
    if op == "or":
        return _eval(node[1], event, det) or _eval(node[2], event, det)
    if op == "any":
        return any(_match_selection(event, det[n]) for n in node[1])
    if op == "all":
        return all(_match_selection(event, det[n]) for n in node[1])
    raise SigmaError(op)


_AGG = re.compile(r"count\(\s*([\w.-]*)\s*\)\s*(?:by\s+([\w.-]+))?\s*(>=|>|<=|<|==)\s*(\d+)", re.I)
_TF = re.compile(r"^(\d+)([smhd])$")


def _logsource_ok(rule: SigmaRule, event: dict) -> bool:
    cat = (rule.logsource or {}).get("category")
    if not cat or cat not in LOGSOURCE_CATEGORY:
        return True
    return event.get("category") in LOGSOURCE_CATEGORY[cat]


def evaluate(rule: SigmaRule, events: list[dict]) -> list[dict]:
    """Return matches: [{event_ids:[..], group:..}]."""
    base, _, agg = rule.condition.partition("|")
    tree = _Cond(base.strip(), list(rule.detection)).parse()
    matched = [e for e in events if _logsource_ok(rule, e) and _eval(tree, e, rule.detection)]
    if not agg.strip():
        return [{"event_ids": [e["id"]], "group": None} for e in matched]
    m = _AGG.search(agg)
    if not m:
        raise SigmaError(f"unsupported aggregation: {agg}")
    count_field, by_field, op, threshold = m.group(1), m.group(2), m.group(3), int(m.group(4))
    tf = (rule.raw.get("detection") or {}).get("timeframe")
    window = None
    if tf:
        mm = _TF.match(str(tf))
        if mm:
            window = timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[mm.group(2)]: int(mm.group(1))})
    groups: dict[Any, list[dict]] = defaultdict(list)
    for e in matched:
        groups[_get(e, by_field) if by_field else "*"].append(e)
    cmp = {">": lambda a: a > threshold, ">=": lambda a: a >= threshold, "<": lambda a: a < threshold,
           "<=": lambda a: a <= threshold, "==": lambda a: a == threshold}[op]
    out = []
    for g, evs in groups.items():
        evs.sort(key=lambda e: e["ts"])
        windows = [evs] if window is None else [[x for x in evs if 0 <= (x["ts"] - s["ts"]).total_seconds() <= window.total_seconds()] for s in evs]
        for w in windows:
            n = len({str(_get(x, count_field)) for x in w}) if count_field else len(w)
            if cmp(n):
                out.append({"event_ids": [x["id"] for x in w], "group": g, "count": n})
                break
    return out


# ----------------------------------------------------------------------------- Sigma -> KQL
def _kql_str(v: str) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _kql_field_expr(key: str, expected: Any) -> str:
    parts = key.split("|")
    field, mods = parts[0], [m.lower() for m in parts[1:]]
    onx = FIELD_MAP.get(field.lower(), field)
    col = KQL_FIELD_MAP.get(onx, field)
    values = expected if isinstance(expected, list) else [expected]
    exprs = []
    for v in values:
        if v is None:
            exprs.append(f"isempty({col})")
            continue
        s = str(v)
        if "re" in mods:
            exprs.append(f"{col} matches regex {_kql_str(s)}")
        elif "cidr" in mods:
            exprs.append(f"ipv4_is_in_range({col}, {_kql_str(s)})")
        elif "contains" in mods:
            exprs.append(f"{col} contains {_kql_str(s)}")
        elif "startswith" in mods:
            exprs.append(f"{col} startswith {_kql_str(s)}")
        elif "endswith" in mods:
            exprs.append(f"{col} endswith {_kql_str(s.lstrip(chr(92)) if onx == 'process_name' else s)}")
        elif any(m in mods for m in ("gt", "gte", "lt", "lte")):
            op = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[next(m for m in mods if m in ("gt", "gte", "lt", "lte"))]
            exprs.append(f"{col} {op} {float(s)}")
        elif "*" in s:
            exprs.append(f"{col} matches regex {_kql_str('(?i)^' + re.escape(s).replace(chr(92) + '*', '.*') + '$')}")
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            exprs.append(f"{col} == {v}")
        else:
            exprs.append(f"{col} =~ {_kql_str(s.lstrip(chr(92)) if onx == 'process_name' else s)}")
    joiner = " and " if "all" in mods else " or "
    return "(" + joiner.join(exprs) + ")" if len(exprs) > 1 else exprs[0]


def _kql_sel(sel: Any) -> str:
    if isinstance(sel, dict):
        return "(" + " and ".join(_kql_field_expr(k, v) for k, v in sel.items()) + ")"
    if isinstance(sel, list) and all(isinstance(s, dict) for s in sel):
        return "(" + " or ".join(_kql_sel(s) for s in sel) + ")"
    kws = sel if isinstance(sel, list) else [sel]
    return "(" + " or ".join(f"ProcessCommandLine contains {_kql_str(k)}" for k in kws) + ")"


def _kql_node(node, det: dict) -> str:
    op = node[0]
    if op == "sel":
        return _kql_sel(det[node[1]])
    if op == "not":
        return f"not({_kql_node(node[1], det)})"
    if op in {"and", "or"}:
        return f"({_kql_node(node[1], det)} {op} {_kql_node(node[2], det)})"
    if op in {"any", "all"}:
        return "(" + (" or " if op == "any" else " and ").join(_kql_sel(det[n]) for n in node[1]) + ")"
    raise SigmaError(op)


def to_kql(rule: SigmaRule, lookback: str = "7d") -> str:
    base, _, agg = rule.condition.partition("|")
    tree = _Cond(base.strip(), list(rule.detection)).parse()
    table = CATEGORY_TABLE.get((rule.logsource or {}).get("category", ""), "DeviceEvents")
    q = f"// {rule.title}\n{table}\n| where Timestamp > ago({lookback})\n| where {_kql_node(tree, rule.detection)}"
    m = _AGG.search(agg or "")
    if m:
        by = KQL_FIELD_MAP.get(FIELD_MAP.get((m.group(2) or "").lower(), m.group(2) or ""), m.group(2) or "DeviceName")
        agg_expr = f"dcount({KQL_FIELD_MAP.get(FIELD_MAP.get(m.group(1).lower(), m.group(1)), m.group(1))})" if m.group(1) else "count()"
        q += f"\n| summarize Hits = {agg_expr} by {by}\n| where Hits {m.group(3)} {m.group(4)}"
    else:
        q += "\n| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName"
    return q
