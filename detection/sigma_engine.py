"""
Minimal Sigma evaluator for Cowrie JSON logs.

Supports the subset of Sigma used by this project's rules:
  - selections as maps (AND across fields) or lists of maps (OR)
  - value lists (OR), modifiers: contains, startswith, endswith, re, exists, all
  - case-insensitive string matching (Sigma default; `re` is case-sensitive)
  - conditions with and / or / not / parentheses / "1 of x*" / "all of x*" / "them"
  - correlation rules of type event_count with group-by, timespan and gte/gt
"""
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

import yaml


# ---------- loading ----------

def load_rules(rules_dir):
    base, correlations = [], []
    for path in sorted(Path(rules_dir).glob("*.yml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if not doc:
                continue
            doc["_file"] = path.name
            (correlations if "correlation" in doc else base).append(doc)
    return base, correlations


def techniques(rule):
    return {t.split(".", 1)[1].upper() for t in rule.get("tags", [])
            if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)}


def iter_events(paths):
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue


def parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


# ---------- field matching ----------

def _match_value(actual, expected, mods):
    if "exists" in mods:
        return (actual is not None) == bool(expected)
    if actual is None:
        return False
    if isinstance(actual, list):
        return any(_match_value(a, expected, mods) for a in actual)
    a, e = str(actual), str(expected)
    if "re" in mods:
        return re.search(e, a) is not None
    a, e = a.lower(), e.lower()
    if "contains" in mods:
        return e in a
    if "startswith" in mods:
        return a.startswith(e)
    if "endswith" in mods:
        return a.endswith(e)
    return a == e


def _match_field(event, key, expected):
    field, *mods = key.split("|")
    actual = event.get(field)
    values = expected if isinstance(expected, list) else [expected]
    combine = all if "all" in mods else any
    return combine(_match_value(actual, v, mods) for v in values)


def match_selection(event, sel):
    if isinstance(sel, list):
        return any(match_selection(event, s) for s in sel)
    return all(_match_field(event, k, v) for k, v in sel.items())


# ---------- condition evaluation ----------

_TOKEN = re.compile(r"\(|\)|\b1 of \S+|\ball of \S+|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_*]+")


def eval_condition(condition, results):
    def group(pattern):
        if pattern == "them":
            return list(results.values())
        rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
        return [v for k, v in results.items() if rx.match(k)]

    py = []
    for tok in _TOKEN.findall(condition):
        if tok in ("(", ")", "and", "or", "not"):
            py.append(tok)
        elif tok.startswith("1 of "):
            py.append(str(any(group(tok[5:]))))
        elif tok.startswith("all of "):
            vals = group(tok[7:])
            py.append(str(bool(vals) and all(vals)))
        elif tok in results:
            py.append(str(results[tok]))
        else:
            raise ValueError(f"Unknown identifier in condition: {tok}")
    return eval(" ".join(py), {"__builtins__": {}}, {})


def rule_matches(rule, event):
    det = rule["detection"]
    results = {k: match_selection(event, v) for k, v in det.items() if k != "condition"}
    conds = det["condition"] if isinstance(det["condition"], list) else [det["condition"]]
    return any(eval_condition(c, results) for c in conds)


# ---------- running rules ----------

def _timespan(s):
    n, unit = int(s[:-1]), s[-1]
    units = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
    return timedelta(**{units[unit]: n})


def run(rules_dir, events):
    """Return (alerts, rules). alerts: list of {rule_title, techniques, event}."""
    base, correlations = load_rules(rules_dir)
    by_name = {r["name"]: r for r in base if "name" in r}
    hidden = {n for c in correlations for n in c["correlation"]["rules"]}

    matched = {id(r): [] for r in base}
    for ev in events:
        for r in base:
            if rule_matches(r, ev):
                matched[id(r)].append(ev)

    alerts = []
    for r in base:
        if r.get("name") in hidden:
            continue
        for ev in matched[id(r)]:
            alerts.append({"rule": r["title"], "techniques": techniques(r), "event": ev})

    for c in correlations:
        spec = c["correlation"]
        if spec["type"] != "event_count":
            raise NotImplementedError(spec["type"])
        span = _timespan(spec["timespan"])
        cond = spec["condition"]
        threshold = cond.get("gte", cond.get("gt", 0) + 1)
        evs = [e for n in spec["rules"] for e in matched[id(by_name[n])]]
        groups = {}
        for e in evs:
            key = tuple(e.get(g) for g in spec.get("group-by", []))
            groups.setdefault(key, []).append(e)
        for key, items in groups.items():
            items.sort(key=lambda e: parse_ts(e["timestamp"]))
            flagged, start = set(), 0
            for end in range(len(items)):
                while parse_ts(items[end]["timestamp"]) - parse_ts(items[start]["timestamp"]) > span:
                    start += 1
                if end - start + 1 >= threshold:
                    flagged.update(range(start, end + 1))
            for i in sorted(flagged):
                alerts.append({"rule": c["title"], "techniques": techniques(c), "event": items[i]})
    return alerts, base + correlations
