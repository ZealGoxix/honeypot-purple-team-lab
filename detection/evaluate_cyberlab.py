#!/usr/bin/env python3
"""
Step 9: run the same Sigma rules against real-world Cowrie data from the
CyberLab honeynet dataset (Zenodo, DOI 10.5281/zenodo.3687527, CC BY 4.0).

The dataset has no ground truth labels, so this reports coverage, not recall:
  - how many real sessions each rule fired on
  - what share of sessions that ran commands triggered at least one rule
  - the most common commands that triggered NO rule (the detection gaps)
  - sample matches per rule, so precision can be checked by eye

Field mapping (the same job a Sigma "processing pipeline" does in a SIEM):
  src_ip_identifier -> src_ip       (dataset pseudonymizes attacker IPs)
  message "CMD: x"  -> input = "x"  (only when the input field is absent)
"""
import argparse
import glob
import gzip
import json
from collections import Counter, defaultdict
from pathlib import Path

from sigma_engine import run

# Alerts on these event types count as "command-based" detections. Brute force
# and proxy alerts are reported separately so they can't inflate command coverage.
CMD_EVENTS = {"cowrie.command.input", "cowrie.session.file_download"}

KEEP = ("eventid", "timestamp", "username", "password", "url", "destfile",
        "outfile", "filename", "message", "input", "src_port")


def iter_sessions(path, stats):
    """The files are a JSON array with one {session_id: [events]} object per line."""
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s or s in ("[", "]"):
                continue
            if s.startswith("["):
                s = s[1:]
            if s.endswith(","):
                s = s[:-1]
            obj = None
            for cand in (s, s[:-1] if s.endswith("]") else None):
                if cand is None:
                    continue
                try:
                    obj = json.loads(cand)
                    break
                except json.JSONDecodeError:
                    pass
            if not isinstance(obj, dict):
                stats["unparsed_lines"] += 1
                continue
            for sid, evs in obj.items():
                yield sid, evs


def normalize(ev, sid, stats):
    e = {k: ev.get(k) for k in KEEP if ev.get(k) is not None}
    if isinstance(e.get("message"), list):
        e["message"] = " ".join(map(str, e["message"]))
    e["src_ip"] = ev.get("src_ip") or ev.get("src_ip_identifier")
    e["session"] = sid
    if e.get("eventid") == "cowrie.command.input" and "input" not in e:
        msg = e.get("message", "")
        e["input"] = msg[5:] if msg.startswith("CMD: ") else msg
        stats["input_derived_from_message"] += 1
    return e


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--data", default="datasets/cyberlab/cyberlab_*.json.gz")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()

    files = sorted(glob.glob(a.data))
    if not files:
        raise SystemExit(f"No files match {a.data}")

    stats = Counter()
    eventids = Counter()
    sessions = set()
    cmd_sessions = set()
    login_ok_sessions = set()
    commands = defaultdict(list)   # session -> list of inputs

    def events():
        for path in files:
            for sid, evs in iter_sessions(path, stats):
                key = f"{Path(path).name}:{sid}"
                sessions.add(key)
                for raw in evs:
                    e = normalize(raw, key, stats)
                    stats["events"] += 1
                    eid = e.get("eventid")
                    eventids[eid] += 1
                    if eid == "cowrie.login.success":
                        login_ok_sessions.add(key)
                    if eid == "cowrie.command.input":
                        cmd_sessions.add(key)
                        commands[key].append(e["input"])
                    yield e

    alerts, rules = run(a.rules, events())

    rule_sessions = defaultdict(set)
    rule_samples = defaultdict(Counter)
    alerted = set()
    for al in alerts:
        ev = al["event"]
        rule_sessions[al["rule"]].add(ev["session"])
        if ev.get("eventid") in CMD_EVENTS:
            alerted.add(ev["session"])
        sample = ev.get("input") or ev.get("url") or ev.get("destfile") or ev.get("eventid")
        rule_samples[al["rule"]][str(sample)[:100]] += 1

    cmd_alerted = cmd_sessions & alerted
    gap_cmds = Counter()
    for s in cmd_sessions - alerted:
        for c in commands[s]:
            gap_cmds[c.strip()[:100]] += 1
    all_cmds = Counter(c.strip()[:100] for s in cmd_sessions for c in commands[s])

    # Unique attack scripts: sessions that ran the exact same command sequence
    # count once, so one prolific bot can't dominate the coverage number.
    scripts = defaultdict(set)
    for s in cmd_sessions:
        scripts["\n".join(c.strip() for c in commands[s])].add(s)
    scripts_alerted = sum(1 for sess in scripts.values() if sess & alerted)
    biggest = max((len(v) for v in scripts.values()), default=0)

    print(f"Files: {len(files)}   Events: {stats['events']}   Sessions: {len(sessions)}   "
          f"Rules loaded: {len(rules)}   Alerts: {len(alerts)}")
    print(f"Unparsed lines: {stats['unparsed_lines']}   "
          f"command inputs taken from 'message': {stats['input_derived_from_message']}\n")
    print("Top event types:")
    for k, v in eventids.most_common(12):
        print(f"  {v:>9}  {k}")
    print(f"\nSessions with a successful login: {len(login_ok_sessions)}")
    print(f"Sessions that ran commands:       {len(cmd_sessions)}")
    pct = 100 * len(cmd_alerted) / len(cmd_sessions) if cmd_sessions else 0
    print(f"  ...that triggered >= 1 command rule: {len(cmd_alerted)} ({pct:.1f}%)")
    spct = 100 * scripts_alerted / len(scripts) if scripts else 0
    print(f"Unique attack scripts (distinct command sequences): {len(scripts)}"
          f"   largest script was run by {biggest} sessions")
    print(f"  ...detected by >= 1 command rule: {scripts_alerted} ({spct:.1f}%)\n")
    print(f"{'rule':78} {'sessions':>8}")
    for r in rules:
        if "correlation" not in r and any(r.get("name") in c["correlation"]["rules"]
                                          for c in rules if "correlation" in c):
            continue
        print(f"{r['title'][:78]:78} {len(rule_sessions[r['title']]):>8}")
    print("\nTop 15 commands overall:")
    for c, n in all_cmds.most_common(15):
        print(f"  {n:>7}  {c}")
    print("\nTop 15 commands in sessions that triggered NO rule (detection gaps):")
    for c, n in gap_cmds.most_common(15):
        print(f"  {n:>7}  {c}")
    print("\nSample matches per rule (check these for false positives):")
    for r, samples in sorted(rule_samples.items()):
        print(f"  {r}")
        for s, n in samples.most_common(3):
            print(f"      {n:>7}  {s}")

    Path(a.out).mkdir(exist_ok=True)
    out = Path(a.out) / "cyberlab_validation.json"
    out.write_text(json.dumps({
        "files": [Path(f).name for f in files],
        "events": stats["events"], "sessions": len(sessions), "alerts": len(alerts),
        "unparsed_lines": stats["unparsed_lines"],
        "input_derived_from_message": stats["input_derived_from_message"],
        "event_types": dict(eventids.most_common()),
        "sessions_login_success": len(login_ok_sessions),
        "sessions_with_commands": len(cmd_sessions),
        "sessions_with_commands_alerted": len(cmd_alerted),
        "unique_scripts": len(scripts),
        "unique_scripts_alerted": scripts_alerted,
        "largest_script_sessions": biggest,
        "rule_sessions": {k: len(v) for k, v in rule_sessions.items()},
        "top_commands": all_cmds.most_common(25),
        "top_gap_commands": gap_cmds.most_common(25),
        "rule_samples": {k: v.most_common(5) for k, v in rule_samples.items()},
    }, indent=2))
    print(f"\nSaved {out}")


if __name__ == "__main__":
    main()
