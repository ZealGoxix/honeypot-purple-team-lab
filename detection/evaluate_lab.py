#!/usr/bin/env python3
"""
Step 7: measure how many simulated attack behaviors the Sigma rules detect.

Joins Cowrie events to the attacker's ground_truth.json by source port and
time window, then reports per-scenario detection, false positives on the
benign control sessions, and per-rule hit counts.
"""
import argparse
import glob
import json
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

from sigma_engine import iter_events, parse_ts, run


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", default="rules")
    ap.add_argument("--logs", default="logs/cowrie.json*")
    ap.add_argument("--truth", default="attacker/scripts/ground_truth.json")
    ap.add_argument("--out", default="results")
    a = ap.parse_args()

    truth = json.load(open(a.truth))["connections"]
    for t in truth:
        t["_start"] = parse_ts(t["start"]) - timedelta(seconds=2)
        t["_end"] = parse_ts(t["end"]) + timedelta(seconds=5)

    def label(ev):
        ts = parse_ts(ev["timestamp"])
        for i, t in enumerate(truth):
            if ev.get("src_port") == t["src_port"] and t["_start"] <= ts <= t["_end"]:
                return i
        return None

    events = list(iter_events(sorted(glob.glob(a.logs))))
    alerts, rules = run(a.rules, events)

    conn_rules = defaultdict(set)        # truth index -> rule titles that fired
    conn_correct = defaultdict(bool)     # truth index -> a rule with the right technique fired
    rule_hits = defaultdict(lambda: {"events": 0, "connections": set(), "scenarios": set()})
    unlabeled_alerts = 0
    for al in alerts:
        i = label(al["event"])
        h = rule_hits[al["rule"]]
        h["events"] += 1
        if i is None:
            unlabeled_alerts += 1
            continue
        h["connections"].add(i)
        h["scenarios"].add(truth[i]["scenario"])
        conn_rules[i].add(al["rule"])
        if truth[i]["technique"] and truth[i]["technique"] in al["techniques"]:
            conn_correct[i] = True

    scenarios = []
    for t in truth:
        if t["scenario"] not in scenarios:
            scenarios.append(t["scenario"])

    rows = []
    for s in scenarios:
        idx = [i for i, t in enumerate(truth) if t["scenario"] == s]
        tech = truth[idx[0]]["technique"]
        rows.append({
            "scenario": s,
            "technique": tech or "none (benign control)",
            "connections": len(idx),
            "detected_correct_technique": sum(conn_correct[i] for i in idx) if tech else None,
            "any_rule_fired": sum(bool(conn_rules[i]) for i in idx),
        })

    malicious = [r for r in rows if r["detected_correct_technique"] is not None]
    behaviors_detected = sum(r["detected_correct_technique"] > 0 for r in malicious)
    mal_conns = sum(r["connections"] for r in malicious)
    mal_detected = sum(r["detected_correct_technique"] for r in malicious)
    benign = [r for r in rows if r["detected_correct_technique"] is None]
    benign_conns = sum(r["connections"] for r in benign)
    benign_fp = sum(r["any_rule_fired"] for r in benign)

    print(f"Events analyzed: {len(events)}   Rules loaded: {len(rules)}   Alerts: {len(alerts)}\n")
    print(f"{'scenario':24} {'technique':22} {'conns':>5} {'detected':>8} {'any rule':>8}")
    for r in rows:
        d = "-" if r["detected_correct_technique"] is None else r["detected_correct_technique"]
        print(f"{r['scenario']:24} {r['technique']:22} {r['connections']:>5} {d:>8} {r['any_rule_fired']:>8}")
    print()
    print(f"Behaviors detected (correct technique): {behaviors_detected} of {len(malicious)}")
    print(f"Malicious connections detected:         {mal_detected} of {mal_conns} "
          f"({100 * mal_detected / mal_conns:.1f}%)")
    print(f"Benign control false positives:         {benign_fp} of {benign_conns}")
    print(f"Alerts on events outside ground truth:  {unlabeled_alerts}\n")
    print(f"{'rule':78} {'events':>6} {'conns':>5}  scenarios")
    for name, h in sorted(rule_hits.items()):
        print(f"{name[:78]:78} {h['events']:>6} {len(h['connections']):>5}  {', '.join(sorted(h['scenarios']))}")

    missed = [t for i, t in enumerate(truth) if t["technique"] and not conn_correct[i]]
    if missed:
        print("\nMissed connections:")
        for t in missed:
            print(f"  round {t['round']} {t['scenario']:22} src_port {t['src_port']}  {t['commands']}")

    Path(a.out).mkdir(exist_ok=True)
    summary = {
        "events_analyzed": len(events), "alerts": len(alerts),
        "behaviors_detected": behaviors_detected, "behaviors_total": len(malicious),
        "malicious_connections_detected": mal_detected, "malicious_connections_total": mal_conns,
        "benign_false_positives": benign_fp, "benign_connections": benign_conns,
        "unlabeled_alerts": unlabeled_alerts, "scenarios": rows,
        "rules": {k: {"events": v["events"], "connections": len(v["connections"]),
                      "scenarios": sorted(v["scenarios"])} for k, v in rule_hits.items()},
        "missed": [{k: t[k] for k in ("round", "scenario", "src_port", "commands")} for t in missed],
    }
    out = Path(a.out) / "lab_detection_results.json"
    out.write_text(json.dumps(summary, indent=2))
    print(f"\nSaved {out}")


if __name__ == "__main__":
    main()
