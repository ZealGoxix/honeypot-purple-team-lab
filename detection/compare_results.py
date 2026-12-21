#!/usr/bin/env python3
"""Print a v1 vs v2 comparison table from the saved results JSON files."""
import json
from pathlib import Path

R = Path("results")


def load(path):
    p = R / path
    return json.loads(p.read_text()) if p.exists() else None


def pct(a, b):
    return f"{a}/{b} ({100 * a / b:.1f}%)" if b else "n/a"


def rule(d, needle):
    return sum(v for k, v in d["rule_sessions"].items() if needle in k)


lines = ["| Metric | v1 | v2 |", "|---|---|---|"]

lab = {v: load(f"lab_{v}/lab_detection_results.json") for v in ("v1", "v2")}
if all(lab.values()):
    lines.append("| **Lab (simulated attacks)** | | |")
    lines.append("| Behaviors detected (correct technique) | "
                 + " | ".join(f"{lab[v]['behaviors_detected']} of {lab[v]['behaviors_total']}" for v in ("v1", "v2")) + " |")
    lines.append("| Malicious connections detected | "
                 + " | ".join(pct(lab[v]['malicious_connections_detected'], lab[v]['malicious_connections_total']) for v in ("v1", "v2")) + " |")
    lines.append("| Benign control false positives | "
                 + " | ".join(f"{lab[v]['benign_false_positives']} of {lab[v]['benign_connections']}" for v in ("v1", "v2")) + " |")

for split, label in (("tune", "CyberLab tuning days"), ("holdout", "CyberLab held-out days")):
    d = {v: load(f"cyberlab_{split}_{v}/cyberlab_validation.json") for v in ("v1", "v2")}
    if not all(d.values()):
        continue
    x = d["v1"]
    lines.append(f"| **{label}** ({', '.join(f[9:19] for f in x['files'])}; "
                 f"{x['events']:,} events, {x['sessions']:,} sessions) | | |")
    rows = [
        ("Sessions with commands detected", lambda r: pct(r["sessions_with_commands_alerted"], r["sessions_with_commands"])),
        ("Unique attack scripts detected", lambda r: pct(r["unique_scripts_alerted"], r["unique_scripts"])),
        ("Cron rule sessions (precision fix)", lambda r: rule(r, "Cron")),
        ("VM / sandbox check sessions (new)", lambda r: rule(r, "Virtualization")),
        ("Process discovery sessions (new)", lambda r: rule(r, "Process")),
        ("SSH proxy sessions (new)", lambda r: rule(r, "Proxy")),
        ("Brute force sessions flagged", lambda r: rule(r, "Brute Force")),
    ]
    for name, f in rows:
        lines.append(f"| {name} | {f(d['v1'])} | {f(d['v2'])} |")

out = "\n".join(lines)
print(out)
(R / "comparison.md").write_text(out + "\n")
print("\nSaved results/comparison.md")
