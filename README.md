# Honeypot Purple Team Lab

A self-contained detection engineering lab: a **Cowrie SSH/Telnet honeypot** and a **labeled attack simulator** run in Docker on an isolated network, **11 Sigma detection rules** mapped to **MITRE ATT&CK** are scored against ground truth, and the same rules are then validated against **791,964 real-world honeypot events** from the public CyberLab dataset.

The point of the project is not a perfect score. The rules reached 100% on simulated attacks, then real-world data exposed a precision bug and three coverage gaps. Version 2 fixes them, and its results are reported on held-out days that were never used for tuning.

## Results at a glance

| Test | Result |
|---|---|
| Simulated attack behaviors detected (correct ATT&CK technique) | **7 of 7** |
| Malicious simulated connections detected | **78 of 78** |
| False positives on benign control sessions | **0 of 3** |
| Real-world events analyzed (4 days of CyberLab data) | **791,964** events, **124,102** sessions |
| Held-out command sessions detected (v2, never tuned on) | **683 of 826 (82.7%)** |
| Held-out unique attack scripts detected (v2) | **442 of 585 (75.6%)** |
| Sessions mislabeled as cron persistence (v1 to v2, all 4 days) | **1,323 to 0** |

All numbers come from the scripts in this repo run on the lab VM. Raw outputs are in [`results/`](results/).

## Architecture

```mermaid
flowchart LR
    subgraph Host["Laptop (Windows) + VirtualBox"]
        subgraph VM["Ubuntu 24.04 VM (VirtualBox NAT)"]
            subgraph Net["Docker network 'honeynet' (internal: true)"]
                A["attacker container<br/>Python + paramiko<br/>simulate_attacks.py"] -- "SSH :2222" --> C["cowrie container<br/>SSH/Telnet honeypot"]
            end
            C -- "cowrie.json logs" --> E["detection/sigma_engine.py<br/>11 Sigma rules"]
            A -- "ground_truth.json" --> L["evaluate_lab.py<br/>score vs ground truth"]
            E --> L
            D["CyberLab dataset<br/>(Zenodo, real attacks)"] --> V["evaluate_cyberlab.py<br/>real-world coverage"]
            E --> V
        end
    end
```

**Isolation, layer by layer**

- The VM uses VirtualBox **NAT**, so nothing on the home network can reach it.
- Both containers sit on a Docker network marked **`internal: true`**: no route to the internet, the VM's network or the LAN.
- **No ports are published.** The only thing the attacker container can reach is Cowrie.
- The simulator refuses to run if the target name resolves to a non-private address, and its download commands use documentation-only IP ranges (RFC 5737).
- Cowrie's fake `wget` really tries to fetch files so it can capture malware. On the internal network those downloads fail safely, which is one reason the network is internal.

## How it works

1. **Honeypot.** Cowrie emulates an SSH/Telnet server and a fake Linux shell, logging every login attempt and command as JSON. A custom `userdb.txt` makes `root` accept any password except five common ones, and rejects every other username, so brute force attempts fail predictably.
2. **Attack simulator.** [`attacker/scripts/simulate_attacks.py`](attacker/scripts/simulate_attacks.py) runs 3 rounds of: 20 failed brute force logins, then one session per behavior (system discovery, account discovery, tool download, SSH key backdoor, cron persistence, history wiping) plus a benign admin session as a false positive control. Each round uses a different command variant. Every connection's behavior, ATT&CK technique and source port go into `ground_truth.json`.
3. **Detection.** Rules in [`rules/`](rules/) are standard Sigma YAML. [`detection/sigma_engine.py`](detection/sigma_engine.py) is a small evaluator for the Sigma features these rules use: field modifiers (`contains`, `startswith`, `endswith`, `re`, `exists`), boolean conditions and `event_count` correlation rules.
4. **Lab scoring.** [`detection/evaluate_lab.py`](detection/evaluate_lab.py) joins each alert to its simulated connection by source port and time window, then reports detection per behavior, false positives and misses.
5. **Real-world validation.** [`detection/evaluate_cyberlab.py`](detection/evaluate_cyberlab.py) runs the same rules on CyberLab data. It maps the dataset's fields to Cowrie's (`src_ip_identifier` to `src_ip`, `message: "CMD: x"` to `input`), the same job a Sigma processing pipeline does in a SIEM. The dataset has no labels, so it reports coverage, top undetected commands and sample matches per rule.

## Detection rules

| Rule | ATT&CK | Version |
|---|---|---|
| SSH brute force (10+ failed logins per source in 5 min, correlation) | T1110.001 | v1 |
| System information discovery | T1082 | v1, expanded in v2 |
| Local account discovery | T1087.001, T1033 | v1 |
| Ingress tool transfer (wget, curl, tftp, real downloads) | T1105 | v1 |
| SSH authorized_keys modification | T1098.004 | v1 |
| Cron job persistence | T1053.003 | v1, rewritten in v2 |
| Shell history tampering | T1070.003 | v1 |
| File made executable or world writable | T1222.002 | v1 |
| Virtualization or sandbox check | T1497.001 | new in v2 |
| Process discovery | T1057 | new in v2 |
| SSH tunnel used as proxy (direct-tcpip) | T1090 | new in v2 |

The original rule set is kept in [`rules_v1/`](rules_v1/) so every before and after number can be reproduced.

## Results

### Lab (simulated attacks)

81 simulated connections: 60 brute force attempts, 18 attack sessions and 3 benign sessions.

| Metric | v1 | v2 |
|---|---|---|
| Behaviors detected (correct technique) | 7 of 7 | 7 of 7 |
| Malicious connections detected | 78/78 (100.0%) | 78/78 (100.0%) |
| Benign control false positives | 0 of 3 | 0 of 3 |

The rules were written with knowledge of what the simulator does, so this score shows the pipeline works. It does not show the rules generalize. That is what the real-world test is for.

### Real-world validation (CyberLab dataset)

Tuning days: 2019-05-13 and 2020-02-29 (421,967 events, 80,032 sessions). Held-out days: 2019-07-01 and 2020-01-05 (369,997 events, 44,070 sessions). Each pair includes one day from each Cowrie version used in the dataset (1.6.0 and 2.0.2).

| Metric | Tuning v1 | Tuning v2 | Held-out v1 | Held-out v2 |
|---|---|---|---|---|
| Sessions with commands detected | 795/858 (92.7%) | 854/858 (99.5%) | 665/826 (80.5%) | **683/826 (82.7%)** |
| Unique attack scripts detected | 637/642 (99.2%) | 641/642 (99.8%) | 439/585 (75.0%) | **442/585 (75.6%)** |
| Cron rule sessions | 712 | 0 | 611 | 0 |
| VM / sandbox check sessions | 0 | 49 | 0 | 13 |
| Process discovery sessions | 0 | 778 | 0 | 636 |
| SSH proxy sessions | 0 | 484 | 0 | 3,513 |
| Brute force sessions flagged | 11,995 | 11,995 | 3,374 | 3,374 |

"Unique attack scripts" counts each distinct command sequence once, so a single prolific bot cannot dominate the score. Only alerts on command or file events count toward command coverage; brute force and proxy alerts are reported separately.

### What real-world data revealed

1. **A precision bug.** v1's cron rule fired on `crontab -l`, which only lists scheduled jobs. That is discovery, not persistence. 1,323 sessions across the 4 days were mislabeled. v2 requires an actual change to cron and drops this to 0.
2. **Three coverage gaps,** all added as v2 rules: bots checking for a VM (`dmesg | grep irtual`, `lspci | grep irti`) to avoid honeypots, process listing (`ps -x`, `top`), and attackers using the honeypot as an SSH proxy (3,513 held-out sessions, 63,811 requests).
3. **Overfitting is visible, which is why held-out days matter.** v2 reached 99.5% of command sessions on the tuning days but 82.7% on held-out days. The held-out number is the honest one.
4. **Most remaining misses follow one pattern.** The top undetected held-out commands are `enable`, `system`, `shell`, `sh`, a `dd bs=52 count=1 if=.s` read and `/bin/busybox <random string>`. This matches the well-documented Mirai-style IoT telnet login sequence. The random string differs per session, which also lowers the unique-script score.

## Limitations

- **The honeypot was never internet-facing.** All real-world data comes from the public CyberLab dataset (May 2019 to February 2020), not from attackers hitting this lab.
- **No labels on real data.** CyberLab results measure coverage and were spot-checked by hand. They are not precision or recall.
- **Small real-world sample.** 4 of the dataset's 293 daily files.
- **Lab scores are optimistic.** The rules were written knowing the simulated attacks.
- **The v2 cron rule has no real-world hits** in the 4 days tested, so it is verified only by lab attacks.
- **Known false positives:** `wget google.com` connectivity checks match the tool transfer rule; the history rule also catches some `/var/log` wiping (T1070.002).
- **Brute force threshold blind spot:** attackers staying under 10 failed logins per 5 minutes are not flagged.
- **Partial Sigma support:** `sigma_engine.py` implements only the Sigma features these rules use. It is not a SIEM.
- **Container isolation shares the host kernel.** Acceptable for a self-contained lab inside a NAT VM, not for an internet-facing deployment as is.

## Setup and reproduction

Tested on Ubuntu 24.04 (VirtualBox, 2 CPUs, 4 GB RAM) with Docker Engine and the Compose plugin.

```bash
git clone https://github.com/<your-username>/honeypot-purple-team-lab.git
cd honeypot-purple-team-lab

# 1. Start Cowrie and the attacker container (internal network, no published ports)
docker compose up -d --build

# 2. Generate labeled attack traffic (about 3 minutes)
docker compose exec attacker python /scripts/simulate_attacks.py

# 3. Copy Cowrie's logs out of the container
rm -rf logs && docker cp cowrie:/cowrie/cowrie-git/var/log/cowrie ./logs

# 4. Score the rules against ground truth
python3 -c "import yaml" 2>/dev/null || sudo apt install -y python3-yaml
python3 detection/evaluate_lab.py

# 5. Download the 4 CyberLab days used here (checksums verified), then run v1 and v2 everywhere
bash datasets/download_cyberlab.sh
./run_all.sh
```

`run_all.sh` writes every report to `results/` and the comparison table to `results/comparison.md` (about 8 minutes on the VM above).

## Repository layout

```
docker-compose.yml          Cowrie + attacker on an internal Docker network
cowrie/userdb.txt           Controls which honeypot logins succeed
attacker/Dockerfile         python:3.12-slim + paramiko, ssh client, nmap
attacker/scripts/           Attack simulator and its ground_truth.json
rules/                      Sigma rules v2 (current)
rules_v1/                   Sigma rules v1 (kept for before and after)
detection/sigma_engine.py   Minimal Sigma evaluator
detection/evaluate_lab.py   Lab scoring against ground truth
detection/evaluate_cyberlab.py  Real-world coverage on CyberLab data
detection/compare_results.py    Builds the v1 vs v2 table
run_all.sh                  Re-runs every evaluation
datasets/download_cyberlab.sh   Fetches the 4 CyberLab days (not committed)
logs/                       Cowrie logs from the lab run
results/                    Every report behind the numbers above
```

## Roadmap

- **Go live.** Deploy Cowrie internet-facing (originally planned on Oracle Cloud's Always Free tier) in a dedicated VM with the real SSH port moved, a non-root container and no extra privileges. **Once it is live, I will revisit this README with real attacker statistics from my own honeypot.**
- **Rule v3:** detect the Mirai-style busybox probing sequence, then validate it on fresh CyberLab days not used so far.
- Normalize random tokens when counting unique attack scripts.
- Convert the rules to SIEM queries (Splunk SPL, Microsoft Sentinel KQL) with `sigma-cli` and pySigma processing pipelines.
- Add Telnet scenarios to the simulator.

## Credits and data

- [Cowrie](https://github.com/cowrie/cowrie) SSH/Telnet honeypot by Michel Oosterhof and contributors (BSD-3-Clause).
- **CyberLab honeynet dataset:** Sedlar, U., Kren, M., Štefanič Južnič, L., Volk, M. (2020). University of Ljubljana, Faculty of Electrical Engineering. Zenodo. [doi:10.5281/zenodo.3687527](https://doi.org/10.5281/zenodo.3687527). Licensed CC BY 4.0. The data is downloaded by script and not redistributed in this repo.
- [Sigma](https://github.com/SigmaHQ/sigma) rule format and [MITRE ATT&CK](https://attack.mitre.org/).

## Author

Paul Tran, cybersecurity student at Louisiana State University.

## License

Code and rules: MIT (see [LICENSE](LICENSE)). Dataset: CC BY 4.0, owned by its authors.
