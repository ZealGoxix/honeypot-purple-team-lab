#!/usr/bin/env bash
# Re-run every evaluation for rule set v1 and v2, then build the comparison table.
set -e
cd "$(dirname "$0")"
mkdir -p results
for v in v1 v2; do
  R=rules; [ "$v" = v1 ] && R=rules_v1
  echo "[$v] lab evaluation..."
  python3 detection/evaluate_lab.py --rules "$R" --out "results/lab_$v" > "results/lab_$v.txt"
  echo "[$v] CyberLab tuning days..."
  python3 detection/evaluate_cyberlab.py --rules "$R" --data 'datasets/cyberlab/tune/*.json.gz' --out "results/cyberlab_tune_$v" > "results/cyberlab_tune_$v.txt"
  echo "[$v] CyberLab held-out days..."
  python3 detection/evaluate_cyberlab.py --rules "$R" --data 'datasets/cyberlab/holdout/*.json.gz' --out "results/cyberlab_holdout_$v" > "results/cyberlab_holdout_$v.txt"
done
echo
python3 detection/compare_results.py
