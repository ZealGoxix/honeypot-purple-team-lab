#!/usr/bin/env bash
# Download the 4 CyberLab honeynet dataset days used in this project and verify
# them against the MD5 checksums published on Zenodo.
# Dataset: doi:10.5281/zenodo.3687527 (CC BY 4.0), University of Ljubljana.
set -e
cd "$(dirname "$0")"
BASE="https://zenodo.org/records/3687527/files"
fetch() {  # split day md5
  mkdir -p "cyberlab/$1"
  f="cyberlab/$1/cyberlab_$2.json.gz"
  [ -f "$f" ] || wget -q --show-progress -O "$f" "$BASE/cyberlab_$2.json.gz?download=1"
  echo "$3  $f" | md5sum -c
}
fetch tune    2019-05-13 ae63b2d659b283e1253adaff6a3709de
fetch tune    2020-02-29 6beac534d4548e2f73745deafb5e7f64
fetch holdout 2019-07-01 51416e7771c66b94089f32baaa51a6d1
fetch holdout 2020-01-05 9817a0362b3e51d51f7dfd0c90c64310
