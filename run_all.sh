#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv
.venv/bin/pip install -q "kyber-py==1.2.0" cryptography
.venv/bin/python harness/combiner.py | tee evidence/harness.log
sha256sum report.md README.md harness/combiner.py evidence/harness.log \
  > evidence/SHA256SUMS
cat evidence/SHA256SUMS
sha256sum -c evidence/SHA256SUMS
echo "run_all=PASS"
