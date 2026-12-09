#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "[1] Scanner runs on benign samples (should have no critical/high-risk correlation expected)"
python3 detector/scan.py --path samples/benign --json > /tmp/scan-benign.json
python3 - <<'PY'
import json
r=json.load(open('/tmp/scan-benign.json'))
# benign sample may flag $_GET reference as medium, but must not flag critical exec/eval
sev=r['summary']['by_severity']
assert sev['critical']==0, sev
print('benign ok:', r['summary'])
PY

echo "[2] Scanner detects suspicious fixtures"
python3 detector/scan.py --path samples/suspicious --json > /tmp/scan-susp.json
python3 - <<'PY'
import json
r=json.load(open('/tmp/scan-susp.json'))
ids={f['rule_id'] for f in r['findings']}
assert 'PHP_OBFUSCATION' in ids
assert 'PHP_USER_INPUT' in ids
assert 'PHP_EXEC_FUNCTION' in ids or 'PHP_DYNAMIC_EVAL' in ids
assert r['summary']['total_findings'] > 0
print('suspicious ok:', r['summary']['by_severity'], 'rules=', sorted(ids))
PY

echo "[3] Fail-on threshold returns exit code 2"
set +e
python3 detector/scan.py --path samples/suspicious --fail-on high > /tmp/scan.txt 2>&1
code=$?
set -e
if [ "$code" -ne 2 ]; then
  echo "expected exit 2, got $code"
  cat /tmp/scan.txt
  exit 1
fi
echo "exit code ok: $code"

echo "All tests passed."
