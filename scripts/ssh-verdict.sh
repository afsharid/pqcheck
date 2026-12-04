#!/usr/bin/env bash
# Prints "<label>: <status> (<evidence>)", the ssh.kex status `audit --json`
# gives one client, and exits 0 when it is the wanted status.
#
# audit exits 1 when it finds something unprotected and 4 when it finds
# something unknown, so 0, 1 and 4 are results; 2, 3 or anything else
# (usage error, crash) fails. The audit output goes to a
# file and its exit code is read apart from any pipe, so the CI shells
# (bash --noprofile --norc -e -o pipefail) do not stop before the line.
#
# Usage: scripts/ssh-verdict.sh LABEL WANT PQCHECK SSH-CLIENT
#   WANT: capable, unprotected or unknown (audit never gives ssh.kex
#   protected: a preference is not a negotiated exchange)
set -euo pipefail
[ $# -eq 4 ] || { echo "usage: $0 LABEL WANT PQCHECK SSH-CLIENT" >&2; exit 2; }
label=$1 want=$2 bin=$3 client=$4
# In the working directory: a /tmp path means nothing to a Windows python.
out=$(mktemp ./pqcheck-audit.XXXXXX)
trap 'rm -f "$out"' EXIT
set +e
"$bin" audit --json > "$out"
code=$?
set -e
echo "$label: audit exit $code"
if [ "$code" -ne 0 ] && [ "$code" -ne 1 ] && [ "$code" -ne 4 ]; then
	echo "$label: FAIL audit exit $code (only 0, 1 and 4 are results); its output:" >&2
	cat "$out" >&2
	exit 1
fi
py=$(command -v python3 || command -v python || true)
[ -n "$py" ] || { echo "$label: FAIL no python3 or python to read the JSON" >&2; exit 1; }
"$py" - "$out" "$client" "$label" "$want" <<'PY'
import json, sys
path, client, label, want = sys.argv[1:5]
norm = lambda p: p.replace("\\", "/").lower()
try:
    with open(path) as f:
        data = json.load(f)
except ValueError as e:
    sys.exit(f"{label}: FAIL audit --json is not JSON: {e}")
hits = [f for f in data if f.get("id") == "ssh.kex" and norm(f.get("client", "")) == norm(client)]
if not hits:
    seen = [(f.get("id"), f.get("client"), f.get("status")) for f in data if f.get("id", "").startswith("ssh.")]
    sys.exit(f"{label}: FAIL no ssh.kex finding for {client}; ssh findings: {seen}")
f = hits[0]
print(f"{label}: {f['status']} ({f.get('evidence') or f.get('detail', '')})")
if f["status"] != want:
    sys.exit(f"{label}: FAIL want {want}")
PY
