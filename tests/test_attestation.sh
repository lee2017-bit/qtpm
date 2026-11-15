#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end attestation scenarios against swtpm (host build of qtpm).
# Each "boot" restarts swtpm with the same state: PCRs reset, keys persist.
set -u
cd "$(dirname "$0")/.."
Q=build/host/qtpm
V="python3 -I verifier/qtpm_verify.py"
W=build/e2e; rm -rf "$W"; mkdir -p "$W"
PORT=${PORT:-2331}
T="swtpm:127.0.0.1:$PORT"
fail=0

boot() {  # $1 = state dir
    [ -f "$W/swtpm.pid" ] && kill "$(cat "$W/swtpm.pid")" 2>/dev/null && sleep 0.3
    mkdir -p "$1"
    swtpm socket --tpm2 --tpmstate dir="$1" --server type=tcp,port=$PORT \
        --ctrl type=tcp,port=$((PORT+1)) --flags not-need-init,startup-clear \
        --daemon --pid file="$W/swtpm.pid" --log file="$W/swtpm.log"
    sleep 0.5
    $Q -t "$T" startup >/dev/null || { echo "startup failed"; exit 1; }
    : > "$W/events.jsonl"
}
nonce() { python3 -I -c 'import os;print(os.urandom(16).hex())'; }
expect() {  # $1 = TRUSTED|NOT, rest = command
    want=$1; shift
    out=$("$@"); rc=$?
    echo "$out" | sed 's/^/    /'
    if [ "$want" = TRUSTED ] && [ $rc -eq 0 ]; then echo "  -> as expected";
    elif [ "$want" = NOT ] && [ $rc -ne 0 ]; then echo "  -> as expected";
    else echo "  -> UNEXPECTED"; fail=1; fi
}

printf 'controller-logic v1: max speed 0.50 m/s\n' > "$W/app.bin"
cp "$W/app.bin" "$W/app_v1.bin"

echo "== 1. factory: enroll device key and known-good software"
boot "$W/devA"
$Q -t "$T" measure 10 "$W/app.bin" "$W/events.jsonl" >/dev/null
N=$(nonce); $Q -t "$T" quote "$N" 10 > "$W/q_factory.json"
$V enroll "$W/q_factory.json" --out "$W/device.json"
$V golden "$W/app_v1.bin" --out "$W/golden.json"

echo "== 2. normal boot in the field"
boot "$W/devA"
$Q -t "$T" measure 10 "$W/app.bin" "$W/events.jsonl" >/dev/null
N=$(nonce); $Q -t "$T" quote "$N" 10 > "$W/q2.json"
expect TRUSTED $V verify --device "$W/device.json" --golden "$W/golden.json" --quote "$W/q2.json" --log "$W/events.jsonl" --nonce "$N"
cp "$W/q2.json" "$W/q_old.json"; cp "$W/events.jsonl" "$W/events_old.jsonl"

echo "== 3. controller logic secretly modified (one byte)"
printf 'controller-logic v1: max speed 5.50 m/s\n' > "$W/app.bin"
boot "$W/devA"
$Q -t "$T" measure 10 "$W/app.bin" "$W/events.jsonl" >/dev/null
N=$(nonce); $Q -t "$T" quote "$N" 10 > "$W/q3.json"
expect NOT $V verify --device "$W/device.json" --golden "$W/golden.json" --quote "$W/q3.json" --log "$W/events.jsonl" --nonce "$N"

echo "== 4. attacker also edits the event log to look like v1"
python3 -I - "$W" <<'EOF'
import json, sys, hashlib
w = sys.argv[1]
good = hashlib.sha256(open(f"{w}/app_v1.bin", "rb").read()).hexdigest()
with open(f"{w}/events_forged.jsonl", "w") as f:
    f.write(json.dumps({"pcr": 10, "digest": good, "name": f"{w}/app.bin"}) + "\n")
EOF
expect NOT $V verify --device "$W/device.json" --golden "$W/golden.json" --quote "$W/q3.json" --log "$W/events_forged.jsonl" --nonce "$N"

echo "== 5. attacker replays yesterday's good answer"
N=$(nonce)
expect NOT $V verify --device "$W/device.json" --golden "$W/golden.json" --quote "$W/q_old.json" --log "$W/events_old.jsonl" --nonce "$N"

echo "== 6. a different (cloned) device answers"
cp "$W/app_v1.bin" "$W/app.bin"
boot "$W/devB"
$Q -t "$T" measure 10 "$W/app.bin" "$W/events.jsonl" >/dev/null
N=$(nonce); $Q -t "$T" quote "$N" 10 > "$W/q6.json"
expect NOT $V verify --device "$W/device.json" --golden "$W/golden.json" --quote "$W/q6.json" --log "$W/events.jsonl" --nonce "$N"

kill "$(cat "$W/swtpm.pid")" 2>/dev/null
[ $fail -eq 0 ] && echo "ALL SCENARIOS AS EXPECTED" || echo "SOME SCENARIOS FAILED"
exit $fail
