#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# K4: qtpmd (/dev/tpm0 resource manager) on QNX 8.0 in QEMU with swtpm on tpm-tis.
# Same method as K0 (mkqnximage snippets + post_start), but every TPM command goes
# through /dev/tpm0. Checks: quote via /dev/tpm0 verifies on the host, concurrent
# clients are serialised, malformed writes are rejected, non-root clients are denied.
# Output: $WORK/k4-<time>/k4_report.txt
# Env: QNX_SDP (~/qnx800)  WORK (~/qtpm-k0)  BOOT_TIMEOUT (900)  QEMU_EXTRA
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
QNX_SDP=${QNX_SDP:-$HOME/qnx800}
WORK=${WORK:-$HOME/qtpm-k0}
BOOT_TIMEOUT=${BOOT_TIMEOUT:-900}
QEMU_EXTRA=${QEMU_EXTRA:-}
OUT=$WORK/k4-$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT"
REPORT=$OUT/k4_report.txt
exec > >(tee -a "$REPORT") 2>&1
say()  { printf '\n==== %s\n' "$*"; }
fail() { printf '\nK4 RESULT: FAIL at "%s"\n%s\nReport: %s\n' "$1" "$2" "$REPORT"; exit 1; }

say "qtpm K4 (qtpmd, /dev/tpm0)  $(date -Is)"
cd "$SRC" || exit 1
# shellcheck disable=SC1091
source "$QNX_SDP/qnxsdp-env.sh" >/dev/null || fail preflight "cannot source $QNX_SDP/qnxsdp-env.sh"

say "1. host build + regression"
make -s || fail host-build "host build failed"
PORT=2343 tests/test_attestation.sh > "$OUT/host_attestation.log" 2>&1
tail -1 "$OUT/host_attestation.log"
grep -q "ALL SCENARIOS AS EXPECTED" "$OUT/host_attestation.log" || fail host-tests "see $OUT/host_attestation.log"

say "2. QNX build"
make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64 > "$OUT/qnx_build.log" 2>&1 || { tail -30 "$OUT/qnx_build.log"; fail qnx-build "qcc failed"; }
grep -iE 'warning|error' "$OUT/qnx_build.log" | head -20
B=$SRC/build/qnx-x86_64
[ -x "$B/qtpm" ] && [ -x "$B/qtpmd" ] || fail qnx-build "qtpm/qtpmd missing"

say "3. image"
IMG=$WORK/img-k4; mkdir -p "$IMG"; cd "$IMG" || exit 1
printf 'controller-logic v1: max speed 0.50 m/s\n' > "$WORK/app.bin"
NONCE=$(python3 -c 'import os;print(os.urandom(16).hex())')
if [ ! -d local ]; then
  mkqnximage --type=qemu --arch=x86_64 --noprompt --ssh-ident=none --force > "$OUT/mkqnximage_first.log" 2>&1 \
    || { tail -30 "$OUT/mkqnximage_first.log"; fail image "first mkqnximage failed"; }
fi
SN=$IMG/local/snippets; mkdir -p "$SN"
{ printf '[uid=0 gid=0 perms=0755] bin/qtpm=%s\n' "$B/qtpm"
  printf '[uid=0 gid=0 perms=0755] bin/qtpmd=%s\n' "$B/qtpmd"
  printf '[uid=0 gid=0 perms=0755] bin/dev_contract=%s\n' "$B/dev_contract"; } > "$SN/system_files.qtpm"
printf '[uid=0 gid=0 perms=0644] qtpm/app.bin=%s\n' "$WORK/app.bin" > "$SN/data_files.qtpm"
rm -f "$SN/post_start.qtpm"
cat > "$SN/post_start.qtpmk4" <<'KSH'
qtpm_k4() {
  echo "QTPM_K4_BEGIN"
  Q=/system/bin/qtpm; D=/system/bin/qtpmd
  echo "QTPM_UNAME $(uname -a)"
  echo "QTPM_CMD qtpmd -S -v -U 98:98"
  $D -S -v -U 98:98 2>/data/qtpm/qtpmd.log; echo "QTPM_RC $?"
  waitfor /dev/tpm0 10
  echo "QTPM_DEV $(ls -l /dev/tpm0 2>&1)"
  for c in "random 16" "pcrread 10"; do
    echo "QTPM_CMD qtpm -t dev $c"; $Q -t dev $c; echo "QTPM_RC $?"
  done
  A=/data/qtpm/app.bin
  echo "QTPM_CMD qtpm -t dev measure 10 $A"; $Q -t dev measure 10 "$A" /tmp/qtpm_events.jsonl; echo "QTPM_RC $?"
  echo "QTPM_CMD qtpm -t dev quote @NONCE@ 10"; $Q -t dev quote @NONCE@ 10 > /tmp/qtpm_quote.json; echo "QTPM_RC $?"
  # device contract: idle read, O_NONBLOCK, poll, EBUSY, per-open responses, partial reads
  echo "QTPM_CMD dev_contract /dev/tpm0"; /system/bin/dev_contract /dev/tpm0; echo "QTPM_RC $?"
  # serialisation: 4 clients x 5 commands at the same time
  i=0; while [ $i -lt 4 ]; do
    ( j=0; while [ $j -lt 5 ]; do $Q -t dev random 8 >/dev/null 2>&1 && echo ok || echo bad; j=$((j+1)); done ) > /tmp/conc.$i &
    i=$((i+1))
  done; wait
  echo "QTPM_CONC ok=$(cat /tmp/conc.* | grep -c '^ok') total=$(cat /tmp/conc.* | wc -l | tr -d ' ')"
  # malformed writes must be refused by the resource manager
  echo hello > /dev/tpm0 2>/tmp/bw1; echo "QTPM_BADWRITE_SHORT $? $(cat /tmp/bw1)"
  printf '\200\001\000\000\000\077\000\000\001\173' > /dev/tpm0 2>/tmp/bw2; echo "QTPM_BADWRITE_SIZE $? $(cat /tmp/bw2)"
  # access control: a non-root client gets neither /dev/tpm0 nor the raw TIS window
  on -u 100:100 $Q -t dev random 8 >/tmp/nr1 2>&1; echo "QTPM_NONROOT_DEV $? $(cat /tmp/nr1)"
  on -u 100:100 $Q -t tis random 8 >/tmp/nr2 2>&1; echo "QTPM_NONROOT_TIS $? $(cat /tmp/nr2)"
  echo "QTPM_PIDIN"; pidin -p qtpmd -F '%a %b %U %G %N' 2>&1 | head -5
  echo "QTPM_QUOTE_BEGIN"; cat /tmp/qtpm_quote.json; echo "QTPM_QUOTE_END"
  echo "QTPM_EVENTS_BEGIN"; cat /tmp/qtpm_events.jsonl; echo "QTPM_EVENTS_END"
  echo "QTPM_QTPMD_LOG_BEGIN"; cat /data/qtpm/qtpmd.log; echo "QTPM_QTPMD_LOG_END"
  echo "QTPM_K4_END"
}
mkdir -p /data/qtpm
qtpm_k4 > /data/qtpm/k4.log 2>&1
[ -c /dev/ser1 ] && cat /data/qtpm/k4.log > /dev/ser1
cat /data/qtpm/k4.log
KSH
sed -i "s/@NONCE@/$NONCE/g" "$SN/post_start.qtpmk4"
mkqnximage --build --noprompt > "$OUT/mkqnximage_build.log" 2>&1 || { tail -40 "$OUT/mkqnximage_build.log"; fail image "rebuild failed"; }
KERNEL=$(ls output/ifs.bin 2>/dev/null || ls output/*.bin 2>/dev/null | head -1)
DISK=$(ls output/disk-qemu.vmdk 2>/dev/null || ls output/*.vmdk output/*.img output/*.qcow2 2>/dev/null | head -1)
{ [ -n "$KERNEL" ] && [ -n "$DISK" ]; } || fail image "no kernel/disk in output"

say "4. boot (swtpm + tpm-tis), timeout ${BOOT_TIMEOUT}s"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="-enable-kvm -cpu host"; else ACCEL="-accel tcg -cpu max"; fi
RUN=$WORK/run-k4; rm -rf "$RUN"; mkdir -p "$RUN/tpm"
( cd "$RUN" && swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=sock --daemon --pid file=swtpm.pid --log file=swtpm.log ) \
  || fail boot "swtpm failed"
sleep 0.5
SERIAL=$RUN/serial.log
( cd "$RUN" && eval "exec qemu-system-x86_64 $ACCEL -m 1G -smp 2 -kernel $IMG/$KERNEL -drive file=$IMG/$DISK,if=ide,id=drv0 \
   -netdev user,id=net0 -device virtio-net-pci,netdev=net0 -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
   -chardev socket,id=chrtpm,path=sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
   -display none -monitor none -serial file:$SERIAL -no-reboot $QEMU_EXTRA" ) &
QPID=$!; T0=$(date +%s)
while kill -0 $QPID 2>/dev/null; do
  grep -q "QTPM_K4_END" "$SERIAL" 2>/dev/null && break
  [ $(( $(date +%s) - T0 )) -gt "$BOOT_TIMEOUT" ] && { echo "timeout"; break; }
  sleep 3
done
sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null; kill "$(cat "$RUN/swtpm.pid" 2>/dev/null)" 2>/dev/null
echo "boot+test took $(( $(date +%s) - T0 ))s"
cp "$SERIAL" "$OUT/serial.log"

say "5. verdict"
python3 -I "$SRC/tools/pc/parse_k4.py" "$SERIAL" "$OUT"; PRC=$?
[ $PRC -eq 2 ] && { tr -d '\r' < "$SERIAL" | tail -60; fail boot "no QTPM_K4 markers"; }
echo "--- section"; cat "$OUT/k4_section.log"
VERIFY="not run"
if [ -s "$OUT/quote.json" ]; then
  V="python3 -I $SRC/verifier/qtpm_verify.py"
  $V enroll "$OUT/quote.json" --out "$OUT/device.json" >/dev/null 2>&1
  $V golden "$WORK/app.bin" --out "$OUT/golden.json" >/dev/null 2>&1
  $V verify --device "$OUT/device.json" --golden "$OUT/golden.json" --quote "$OUT/quote.json" \
     --log "$OUT/events.jsonl" --nonce "$NONCE" | tee "$OUT/verify.log"
  VERIFY=$(grep -o "VERDICT: .*" "$OUT/verify.log")
fi
GUEST=$(grep -m1 '^QTPM_UNAME ' "$OUT/k4_section.log" | cut -d' ' -f2-)
if [ $PRC -eq 0 ] && printf '%s' "$GUEST" | grep -q '^QNX' && printf '%s' "$VERIFY" | grep -q TRUSTED; then
  printf '\nK4 RESULT: PASS  (%s; quote via /dev/tpm0: %s)\nReport: %s\n' "$GUEST" "$VERIFY" "$REPORT"
else
  printf '\nK4 RESULT: FAIL  (guest "%s"; checks rc=%s; quote: %s)\nReport: %s\n' "$GUEST" "$PRC" "$VERIFY" "$REPORT"
  exit 1
fi
