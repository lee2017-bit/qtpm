#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# K0 go/no-go: does qtpm talk to a TPM from inside QNX 8.0?
#
# Runs in WSL2/Ubuntu (or any Ubuntu host) with QNX SDP 8.0 installed.
#   1. preflight (SDP, qcc, mkqnximage, qemu, swtpm, KVM)
#   2. host regression (Linux build + six attestation scenarios)
#   3. QNX build of qtpm with qcc
#   4. QNX QEMU image via mkqnximage, with qtpm and a boot-time test baked in
#   5. boot it with swtpm + QEMU tpm-tis (TCG if there is no KVM; user networking)
#   6. parse the serial console, verify the quote on the host, print PASS/FAIL
# Everything is logged under $WORK/report-<time>/; send k0_report.txt back.
#
# Usage:  tools/pc/k0_qnx_tpm.sh            (run from anywhere; finds its source dir)
# Env:    QNX_SDP (default ~/qnx800)  WORK (default ~/qtpm-k0)  BOOT_TIMEOUT (s, default 900)
#         QEMU_EXTRA (extra QEMU arguments, appended; used by the dry-run test)
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
QNX_SDP=${QNX_SDP:-$HOME/qnx800}
WORK=${WORK:-$HOME/qtpm-k0}
BOOT_TIMEOUT=${BOOT_TIMEOUT:-900}
QEMU_EXTRA=${QEMU_EXTRA:-}
STAMP=$(date +%Y%m%d-%H%M%S)
REPORT_DIR=$WORK/report-$STAMP
mkdir -p "$REPORT_DIR"
REPORT=$REPORT_DIR/k0_report.txt
exec > >(tee -a "$REPORT") 2>&1

say()  { printf '\n==== %s\n' "$*"; }
fail() { printf '\nK0 RESULT: FAIL at step "%s"\n%s\nReport: %s\n' "$1" "$2" "$REPORT"; exit 1; }

say "qtpm K0 check  $(date -Is)  src=$SRC  work=$WORK"
cd "$SRC" || exit 1

# ---------------------------------------------------------------- 1. preflight
say "1. preflight"
uname -a
grep -E '^PRETTY_NAME=' /etc/os-release
[ -f "$QNX_SDP/qnxsdp-env.sh" ] || fail preflight "QNX SDP not found at $QNX_SDP (set QNX_SDP=/path/to/qnx800)."
# shellcheck disable=SC1091
source "$QNX_SDP/qnxsdp-env.sh" >/dev/null
echo "QNX_HOST=${QNX_HOST:-unset}  QNX_TARGET=${QNX_TARGET:-unset}"
command -v qcc >/dev/null || fail preflight "qcc not on PATH after sourcing qnxsdp-env.sh."
qcc -V 2>&1 | head -5
command -v mkqnximage >/dev/null || fail preflight "mkqnximage not on PATH."
for t in qemu-system-x86_64 swtpm python3 make; do
  command -v "$t" >/dev/null || fail preflight "$t missing. Run: sudo apt install -y qemu-system-x86 swtpm swtpm-tools python3-cryptography make"
done
python3 -c 'import cryptography' 2>/dev/null || fail preflight "python3-cryptography missing: sudo apt install -y python3-cryptography"
qemu-system-x86_64 --version | head -1
swtpm --version | head -1
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="-enable-kvm -cpu host"; echo "KVM: available"
else ACCEL="-accel tcg -cpu max"; echo "KVM: not available -> TCG (slower, still fine)"; fi
df -h "$HOME" | tail -1

# ------------------------------------------------------------ 2. host regression
say "2. host regression (Linux build + attestation scenarios)"
# (no "make clean": WORK may live under build/)
make -s || fail host-build "host build failed"
PORT=2341 tests/test_attestation.sh > "$REPORT_DIR/host_attestation.log" 2>&1
tail -1 "$REPORT_DIR/host_attestation.log"
grep -q "ALL SCENARIOS AS EXPECTED" "$REPORT_DIR/host_attestation.log" || fail host-tests "see $REPORT_DIR/host_attestation.log"

# ------------------------------------------------------------------ 3. QNX build
say "3. QNX build (qcc -Vgcc_ntox86_64)"
make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64 > "$REPORT_DIR/qnx_build.log" 2>&1
tail -15 "$REPORT_DIR/qnx_build.log"
QTPM_BIN=$SRC/build/qnx-x86_64/qtpm
[ -x "$QTPM_BIN" ] || fail qnx-build "qcc build failed; see $REPORT_DIR/qnx_build.log"
file "$QTPM_BIN" 2>/dev/null || ls -l "$QTPM_BIN"

# ----------------------------------------------------------- 4. QNX QEMU image
say "4. QNX QEMU image (mkqnximage)"
IMG=$WORK/img
mkdir -p "$IMG"
printf 'controller-logic v1: max speed 0.50 m/s\n' > "$WORK/app.bin"
NONCE=$(python3 -c 'import os;print(os.urandom(16).hex())')
cd "$IMG" || exit 1
if [ ! -d local ]; then
  if ! mkqnximage --type=qemu --arch=x86_64 --noprompt --ssh-ident=none --force > "$REPORT_DIR/mkqnximage_first.log" 2>&1; then
    tail -30 "$REPORT_DIR/mkqnximage_first.log"; fail image "first mkqnximage build failed"
  fi
fi
SN=$IMG/local/snippets
mkdir -p "$SN"
ls -la "$SN" | sed 's/^/  /'
# qtpm -> system partition (/system/bin/qtpm); test input -> data partition (/data/qtpm/app.bin)
printf '[uid=0 gid=0 perms=0755] bin/qtpm=%s\n' "$QTPM_BIN" > "$SN/system_files.qtpm"
printf '[uid=0 gid=0 perms=0644] qtpm/app.bin=%s\n' "$WORK/app.bin" > "$SN/data_files.qtpm"
# boot-time test (ksh, appended to post_startup.sh). Output goes to a file and to the
# serial console between markers. The template is quoted; only @NONCE@ is substituted.
cat > "$SN/post_start.qtpm" <<'KSH'
qtpm_k0() {
  echo "QTPM_K0_BEGIN"
  Q=/system/bin/qtpm; [ -x "$Q" ] || Q=$(command -v qtpm 2>/dev/null)
  echo "QTPM_UNAME $(uname -a)"
  echo "QTPM_BIN $Q"
  for c in "info" "startup" "random 16" "pcrread 10"; do
    echo "QTPM_CMD qtpm -t tis $c"; $Q -t tis $c; echo "QTPM_RC $?"
  done
  A=/data/qtpm/app.bin; [ -f "$A" ] || A=/data/app.bin
  echo "QTPM_CMD qtpm -t tis measure 10 $A /tmp/qtpm_events.jsonl"; $Q -t tis measure 10 "$A" /tmp/qtpm_events.jsonl; echo "QTPM_RC $?"
  echo "QTPM_CMD qtpm -t tis quote @NONCE@ 10"; $Q -t tis quote @NONCE@ 10 > /tmp/qtpm_quote.json; echo "QTPM_RC $?"
  echo "QTPM_QUOTE_BEGIN"; cat /tmp/qtpm_quote.json; echo "QTPM_QUOTE_END"
  echo "QTPM_EVENTS_BEGIN"; cat /tmp/qtpm_events.jsonl; echo "QTPM_EVENTS_END"
  echo "QTPM_K0_END"
}
mkdir -p /data/qtpm
qtpm_k0 > /data/qtpm/k0.log 2>&1
[ -c /dev/ser1 ] && cat /data/qtpm/k0.log > /dev/ser1
cat /data/qtpm/k0.log
KSH
sed -i "s/@NONCE@/$NONCE/g" "$SN/post_start.qtpm"
if ! mkqnximage --build --noprompt > "$REPORT_DIR/mkqnximage_build.log" 2>&1; then
  tail -40 "$REPORT_DIR/mkqnximage_build.log"; fail image "mkqnximage rebuild with snippets failed"
fi
grep -rl "qtpm" output/build 2>/dev/null | sed 's/^/  snippet used in: /'
ls -la output | sed 's/^/  /'
KERNEL=$(ls output/ifs.bin 2>/dev/null || ls output/*.bin 2>/dev/null | head -1)
DISK=$(ls output/disk-qemu.vmdk 2>/dev/null || ls output/*.vmdk output/*.img output/*.qcow2 2>/dev/null | head -1)
echo "kernel=$KERNEL disk=$DISK"
{ [ -n "$KERNEL" ] && [ -n "$DISK" ]; } || fail image "could not find output/ifs.bin and the disk image; see 'ls output' above"
for f in output/runimage* local/runimage* output/build/runimage*; do
  [ -f "$f" ] && { echo "--- $f"; cat "$f"; }
done > "$REPORT_DIR/runimage_reference.txt" 2>/dev/null

# ------------------------------------------------- 5. boot with swtpm + tpm-tis
say "5. boot QNX with a virtual TPM (swtpm + tpm-tis), timeout ${BOOT_TIMEOUT}s"
RUN=$WORK/run; rm -rf "$RUN"; mkdir -p "$RUN/tpm"
# relative socket path: UNIX socket paths must stay under 108 bytes
( cd "$RUN" && swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=sock \
    --daemon --pid file=swtpm.pid --log file=swtpm.log ) || fail boot "swtpm failed to start"
sleep 0.5
SERIAL=$RUN/serial.log
QEMU_CMD="qemu-system-x86_64 $ACCEL -m 1G -smp 2 -kernel $IMG/$KERNEL \
 -drive file=$IMG/$DISK,if=ide,id=drv0 \
 -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
 -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
 -chardev socket,id=chrtpm,path=sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
 -display none -monitor none -serial file:$SERIAL -no-reboot $QEMU_EXTRA"
echo "$QEMU_CMD" | tee "$REPORT_DIR/qemu_cmd.txt"
( cd "$RUN" && eval "exec $QEMU_CMD" ) &
QPID=$!
T0=$(date +%s)
while kill -0 $QPID 2>/dev/null; do
  grep -q "QTPM_K0_END" "$SERIAL" 2>/dev/null && break
  [ $(( $(date +%s) - T0 )) -gt "$BOOT_TIMEOUT" ] && { echo "timeout"; break; }
  sleep 3
done
sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null
kill "$(cat "$RUN/swtpm.pid" 2>/dev/null)" 2>/dev/null
echo "boot+test took $(( $(date +%s) - T0 ))s"
cp "$SERIAL" "$REPORT_DIR/serial.log" 2>/dev/null

# -------------------------------------------------------------- 6. verdict
say "6. verdict"
python3 -I "$SRC/tools/pc/parse_k0.py" "$SERIAL" "$REPORT_DIR"; PRC=$?
if [ $PRC -eq 2 ]; then
  echo "--- last 60 lines of the serial console:"; tr -d '\r' < "$SERIAL" | tail -60
  fail boot "no QTPM markers on the serial console (image did not boot, or the post_start snippet was not used)"
fi
cat "$REPORT_DIR/k0_section.log"
VERIFY="not run"
if [ -s "$REPORT_DIR/quote.json" ]; then
  V="python3 -I $SRC/verifier/qtpm_verify.py"
  $V enroll "$REPORT_DIR/quote.json" --out "$REPORT_DIR/device.json" >/dev/null 2>&1
  $V golden "$WORK/app.bin" --out "$REPORT_DIR/golden.json" >/dev/null 2>&1
  $V verify --device "$REPORT_DIR/device.json" --golden "$REPORT_DIR/golden.json" \
     --quote "$REPORT_DIR/quote.json" --log "$REPORT_DIR/events.jsonl" --nonce "$NONCE" | tee "$REPORT_DIR/verify.log"
  VERIFY=$(grep -o "VERDICT: .*" "$REPORT_DIR/verify.log")
fi
GUEST=$(grep -m1 '^QTPM_UNAME ' "$REPORT_DIR/k0_section.log" | cut -d' ' -f2-)
echo "guest OS: $GUEST"
if [ $PRC -eq 0 ] && [ "${DRYRUN:-0}" = 1 ]; then
  printf '\nK0 DRY-RUN: PASS (flow only; guest was "%s", NOT QNX; quote verification: %s)\nReport: %s\n' "$GUEST" "$VERIFY" "$REPORT"
elif [ $PRC -eq 0 ] && printf '%s' "$GUEST" | grep -q '^QNX'; then
  printf '\nK0 RESULT: PASS  (info/startup/random worked on %s; quote verification: %s)\nReport: %s\n' "$GUEST" "$VERIFY" "$REPORT"
elif [ $PRC -eq 0 ]; then
  printf '\nK0 RESULT: FAIL  (commands worked but the guest is not QNX: "%s")\nReport: %s\n' "$GUEST" "$REPORT"
  exit 1
else
  printf '\nK0 RESULT: FAIL  (see the info/startup/random line above)\nReport: %s\n' "$REPORT"
  exit 1
fi
