#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# K5: the QNX TCG stack on top of qtpm, sealing, tamper scenarios and driver restart,
# all on QNX 8.0 in QEMU (TCG) with swtpm on tpm-tis, in one boot.
#   A. qtpmd (/dev/tpm0) + QNX's own tabrm loading libtss2-tcti-qtpm.so -> /dev/tpmrm0
#   B. QNX's tpm2-tools through tabrm (and directly through the qtpm TCTI)
#   C. seal a "factory network key" to PCR10 with tpm2-tools; unseal before/after tamper
#   D. quotes from QNX before/after tamper -> host verifier scenarios
#   E. kill qtpmd, observe clients, restart it, check TPM state survived
# Output: $WORK/k5-<time>/k5_report.txt
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
QNX_SDP=${QNX_SDP:-$HOME/qnx800}
WORK=${WORK:-$HOME/qtpm-k0}
BOOT_TIMEOUT=${BOOT_TIMEOUT:-1200}
QEMU_EXTRA=${QEMU_EXTRA:-}
OUT=$WORK/k5-$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT"
REPORT=$OUT/k5_report.txt
exec > >(tee -a "$REPORT") 2>&1
say()  { printf '\n==== %s\n' "$*"; }
fail() { printf '\nK5 RESULT: FAIL at "%s"\n%s\nReport: %s\n' "$1" "$2" "$REPORT"; exit 1; }

say "qtpm K5 (QNX stack on qtpm, seal, tamper, restart)  $(date -Is)"
cd "$SRC" || exit 1
# shellcheck disable=SC1091
source "$QNX_SDP/qnxsdp-env.sh" >/dev/null || fail preflight "cannot source qnxsdp-env.sh"
T=$QNX_TARGET/x86_64

say "1. builds"
make -s || fail host-build "host build failed"
make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64 > "$OUT/qnx_build.log" 2>&1 || { tail -30 "$OUT/qnx_build.log"; fail qnx-build "qcc failed"; }
grep -iE 'warning|error' "$OUT/qnx_build.log" | head
B=$SRC/build/qnx-x86_64
for f in qtpm qtpmd dev_contract libtss2-tcti-qtpm.so; do [ -e "$B/$f" ] || fail qnx-build "$f missing"; done

say "2. image"
IMG=$WORK/img-k5; mkdir -p "$IMG"; cd "$IMG" || exit 1
printf 'controller-logic v1: max speed 0.50 m/s\n' > "$WORK/app.bin"
printf 'controller-logic v2: max speed 5.00 m/s\n' > "$WORK/app_v2.bin"
N1=$(python3 -c 'import os;print(os.urandom(16).hex())'); N2=$(python3 -c 'import os;print(os.urandom(16).hex())')
if [ ! -d local ]; then
  mkqnximage --type=qemu --arch=x86_64 --noprompt --ssh-ident=none --force > "$OUT/mkqnximage_first.log" 2>&1 \
    || { tail -30 "$OUT/mkqnximage_first.log"; fail image "first mkqnximage failed"; }
  cp output/build/ifs.build base_ifs.build; cp output/build/system.build base_system.build   # pristine lists
fi
cat > "$WORK/tabrm_qtpm.cfg" <<'JSON'
{
    "background": true,
    "drop_root_ids": "40:40",
    "dev_path_name": "/dev/tpmrm0",
    "tcti_module_name": "/system/lib/libtss2-tcti-qtpm.so",
    "tcti_mod_config": "/dev/tpm0",
    "rm_module_name": "tabrm_rm_mod_intel.so",
    "rm_mod_config": { "max_sessions": 16, "max_transient_objects": 27 }
}
JSON
SN=$IMG/local/snippets; mkdir -p "$SN"; rm -f "$SN"/post_start.qtpm* "$SN"/system_files.qtpm* "$SN"/data_files.qtpm*
BUILT="base_ifs.build base_system.build"   # what the stock image already contains
have() { grep -qs "$1" $BUILT; }
{
  for f in qtpm qtpmd dev_contract; do printf '[uid=0 gid=0 perms=0755] bin/%s=%s\n' "$f" "$B/$f"; done
  printf '[uid=0 gid=0 perms=0755] lib/libtss2-tcti-qtpm.so=%s\n' "$B/libtss2-tcti-qtpm.so"
  printf '[uid=0 gid=0 perms=0444] etc/tabrm_qtpm.cfg=%s\n' "$WORK/tabrm_qtpm.cfg"
  # QNX's TCG stack (SDP package "Security - TCG"), taken as shipped
  printf '[uid=0 gid=0 perms=0755] bin/tabrm=%s\n' "$T/sbin/tabrm"
  printf '[uid=0 gid=0 perms=0755] lib/dll/tabrm_rm_mod_intel.so=%s\n' "$T/lib/dll/tabrm_rm_mod_intel.so"
  for l in lib/libtcti_tabrm.so.1 lib/libtss2_helper.so.1 usr/lib/libtss2-mu.so.1 usr/lib/libtss2-sys.so.1 \
           usr/lib/libtss2-rc.so.1 usr/lib/libtss2-esys.so.1 usr/lib/libtss2-tctildr.so.1 \
           lib/libsecpol.so.1 usr/lib/libcares.so.8; do
    n=${l##*/}; have "$n" || printf '[uid=0 gid=0 perms=0755] lib/%s=%s\n' "$n" "$T/$l"
  done
  for t in getrandom pcrread pcrextend createprimary createpolicy create load unseal getcap flushcontext readpublic; do
    printf '[uid=0 gid=0 perms=0755] bin/tpm2_%s=%s\n' "$t" "$T/usr/bin/tpm2_$t"
  done
} > "$SN/system_files.qtpm"
{ printf '[uid=0 gid=0 perms=0644] qtpm/app.bin=%s\n' "$WORK/app.bin"
  printf '[uid=0 gid=0 perms=0644] qtpm/app_v2.bin=%s\n' "$WORK/app_v2.bin"; } > "$SN/data_files.qtpm"
cat "$SN/system_files.qtpm" | sed 's/^/  /'
cat > "$SN/post_start.qtpmk5" <<'KSH'
run() { echo "QTPM_CMD $*"; "$@"; r=$?; echo; echo "QTPM_RC $r"; }   # echo: --hex prints no newline
blk() { echo "QTPM_$1_BEGIN"; cat "$2" 2>&1; echo "QTPM_$1_END"; }
qtpm_k5() {
  echo "QTPM_K5_BEGIN"
  echo "QTPM_UNAME $(uname -a)"
  Q=/system/bin/qtpm
  # A. driver + QNX broker on top of it. Only root and group 40 (tabrm) may open /dev/tpm0.
  run qtpmd -S -U 98:98 -g 40 -m 0660
  waitfor /dev/tpm0 10
  echo "QTPM_DEV $(ls -l /dev/tpm0 2>&1)"
  run tabrm -C /system/etc/tabrm_qtpm.cfg
  waitfor /dev/tpmrm0 10
  echo "QTPM_TABRM_DEV $(ls -l /dev/tpmrm0 2>&1)"
  echo "QTPM_PIDIN"; pidin -F '%a %U %G %N' 2>/dev/null | grep -E 'qtpmd|tabrm'
  # B. QNX tpm2-tools through tabrm, and directly through the qtpm TCTI
  export TPM2TOOLS_TCTI=libtcti_tabrm.so.1
  run tpm2_getrandom --hex 16
  run tpm2_pcrread sha256:4,10
  run tpm2_getcap properties-fixed
  # (subshell: in ksh "VAR=x function" would keep VAR for everything that follows)
  ( TPM2TOOLS_TCTI=/system/lib/libtss2-tcti-qtpm.so:/dev/tpm0; export TPM2TOOLS_TCTI; run tpm2_getrandom --hex 16 )
  echo "QTPM_TCTI_NOW $TPM2TOOLS_TCTI"
  # D1. the good controller logic is loaded and measured; quote 1
  A=/data/qtpm/app.bin; A2=/data/qtpm/app_v2.bin
  run $Q -t dev measure 10 $A /tmp/ev.jsonl
  cp /tmp/ev.jsonl /tmp/ev1.jsonl
  echo "QTPM_CMD qtpm quote N1"; $Q -t dev quote @N1@ 10 > /tmp/q1.json; echo "QTPM_RC $?"
  # C. seal the factory network key to the current PCR10 (tpm2-tools via tabrm)
  echo "factory-net-psk-7f3a91c2" > /tmp/netkey
  run tpm2_createprimary -Q -C o -G ecc -c /tmp/prim.ctx
  run tpm2_pcrread -Q -o /tmp/pcr10.bin sha256:10
  run tpm2_createpolicy -Q --policy-pcr -l sha256:10 -f /tmp/pcr10.bin -L /tmp/pcr10.policy
  run tpm2_create -Q -C /tmp/prim.ctx -L /tmp/pcr10.policy -i /tmp/netkey -u /tmp/seal.pub -r /tmp/seal.priv
  rm -f /tmp/netkey
  run tpm2_load -Q -C /tmp/prim.ctx -u /tmp/seal.pub -r /tmp/seal.priv -c /tmp/seal.ctx
  echo "QTPM_CMD unseal-before-tamper"; tpm2_unseal -c /tmp/seal.ctx -p pcr:sha256:10 2>&1; r=$?; echo; echo "QTPM_RC $r"
  # D2. tamper: modified logic is loaded and measured; quote 2; unseal must now fail
  run $Q -t dev measure 10 $A2 /tmp/ev.jsonl
  echo "QTPM_CMD qtpm quote N2"; $Q -t dev quote @N2@ 10 > /tmp/q2.json; echo "QTPM_RC $?"
  echo "QTPM_CMD unseal-after-tamper"; tpm2_unseal -c /tmp/seal.ctx -p pcr:sha256:10 2>&1; r=$?; echo; echo "QTPM_RC $r"
  # E. driver restart
  P10=$($Q -t dev pcrread 10)
  echo "QTPM_P10_BEFORE $P10"
  run slay -9 qtpmd
  sleep 1
  echo "QTPM_CMD dev-after-kill"; $Q -t dev random 8 2>&1; r=$?; echo; echo "QTPM_RC $r"
  echo "QTPM_CMD tabrm-after-kill"; tpm2_getrandom --hex 8 2>&1; r=$?; echo; echo "QTPM_RC $r"
  run qtpmd -S -U 98:98 -g 40 -m 0660
  waitfor /dev/tpm0 10
  echo "QTPM_CMD dev-after-restart"; $Q -t dev random 8 2>&1; r=$?; echo; echo "QTPM_RC $r"
  echo "QTPM_P10_AFTER $($Q -t dev pcrread 10)"
  echo "QTPM_CMD tabrm-after-qtpmd-restart"; tpm2_getrandom --hex 8 2>&1; r=$?; echo; echo "QTPM_RC $r"
  run slay tabrm
  sleep 1
  run tabrm -C /system/etc/tabrm_qtpm.cfg
  waitfor /dev/tpmrm0 10
  echo "QTPM_CMD tabrm-after-tabrm-restart"; tpm2_getrandom --hex 8 2>&1; r=$?; echo; echo "QTPM_RC $r"
  blk Q1 /tmp/q1.json; blk Q2 /tmp/q2.json; blk EV1 /tmp/ev1.jsonl; blk EV2 /tmp/ev.jsonl
  echo "QTPM_SLOG_BEGIN"; slog2info 2>/dev/null | grep -iE 'tabrm|tss2|tcti|intelrm' | tail -40; echo "QTPM_SLOG_END"
  echo "QTPM_K5_END"
}
mkdir -p /data/qtpm
qtpm_k5 > /data/qtpm/k5.log 2>&1
[ -c /dev/ser1 ] && cat /data/qtpm/k5.log > /dev/ser1
cat /data/qtpm/k5.log
KSH
sed -i "s/@N1@/$N1/; s/@N2@/$N2/" "$SN/post_start.qtpmk5"
mkqnximage --build --noprompt > "$OUT/mkqnximage_build.log" 2>&1 || { tail -40 "$OUT/mkqnximage_build.log"; fail image "rebuild failed"; }
grep -iE 'warning|error|not found' "$OUT/mkqnximage_build.log" | head -20
KERNEL=$(ls output/ifs.bin 2>/dev/null || ls output/*.bin 2>/dev/null | head -1)
DISK=$(ls output/disk-qemu.vmdk 2>/dev/null || ls output/*.vmdk output/*.img output/*.qcow2 2>/dev/null | head -1)
{ [ -n "$KERNEL" ] && [ -n "$DISK" ]; } || fail image "no kernel/disk in output"

say "3. boot (swtpm + tpm-tis), timeout ${BOOT_TIMEOUT}s"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="-enable-kvm -cpu host"; else ACCEL="-accel tcg -cpu max"; fi
RUN=$WORK/run-k5; rm -rf "$RUN"; mkdir -p "$RUN/tpm"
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
  grep -q "QTPM_K5_END" "$SERIAL" 2>/dev/null && break
  [ $(( $(date +%s) - T0 )) -gt "$BOOT_TIMEOUT" ] && { echo "timeout"; break; }
  sleep 3
done
sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null; kill "$(cat "$RUN/swtpm.pid" 2>/dev/null)" 2>/dev/null
echo "boot+test took $(( $(date +%s) - T0 ))s"
cp "$SERIAL" "$OUT/serial.log"

say "4. on-device results"
python3 -I "$SRC/tools/pc/parse_k5.py" "$SERIAL" "$OUT"; PRC=$?
[ $PRC -eq 2 ] && { tr -d '\r' < "$SERIAL" | tail -60; fail boot "no QTPM_K5 markers"; }

say "5. host verifier on quotes taken on QNX"
V="python3 -I $SRC/verifier/qtpm_verify.py"
$V enroll "$OUT/Q1.txt" --out "$OUT/device.json" > "$OUT/enroll.log" 2>&1
$V golden "$WORK/app.bin" --out "$OUT/golden.json" > /dev/null 2>&1
head -1 "$OUT/EV2.txt" > "$OUT/EV2_forged.txt"      # attacker hides the second (tampered) load
VOK=0; VALL=0
scen() {  # name expected quote log nonce
  local name=$1 exp=$2; shift 2
  local v; v=$($V verify --device "$OUT/device.json" --golden "$OUT/golden.json" --quote "$1" --log "$2" --nonce "$3" 2>&1 | tee "$OUT/verify_$name.log" | grep -o 'VERDICT: .*')
  VALL=$((VALL+1)); case "$v" in "VERDICT: $exp") VOK=$((VOK+1)); echo "ok    $name -> $v";; *) echo "FAIL  $name -> ${v:-no verdict} (expected $exp)";; esac
  grep -E '^\s*\[(FAIL|PASS)\]' "$OUT/verify_$name.log" | grep FAIL | sed 's/^/        /'
}
scen good_boot        TRUSTED     "$OUT/Q1.txt" "$OUT/EV1.txt"        "$N1"
scen tampered_logic   "NOT TRUSTED" "$OUT/Q2.txt" "$OUT/EV2.txt"        "$N2"
scen forged_log       "NOT TRUSTED" "$OUT/Q2.txt" "$OUT/EV2_forged.txt" "$N2"
scen replayed_answer  "NOT TRUSTED" "$OUT/Q1.txt" "$OUT/EV1.txt"        "$N2"

GUEST=$(grep -m1 '^QTPM_UNAME ' "$OUT/k5_section.log" | cut -d' ' -f2-)
echo
if [ $PRC -eq 0 ] && [ $VOK -eq $VALL ] && printf '%s' "$GUEST" | grep -q '^QNX'; then
  printf 'K5 RESULT: PASS  (%s; verifier scenarios %d/%d)\nReport: %s\n' "$GUEST" "$VOK" "$VALL" "$REPORT"
else
  printf 'K5 RESULT: FAIL  (on-device checks rc=%s; verifier scenarios %d/%d; guest "%s")\nReport: %s\n' "$PRC" "$VOK" "$VALL" "$GUEST" "$REPORT"
  exit 1
fi
