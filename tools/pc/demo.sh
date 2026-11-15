#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Narrated demo for recording: one boot of QNX 8.0 in QEMU with a TPM 2.0 (swtpm on tpm-tis).
# The QNX console streams live; nothing is mocked. Story:
#   1. qtpmd (/dev/tpm0) + QNX's own tabrm broker on top of it; QNX tpm2-tools reach the TPM
#   2. the controller logic is measured into PCR10; the network key is sealed to that value
#   3. operator challenge 1 -> signed quote
#   4. attack: modified logic is loaded -> the TPM refuses the key; operator challenge 2
#   5. operator PC verifies both answers (and a forged log): TRUSTED / NOT TRUSTED
# Same building blocks as k5_qnx_stack.sh, which is the checked test; this one is for watching.
# Env: QNX_SDP (~/qnx800)  WORK (~/qtpm-k0)  BOOT_TIMEOUT (1200)  PACE (seconds per step, 2)
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
QNX_SDP=${QNX_SDP:-$HOME/qnx800}
WORK=${WORK:-$HOME/qtpm-k0}
BOOT_TIMEOUT=${BOOT_TIMEOUT:-1200}
PACE=${PACE:-2}
OUT=$WORK/demo-$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT"
if [ -t 1 ]; then H=$'\e[1;36m'; G=$'\e[1;32m'; R=$'\e[1;31m'; Y=$'\e[1;33m'; D=$'\e[2m'; Z=$'\e[0m'
else H=; G=; R=; Y=; D=; Z=; fi
banner() { printf '\n%s######## %s%s\n' "$H" "$*" "$Z"; }
die()    { printf '\n%sDEMO FAILED: %s%s\n(logs: %s)\n' "$R" "$*" "$Z" "$OUT"; exit 1; }

cd "$SRC" || exit 1
# shellcheck disable=SC1091
source "$QNX_SDP/qnxsdp-env.sh" >/dev/null || die "cannot source $QNX_SDP/qnxsdp-env.sh"
T=$QNX_TARGET/x86_64
B=$SRC/build/qnx-x86_64

banner "Build qtpm for QNX 8.0 with the SDP toolchain (qcc, x86_64)"
echo "\$ make CC=\"qcc -Vgcc_ntox86_64\" OUT=build/qnx-x86_64"
make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64 > "$OUT/qnx_build.log" 2>&1 || { tail -20 "$OUT/qnx_build.log"; die "qcc build"; }
for f in qtpm qtpmd libtss2-tcti-qtpm.so; do [ -e "$B/$f" ] || die "$f missing"; done
file "$B/qtpmd" "$B/libtss2-tcti-qtpm.so" | sed "s#$SRC/##; s/, BuildID.*//"

banner "Build the QNX image (mkqnximage) with qtpm and QNX's TPM stack (tabrm, tpm2-tools)"
IMG=$WORK/img-demo; mkdir -p "$IMG"; cd "$IMG" || exit 1
printf 'controller-logic v1: max speed 0.50 m/s\n' > "$WORK/app.bin"
printf 'controller-logic v2: max speed 5.00 m/s\n' > "$WORK/app_v2.bin"
N1=$(python3 -I -c 'import os;print(os.urandom(16).hex())'); N2=$(python3 -I -c 'import os;print(os.urandom(16).hex())')
if [ ! -d local ]; then
  mkqnximage --type=qemu --arch=x86_64 --noprompt --ssh-ident=none --force > "$OUT/mkqnximage_first.log" 2>&1 \
    || { tail -30 "$OUT/mkqnximage_first.log"; die "first mkqnximage"; }
  cp output/build/ifs.build base_ifs.build; cp output/build/system.build base_system.build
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
BUILT="base_ifs.build base_system.build"
have() { grep -qs "$1" $BUILT; }
{
  for f in qtpm qtpmd; do printf '[uid=0 gid=0 perms=0755] bin/%s=%s\n' "$f" "$B/$f"; done
  printf '[uid=0 gid=0 perms=0755] lib/libtss2-tcti-qtpm.so=%s\n' "$B/libtss2-tcti-qtpm.so"
  printf '[uid=0 gid=0 perms=0444] etc/tabrm_qtpm.cfg=%s\n' "$WORK/tabrm_qtpm.cfg"
  printf '[uid=0 gid=0 perms=0755] bin/tabrm=%s\n' "$T/sbin/tabrm"
  printf '[uid=0 gid=0 perms=0755] lib/dll/tabrm_rm_mod_intel.so=%s\n' "$T/lib/dll/tabrm_rm_mod_intel.so"
  for l in lib/libtcti_tabrm.so.1 lib/libtss2_helper.so.1 usr/lib/libtss2-mu.so.1 usr/lib/libtss2-sys.so.1 \
           usr/lib/libtss2-rc.so.1 usr/lib/libtss2-esys.so.1 usr/lib/libtss2-tctildr.so.1 \
           lib/libsecpol.so.1 usr/lib/libcares.so.8; do
    n=${l##*/}; have "$n" || printf '[uid=0 gid=0 perms=0755] lib/%s=%s\n' "$n" "$T/$l"
  done
  for t in getrandom pcrread createprimary createpolicy create load unseal; do
    printf '[uid=0 gid=0 perms=0755] bin/tpm2_%s=%s\n' "$t" "$T/usr/bin/tpm2_$t"
  done
} > "$SN/system_files.qtpm"
{ printf '[uid=0 gid=0 perms=0644] qtpm/app.bin=%s\n' "$WORK/app.bin"
  printf '[uid=0 gid=0 perms=0644] qtpm/app_v2.bin=%s\n' "$WORK/app_v2.bin"; } > "$SN/data_files.qtpm"
cat > "$SN/post_start.qtpmdemo" <<'KSH'
say() { echo; echo "[QNX] $*"; sleep @PACE@; }
x()   { echo "qnx# $*"; "$@"; r=$?; [ $r -ne 0 ] && echo "(exit status $r)"; return 0; }
blk() { echo "QTPM_$1_BEGIN"; cat "$2" 2>&1; echo "QTPM_$1_END"; }
qtpm_demo() {
  echo "QTPM_DEMO_BEGIN"
  A=/data/qtpm/app.bin; A2=/data/qtpm/app_v2.bin
  say "QNX 8.0 is up. A TPM 2.0 sits on the TIS interface at 0xFED40000."
  x uname -a
  say "Start qtpmd: the TPM driver, a QNX resource manager at /dev/tpm0 (then it gives up root)."
  x qtpmd -S -U 98:98 -g 40 -m 0660
  waitfor /dev/tpm0 10
  say "Start QNX's own TPM broker, tabrm, on top of qtpm (standard TCTI libtss2-tcti-qtpm.so)."
  x tabrm -C /system/etc/tabrm_qtpm.cfg
  waitfor /dev/tpmrm0 10
  x ls -l /dev/tpm0 /dev/tpmrm0
  echo "qnx# pidin -F '%a %U %N' | grep -E 'qtpmd|tabrm'"
  pidin -F '%a %U %N' 2>/dev/null | grep -E 'qtpmd|tabrm'
  say "QNX's tpm2-tools now reach the TPM: tpm2-tools -> tabrm -> qtpmd -> TPM."
  export TPM2TOOLS_TCTI=libtcti_tabrm.so.1
  x tpm2_getrandom --hex 16; echo
  say "The controller loads its control logic. qtpm measures it into PCR10 (extend-only)."
  x cat $A
  x qtpm -t dev measure 10 $A /tmp/ev.jsonl
  cp /tmp/ev.jsonl /tmp/ev1.jsonl
  say "Factory step: seal the network key to this PCR10 value (QNX tpm2-tools through tabrm)."
  echo "factory-net-psk-7f3a91c2" > /tmp/netkey
  x tpm2_createprimary -Q -C o -G ecc -c /tmp/prim.ctx
  x tpm2_pcrread -Q -o /tmp/pcr10.bin sha256:10
  x tpm2_createpolicy -Q --policy-pcr -l sha256:10 -f /tmp/pcr10.bin -L /tmp/pcr10.policy
  x tpm2_create -Q -C /tmp/prim.ctx -L /tmp/pcr10.policy -i /tmp/netkey -u /tmp/seal.pub -r /tmp/seal.priv
  rm -f /tmp/netkey
  x tpm2_load -Q -C /tmp/prim.ctx -u /tmp/seal.pub -r /tmp/seal.priv -c /tmp/seal.ctx
  say "Normal start-up: the TPM releases the network key."
  x tpm2_unseal -c /tmp/seal.ctx -p pcr:sha256:10
  say "Operator challenge 1: the TPM signs PCR10 together with the operator's nonce."
  echo "qnx# qtpm -t dev quote @N1@ 10 > /tmp/q1.json"
  qtpm -t dev quote @N1@ 10 > /tmp/q1.json; echo "(signed quote: $(wc -c < /tmp/q1.json) bytes)"
  say "ATTACK: the control logic is replaced (max speed 0.50 -> 5.00 m/s) and started."
  x cat $A2
  x qtpm -t dev measure 10 $A2 /tmp/ev.jsonl
  say "The TPM now refuses to release the network key."
  x tpm2_unseal -c /tmp/seal.ctx -p pcr:sha256:10
  say "Operator challenge 2."
  echo "qnx# qtpm -t dev quote @N2@ 10 > /tmp/q2.json"
  qtpm -t dev quote @N2@ 10 > /tmp/q2.json; echo "(signed quote: $(wc -c < /tmp/q2.json) bytes)"
  blk Q1 /tmp/q1.json; blk Q2 /tmp/q2.json; blk EV1 /tmp/ev1.jsonl; blk EV2 /tmp/ev.jsonl
  echo "QTPM_DEMO_END"
}
mkdir -p /data/qtpm
if [ -c /dev/ser1 ]; then qtpm_demo > /dev/ser1 2>&1; else qtpm_demo; fi
KSH
sed -i "s/@N1@/$N1/; s/@N2@/$N2/; s/@PACE@/$PACE/" "$SN/post_start.qtpmdemo"
echo "\$ mkqnximage --build   (snippets: $(cd "$SN" && ls | tr '\n' ' '))"
mkqnximage --build --noprompt > "$OUT/mkqnximage_build.log" 2>&1 || { tail -30 "$OUT/mkqnximage_build.log"; die "mkqnximage --build"; }
KERNEL=$(ls output/ifs.bin 2>/dev/null || ls output/*.bin 2>/dev/null | head -1)
DISK=$(ls output/disk-qemu.vmdk 2>/dev/null || ls output/*.vmdk output/*.img output/*.qcow2 2>/dev/null | head -1)
{ [ -n "$KERNEL" ] && [ -n "$DISK" ]; } || die "no kernel/disk in output"

banner "Boot QNX 8.0 in QEMU with a TPM 2.0 (swtpm on QEMU's tpm-tis device)"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="-enable-kvm -cpu host"; else ACCEL="-accel tcg -cpu max"; fi
RUN=$WORK/run-demo; rm -rf "$RUN"; mkdir -p "$RUN/tpm"
( cd "$RUN" && swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=sock --daemon --pid file=swtpm.pid --log file=swtpm.log ) \
  || die "swtpm"
sleep 0.5
SERIAL=$RUN/serial.log; : > "$SERIAL"
( cd "$RUN" && eval "exec qemu-system-x86_64 $ACCEL -m 1G -smp 2 -kernel $IMG/$KERNEL -drive file=$IMG/$DISK,if=ide,id=drv0 \
   -netdev user,id=net0 -device virtio-net-pci,netdev=net0 -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
   -chardev socket,id=chrtpm,path=sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
   -display none -monitor none -serial file:$SERIAL -no-reboot 2>qemu.err" ) &
QPID=$!; T0=$(date +%s)
# live console: boot messages, then the narrated steps; data blocks are hidden
tail -n +1 -F --pid=$QPID "$SERIAL" 2>/dev/null | awk -v H="$H" -v G="$G" -v Y="$Y" -v D="$D" -v Z="$Z" '
  { gsub(/\r/, ""); gsub(/\033\[[0-9;?]*[A-Za-z]/, ""); gsub(/\033c/, "") }
  /^QTPM_DEMO_END/ { exit }
  /^QTPM_(Q1|Q2|EV1|EV2)_BEGIN/ { hide = 1; next }
  /^QTPM_(Q1|Q2|EV1|EV2)_END/ { hide = 0; next }
  hide || /^QTPM_DEMO_BEGIN/ { next }
  /^\[QNX\]/ { print H $0 Z; fflush(); next }
  /^qnx# / { print Y $0 Z; fflush(); next }
  { print; fflush() }' &
SPID=$!
while kill -0 $QPID 2>/dev/null; do
  grep -q "^QTPM_DEMO_END" "$SERIAL" 2>/dev/null && break
  [ $(( $(date +%s) - T0 )) -gt "$BOOT_TIMEOUT" ] && { echo "timeout"; break; }
  sleep 1
done
sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null; kill "$(cat "$RUN/swtpm.pid" 2>/dev/null)" 2>/dev/null
wait $SPID 2>/dev/null
cp "$SERIAL" "$OUT/serial.log"
printf '%s(QNX boot + steps: %ss)%s\n' "$D" "$(( $(date +%s) - T0 ))" "$Z"
grep -q "^QTPM_DEMO_END" "$SERIAL" || die "the QNX side did not finish"

blk() { tr -d '\r' < "$SERIAL" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' \
        | awk -v b="QTPM_$1_BEGIN" -v e="QTPM_$1_END" '$0==b{f=1;next} $0==e{exit} f&&NF' > "$OUT/$1.txt"; }
for b in Q1 Q2 EV1 EV2; do blk $b; [ -s "$OUT/$b.txt" ] || die "no $b data from QNX"; done
head -1 "$OUT/EV2.txt" > "$OUT/EV2_forged.txt"

banner "Operator PC: check the answers with the verifier (verifier/qtpm_verify.py)"
V="python3 -I $SRC/verifier/qtpm_verify.py"
$V enroll "$OUT/Q1.txt" --out "$OUT/device.json" > "$OUT/enroll.log" 2>&1 || die "enroll"
$V golden "$WORK/app.bin" --out "$OUT/golden.json" > /dev/null 2>&1 || die "golden"
echo "(enrolled this device's TPM attestation key; known-good software = controller-logic v1)"
VOK=0
show() {  # title expected quote log nonce
  local title=$1 exp=$2 v
  printf '\n%s-- %s%s\n' "$H" "$title" "$Z"
  $V verify --device "$OUT/device.json" --golden "$OUT/golden.json" --quote "$3" --log "$4" --nonce "$5" > "$OUT/verify.tmp" 2>&1
  sed -e "s/\[PASS\]/${G}[PASS]${Z}/; s/\[FAIL\]/${R}[FAIL]${Z}/" \
      -e "s/VERDICT: NOT TRUSTED/${R}VERDICT: NOT TRUSTED${Z}/; t" -e "s/VERDICT: TRUSTED/${G}VERDICT: TRUSTED${Z}/" "$OUT/verify.tmp"
  v=$(grep -o 'VERDICT: .*' "$OUT/verify.tmp"); cat "$OUT/verify.tmp" >> "$OUT/verify.log"
  [ "$v" = "VERDICT: $exp" ] && VOK=$((VOK+1))
}
show "answer 1 (before the attack)"                TRUSTED       "$OUT/Q1.txt" "$OUT/EV1.txt"        "$N1"
show "answer 2 (after the attack)"                 "NOT TRUSTED" "$OUT/Q2.txt" "$OUT/EV2.txt"        "$N2"
show "answer 2 with a forged log (attack hidden)"  "NOT TRUSTED" "$OUT/Q2.txt" "$OUT/EV2_forged.txt" "$N2"

UNSEAL_OK=$(tr -d '\r' < "$SERIAL" | grep -c 'factory-net-psk-7f3a91c2')
UNSEAL_DENY=$(tr -d '\r' < "$SERIAL" | grep -c '0x99D')
echo
if [ "$VOK" -eq 3 ] && [ "$UNSEAL_OK" -ge 1 ] && [ "$UNSEAL_DENY" -ge 1 ]; then
  printf '%sDEMO RESULT: as expected%s - key released before the attack, refused after (0x99D); verifier TRUSTED, NOT TRUSTED, NOT TRUSTED\n' "$G" "$Z"
else
  printf '%sDEMO RESULT: unexpected%s (verifier %d/3 as expected, key released %s, refused %s)\n' "$R" "$Z" "$VOK" "$UNSEAL_OK" "$UNSEAL_DENY"
  exit 1
fi
echo "Logs: $OUT"
