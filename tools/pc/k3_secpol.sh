#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# K3: QNX security policy (secpol) around the TPM, on QNX 8.0 in QEMU.
#   PHASE=gen      --secpol=develop: run the workload, let secpolgenerate record what each
#                  type needed, save the generated policy to $WORK/secpol/generated.pol
#   PHASE=enforce  --secpol=secure with $WORK/secpol/enforce.pol (the generated policy with the
#                  intruder's TPM rights removed): the same workload must still work for the
#                  legitimate types and fail for intruder_t, although intruder_t runs as root.
# Types: qtpmd_t (driver), tabrm_qtpm_t (QNX broker), attest_t (attestation agent),
#        tpmtool_t (tpm2-tools), intruder_t (a root process that should not touch the TPM).
set -u
PHASE=${PHASE:-gen}
SRC=$(cd "$(dirname "$0")/../.." && pwd)
QNX_SDP=${QNX_SDP:-$HOME/qnx800}
WORK=${WORK:-$HOME/qtpm-k0}
BOOT_TIMEOUT=${BOOT_TIMEOUT:-900}
OUT=$WORK/k3-$PHASE-$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT" "$WORK/secpol"
REPORT=$OUT/k3_report.txt
exec > >(tee -a "$REPORT") 2>&1
say()  { printf '\n==== %s\n' "$*"; }
fail() { printf '\nK3 RESULT (%s): FAIL at "%s"\n%s\nReport: %s\n' "$PHASE" "$1" "$2" "$REPORT"; exit 1; }

say "qtpm K3 secpol, phase $PHASE  $(date -Is)"
cd "$SRC" || exit 1
# shellcheck disable=SC1091
source "$QNX_SDP/qnxsdp-env.sh" >/dev/null || fail preflight "cannot source qnxsdp-env.sh"
T=$QNX_TARGET/x86_64
make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64 > "$OUT/qnx_build.log" 2>&1 || { tail -20 "$OUT/qnx_build.log"; fail qnx-build "qcc failed"; }
B=$SRC/build/qnx-x86_64

# Base policy: the custom permission class and our types. secpolgenerate extends it.
cat > "$WORK/secpol/base.pol" <<'POL'
class qtpm { use extend quote unseal admin };
type qtpmd_t;
type tabrm_qtpm_t;
type attest_t;
type tpmtool_t;
type intruder_t;
POL
case $PHASE in
  gen)     POLICY=none;                     MODE=develop ;;   # types come from secpolused (below)
  enforce) POLICY=$WORK/secpol/enforce.pol; MODE=secure
           [ -s "$POLICY" ] || fail preflight "missing $POLICY (run PHASE=gen, then derive it)" ;;
  lax)     POLICY=$WORK/secpol/generated.pol; MODE=secure     # the weaker policy: intruder keeps its rights
           [ -s "$WORK/secpol/enforce_golden.json" ] || fail preflight "run PHASE=enforce first (golden)" ;;
  *) fail preflight "PHASE must be gen, enforce or lax" ;;
esac

say "image (--secpol=$MODE --policy=$POLICY)"
IMG=$WORK/img-secpol-$PHASE; mkdir -p "$IMG"; cd "$IMG" || exit 1
printf 'controller-logic v1: max speed 0.50 m/s\n' > "$WORK/app.bin"
mkqnximage --type=qemu --arch=x86_64 --noprompt --ssh-ident=none --force --secpol=$MODE --policy="$POLICY" > "$OUT/mkqnximage_first.log" 2>&1 \
  || { tail -30 "$OUT/mkqnximage_first.log"; fail image "mkqnximage failed"; }
[ -f base_ifs.build ] || { cp output/build/ifs.build base_ifs.build; cp output/build/system.build base_system.build; }
have() { grep -qs "$1" base_ifs.build base_system.build; }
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
SN=$IMG/local/snippets; mkdir -p "$SN"; rm -f "$SN"/*.qtpm*
{
  for f in qtpm qtpmd; do printf '[uid=0 gid=0 perms=0755] bin/%s=%s\n' "$f" "$B/$f"; done
  printf '[uid=0 gid=0 perms=0755] lib/libtss2-tcti-qtpm.so=%s\n' "$B/libtss2-tcti-qtpm.so"
  printf '[uid=0 gid=0 perms=0444] etc/tabrm_qtpm.cfg=%s\n' "$WORK/tabrm_qtpm.cfg"
  printf '[uid=0 gid=0 perms=0755] bin/tabrm=%s\n' "$T/sbin/tabrm"
  printf '[uid=0 gid=0 perms=0755] lib/dll/tabrm_rm_mod_intel.so=%s\n' "$T/lib/dll/tabrm_rm_mod_intel.so"
  for l in lib/libtcti_tabrm.so.1 lib/libtss2_helper.so.1 usr/lib/libtss2-mu.so.1 usr/lib/libtss2-sys.so.1 \
           usr/lib/libtss2-rc.so.1 usr/lib/libtss2-esys.so.1 usr/lib/libtss2-tctildr.so.1 lib/libsecpol.so.1 usr/lib/libcares.so.8; do
    n=${l##*/}; have "$n" || printf '[uid=0 gid=0 perms=0755] lib/%s=%s\n' "$n" "$T/$l"
  done
  printf '[uid=0 gid=0 perms=0755] bin/tpm2_getrandom=%s\n' "$T/usr/bin/tpm2_getrandom"
} > "$SN/system_files.qtpm"
printf '[uid=0 gid=0 perms=0644] qtpm/app.bin=%s\n' "$WORK/app.bin" > "$SN/data_files.qtpm"
# In develop mode the types/classes known to secpolgenerate come from the "secpolused"
# snippets (mkqnximage's own devb_t__run is declared the same way), not from --policy.
[ "$PHASE" = gen ] && cp "$WORK/secpol/base.pol" "$SN/secpolused.qtpm"
N1=$(python3 -c 'import os;print(os.urandom(16).hex())')
cat > "$SN/post_start.qtpmk3" <<'KSH'
run() { echo "QTPM_CMD $*"; "$@"; r=$?; echo; echo "QTPM_RC $r"; }
qtpm_k3() {
  echo "QTPM_K3_BEGIN"
  echo "QTPM_UNAME $(uname -a)"
  echo "QTPM_POLICY_ID $(secpol -Q 2>&1)"
  echo "QTPM_DIAG_BEGIN"
  ls -l /proc/boot/secpol.bin /proc/boot/libsecpol.so.1 /data/var/secpol/ 2>&1
  pidin -F '%a %b %N %t' 2>/dev/null | head -3
  for t in devb_t__run slogger_t console_t qtpmd_t intruder_t; do echo "on -T $t: $(on -T $t /proc/boot/echo ok 2>&1 || on -T $t echo ok 2>&1)"; done
  secpol -t qtpmd_t 2>&1 | head -5
  echo "QTPM_DIAG_END"
  Q=/system/bin/qtpm
  run on -T qtpmd_t /system/bin/qtpmd -S -P -U 98:98 -g 40 -m 0660
  waitfor /dev/tpm0 10
  echo "QTPM_DEV $(ls -l /dev/tpm0 2>&1)"
  run on -T tabrm_qtpm_t /system/bin/tabrm -C /system/etc/tabrm_qtpm.cfg
  waitfor /dev/tpmrm0 10
  # legitimate users
  run on -T attest_t $Q -t dev random 8
  run on -T attest_t $Q -t dev measure 10 /data/qtpm/app.bin /tmp/ev.jsonl
  # security state: the security policy in force (compiled policy in the IFS) -> PCR 11
  run on -T attest_t $Q -t dev measure 11 /proc/boot/secpol.bin /tmp/ev.jsonl
  echo "QTPM_CMD attest quote"; on -T attest_t $Q -t dev quote @N1@ 10,11 > /tmp/q.json; r=$?; echo "QTPM_RC $r"
  echo "QTPM_EV_BEGIN"; cat /tmp/ev.jsonl; echo "QTPM_EV_END"
  TPM2TOOLS_TCTI=libtcti_tabrm.so.1; export TPM2TOOLS_TCTI
  run on -T tpmtool_t /system/bin/tpm2_getrandom --hex 8
  # intruder: a root process of another type
  echo "QTPM_INTRUDER_UID $(on -T intruder_t id 2>&1)"
  run on -T intruder_t $Q -t tis random 8
  run on -T intruder_t $Q -t dev random 8
  run on -T intruder_t $Q -t dev measure 10 /data/qtpm/app.bin
  echo "QTPM_CMD intruder quote"; on -T intruder_t $Q -t dev quote @N1@ 10 > /tmp/qi.json 2>/tmp/qi.err; r=$?; cat /tmp/qi.err; echo; echo "QTPM_RC $r"
  echo "QTPM_QUOTE_BEGIN"; cat /tmp/q.json; echo "QTPM_QUOTE_END"
  echo "QTPM_QTPMD_SLOG_BEGIN"; slog2info 2>/dev/null | grep -iE 'qtpmd|secpol' | tail -20; echo "QTPM_QTPMD_SLOG_END"
  if [ -e /dev/secpolgenerate/policy ]; then
    echo "QTPM_GENPOL_BEGIN"; cat /dev/secpolgenerate/policy; echo "QTPM_GENPOL_END"
    echo "QTPM_GENERR_BEGIN"; cat /dev/secpolgenerate/errors 2>&1 | tail -40; echo "QTPM_GENERR_END"
  fi
  echo "QTPM_K3_END"
}
mkdir -p /data/qtpm
qtpm_k3 > /data/qtpm/k3.log 2>&1
[ -c /dev/ser1 ] && cat /data/qtpm/k3.log > /dev/ser1
cat /data/qtpm/k3.log
KSH
sed -i "s/@N1@/$N1/g" "$SN/post_start.qtpmk3"
mkqnximage --build --noprompt > "$OUT/mkqnximage_build.log" 2>&1 || { tail -40 "$OUT/mkqnximage_build.log"; fail image "rebuild failed"; }
KERNEL=output/ifs.bin; DISK=output/disk-qemu.vmdk
[ -f "$KERNEL" ] && [ -f "$DISK" ] || fail image "no kernel/disk"

say "boot"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="-enable-kvm -cpu host"; else ACCEL="-accel tcg -cpu max"; fi
RUN=$WORK/run-k3-$PHASE; rm -rf "$RUN"; mkdir -p "$RUN/tpm"
( cd "$RUN" && swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=sock --daemon --pid file=swtpm.pid ) || fail boot swtpm
sleep 0.5
SERIAL=$RUN/serial.log
( cd "$RUN" && eval "exec qemu-system-x86_64 $ACCEL -m 1G -smp 2 -kernel $IMG/$KERNEL -drive file=$IMG/$DISK,if=ide,id=drv0 \
   -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
   -chardev socket,id=chrtpm,path=sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
   -display none -monitor none -serial file:$SERIAL -no-reboot" ) &
QPID=$!; T0=$(date +%s)
while kill -0 $QPID 2>/dev/null; do
  grep -q "QTPM_K3_END" "$SERIAL" 2>/dev/null && break
  [ $(( $(date +%s) - T0 )) -gt "$BOOT_TIMEOUT" ] && { echo "timeout"; break; }
  sleep 3
done
sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null; kill "$(cat "$RUN/swtpm.pid" 2>/dev/null)" 2>/dev/null
echo "boot+test took $(( $(date +%s) - T0 ))s"
tr -d '\r' < "$SERIAL" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' > "$OUT/serial.log"
if ! grep -q '^QTPM_K3_BEGIN' "$OUT/serial.log"; then tail -60 "$OUT/serial.log"; fail boot "no QTPM_K3 markers"; fi
sed -n '/^QTPM_K3_BEGIN/,/^QTPM_K3_END/p' "$OUT/serial.log" | awk 'f&&/^QTPM_K3_END/{print;exit} /^QTPM_K3_BEGIN/{f=1} f' > "$OUT/k3_section.log"
sed -n '/^QTPM_GENPOL_BEGIN/,/^QTPM_GENPOL_END/p' "$OUT/k3_section.log" | sed '1d;$d' > "$OUT/generated.pol"
sed -n '/^QTPM_QUOTE_BEGIN/,/^QTPM_QUOTE_END/p' "$OUT/k3_section.log" > /dev/null
grep -vE '^QTPM_GENPOL_BEGIN' "$OUT/k3_section.log" | sed '/^QTPM_GENPOL_BEGIN/,/^QTPM_GENPOL_END/d' | head -120
if [ "$PHASE" = enforce ]; then
  say "verdict (secure mode)"
  S=$OUT/k3_section.log
  rcof()  { awk -v c="QTPM_CMD $1" 'index($0,c)==1{f=1;next} f&&/^QTPM_RC /{print $2;exit}' "$S"; }
  outof() { awk -v c="QTPM_CMD $1" 'index($0,c)==1{f=1;next} f&&/^QTPM_RC /{exit} f' "$S" | tr '\n' ' '; }
  OK=0; ALL=0
  chk() { ALL=$((ALL+1)); if eval "$2"; then OK=$((OK+1)); echo "ok    $1"; else echo "FAIL  $1"; fi; }
  Q="/system/bin/qtpm"
  chk "policy loaded (secure mode, policy id != 0)"      'grep -q "^QTPM_POLICY_ID policy id:[1-9]" "$S"'
  chk "qtpmd_t: maps TIS, serves /dev/tpm0"              '[ "$(rcof "on -T qtpmd_t")" = 0 ] && grep -q "^QTPM_DEV c" "$S"'
  chk "/dev/tpm0 owner/mode set by policy mount_point"    'grep -q "set by policy" "$S"'
  chk "tabrm_qtpm_t: QNX broker on /dev/tpm0"            '[ "$(rcof "on -T tabrm_qtpm_t")" = 0 ]'
  chk "attest_t: GetRandom"                               '[ "$(rcof "on -T attest_t $Q -t dev random 8")" = 0 ]'
  chk "attest_t: measure (PCR_Extend)"                    '[ "$(rcof "on -T attest_t $Q -t dev measure")" = 0 ]'
  chk "attest_t: quote"                                   '[ "$(rcof "attest quote")" = 0 ] && grep -q "\"attest\"" "$S"'
  chk "tpmtool_t: tpm2_getrandom through tabrm"           '[ "$(rcof "on -T tpmtool_t")" = 0 ]'
  chk "intruder_t is root"                                'grep -q "^QTPM_INTRUDER_UID uid=0" "$S"'
  chk "intruder_t: raw TIS mapping refused"               '[ "$(rcof "on -T intruder_t $Q -t tis random 8")" != 0 ] && outof "on -T intruder_t $Q -t tis random 8" | grep -q "permission denied"'
  chk "intruder_t: GetRandom via /dev/tpm0 allowed (use)" '[ "$(rcof "on -T intruder_t $Q -t dev random 8")" = 0 ]'
  chk "intruder_t: PCR_Extend refused by qtpmd"           '[ "$(rcof "on -T intruder_t $Q -t dev measure")" != 0 ] && outof "on -T intruder_t $Q -t dev measure" | grep -q "permission denied"'
  chk "intruder_t: Quote refused by qtpmd"                '[ "$(rcof "intruder quote")" != 0 ] && outof "intruder quote" | grep -q "permission denied"'
  grep -E '^qtpmd: .*denied by policy' "$S" | sed 's/^/  log: /'
  # remote attestation of the security state: app (PCR10) + the policy in force (PCR11)
  V="python3 -I $SRC/verifier/qtpm_verify.py"
  sed -n '/^QTPM_QUOTE_BEGIN/,/^QTPM_QUOTE_END/p' "$S" | sed '1d;$d' > "$OUT/quote.json"
  sed -n '/^QTPM_EV_BEGIN/,/^QTPM_EV_END/p' "$S" | sed '1d;$d' | grep . > "$OUT/events.jsonl"
  $V enroll "$OUT/quote.json" --out "$OUT/device.json" > /dev/null 2>&1
  $V golden "$WORK/app.bin" "$IMG/output/build/secpol.bin" --out "$WORK/secpol/enforce_golden.json" > /dev/null 2>&1
  $V verify --device "$OUT/device.json" --golden "$WORK/secpol/enforce_golden.json" --quote "$OUT/quote.json" \
     --log "$OUT/events.jsonl" --nonce "$N1" > "$OUT/verify.log" 2>&1
  sed 's/^/  /' "$OUT/verify.log"
  chk "verifier: app + strict policy measured -> TRUSTED" 'grep -q "VERDICT: TRUSTED" "$OUT/verify.log"'
  echo
  if [ $OK -eq $ALL ]; then printf 'K3 RESULT: PASS (%d/%d)\nReport: %s\n' $OK $ALL "$REPORT"; else printf 'K3 RESULT: FAIL (%d/%d)\nReport: %s\n' $OK $ALL "$REPORT"; exit 1; fi
fi
if [ "$PHASE" = lax ]; then
  say "verdict (device booted with the weaker policy)"
  S=$OUT/k3_section.log
  V="python3 -I $SRC/verifier/qtpm_verify.py"
  sed -n '/^QTPM_QUOTE_BEGIN/,/^QTPM_QUOTE_END/p' "$S" | sed '1d;$d' > "$OUT/quote.json"
  sed -n '/^QTPM_EV_BEGIN/,/^QTPM_EV_END/p' "$S" | sed '1d;$d' | grep . > "$OUT/events.jsonl"
  $V enroll "$OUT/quote.json" --out "$OUT/device.json" > /dev/null 2>&1
  $V verify --device "$OUT/device.json" --golden "$WORK/secpol/enforce_golden.json" --quote "$OUT/quote.json" \
     --log "$OUT/events.jsonl" --nonce "$N1" > "$OUT/verify.log" 2>&1
  sed 's/^/  /' "$OUT/verify.log"
  grep -E 'QTPM_CMD on -T intruder_t|QTPM_CMD intruder' -A2 "$S" | grep -vE '^--' | sed 's/^/  /'
  if grep -q "VERDICT: NOT TRUSTED" "$OUT/verify.log" && grep -q "known-good" "$OUT/verify.log"; then
    printf '\nK3 lax RESULT: PASS (verifier rejects a device running the weaker policy)\nReport: %s\n' "$REPORT"
  else
    printf '\nK3 lax RESULT: FAIL\nReport: %s\n' "$REPORT"; exit 1
  fi
fi
if [ "$PHASE" = gen ]; then
  [ -s "$OUT/generated.pol" ] || fail gen "no generated policy captured"
  cp "$OUT/generated.pol" "$WORK/secpol/generated.pol"
  echo "generated policy: $(wc -l < "$OUT/generated.pol") lines -> $WORK/secpol/generated.pol"
  printf '\nK3 gen: DONE (recorded policy; not a pass/fail step)\nReport: %s\n' "$REPORT"
fi
