#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# K1 recon (about 15 minutes): what TPM support does QNX SDP 8.0 itself ship?
# mkqnximage has --tcg=[yes|no|cmdline] ("TCG related libraries and services to support
# the use of a TPM") and --qfim=yes (QNX Framework for Integrity Measurement). They are
# not in the public 8.0 docs. This script records, without changing anything else:
#   A. which TCG/TPM files the installed SDP contains
#   B. whether mkqnximage accepts --tcg=cmdline --qfim=yes and what it puts in the image
#   C. booting that image with a virtual TPM: which services start, what they log, and
#      whether qtpm can still reach the TPM next to them
# Output: $WORK/k1-<time>/k1_report.txt  (send it back for review)
# Env: QNX_SDP (default ~/qnx800)  WORK (default ~/qtpm-k0)  BOOT_TIMEOUT (default 900)
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
QNX_SDP=${QNX_SDP:-$HOME/qnx800}
WORK=${WORK:-$HOME/qtpm-k0}
BOOT_TIMEOUT=${BOOT_TIMEOUT:-900}
QFIM=${QFIM:-yes}   # QFIM=no skips --qfim (QFIM needs a non-public package)
QEMU_EXTRA=${QEMU_EXTRA:-}
OUT=$WORK/k1-$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT"
exec > >(tee -a "$OUT/k1_report.txt") 2>&1
say() { printf '\n==== %s\n' "$*"; }

say "qtpm K1 TCG recon  $(date -Is)"
# shellcheck disable=SC1091
source "$QNX_SDP/qnxsdp-env.sh" >/dev/null || { echo "cannot source $QNX_SDP/qnxsdp-env.sh"; exit 1; }

say "A. TCG/TPM files in the installed SDP"
find "$QNX_TARGET" "$QNX_HOST" \( -iname '*tpm*' -o -iname '*tabrm*' -o -iname '*tss2*' -o -iname '*qfim*' -o -iname '*tcg*' \) \
  2>/dev/null | sed "s|$QNX_TARGET|\$QNX_TARGET|;s|$QNX_HOST|\$QNX_HOST|" | sort | head -300 | tee "$OUT/sdp_tcg_files.txt"
echo "count: $(wc -l < "$OUT/sdp_tcg_files.txt")"
ls "$QNX_SDP"/.qnx* "$HOME"/.qnx 2>/dev/null | head -5
mkqnximage --help=tcg 2>&1 | head -20
mkqnximage --help=qfim 2>&1 | head -20

say "B. image with --tcg=cmdline (qfim=$QFIM)"
IMG=$WORK/img-tcg; mkdir -p "$IMG"; cd "$IMG" || exit 1
if ! mkqnximage --type=qemu --arch=x86_64 --noprompt --ssh-ident=none --force --tcg=cmdline $( [ "$QFIM" = yes ] && echo --qfim=yes ) > "$OUT/mkqnximage_tcg.log" 2>&1; then
  tail -40 "$OUT/mkqnximage_tcg.log"
  echo "K1 RESULT: mkqnximage rejected --tcg/--qfim (packages missing or not licensed?). See $OUT/mkqnximage_tcg.log"
  exit 0
fi
grep -rniE 'tpm|tabrm|tss|qfim|tcg' output/build 2>/dev/null | head -120 | tee "$OUT/image_tcg_lines.txt"
mkdir -p local/snippets
[ -x "$SRC/build/qnx-x86_64/qtpm" ] && printf '[uid=0 gid=0 perms=0755] bin/qtpm=%s\n' "$SRC/build/qnx-x86_64/qtpm" > local/snippets/system_files.qtpm
cat > local/snippets/post_start.qtpmk1 <<'KSH'
qtpm_k1() {
  echo "QTPM_K1_BEGIN"
  echo "uname: $(uname -a)"
  echo "--- binaries"
  for d in /proc/boot /system/bin /system/sbin /system/lib /system/usr/bin /usr/bin /usr/sbin; do
    ls "$d" 2>/dev/null | grep -iE 'tpm|tss|tabrm|qfim|tcg' | sed "s|^|$d/|"
  done
  echo "--- processes"; pidin ar 2>/dev/null | grep -iE 'tpm|tabrm|qfim|tss' | grep -v grep
  echo "--- /dev";      ls -l /dev 2>/dev/null | grep -iE 'tpm|tabrm|tcg'
  echo "--- slog2";     slog2info 2>/dev/null | grep -iE 'tpm|tabrm|qfim|tss|tcg' | tail -60
  for t in tpm2_getrandom tpm2_pcrread tpm2_getcap; do
    if command -v $t >/dev/null 2>&1; then echo "--- $t"; case $t in
      tpm2_getrandom) $t --hex 8 2>&1 | tail -5 ;; tpm2_pcrread) $t sha256:10 2>&1 | tail -5 ;;
      tpm2_getcap) $t properties-fixed 2>&1 | head -20 ;; esac; fi
  done
  if [ -x /system/bin/qtpm ]; then echo "--- qtpm next to the QNX stack"; /system/bin/qtpm -t tis info; /system/bin/qtpm -t tis random 8; fi
  echo "QTPM_K1_END"
}
qtpm_k1 > /data/qtpm_k1.log 2>&1
[ -c /dev/ser1 ] && cat /data/qtpm_k1.log > /dev/ser1
cat /data/qtpm_k1.log
KSH
mkqnximage --build --noprompt > "$OUT/mkqnximage_tcg_build.log" 2>&1 || { tail -30 "$OUT/mkqnximage_tcg_build.log"; exit 0; }
KERNEL=$(ls output/ifs.bin 2>/dev/null || ls output/*.bin 2>/dev/null | head -1)
DISK=$(ls output/disk-qemu.vmdk 2>/dev/null || ls output/*.vmdk output/*.img output/*.qcow2 2>/dev/null | head -1)
[ -n "$KERNEL" ] && [ -n "$DISK" ] || { ls -la output; echo "no kernel/disk in output"; exit 0; }

say "C. boot with a virtual TPM"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="-enable-kvm -cpu host"; else ACCEL="-accel tcg -cpu max"; fi
RUN=$WORK/run-k1; rm -rf "$RUN"; mkdir -p "$RUN/tpm"
( cd "$RUN" && swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=sock --daemon --pid file=swtpm.pid ) || exit 1
sleep 0.5
SERIAL=$RUN/serial.log
( cd "$RUN" && eval "exec qemu-system-x86_64 $ACCEL -m 1G -smp 2 -kernel $IMG/$KERNEL -drive file=$IMG/$DISK,if=ide,id=drv0 \
   -netdev user,id=net0 -device virtio-net-pci,netdev=net0 -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
   -chardev socket,id=chrtpm,path=sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
   -display none -monitor none -serial file:$SERIAL -no-reboot $QEMU_EXTRA" ) &
QPID=$!; T0=$(date +%s)
while kill -0 $QPID 2>/dev/null; do
  grep -q "QTPM_K1_END" "$SERIAL" 2>/dev/null && break
  [ $(( $(date +%s) - T0 )) -gt "$BOOT_TIMEOUT" ] && { echo "timeout"; break; }
  sleep 3
done
sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null; kill "$(cat "$RUN/swtpm.pid" 2>/dev/null)" 2>/dev/null
tr -d '\r' < "$SERIAL" > "$OUT/serial.log"
if grep -q QTPM_K1_BEGIN "$OUT/serial.log"; then
  sed -n '/^QTPM_K1_BEGIN/,/^QTPM_K1_END/p' "$OUT/serial.log" | awk 'NR==1||!/^QTPM_K1_BEGIN/' | sed '/^QTPM_K1_END/q'
else
  echo "no K1 markers; last 60 console lines:"; tail -60 "$OUT/serial.log"
fi
echo
echo "K1 DONE (this is recon, not pass/fail). Report: $OUT/k1_report.txt"
