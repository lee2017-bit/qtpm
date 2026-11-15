#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# K2 (11/17 gate): does UEFI firmware measure the QNX IFS?
# mkqnximage --boot-mode=uefi builds the IFS as an EFI application (EFI/BOOT/BOOTx64.EFI).
# OVMF with a TPM 2.0 measures EFI applications it starts into PCR4. If so, a change to
# any file inside the IFS must change PCR4, and the same image must give the same PCR4.
#   boot A1: IFS with marker "A"   boot A2: same image again   boot B: marker "B"
# PASS when PCR4(A1) == PCR4(A2) != PCR4(B) and PCR0 is not all zero (firmware measured).
# Output: $WORK/k2-<time>/k2_report.txt
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
QNX_SDP=${QNX_SDP:-$HOME/qnx800}
WORK=${WORK:-$HOME/qtpm-k0}
BOOT_TIMEOUT=${BOOT_TIMEOUT:-1200}
OVMF_CODE=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
OUT=$WORK/k2-$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT"
REPORT=$OUT/k2_report.txt
exec > >(tee -a "$REPORT") 2>&1
say()  { printf '\n==== %s\n' "$*"; }
fail() { printf '\nK2 RESULT: FAIL at "%s"\n%s\nReport: %s\n' "$1" "$2" "$REPORT"; exit 1; }

say "qtpm K2 (UEFI measured boot of the QNX IFS)  $(date -Is)"
cd "$SRC" || exit 1
# shellcheck disable=SC1091
source "$QNX_SDP/qnxsdp-env.sh" >/dev/null || fail preflight "cannot source qnxsdp-env.sh"
[ -r "$OVMF_CODE" ] && [ -r "$OVMF_VARS" ] || fail preflight "OVMF not found ($OVMF_CODE)"
make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64 > "$OUT/qnx_build.log" 2>&1 || fail qnx-build "qcc failed"
B=$SRC/build/qnx-x86_64

IMG=$WORK/img-uefi; mkdir -p "$IMG"; cd "$IMG" || exit 1
if [ ! -d local ]; then
  mkqnximage --type=qemu --arch=x86_64 --boot-mode=uefi --noprompt --ssh-ident=none --force > "$OUT/mkqnximage_first.log" 2>&1 \
    || { tail -30 "$OUT/mkqnximage_first.log"; fail image "first mkqnximage --boot-mode=uefi failed"; }
fi
SN=$IMG/local/snippets; mkdir -p "$SN"
printf '[uid=0 gid=0 perms=0755] bin/qtpm=%s\n' "$B/qtpm" > "$SN/system_files.qtpm"
# The UEFI IFS is a PE image without relocations, linked to load at __BOOT_ADDR__ (20m by
# default). Ubuntu's OVMF keeps its own firmware volume around that address, so LoadImage
# fails with "Not Found". Load it at 64 MiB instead (sorted after the stock definitions).
BOOT_ADDR=${BOOT_ADDR:-64m}
printf '#undef __BOOT_ADDR__\n#define __BOOT_ADDR__ %s\n' "$BOOT_ADDR" > "$SN/definitions.~99qtpm"
cat > "$SN/post_start.qtpmk2" <<'KSH'
qtpm_k2() {
  echo "QTPM_K2_BEGIN"
  echo "QTPM_UNAME $(uname -a)"
  echo "QTPM_MARKER $(cat /proc/boot/qtpm_marker.txt 2>&1)"
  /system/bin/qtpm -t tis info
  for p in 0 1 2 3 4 5 6 7; do echo "QTPM_PCR $p $(/system/bin/qtpm -t tis pcrread $p 2>&1)"; done
  echo "QTPM_K2_END"
}
qtpm_k2 > /tmp/k2.log 2>&1
[ -c /dev/ser1 ] && cat /tmp/k2.log > /dev/ser1
cat /tmp/k2.log
KSH

build_variant() {  # $1 = marker text
  printf '[uid=0 gid=0 perms=0444] qtpm_marker.txt={\nqtpm IFS marker %s\n}\n' "$1" > "$SN/ifs_files.qtpmk2"
  mkqnximage --build --noprompt > "$OUT/mkqnximage_build_$1.log" 2>&1 || { tail -30 "$OUT/mkqnximage_build_$1.log"; fail image "build $1 failed"; }
  sha256sum output/ifs.bin | tee "$OUT/ifs_$1.sha256"; grep -m1 "image=" output/build/ifs.build
}

boot() {  # $1 = run name; prints PCR lines into $OUT/$1.pcr
  local RUN=$WORK/run-k2-$1; rm -rf "$RUN"; mkdir -p "$RUN/tpm"
  cp "$OVMF_VARS" "$RUN/vars.fd"
  ( cd "$RUN" && swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=sock --daemon --pid file=swtpm.pid --log file=swtpm.log ) || fail boot "swtpm"
  sleep 0.5
  local DISK; DISK=$(ls "$IMG"/output/disk-qemu.vmdk 2>/dev/null || ls "$IMG"/output/*.vmdk "$IMG"/output/*.img 2>/dev/null | head -1)
  if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL="-enable-kvm -cpu host"; else ACCEL="-accel tcg -cpu max"; fi
  ( cd "$RUN" && eval "exec qemu-system-x86_64 $ACCEL -m 1G -smp 2 \
     -drive if=pflash,format=raw,readonly=on,file=$OVMF_CODE -drive if=pflash,format=raw,file=vars.fd \
     -drive file=$DISK,if=ide,id=drv0 \
     -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
     -chardev socket,id=chrtpm,path=sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
     -display none -monitor none -serial file:serial.log -no-reboot" ) &
  local QPID=$! T0; T0=$(date +%s)
  while kill -0 $QPID 2>/dev/null; do
    grep -q "QTPM_K2_END" "$RUN/serial.log" 2>/dev/null && break
    grep -q "Shell> " "$RUN/serial.log" 2>/dev/null && { echo "firmware fell back to the EFI shell ($1)"; break; }
    [ $(( $(date +%s) - T0 )) -gt "$BOOT_TIMEOUT" ] && { echo "timeout ($1)"; break; }
    sleep 3
  done
  sleep 2; kill $QPID 2>/dev/null; wait $QPID 2>/dev/null; kill "$(cat "$RUN/swtpm.pid" 2>/dev/null)" 2>/dev/null
  echo "boot $1 took $(( $(date +%s) - T0 ))s"
  tr -d '\r' < "$RUN/serial.log" > "$OUT/serial_$1.log"
  sed -n '/^QTPM_K2_BEGIN/,/^QTPM_K2_END/p' "$OUT/serial_$1.log" | awk '!s[$0]++' | tee "$OUT/$1.pcr"
  grep -q QTPM_K2_BEGIN "$OUT/$1.pcr" || { echo "--- last 40 console lines ($1)"; tail -40 "$OUT/serial_$1.log"; }
}

say "build A";   build_variant A
say "boot A1";   boot A1
say "boot A2 (same image)"; boot A2
say "build B (one file in the IFS changed)"; build_variant B
say "boot B";    boot B

say "verdict"
pcr() { grep "^QTPM_PCR $2 " "$OUT/$1.pcr" | awk '{print $3}'; }
for p in 0 1 2 3 4 5 6 7; do printf 'PCR%s  A1=%s\n      A2=%s\n      B =%s\n' "$p" "$(pcr A1 $p)" "$(pcr A2 $p)" "$(pcr B $p)"; done
P4A1=$(pcr A1 4); P4A2=$(pcr A2 4); P4B=$(pcr B 4); P0=$(pcr A1 0)
ZERO=0000000000000000000000000000000000000000000000000000000000000000
GUEST=$(grep -m1 '^QTPM_UNAME ' "$OUT/A1.pcr" | cut -d' ' -f2-)
echo "guest: $GUEST"
if ! printf '%s' "$P0$P4A1$P4A2$P4B" | grep -qE '^[0-9a-f]{256}$'; then
  echo "K2 RESULT: FAIL (missing PCR values; see serial_*.log)"; exit 1
elif [ "$P0" = "$ZERO" ]; then
  echo "K2 RESULT: FAIL (PCR0 is zero: firmware did not measure)"; exit 1
elif [ "$P4A1" = "$P4A2" ] && [ "$P4A1" != "$P4B" ]; then
  printf 'K2 RESULT: PASS  (PCR4 reproducible for the same IFS and changed when one IFS file changed; %s)\nReport: %s\n' "$GUEST" "$REPORT"
else
  printf 'K2 RESULT: FAIL  (PCR4 A1==A2: %s, A1!=B: %s)\nReport: %s\n' "$([ "$P4A1" = "$P4A2" ] && echo yes || echo no)" "$([ "$P4A1" != "$P4B" ] && echo yes || echo no)" "$REPORT"
  exit 1
fi
