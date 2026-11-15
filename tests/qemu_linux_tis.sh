#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Validates the TIS FIFO driver code against QEMU's real tpm-tis device model,
# without QNX: a tiny Linux guest (kernel TPM drivers disabled) runs the static
# qtpm binary, which maps 0xFED40000 through /dev/mem exactly as the QNX build
# maps it through mmap_device_memory(). Then the host verifier checks the quote.
# Needs: qemu-system-x86, swtpm, busybox-static, a Linux kernel in /boot.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
KERNEL=${KERNEL:-$(ls /boot/vmlinuz-* | head -1)}
make -s OUT=build/static CFLAGS="-O2 -g -static" LDLIBS="-static"

R=build/initramfs; rm -rf "$R"; mkdir -p "$R"/{bin,proc,sys,dev,tmp}
cp "$(command -v busybox)" "$R/bin/busybox"
for a in sh mount echo cat poweroff ls; do ln -sf busybox "$R/bin/$a"; done
cp build/static/qtpm "$R/bin/qtpm"
printf 'controller-logic v1: max speed 0.50 m/s\n' > "$R/app.bin"
NONCE=$(python3 -I -c 'import os;print(os.urandom(16).hex())')
cat > "$R/init" <<EOF
#!/bin/sh
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
run() { echo "guest# \$*"; "\$@"; }
run qtpm -t tis info && run qtpm -t tis startup && run qtpm -t tis random 16 &&
run qtpm -t tis measure 10 /app.bin /tmp/events.jsonl &&
echo "guest# qtpm -t tis quote $NONCE 10 > /tmp/quote.json" &&
qtpm -t tis quote $NONCE 10 > /tmp/quote.json && echo "quote written (\$(wc -c < /tmp/quote.json) bytes)" && echo GUEST_OK
echo BEGIN_QUOTE; cat /tmp/quote.json; echo END_QUOTE
echo BEGIN_EVENTS; cat /tmp/events.jsonl; echo END_EVENTS
poweroff -f
EOF
chmod +x "$R/init"
(cd "$R" && find . | cpio -o -H newc 2>/dev/null | gzip -1 > ../initramfs.cpio.gz)

T=build/qemu-tpm; rm -rf "$T"; mkdir -p "$T"
( cd "$T" && swtpm socket --tpm2 --tpmstate dir=. --ctrl type=unixio,path=sock --daemon --pid file=pid )
sleep 0.5
( cd "$T" && timeout 300 qemu-system-x86_64 -M pc -m 512 -nographic -no-reboot \
    -kernel "$KERNEL" -initrd "$ROOT/build/initramfs.cpio.gz" \
    -append "console=ttyS0 quiet loglevel=1 panic=-1 initcall_blacklist=init_tis,crb_acpi_driver_init" \
    -chardev socket,id=chrtpm,path=sock -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-tis,tpmdev=tpm0 ) > build/qemu-guest.log 2>&1 || true
grep -q GUEST_OK build/qemu-guest.log || { echo "guest run failed; see build/qemu-guest.log"; exit 1; }
grep -E "^TPM at|^measured" build/qemu-guest.log | tr -d '\r'

G=build/guest; mkdir -p "$G"
sed -n '/^BEGIN_QUOTE/,/^END_QUOTE/p' build/qemu-guest.log | sed '1d;$d' | tr -d '\r' > "$G/quote.json"
sed -n '/^BEGIN_EVENTS/,/^END_EVENTS/p' build/qemu-guest.log | sed '1d;$d' | tr -d '\r' > "$G/events.jsonl"
V="python3 -I verifier/qtpm_verify.py"
$V enroll "$G/quote.json" --out "$G/device.json" >/dev/null
$V golden "$R/app.bin" --out "$G/golden.json" >/dev/null
$V verify --device "$G/device.json" --golden "$G/golden.json" --quote "$G/quote.json" \
    --log "$G/events.jsonl" --nonce "$NONCE"
