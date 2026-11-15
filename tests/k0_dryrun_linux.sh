#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Dry run of tools/pc/k0_qnx_tpm.sh without QNX: a fake SDP whose "qcc" is a static
# gcc and whose "mkqnximage" produces a Linux guest (kernel + busybox initramfs) that
# runs the very same post_start snippet the QNX image would run. This exercises the
# script's flow, the snippet, the serial parsing and the host verification. It does
# NOT test anything QNX-specific (qcc headers, mkqnximage, mmap_device_memory).
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=$PWD
D=$SRC/build/k0-dryrun; rm -rf "$D"; mkdir -p "$D/sdp/bin"
KERNEL=${KERNEL:-$(ls /boot/vmlinuz-* | head -1)}

cat > "$D/sdp/qnxsdp-env.sh" <<EOF
export QNX_HOST=$D/sdp QNX_TARGET=$D/sdp
export PATH=$D/sdp/bin:\$PATH
EOF
cat > "$D/sdp/bin/qcc" <<'EOF'
#!/bin/sh
# fake qcc: drop -V<target>, build a static Linux binary
args=""; for a in "$@"; do case "$a" in -V*|-lsocket) ;; *) args="$args '$a'";; esac; done
eval exec gcc -static $args
EOF
cat > "$D/sdp/bin/mkqnximage" <<EOF
#!/bin/sh
# fake mkqnximage: on first call create local/snippets; on --build assemble a Linux guest
mkdir -p local/snippets output/build
case " \$* " in *" --build "*) ;; *) exit 0;; esac
R=\$PWD/output/rootfs; rm -rf "\$R"; mkdir -p "\$R/bin" "\$R/proc" "\$R/sys" "\$R/dev" "\$R/tmp" "\$R/data"
cp "\$(command -v busybox)" "\$R/bin/busybox"
for a in sh mount echo cat mkdir uname tr ls poweroff sleep; do ln -sf busybox "\$R/bin/\$a"; done
# system_files.* lines look like: [attrs] bin/qtpm=/host/path ; data_files.* likewise
for f in local/snippets/system_files.* local/snippets/data_files.*; do
  [ -f "\$f" ] || continue
  case "\$f" in *system_files*) base=\$R ;; *) base=\$R/data ;; esac
  sed 's/^\[[^]]*\] *//' "\$f" | while IFS='=' read -r dst src; do
    [ -n "\$dst" ] || continue; mkdir -p "\$(dirname "\$base/\$dst")"; cp "\$src" "\$base/\$dst"
  done
done
[ -f "\$R/bin/qtpm" ] || cp "\$R/system/bin/qtpm" "\$R/bin/qtpm" 2>/dev/null || true
mkdir -p "\$R/system/bin"; [ -f "\$R/bin/qtpm" ] && cp "\$R/bin/qtpm" "\$R/system/bin/qtpm"
{ echo '#!/bin/sh'
  echo 'mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev'
  cat local/snippets/post_start.*
  echo 'sleep 1; poweroff -f'; } > "\$R/init"
chmod +x "\$R/init"
(cd "\$R" && find . | cpio -o -H newc 2>/dev/null | gzip -1 > ../initramfs.gz)
cp "$KERNEL" output/ifs.bin
truncate -s 1M output/disk-qemu.vmdk
grep -l qtpm local/snippets/* > output/build/used_snippets.txt
EOF
chmod +x "$D/sdp/bin/qcc" "$D/sdp/bin/mkqnximage"
export QNX_SDP=$D/sdp WORK=$D/work BOOT_TIMEOUT=300 DRYRUN=1
export QEMU_EXTRA="-initrd $D/work/img/output/initramfs.gz -append 'console=ttyS0 quiet loglevel=1 panic=-1 initcall_blacklist=init_tis,crb_acpi_driver_init'"
"$SRC/tools/pc/k0_qnx_tpm.sh"
