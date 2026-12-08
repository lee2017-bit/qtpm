id: qnx-tpm-seal-qemu
title: Give QNX 8.0 a TPM: seal a secret to your app on QEMU
summary: Attach a virtual TPM 2.0 to QNX 8.0 in QEMU, serve it at /dev/tpm0 with a resource manager, run QNX's own tpm2-tools on it, and seal a secret that a modified app can no longer unseal.
categories: Security, Drivers
tags: intermediate
platforms: QEMU, Ubuntu
published: 2026-12-08
status: published
authors: lee2017-bit
feedback_link: https://github.com/lee2017-bit/qtpm/issues

# Give QNX 8.0 a TPM: seal a secret to your app on QEMU

## Overview
Duration: 2:00

Many industrial PCs and controllers ship a **TPM 2.0** security chip. It can do two things software alone cannot:

- keep a private key that never leaves the chip, and
- keep **PCRs** (Platform Configuration Registers): measurement registers that software can *extend* but never rewrite.

Put together, this lets a device **seal** a secret (for example a network key) so the TPM hands it back only while the measured software is the one you approved. If someone replaces the software, the TPM refuses.

In this codelab you will do that on **QNX 8.0**, with no TPM hardware: QEMU emulates a TPM 2.0 chip (swtpm on QEMU's `tpm-tis` device), and you add the QNX pieces that talk to it.

![qtpm architecture](architecture.png)

### What you'll build

```
tpm2-tools (QNX SDP)  ->  tabrm (QNX SDP, /dev/tpmrm0)  ->  libtss2-tcti-qtpm.so  ->  qtpmd (/dev/tpm0)  ->  TPM 2.0 (TIS, 0xFED40000)
```

- **qtpmd**: a small QNX resource manager that owns the TPM's registers and serves `/dev/tpm0`.
- **libtss2-tcti-qtpm.so**: a standard TSS2 "TCTI" plug-in, so the TPM broker (`tabrm`) and `tpm2-tools` that ship with QNX SDP 8.0 can use `/dev/tpm0`.
- A sealed secret that is released for `app.bin` and refused after `app.bin` is replaced.

Both pieces come from the open-source project [qtpm](https://github.com/lee2017-bit/qtpm) (Apache-2.0).

### What you'll learn

- How to add your own binaries and files to a QNX 8.0 QEMU image with `mkqnximage` snippets
- How to attach a TPM 2.0 emulator to QEMU and reach it from QNX
- What a QNX resource manager looks like from the outside (`/dev/tpm0`, `pidin`) and inside (registering a path, `io_write`, `io_read`)
- How to measure software into a PCR, and how PCR-policy sealing works with `tpm2-tools`

### What you'll need

- Ubuntu 22.04 with `sudo` rights and about 200 MB of free disk space (we tested it in WSL2 on Windows, without KVM)
- QNX SDP 8.0 installed with a free non-commercial license (this codelab assumes `~/qnx800`). See the codelab [Get a non-commercial QNX license](https://qnx.github.io/codelabs/get-non-commercial-qnx-license/)
- About 40 minutes, mostly reading: on our PC all the commands together ran in under 3 minutes

---

## Install the host tools
Duration: 3:00

Install QEMU, the TPM emulator and a build toolchain:

```bash
sudo apt update
sudo apt install -y git build-essential qemu-system-x86 swtpm swtpm-tools
```

Check them:

```bash
qemu-system-x86_64 --version | head -1
swtpm --version
```

```
QEMU emulator version 6.2.0 (Debian 1:6.2+dfsg-2ubuntu6.32)
TPM emulator version 0.6.3, Copyright (c) 2014-2021 IBM Corp.
```

(These are the versions this codelab was tested with; your Ubuntu package revision may be newer.)

### Check the QNX SDP and its TPM packages

QNX SDP 8.0 ships the upper half of a TPM stack: the TPM broker `tabrm`, the TSS2 libraries and `tpm2-tools`. They are in the SDP package **QNX SDP 8.0 Security - Trusted Computing Group (TCG) support** (`com.qnx.qnx800.target.security.tcg`).

```bash
source ~/qnx800/qnxsdp-env.sh
ls $QNX_TARGET/x86_64/sbin/tabrm \
   $QNX_TARGET/x86_64/lib/dll/tabrm_rm_mod_intel.so \
   $QNX_TARGET/x86_64/usr/bin/tpm2_unseal
```

All three files should be listed. If they are missing, install that package into your SDP 8.0 installation: in QNX Software Center, or with its command-line tool (the first path is where the Software Center installer put it on our PC):

```
~/qnx/qnxsoftwarecenter/qnxsoftwarecenter_clt -installPackage com.qnx.qnx800.target.security.tcg -destination ~/qnx800
```

We did not need to run this command: the package was already installed on our PC. If the tool asks you to sign in, add your myQNX account options as described in the QNX Software Center guide.

<aside class="positive">
What the SDP does <b>not</b> ship is a driver that reaches a TIS TPM like the one QEMU emulates. That missing bottom layer is what qtpm adds.
</aside>

---

## Get qtpm and build it with qcc
Duration: 3:00

```bash
git clone https://github.com/lee2017-bit/qtpm.git ~/qtpm
cd ~/qtpm
source ~/qnx800/qnxsdp-env.sh
make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64
file build/qnx-x86_64/qtpm build/qnx-x86_64/qtpmd build/qnx-x86_64/libtss2-tcti-qtpm.so
```

```
build/qnx-x86_64/qtpm:                 ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /usr/lib/ldqnx-64.so.2, ...
build/qnx-x86_64/qtpmd:                ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /usr/lib/ldqnx-64.so.2, ...
build/qnx-x86_64/libtss2-tcti-qtpm.so: ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked, ...
```

`/usr/lib/ldqnx-64.so.2` tells you these are QNX binaries. What you built:

| File | What it is |
|---|---|
| `qtpmd` | The driver. It maps the TPM's register window at physical address `0xFED40000` with `mmap_device_memory()`, attaches `/dev/tpm0` as a resource manager, and handles one TPM command per `write()` with its response on `read()`. Source: `src/qtpmd.c` |
| `libtss2-tcti-qtpm.so` | A TCTI: the standard plug-in interface the TCG software stack uses to send commands to a TPM. This one sends them to `/dev/tpm0`. Source: `src/tcti_qtpm.c` |
| `qtpm` | A small command-line tool: random numbers, PCR read, measure a file into a PCR, signed quotes. Source: `tools/qtpm.c` |

---

## Build a QNX image with qtpm inside
Duration: 6:00

`mkqnximage` builds a QNX 8.0 image for QEMU. First create a default image in a new folder. The build took less than 10 seconds on our PC.

```bash
mkdir -p ~/qtpm-lab/img && cd ~/qtpm-lab/img
source ~/qnx800/qnxsdp-env.sh
mkqnximage --type=qemu --arch=x86_64 --noprompt --ssh-ident=none --force
cp output/build/ifs.build base_ifs.build
cp output/build/system.build base_system.build
ls output
```

`ls output` lists `build`, `di.params`, `disk-qemu`, `disk-qemu.vmdk`, `diskimage.out`, `ifs.bin`, `inc`, `option_files`, `options` and `procnto-smp-instr.sym`. The ones you need are the boot image `ifs.bin` and the disk `disk-qemu.vmdk`. The two `base_*.build` copies record what the default image already contains; you will use them in a moment.

### Create the files to add

An app to measure (and a "modified" version of it), and a configuration file for the QNX TPM broker:

```bash
cd ~/qtpm-lab
printf 'controller-logic v1: max speed 0.50 m/s\n' > app.bin
printf 'controller-logic v2: max speed 5.00 m/s\n' > app_v2.bin
cat > tabrm_qtpm.cfg <<'JSON'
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
```

The important lines in `tabrm_qtpm.cfg`: `tcti_module_name` tells `tabrm` to reach the TPM through our TCTI, and `tcti_mod_config` tells the TCTI which device to open. `tabrm` itself serves `/dev/tpmrm0` and drops root to uid/gid 40.

### Add them with mkqnximage snippets

`mkqnximage` merges extra file lists from `local/snippets/` in the image folder. Each line is `[attributes] path-in-image=path-on-host`. `system_files.*` lines go under `/system`, `data_files.*` lines under `/data`.

```bash
cd ~/qtpm-lab/img
source ~/qnx800/qnxsdp-env.sh
T=$QNX_TARGET/x86_64
B=~/qtpm/build/qnx-x86_64
SN=local/snippets; mkdir -p $SN
have() { grep -qs "$1" base_ifs.build base_system.build; }
{
  # qtpm: the driver, the CLI and the TCTI
  for f in qtpm qtpmd; do echo "[uid=0 gid=0 perms=0755] bin/$f=$B/$f"; done
  echo "[uid=0 gid=0 perms=0755] lib/libtss2-tcti-qtpm.so=$B/libtss2-tcti-qtpm.so"
  # QNX's own TPM stack from the SDP: the broker, its libraries and a few tpm2-tools
  echo "[uid=0 gid=0 perms=0444] etc/tabrm_qtpm.cfg=$HOME/qtpm-lab/tabrm_qtpm.cfg"
  echo "[uid=0 gid=0 perms=0755] bin/tabrm=$T/sbin/tabrm"
  echo "[uid=0 gid=0 perms=0755] lib/dll/tabrm_rm_mod_intel.so=$T/lib/dll/tabrm_rm_mod_intel.so"
  for l in lib/libtcti_tabrm.so.1 lib/libtss2_helper.so.1 usr/lib/libtss2-mu.so.1 usr/lib/libtss2-sys.so.1 \
           usr/lib/libtss2-rc.so.1 usr/lib/libtss2-esys.so.1 usr/lib/libtss2-tctildr.so.1 \
           lib/libsecpol.so.1 usr/lib/libcares.so.8; do
    n=${l##*/}; have "$n" || echo "[uid=0 gid=0 perms=0755] lib/$n=$T/$l"
  done
  for t in getrandom pcrread createprimary createpolicy create load unseal; do
    echo "[uid=0 gid=0 perms=0755] bin/tpm2_$t=$T/usr/bin/tpm2_$t"
  done
} > $SN/system_files.qtpm
{
  echo "[uid=0 gid=0 perms=0644] qtpm/app.bin=$HOME/qtpm-lab/app.bin"
  echo "[uid=0 gid=0 perms=0644] qtpm/app_v2.bin=$HOME/qtpm-lab/app_v2.bin"
} > $SN/data_files.qtpm
cat $SN/system_files.qtpm | head -4
```

```
[uid=0 gid=0 perms=0755] bin/qtpm=/home/you/qtpm/build/qnx-x86_64/qtpm
[uid=0 gid=0 perms=0755] bin/qtpmd=/home/you/qtpm/build/qnx-x86_64/qtpmd
[uid=0 gid=0 perms=0755] lib/libtss2-tcti-qtpm.so=/home/you/qtpm/build/qnx-x86_64/libtss2-tcti-qtpm.so
[uid=0 gid=0 perms=0444] etc/tabrm_qtpm.cfg=/home/you/qtpm-lab/tabrm_qtpm.cfg
```

The `have` check skips libraries the default image already contains, so nothing is listed twice.

Now rebuild the image with the snippets:

```bash
mkqnximage --build --noprompt
ls -l output/ifs.bin output/disk-qemu.vmdk
```

```
-rw-r--r-- 1 you you      169 Dec  8 15:13 output/disk-qemu.vmdk
-rw-r--r-- 1 you you 10933276 Dec  8 15:13 output/ifs.bin
```

(Your dates differ.) Don't worry about the 169 bytes: `disk-qemu.vmdk` only describes the disk, and the disk data is in `output/disk-qemu` next to it. Your files went onto that disk.

---

## Boot QNX with a virtual TPM
Duration: 4:00

Start the TPM emulator. It listens on a UNIX socket; QEMU will connect to it.

```bash
mkdir -p ~/qtpm-lab/tpm && cd ~/qtpm-lab
swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=tpm/sock \
      --daemon --pid file=tpm/swtpm.pid --log file=tpm/swtpm.log
```

<aside class="negative">
UNIX socket paths must be shorter than 108 bytes. That is why the socket path is relative (<code>tpm/sock</code>): run QEMU from the same folder.
</aside>

Boot QNX. The `-chardev … -tpmdev … -device tpm-tis` arguments give the virtual machine a TPM 2.0 at the standard TIS address `0xFED40000`, backed by swtpm. `-serial mon:stdio` brings the QNX console to your terminal.

```bash
cd ~/qtpm-lab
ACCEL="-accel tcg -cpu max"; [ -w /dev/kvm ] && ACCEL="-enable-kvm -cpu host"
qemu-system-x86_64 $ACCEL -m 1G -smp 2 \
  -kernel img/output/ifs.bin -drive file=img/output/disk-qemu.vmdk,if=ide,id=drv0 \
  -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
  -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -chardev socket,id=chrtpm,path=tpm/sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
  -display none -serial mon:stdio -no-reboot
```

Without KVM (in WSL2, `/dev/kvm` is often not writable for your user) QEMU emulates the CPU. Even so, QNX finished starting in about 10 seconds on our PC. You will see (shortened):

```
---> Starting slogger2
---> Starting PCI Services
---> Starting fsevmgr
# ---> Starting devb
---> Mounting file systems
...
---> Starting Networking
---> Starting sshd
---> Starting misc

To exit QEMU, type <ctrl>a x

Process count:22
Startup complete
QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
```

Press **Enter** to get the `#` prompt. (A `#` also shows up early among the start-up lines: the console shell starts before the rest of the system.) Then check that you are on QNX 8.0:

```bash
uname -a
```

```
QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
```

<aside class="positive">
To leave QEMU at any time, press <b>Ctrl-A</b>, then <b>X</b>.
</aside>

The TPM is there, but nothing on QNX talks to it yet: there is no `/dev/tpm0`.

---

## Start the TPM driver (qtpmd)
Duration: 3:00

All the following commands run on the QNX prompt.

```bash
qtpmd -S -U 98:98 -g 40 -m 0660
```

```
qtpmd: TPM at 0xfed40000 vendor 0x1014 device 0x0001 rev 0x01
qtpmd: TPM2_Startup(CLEAR) + SelfTest done
qtpmd: serving /dev/tpm0 (mode 660 uid 0 gid 40, uid now 98)
```

What happened:

1. qtpmd mapped the TPM's register window and read its identity. `0x1014` is IBM's TCG vendor ID, which swtpm reports.
2. `-S` sends `TPM2_Startup` and a self-test in case no firmware started the TPM. In this QEMU setup the BIOS (SeaBIOS) has already started it and recorded boot measurements (you will see non-zero values in PCR 0 and PCR 4); the TPM then answers "already initialized", which qtpmd counts as success.
3. It attached `/dev/tpm0` with mode `660`, group `40` (`-m`, `-g`), and then gave up root: it now runs as uid 98 (`-U`), after locking the abilities it no longer needs.

Look at the result:

```bash
ls -l /dev/tpm0
pidin -F '%a %U %N' | grep qtpmd
qtpm -t dev random 16
```

```
crw-rw----  1 root 40 0,   1 2026-12-08 06:14 /dev/tpm0
  565250         98 qtpmd
ce711cd0e763492cdc3b028e4e2fbe0f
```

(Your date, process ID and random bytes differ.) `/dev/tpm0` is a path that qtpmd registered with the QNX process manager. When `qtpm` opens it and writes a TPM command, the QNX kernel delivers that as a message to qtpmd, which runs the command on the TPM and replies. One process owns the hardware; every client goes through it.

---

## Look inside the resource manager
Duration: 4:00

You did not write a kernel driver: on QNX, drivers are ordinary processes. qtpmd becomes "the TPM driver" in three moves, all in [`src/qtpmd.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/qtpmd.c) (shortened here; `...` marks removed lines).

**1. Map the hardware and register a path.** The TIS register window is mapped with `mmap_device_memory()` (in `src/regs_mmio.c`), then the process registers `/dev/tpm0` with its own read and write handlers:

```c
iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &iofuncs);
iofuncs.read = io_read;
iofuncs.write = io_write;
iofuncs.notify = io_notify;
iofunc_attr_init(&g_attr, S_IFCHR | mode, NULL, NULL);
...
if (secpol_resmgr_attach(NULL, dpp, &rattr, path, _FTYPE_ANY, 0, &cfuncs, &iofuncs, &g_attr, &perms_set) == -1) {
    LOG("secpol_resmgr_attach(%s): %s", path, strerror(errno)); return 1;
}
drop_privileges(runas);
```

**2. A write is one TPM command.** When a client calls `write()` on `/dev/tpm0`, the kernel delivers it to qtpmd as a message, and `io_write` runs it on the TPM:

```c
static int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *o) {
    ...
    size_t n = _IO_WRITE_GET_NBYTES(msg);
    if (o->rsp_len) return EBUSY;                     /* previous response not read */
    if (n < 10 || n > QTPM_MAX_COMMAND) return EINVAL;
    if (resmgr_msgget(ctp, g_cmd, n, sizeof msg->i) != (ssize_t)n) return EIO;
    if (be32(g_cmd + 2) != n) return EINVAL;          /* one whole command per write */
    ...
    int r = g_tpm.transmit(g_tpm.ctx, g_cmd, n, o->rsp, sizeof o->rsp, &rl);
    ...
    o->rsp_len = rl; o->rsp_off = 0;
```

**3. A read returns the response** kept for that open file (`o`), so two clients never see each other's answers:

```c
    size_t want = _IO_READ_GET_NBYTES(msg), left = o->rsp_len - o->rsp_off;
    size_t n = want < left ? want : left;
    SETIOV(ctp->iov, o->rsp + o->rsp_off, n);
```

The main loop is single-threaded (`dispatch_block()` then `dispatch_handler()`), so TPM commands from all clients run one at a time, which is what a TPM needs. The same shape (a standalone process, a single-threaded resource manager, a hardware-specific part) is how the QNX Driver Development Kit structures its drivers.

---

## Put QNX's TPM stack on top
Duration: 3:00

Start the broker that comes with QNX SDP 8.0, using the configuration you added to the image:

```bash
tabrm -C /system/etc/tabrm_qtpm.cfg
ls -l /dev/tpmrm0
pidin -F '%a %U %N' | grep -E 'qtpmd|tabrm'
```

```
nr--r--r--  1 root root 0 2026-12-08 06:15 /dev/tpmrm0
  565250         98 qtpmd
  602130         40 tabrm
```

`tabrm` loaded `libtss2-tcti-qtpm.so`, which talks to `/dev/tpm0`. `tabrm` adds what a broker is for: it shares the TPM between many clients and swaps their keys and sessions in and out of the TPM's few slots.

Point `tpm2-tools` at the broker and ask the TPM for random bytes:

```bash
export TPM2TOOLS_TCTI=libtcti_tabrm.so.1
tpm2_getrandom --hex 16; echo
```

```
474b305c4ec5ec5c95cebe9c24fc77ea
```

(Your random bytes differ.)

The whole chain works: `tpm2-tools -> tabrm -> qtpmd -> TPM`.

---

## Measure your app into PCR 10
Duration: 3:00

A PCR starts at all zeros after a reset. It can only be changed by **extending** it:

```
PCR_new = SHA-256( PCR_old || measurement )
```

There is no command to set or undo a PCR. That is what makes it trustworthy: if the bad software is measured, the record of it stays until the next reset.

First look at what the firmware already measured, then read PCR 10, measure the app into it, and read it again:

```bash
tpm2_pcrread sha256:0,4
cat /data/qtpm/app.bin
tpm2_pcrread sha256:10
qtpm -t dev measure 10 /data/qtpm/app.bin /tmp/ev.jsonl
tpm2_pcrread sha256:10
cat /tmp/ev.jsonl
```

```
  sha256:
    0 : 0xE21B703EE69C77476BCCB43EC0336A9A1B2914B378944F7B00A10214CA8FEA93
    4 : 0x1EB9AA21337CC1FA31CE5F56900D7BF59B9DDA366823095AED06544CAA2557CA
controller-logic v1: max speed 0.50 m/s
  sha256:
    10: 0x0000000000000000000000000000000000000000000000000000000000000000
measured /data/qtpm/app.bin into PCR 10: f733cae84f6cba390874b87d16332339b3a8280768996485cbc7966a855bbd12
  sha256:
    10: 0xFA221469BC241F1E281AEC18492270CD730EADB035856348E08B128A8533E3C9
{"pcr":10,"digest":"f733cae84f6cba390874b87d16332339b3a8280768996485cbc7966a855bbd12","name":"/data/qtpm/app.bin"}
```

PCR 0 and PCR 4 are not zero: the BIOS (SeaBIOS) recorded measurements in them during boot, before QNX started. We got the same two values on every boot, with both Ubuntu QEMU 6.2 package revisions we tried; another QEMU version may give other values.

`f733…bd12` is the SHA-256 of `app.bin`, and `FA22…E3C9` is the new PCR value. You can check both on your Ubuntu host (in a second terminal):

```bash
cd ~/qtpm-lab
sha256sum app.bin
python3 -c "import hashlib; d=hashlib.sha256(open('app.bin','rb').read()).digest(); print(hashlib.sha256(bytes(32)+d).hexdigest())"
```

```
f733cae84f6cba390874b87d16332339b3a8280768996485cbc7966a855bbd12  app.bin
fa221469bc241f1e281aec18492270cd730eadb035856348e08b128a8533e3c9
```

`/tmp/ev.jsonl` is the event log: the list of what was measured. A remote verifier replays it to check the PCR value the TPM signs (see *Next steps*).

---

## Seal a secret to PCR 10
Duration: 4:00

Imagine this is the factory: the device is in its approved state, and you want to give it a network key that it should only be able to use in this state.

```bash
echo "factory-net-psk-7f3a91c2" > /tmp/netkey
tpm2_createprimary -Q -C o -G ecc -c /tmp/prim.ctx
tpm2_pcrread -Q -o /tmp/pcr10.bin sha256:10
tpm2_createpolicy -Q --policy-pcr -l sha256:10 -f /tmp/pcr10.bin -L /tmp/pcr10.policy
tpm2_create -Q -C /tmp/prim.ctx -L /tmp/pcr10.policy -i /tmp/netkey -u /tmp/seal.pub -r /tmp/seal.priv
tpm2_load -Q -C /tmp/prim.ctx -u /tmp/seal.pub -r /tmp/seal.priv -c /tmp/seal.ctx
rm /tmp/netkey
```

Step by step:

| Command | What it does |
|---|---|
| `tpm2_createprimary` | Creates a primary key in the owner hierarchy. Its private part never leaves the TPM; it wraps the objects below. |
| `tpm2_pcrread -o` | Saves the current PCR 10 value. |
| `tpm2_createpolicy --policy-pcr` | Computes a policy: "PCR 10 must equal this value". |
| `tpm2_create -i … -L …` | Seals the secret under the primary key with that policy. `seal.priv` is encrypted by the TPM and useless without it. |
| `tpm2_load` | Loads the sealed object into the TPM. |

The plain secret is deleted. Now, on a normal start, the device asks for it:

```bash
tpm2_unseal -c /tmp/seal.ctx -p pcr:sha256:10
```

```
factory-net-psk-7f3a91c2
```

The TPM checked PCR 10 against the policy and released the secret.

---

## Replace the app: the TPM refuses
Duration: 2:00

Now an attacker replaces the app with one that drives ten times faster, and it is measured when it starts:

```bash
cat /data/qtpm/app_v2.bin
qtpm -t dev measure 10 /data/qtpm/app_v2.bin /tmp/ev.jsonl
tpm2_pcrread sha256:10
tpm2_unseal -c /tmp/seal.ctx -p pcr:sha256:10
```

```
controller-logic v2: max speed 5.00 m/s
measured /data/qtpm/app_v2.bin into PCR 10: 02e4358826aff68a99ebca7d824f4d69b18fd128aedc3acf2e8361a01753db4f
  sha256:
    10: 0x5D10EAC41EED1C05E273AFE8E174533149CEF4F121AEA97761B9EFB5A959EEE0
ERROR: Esys_Unseal(0x99D) - tpm:session(1):a policy check failed
ERROR: Unable to run tpm2_unseal
```

`0x99D` is the TPM's answer: the policy session does not match, because PCR 10 is no longer the approved value. Software on QNX cannot fix that, even as root: there is no command to set PCR 10 back. Only a reset followed by measuring the approved app again brings the value back.

This is the core of how a device can keep a credential only while it runs approved software.

<aside class="negative">
In this lab you measured the app by hand, so you also see the limit: whoever can extend PCR 10 decides what gets measured. After a reboot, an attacker with root could run the modified app but measure the hash of the approved one, and the secret would unseal. A real system closes that gap by measuring from a component the attacker cannot change (the firmware or a verified boot image, before the app starts) and by limiting who may extend PCRs. Both are in <i>Next steps</i>.
</aside>

---

## Clean up
Duration: 1:00

Leave QEMU with **Ctrl-A**, then **X**. QEMU prints `QEMU: Terminated`. swtpm stops by itself when QEMU disconnects. Check on the host:

```bash
pgrep -a swtpm || echo "swtpm has stopped"
```

```
swtpm has stopped
```

If a `swtpm` line is listed instead (for example because QEMU never started), stop it with `kill` and that process ID. To boot again, start swtpm again first (the command in *Boot QNX with a virtual TPM*). The TPM state lives in `~/qtpm-lab/tpm`; delete that folder to start with a fresh TPM.

---

## Troubleshooting
Duration: 2:00

| What you see | What it means / what to do |
|---|---|
| `qemu-system-x86_64: -chardev socket,id=chrtpm,path=tpm/sock: Failed to connect to 'tpm/sock': No such file or directory` | swtpm is not running: it stops when QEMU exits. Start swtpm again (the command in *Boot QNX with a virtual TPM*), then QEMU. |
| `qtpmd: no TPM at 0xfed40000: …` | QEMU has no TPM device. Check the `-chardev … -tpmdev … -device tpm-tis` line, and that swtpm was running before QEMU started. |
| `qtpmd: map TIS window at 0xfed40000: … (needs PROCMGR_AID_MEM_PHYS)` | qtpmd must be started as root (it gives root up after start-up). |
| `slog2info` shows `tabrm: resource manager initialization failed` after `Can't load TCTI module … (Library cannot be found)` | `tabrm` could not load the TCTI named in `tabrm_qtpm.cfg`. Check that `/system/lib/libtss2-tcti-qtpm.so` is in the image and that `/dev/tpm0` exists before you start `tabrm`. |
| `ERROR: Esys_Unseal(0x99D) … a policy check failed` before you replaced the app | PCR 10 changed after sealing (for example `measure` ran twice). PCR 10 only goes back to zero after a reboot: reboot, measure `app.bin` once, and seal again. |

---

## Next steps
Duration: 2:00

You attached a TPM to QNX 8.0, served it with a resource manager, ran QNX's own TPM stack on it, and sealed a secret to measured software.

From here, in the [qtpm repository](https://github.com/lee2017-bit/qtpm):

- **Remote attestation.** Instead of trusting the device's own answer, an operator sends a random challenge and the TPM signs the PCRs together with it (`qtpm -t dev quote <nonce> 10`). `verifier/qtpm_verify.py` on the operator's PC checks the signature, the challenge, the event log and the known-good list. `tools/pc/demo.sh` runs the whole story in one boot.
- **Who may use the TPM.** `qtpmd -P` checks every TPM command against a QNX security policy (secpol) class `qtpm` (use, extend, quote, unseal, admin), so even a root process of an untrusted type cannot extend a PCR or get a quote. Together with measured boot (below), this closes the gap you saw in *Replace the app: the TPM refuses*. See `tools/pc/k3_secpol.sh`.
- **Measured boot.** Booted through UEFI (OVMF), the firmware measures the whole QNX boot image into PCR 4, before any QNX software runs. See `tools/pc/k2_uefi_pcr.sh`.

### Learn more

- [QNX Everywhere documentation](https://www.qnx.com/developers/docs/qnxeverywhere/index.html)
- [Driver Development Kit (DDK) guide](https://www.qnx.com/developers/docs/qnxeverywhere/com.qnx.doc.ddk/topic/about.html)
- [TCG TPM 2.0 Library specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/)
- [tpm2-tools](https://github.com/tpm2-software/tpm2-tools)
