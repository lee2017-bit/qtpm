### Inspiration
A machine controller runs the same logic for years. If someone quietly changes it, asking the controller is not proof: compromised software can answer anything. Stuxnet, uncovered in 2010, reprogrammed industrial controllers and hid the altered code from the engineers who checked them. The standard answer is hardware-rooted attestation with a TPM 2.0, a chip that many industrial PCs and controllers now ship. We wanted QNX 8.0 devices to be able to give that answer.

### What it does
- **qtpmd** — a QNX resource manager at `/dev/tpm0` that owns the TPM's TIS registers (`0xFED40000`), serialises commands, supports partial reads, `poll()` and `O_NONBLOCK`, then drops its abilities and runs as a non-root user.
- **libtss2-tcti-qtpm.so** — a standard TSS2 TCTI over `/dev/tpm0`. With it, the TPM broker that QNX SDP 8.0 itself ships (`tabrm`) and QNX's `tpm2-tools` run on a TIS TPM: `tpm2-tools → tabrm (/dev/tpmrm0) → libtss2-tcti-qtpm.so → qtpmd (/dev/tpm0) → TPM`.
- **Measurement and sealing** — the control logic is measured into PCR 10 when it loads; a plant network key sealed to that value is released on a normal start and refused after tampering (`Esys_Unseal(0x99D) … a policy check failed`).
- **Remote attestation** — the operator sends a fresh nonce; the TPM signs the PCRs; the host verifier checks: enrolled device key, TPM signature, quote structure, signer, freshness, event-log replay against the signed digest, and known-good software. Quotes also verify with the standard `tpm2_checkquote`.
- **QNX security policy (secpol)** — only the driver's type may map the TPM window (`mem_phys` range) and attach `/dev/tpm0`; qtpmd checks every TPM command against a custom permission class `qtpm` (use / extend / quote / unseal / admin). In secure mode a **root** process of type `intruder_t` cannot map the TPM, extend a PCR or get a quote. The policy in force is itself measured and attested: a device booted with a weaker policy is reported NOT TRUSTED.
- **UEFI measured boot** — booted as an EFI application under OVMF, the whole QNX IFS is measured into PCR 4: identical for the same image, different when one file inside the IFS changes.
- **Driver restart** — after `slay -9 qtpmd` and a restart, TPM state survives and `tabrm` recovers by itself through the TCTI's reconnect.

### How we built it
- Portable C core without a TSS library: TPM 2.0 command layer ([`src/tpm2_cmds.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/tpm2_cmds.c)) and the TIS FIFO protocol ([`src/tis.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/tis.c)), first validated on Linux against swtpm and QEMU's `tpm-tis` device model, then built with `qcc` for QNX.
- Driver model: the QNX Driver Development Kit (DDK) guide covers class libraries for char/UART, I2C, SPI, HID, touch, network and CAN, where a driver is a standalone executable and the class library puts a single-threaded resource manager in front of the driver's hardware-specific functions. There is no TPM class, so qtpmd follows the same model directly on SDP 8.0's resource-manager API: one standalone executable, a single-threaded resource manager at `/dev/tpm0`, and the TIS register protocol as the hardware-specific part.
- QNX parts: the resource manager ([`src/qtpmd.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/qtpmd.c)), device-memory mapping ([`src/regs_mmio.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/regs_mmio.c)), the TCTI ([`src/tcti_qtpm.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/tcti_qtpm.c)), and test images made with `mkqnximage` snippets (`tools/pc/k*.sh`).
- Every claim has a script that builds the image, boots QNX 8.0 in QEMU with swtpm on `tpm-tis`, reads the QNX serial console and prints `PASS`/`FAIL`. Raw logs are in [`docs/evidence/`](https://github.com/lee2017-bit/qtpm/tree/main/docs/evidence).
- One person, working with AI coding agents for implementation and test automation.

### QNX technologies used (where to look)
- Resource manager: `secpol_resmgr_attach`, `iofunc_*`, extended OCB, `io_write` / `io_read` / `io_notify` with `iofunc_notify_trigger`, single-threaded `dispatch_block` loop → [`src/qtpmd.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/qtpmd.c)
- Device memory: `mmap_device_memory` of the TIS window → [`src/regs_mmio.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/regs_mmio.c)
- Abilities: `procmgr_ability` deny+lock (MEM_PHYS, IO, INTERRUPT, PATHSPACE, SPAWN, …), `procmgr_daemon`, non-root → [`src/qtpmd.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/qtpmd.c) `drop_privileges()`
- Security policy: custom class `qtpm` (`secpol_get_permission`, `secpol_check_permission`), `mem_phys` range, `channel_connect`, `mount_point` → [`src/qtpmd.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/qtpmd.c) `setup_permissions()`, [`tools/pc/k3_secpol.sh`](https://github.com/lee2017-bit/qtpm/blob/main/tools/pc/k3_secpol.sh), [`docs/evidence/k3-enforce/`](https://github.com/lee2017-bit/qtpm/tree/main/docs/evidence/k3-enforce)
- QNX's own TPM stack (SDP package Security – TCG: `tabrm`, tpm2-tss, tpm2-tools) via a standard TCTI → [`src/tcti_qtpm.c`](https://github.com/lee2017-bit/qtpm/blob/main/src/tcti_qtpm.c), [`tools/pc/k5_qnx_stack.sh`](https://github.com/lee2017-bit/qtpm/blob/main/tools/pc/k5_qnx_stack.sh), [`docs/evidence/k5/`](https://github.com/lee2017-bit/qtpm/tree/main/docs/evidence/k5)
- Startup / boot: `mkqnximage` snippets, UEFI boot of the IFS, PCR 4 → [`tools/pc/k2_uefi_pcr.sh`](https://github.com/lee2017-bit/qtpm/blob/main/tools/pc/k2_uefi_pcr.sh), [`docs/evidence/k2/`](https://github.com/lee2017-bit/qtpm/tree/main/docs/evidence/k2)
- Toolchain: `qcc -Vgcc_ntox86_64`, `-lsecpol` → [`Makefile`](https://github.com/lee2017-bit/qtpm/blob/main/Makefile)

### Evidence that it runs on QNX 8.0
All runs: guest `QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64`.
- [`docs/evidence/demo/demo_output.txt`](https://github.com/lee2017-bit/qtpm/blob/main/docs/evidence/demo/demo_output.txt) — the narrated run: qtpmd and tabrm start, tpm2-tools reach the TPM, the key is unsealed, the logic is replaced, unseal is refused (0x99D); verifier TRUSTED / NOT TRUSTED / NOT TRUSTED.
- [`docs/evidence/k4/`](https://github.com/lee2017-bit/qtpm/tree/main/docs/evidence/k4) — `/dev/tpm0` device contract 11/11, 4 concurrent clients 20/20, non-root refused.
- [`docs/evidence/k3-enforce/`](https://github.com/lee2017-bit/qtpm/tree/main/docs/evidence/k3-enforce) — root `intruder_t`: TIS mapping, PCR_Extend and Quote denied by policy.
- [`docs/evidence/k2/`](https://github.com/lee2017-bit/qtpm/tree/main/docs/evidence/k2) — PCR 4 same for the same IFS, different after one file in the IFS changed.
- Dated summary: [`docs/RESULTS.md`](https://github.com/lee2017-bit/qtpm/blob/main/docs/RESULTS.md).

### Build and run
- **QNX version:** QNX SDP 8.0 (free non-commercial licence, QNX Everywhere), guest QNX 8.0.0; SDP package `com.qnx.qnx800.target.security.tcg` for `tabrm` / tpm2-tools.
- **Target:** QEMU 6.2 `qemu-system-x86_64` (`pc` machine, TCG or KVM), image from `mkqnximage --type=qemu --arch=x86_64`; TPM 2.0 emulator swtpm 0.6.3 on `-device tpm-tis`; UEFI test with OVMF 2022.02.
- **Toolchain:** `qcc -Vgcc_ntox86_64` (GCC 12.2.0 from the SDP), GNU make. Host: Ubuntu 22.04 (WSL2), Python 3 with `cryptography`.

```sh
sudo apt install build-essential python3 python3-cryptography qemu-system-x86 swtpm swtpm-tools ovmf
source ~/qnx800/qnxsdp-env.sh
make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64
tools/pc/demo.sh            # narrated end-to-end demo on QNX 8.0
tools/pc/k4_qnx_resmgr.sh   # /dev/tpm0 driver checks   (k0..k5: see README)
```

### Challenges we ran into
- QNX SDP 8.0 ships `tabrm`, tpm2-tss and tpm2-tools, but its driver framework needs a board-specific hardware module, and none for TIS was available to us, so `tabrm` stopped at start-up in QEMU. qtpm fills that bottom layer with documented interfaces only (a resource manager and a standard TCTI).
- Without the broker, transient objects filled the TPM's few slots (`0x902`); with `tabrm` on top this disappeared — a concrete reason for the layering.
- OVMF could not load the IFS at its stock load address; moving it to 64 MiB made UEFI boot work.
- Turning a recorded `secpolgenerate` policy into an enforced one that removes only the intruder's TPM rights ([`tools/pc/secpol_derive.py`](https://github.com/lee2017-bit/qtpm/blob/main/tools/pc/secpol_derive.py)).

### Accomplishments that we're proud of
QNX's own TPM tools running on a TIS TPM through a QNX-native driver; per-command TPM permissions enforced by secpol even against root; a sealed key that a tampered controller cannot release; and every step reproducible from one script with its raw log in the repository.

### What we learned
On QNX the natural shape of a driver is a resource manager plus policy: one process owns the hardware, everybody else goes through `/dev/tpm0` and secpol decides who may extend, quote or unseal.

### Prior art (and what is new)
QNX 7.x listed an experimental TPM component (later deprecated); QNX 8.0 ships `tabrm`, tpm2-tss and tpm2-tools without a public TIS hardware module; wolfTPM (GPLv3/commercial) supports QNX as a library linked into each application; on Linux, the kernel TPM driver, IMA and Keylime do measured boot and attestation. qtpm does not claim to be the first TPM code on QNX. What it adds is an open-source (Apache-2.0) TPM **system service** for QNX 8.0 — one owner process with policy-controlled, per-command access — that lets QNX's own TPM stack run on a TIS TPM, plus an end-to-end attestation flow.

### What's next
A discrete TPM chip on real hardware (SPI) and aarch64; firmware-measured policy (UEFI + secure policy + golden PCR 4 in one run); a CRB transport for firmware TPMs.

### Created during the submission period
All work was done after the submission period opened (2026-11-02; it closes 2026-12-15). The dated results log ([`docs/RESULTS.md`](https://github.com/lee2017-bit/qtpm/blob/main/docs/RESULTS.md)) starts with the first QNX run on 2026-11-14, and the repository's first commit is dated 2026-11-15.
