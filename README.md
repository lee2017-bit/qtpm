# qtpm — a TPM 2.0 driver and remote attestation for QNX OS 8.0

**Demo video (2:48):** https://youtu.be/bsky76ox15U

**Codelab (step by step, about 40 min):** [Give QNX 8.0 a TPM: seal a secret to your app on QEMU](docs/codelab/qnx-tpm-seal-qemu/)

**Was this machine controller changed since we installed it?** Asking the controller is
not proof: compromised software can answer anything. qtpm lets a QNX 8.0 device answer
with a signature from its TPM 2.0, a security chip that many industrial PCs and
controllers now ship. qtpm records a fingerprint of the control logic in the TPM when it
loads; an operator's verifier sends a random challenge and gets back a signed record it
can check: right device, fresh answer, untouched record, only known-good software. The
TPM's private key never leaves the chip, and its records can be extended but not
rewritten by software.

> QNX Global Hackathon entry (Low-level Software). Everything below ran on **QNX 8.0 in QEMU
> (x86_64) with a TPM 2.0 emulator (swtpm) on QEMU's `tpm-tis` device**; the raw logs are in
> [`docs/evidence/`](docs/evidence/) and the dated log is [`docs/RESULTS.md`](docs/RESULTS.md).
> Not done yet: real hardware with a discrete TPM chip, and aarch64. This README only states what has been run.

![qtpm on QNX 8.0: tpm2-tools -> tabrm -> libtss2-tcti-qtpm.so -> qtpmd (/dev/tpm0) -> TPM, secpol checks per command, operator verifier](docs/architecture.png)

## What runs today

| Part | Status | Evidence |
|---|---|---|
| TPM 2.0 command layer (Startup, SelfTest, GetRandom, PCR_Read, PCR_Extend, CreatePrimary, Quote, FlushContext), portable C, no TSS library | Runs against swtpm | PCR values cross-checked with tpm2-tools and an independent SHA-256 computation |
| TIS FIFO driver (locality, commandReady, burstCount, tpmGo, dataAvail), polling | Runs against **QEMU's tpm-tis device model** in a Linux test guest via `/dev/mem` (stand-in for `mmap_device_memory()`) | `tests/qemu_linux_tis.sh` |
| Remote attestation verifier (ECDSA P-256 quote, nonce, PCR replay, allowlist) | Runs on the host | `tests/test_attestation.sh`: normal boot TRUSTED; modified logic, forged log, replayed answer and cloned device each NOT TRUSTED |
| Interoperability: quotes verify with the standard `tpm2_checkquote` (tpm2-tools) | Done on the host | wrong nonce is rejected |
| QNX 8.0 build (`qcc`) and run on QNX in QEMU (TCG) with swtpm on `tpm-tis` | Runs: info, startup, random, pcrread, measure, quote; host verifier TRUSTED | `tools/pc/k0_qnx_tpm.sh`, 2026-11-14 (`docs/RESULTS.md`) |
| `qtpmd`: resource manager at `/dev/tpm0` (one owner of the TIS window, single-threaded dispatch, length checks, per-open responses, partial reads, `poll`/`O_NONBLOCK`, EBUSY; drops abilities and runs as non-root) | Runs on QNX in QEMU: quote through `/dev/tpm0` verifies TRUSTED; 4 concurrent clients 20/20; device contract 11/11; non-root clients refused | `tools/pc/k4_qnx_resmgr.sh`, `tests/dev_contract.c`, 2026-11-15 |
| `libtss2-tcti-qtpm.so`: standard TSS2 TCTI over `/dev/tpm0`, so **QNX's own `tabrm` broker and tpm2-tools run on qtpm** (`tpm2-tools → tabrm → TCTI → qtpmd → TIS`) | Runs on QNX in QEMU: getrandom, pcrread, getcap through tabrm; reconnects after a qtpmd restart | `tools/pc/k5_qnx_stack.sh`, 2026-11-15 |
| Sealing: factory network key sealed to PCR10 with QNX's tpm2-tools; released only while the measured logic is unchanged | Runs on QNX in QEMU: unseal before tamper returns the key; after the tampered logic is measured, `0x99D policy check failed` | `tools/pc/k5_qnx_stack.sh` |
| Tamper scenarios with quotes taken **on QNX** | good TRUSTED; tampered logic, forged log, replayed answer NOT TRUSTED | `tools/pc/k5_qnx_stack.sh` |
| Driver restart | TPM state survives `slay -9 qtpmd` + restart; tabrm recovers by itself | `tools/pc/k5_qnx_stack.sh` |
| **secpol**: only `qtpmd_t` may map the TIS window (`mem_phys` range) and attach `/dev/tpm0`; `/dev/tpm0` mode from a `mount_point` rule; per-command permissions (custom class `qtpm`: use/extend/quote/unseal/admin) checked in qtpmd | Runs on QNX in QEMU in secure mode: a **root** process of type `intruder_t` cannot map TIS, cannot extend PCRs or quote; GetRandom allowed | `tools/pc/k3_secpol.sh` (gen → `secpol_derive.py` → enforce), 2026-11-15 |
| Attesting the security state: policy in force measured into PCR11 and quoted with the app | strict policy TRUSTED; device booted with a weaker policy NOT TRUSTED (`unknown /proc/boot/secpol.bin`) | `tools/pc/k3_secpol.sh` (enforce, lax) |
| UEFI measured boot: QNX IFS booted as an EFI application under OVMF + swtpm | PCR4 is reproducible for the same IFS and changes when one file inside the IFS changes (needs IFS load address 64 MiB with Ubuntu's OVMF) | `tools/pc/k2_uefi_pcr.sh`, 2026-11-15 |
| Policy measured by firmware (UEFI + secure policy + PCR4 golden in one run), QNX on real hardware with a discrete TPM, aarch64 | *not done* | — |

## Prior art (read this first)

- **QNX itself**: SDP 7.0/7.1 release notes listed an experimental TPM component and QFIM
  (QNX Framework for Integrity Measurement); the 7.0 TPM was later deprecated. QNX 8.0's
  `mkqnximage` has `--tcg` and `--qfim` options for a TCG software stack that the public
  8.0 documentation does not describe. Checked on an SDP 8.0 install (`tools/pc/k1_tcg_recon.sh`,
  `docs/RESULTS.md`): it ships the TPM broker `tabrm` (`/dev/tpmrm0`), tpm2-tss, tpm2-tools and a
  driver framework (`tcti_tpm_driver_base.so`) that loads a board-specific hardware module; no hardware
  module for TIS (or CRB) was available to us, so in QEMU `tabrm` stops at start-up. QFIM needs a
  non-public package.
- **wolfTPM** (GPLv3 or commercial) has supported QNX since 2021 as a library linked into
  each application: an SPI transport for the QNX 7 SPI master, and a custom I/O callback
  that can reach a memory-mapped TIS TPM (every client process then maps the registers itself).
- **tpm2-tss / tpm2-tools** contain QNX build support; on Linux, the kernel TPM driver,
  IMA and Keylime provide measured boot and remote attestation in production.

qtpm does not claim to be the first TPM code on QNX. Its goal is an open-source
(Apache-2.0) TPM *system service* for QNX 8.0: one owner process (`qtpmd`, a resource manager at
`/dev/tpm0`) with serialized, policy-controlled use (secpol), the missing bottom layer that lets
QNX's own TPM broker and tools run on a TIS TPM, plus an end-to-end
attestation flow that standard tools (`tpm2_checkquote`) can verify.

## Layout

```
include/qtpm/   transport.h  tpm2.h  tis.h
src/            tpm2_cmds.c (commands)  tis.c (FIFO protocol)  regs_mmio.c (QNX/Linux mapping)
                qtpmd.c (QNX resource manager /dev/tpm0, secpol checks)  transport_dev.c (client side)
                tcti_qtpm.c (libtss2-tcti-qtpm.so, standard TCTI for tabrm / tpm2-tools)
                sha256.c  transport_swtpm.c (host test transport)
tools/qtpm.c    CLI: info | startup | random | pcrread | measure | quote   (-t tis | dev | swtpm)
tools/pc/       demo.sh (narrated demo)  k0 (qtpm on QNX)  k1 (QNX TCG stack recon)  k2 (UEFI PCR4)
                k3 (secpol)  k4 (/dev/tpm0)  k5 (tabrm + tpm2-tools, seal, tamper, restart)  secpol_derive.py
verifier/       qtpm_verify.py (enroll | golden | verify)
tests/          test_attestation.sh  qemu_linux_tis.sh  dev_contract.c
docs/RESULTS.md dated log of every run
docs/evidence/  raw reports and QNX serial consoles of those runs
```

## How qtpm uses QNX

| QNX feature | Where |
|---|---|
| Resource manager (`secpol_resmgr_attach`, `iofunc_*`, extended OCB, `io_write`/`io_read`/`io_notify` with `iofunc_notify_trigger`, single-threaded `dispatch_block` loop) | [`src/qtpmd.c`](src/qtpmd.c) |
| Device memory mapping of the TIS window (`mmap_device_memory`) | [`src/regs_mmio.c`](src/regs_mmio.c) |
| Privilege drop with abilities (`procmgr_ability` deny+lock: MEM_PHYS, IO, INTERRUPT, PATHSPACE, SPAWN, ...), `procmgr_daemon`, run as non-root | [`src/qtpmd.c`](src/qtpmd.c) `drop_privileges()` |
| Security policies: custom permission class `qtpm` (`secpol_get_permission`, `secpol_check_permission`), `mem_phys` range, `channel_connect`, `mount_point` for `/dev/tpm0` | [`src/qtpmd.c`](src/qtpmd.c) `setup_permissions()`, [`tools/pc/k3_secpol.sh`](tools/pc/k3_secpol.sh), [`tools/pc/secpol_derive.py`](tools/pc/secpol_derive.py) |
| QNX's own TPM stack (SDP package Security - TCG: `tabrm`, tpm2-tss, tpm2-tools) driven through a standard TCTI | [`src/tcti_qtpm.c`](src/tcti_qtpm.c), [`tools/pc/k5_qnx_stack.sh`](tools/pc/k5_qnx_stack.sh) |
| System images with `mkqnximage` snippets (`system_files`, `data_files`, `post_start`, `secpolused`, `definitions`), UEFI boot of the IFS | `tools/pc/k*.sh`, [`tools/pc/k2_uefi_pcr.sh`](tools/pc/k2_uefi_pcr.sh) |
| QNX toolchain: `qcc -Vgcc_ntox86_64`, `-lsecpol` | [`Makefile`](Makefile) |

## Build

```sh
make                                                # host build (tests against swtpm)
source ~/qnx800/qnxsdp-env.sh
make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64  # QNX 8.0 x86_64: qtpm, qtpmd, libtss2-tcti-qtpm.so, dev_contract
```

## Run it on QNX 8.0 (QEMU x86_64)

What we used:

| | |
|---|---|
| QNX | QNX SDP 8.0 (free non-commercial licence from QNX Everywhere); guest reports `QNX 8.0.0 2026/10/30 x86pc x86_64`. The SDP package `com.qnx.qnx800.target.security.tcg` (tabrm, tpm2-tss, tpm2-tools) is needed for `demo.sh`, K5 and K3; it was installed in our SDP |
| Toolchain | `qcc -Vgcc_ntox86_64` (GCC 12.2.0 from the SDP), GNU make |
| Target | QEMU 6.2 `qemu-system-x86_64`, `pc` machine, TCG (KVM is used when available), 1 GiB, image built with `mkqnximage --type=qemu --arch=x86_64`. TPM: swtpm 0.6.3 attached as `-device tpm-tis` (MMIO at 0xFED40000). UEFI test: Ubuntu OVMF 2022.02 |
| Host | Ubuntu 22.04 (we used WSL2), Python 3 with `cryptography` for the verifier |

```sh
sudo apt install build-essential python3 python3-cryptography qemu-system-x86 swtpm swtpm-tools ovmf
# QNX SDP 8.0 installed at ~/qnx800 (or set QNX_SDP=...)
tools/pc/demo.sh       # narrated demo: QNX boots, seals a key, attests, is attacked; verifier verdicts
```

Each script builds qtpm with `qcc`, builds a QNX image with `mkqnximage` (qtpm and the
test steps go in through local snippets), boots it in QEMU with swtpm, reads the results
from the serial console, and checks quotes with the host verifier. Every check prints
`ok`/`FAIL`, and the last line is `Kn RESULT: PASS` or `FAIL`. Logs go to `~/qtpm-k0/<test>-<time>/`
(env `WORK`). One boot takes about 15-60 s in TCG; the first image build takes longer.

| Script | What it checks |
|---|---|
| `tools/pc/k0_qnx_tpm.sh` | qtpm CLI on QNX over the raw TIS window: startup, random, pcrread, measure, quote; host verifier TRUSTED |
| `tools/pc/k4_qnx_resmgr.sh` | `qtpmd` at `/dev/tpm0`: quote through the device, 4 concurrent clients, malformed writes refused, `/dev/tpm0` contract (`tests/dev_contract.c`, 11 checks), non-root clients refused |
| `tools/pc/k5_qnx_stack.sh` | QNX `tabrm` + tpm2-tools on qtpm, sealing to PCR10 and refusal after tamper, 4 verifier scenarios with quotes from QNX, driver kill/restart |
| `tools/pc/k2_uefi_pcr.sh` | UEFI boot (OVMF): PCR4 is the same for the same IFS and changes when one file inside the IFS changes |
| `PHASE=gen tools/pc/k3_secpol.sh` | secpol develop mode: records what each type needs (`secpolgenerate`) |
| `python3 tools/pc/secpol_derive.py ~/qtpm-k0/secpol/generated.pol ~/qtpm-k0/secpol/enforce.pol` | removes only the intruder's TPM rights from the recorded policy |
| `PHASE=enforce tools/pc/k3_secpol.sh` | secure mode: a root process of type `intruder_t` cannot map TIS, extend or quote; the policy in force is attested (PCR11) and verifies TRUSTED |
| `PHASE=lax tools/pc/k3_secpol.sh` | the same device booted with the weaker recorded policy is reported NOT TRUSTED |
| `tools/pc/k1_tcg_recon.sh` | inventory of the TPM support that QNX SDP 8.0 itself ships (no pass/fail) |

Using it on a QNX target by hand:

```sh
qtpmd -S -U 98:98 -g 40 -m 0660          # driver; -S: Startup+SelfTest, -P: secpol checks, -p: TIS base
tabrm -C /system/etc/tabrm_qtpm.cfg       # QNX broker on qtpm (config: tools/pc/k5_qnx_stack.sh)
TPM2TOOLS_TCTI=libtcti_tabrm.so.1 tpm2_getrandom --hex 16
qtpm -t dev measure 10 /path/to/logic.bin /data/events.jsonl
qtpm -t dev quote <nonce-hex> 10 > quote.json     # verify on the host: verifier/qtpm_verify.py
```

## Try it on a Linux host (no QNX needed)

```sh
sudo apt install swtpm swtpm-tools python3-cryptography qemu-system-x86 busybox-static
make && tests/test_attestation.sh   # six attestation scenarios
tests/qemu_linux_tis.sh             # TIS driver against QEMU's tpm-tis
```

## Design notes

- The command layer never sees the bus. A transport (`transport.h`) moves one command
  and one response; the TIS transport speaks the PC Client PTP FIFO protocol over
  register accessors, so the same code runs on QNX (`mmap_device_memory`) and in the
  Linux test guest (`/dev/mem`).
- The attestation key is a restricted ECC P-256 primary key in the endorsement
  hierarchy. The same template on the same TPM yields the same key, so a device is
  enrolled once (at the factory) and recognised afterwards.
- Measurements go to PCR 10; PCRs 0–7 remain the firmware's.

## License

Apache-2.0. See [LICENSE](LICENSE).
