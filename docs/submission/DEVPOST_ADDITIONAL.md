# Devpost "Additional info" answers (for judges and organizers)

## Build and run instructions: QNX version, target (hardware or QEMU), and toolchain used

QNX version: QNX SDP 8.0 (QNX Everywhere, free non-commercial licence). Guest reports "QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64". The SDP package com.qnx.qnx800.target.security.tcg (tabrm, tpm2-tss, tpm2-tools) is used for the full demo.
Target: QEMU 6.2 qemu-system-x86_64 (pc machine, TCG or KVM), image built with mkqnximage --type=qemu --arch=x86_64; TPM 2.0 emulator swtpm 0.6.3 on -device tpm-tis; UEFI test with OVMF 2022.02. No physical hardware.
Toolchain: qcc -Vgcc_ntox86_64 (GCC 12.2.0 from the SDP), GNU make. Host: Ubuntu 22.04 (WSL2), Python 3 with cryptography for the host verifier.

Steps:
1. sudo apt install build-essential python3 python3-cryptography qemu-system-x86 swtpm swtpm-tools ovmf
2. source ~/qnx800/qnxsdp-env.sh
3. make CC="qcc -Vgcc_ntox86_64" OUT=build/qnx-x86_64
4. tools/pc/demo.sh — builds the image, boots QNX 8.0 in QEMU with swtpm, runs the narrated demo and prints the verifier verdicts.
5. tools/pc/k4_qnx_resmgr.sh, k3_secpol.sh, k5_qnx_stack.sh, k2_uefi_pcr.sh — individual checks, each prints PASS/FAIL. Raw logs of our runs: docs/evidence/. Details: README.

## Explain how your project meets the main technology requirement

qtpm runs on QNX 8.0 (QNX OS 8.0.0 x86_64 in QEMU, with a TPM 2.0 emulator on the TIS interface). QNX products used and where to look (video times refer to https://youtu.be/bsky76ox15U):

- QNX SDP 8.0 / qcc: every binary is cross-compiled with qcc -Vgcc_ntox86_64 (Makefile).
- Resource manager framework (Neutrino message passing): qtpmd attaches /dev/tpm0 with secpol_resmgr_attach; write = one TPM command, read = its response, poll() via io_notify; single-threaded dispatch loop. src/qtpmd.c: main(), io_write(), io_read(), io_notify(). Video 0:58–1:22 (qtpmd starts, /dev/tpm0 and /dev/tpmrm0 appear).
- Device memory: mmap_device_memory of the TIS window at 0xFED40000. src/regs_mmio.c: map_window().
- Process abilities: procmgr_ability deny+lock, then runs as a non-root user. src/qtpmd.c: drop_privileges(); demo log line "uid now 98".
- QNX security policy (secpol): custom permission class "qtpm" checked for every TPM command (use / extend / quote / unseal / admin). src/qtpmd.c: setup_permissions(), perm_of(); tools/pc/k3_secpol.sh; docs/evidence/k3-enforce/k3_report.txt. Video 2:05–2:20 (a root process of type intruder_t is denied).
- QNX's own TPM stack from the SDP (Security – TCG: tabrm broker, tpm2-tss, tpm2-tools) runs on qtpm through our standard TCTI libtss2-tcti-qtpm.so. src/tcti_qtpm.c. Video 1:23–1:49 (key sealed with tpm2-tools, released on a normal start, refused with 0x99D after the logic is replaced).
- mkqnximage and UEFI boot: test images; the whole IFS is measured into PCR 4. tools/pc/k2_uefi_pcr.sh, docs/evidence/k2/. Video 2:21–2:34.
- Remote attestation: quotes signed on QNX, checked by the host verifier (verifier/qtpm_verify.py). Video 1:50–2:04; docs/evidence/demo/demo_output.txt.

The driver follows the QNX DDK driver model (standalone executable, single-threaded resource manager, hardware-specific part = the TIS register protocol); the DDK has no TPM class, so it is written directly on the resource-manager API.

## Which AI tools have you leveraged while working on this project?

Claude Code (Anthropic) as a coding agent: implementation, QNX build and test automation, documentation and building the demo video. Piper TTS (open source, runs offline) for the video narration. faster-whisper (Whisper) to check that the narration is intelligible.

## Link to your codelab (Best Codelab / Tutorial only)

https://lee2017-bit.github.io/qtpm/qnx-tpm-seal-qemu/

(Source: https://github.com/lee2017-bit/qtpm/tree/main/docs/codelab/qnx-tpm-seal-qemu — written 2026-12-08, verified on QNX 8.0 in QEMU the same day; run log in verification/.)
