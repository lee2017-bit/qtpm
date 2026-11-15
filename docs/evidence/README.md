# Evidence: raw logs of the runs on QNX 8.0

Copied unchanged from the test harness output, except that host paths, the host name and the
local user name were replaced (`~`, `<host>`, `user`) and carriage returns / terminal escapes
were stripped from the serial consoles. `serial*.log` is the QNX console captured by QEMU;
`*_report.txt` is the full output of the script; `verify*.log` is the host verifier.

All runs: QNX SDP 8.0, guest `QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64`, QEMU 6.2 (TCG),
swtpm 0.6.3 on QEMU's `tpm-tis` device. See [`../RESULTS.md`](../RESULTS.md) for the dated summary.

| Folder | Script | Date | Result line | What to look at |
|---|---|---|---|---|
| [`demo/`](demo/) | `tools/pc/demo.sh` | 2026-11-15 | `DEMO RESULT: as expected` | `demo_output.txt`: the whole narrated run (QNX console + verifier) |
| [`k0/`](k0/) | `tools/pc/k0_qnx_tpm.sh` | 2026-11-14 | `K0 RESULT: PASS` | qtpm CLI over raw TIS on QNX; `verify.log` TRUSTED |
| [`k1/`](k1/) | `QFIM=no tools/pc/k1_tcg_recon.sh` | 2026-11-15 | (recon) | which TPM pieces QNX SDP 8.0 ships; `tabrm` cannot reach a TIS TPM on its own |
| [`k2/`](k2/) | `tools/pc/k2_uefi_pcr.sh` | 2026-11-15 | `K2 RESULT: PASS` | `A1.pcr` = `A2.pcr` ≠ `B.pcr` in PCR4 (UEFI measured the IFS) |
| [`k3-gen/`](k3-gen/) | `PHASE=gen tools/pc/k3_secpol.sh` | 2026-11-15 | (policy recorded) | `generated.pol`, recorded by `secpolgenerate` |
| [`k3-enforce/`](k3-enforce/) | `PHASE=enforce tools/pc/k3_secpol.sh` | 2026-11-15 | `K3 RESULT: PASS (14/14)` | root `intruder_t` denied TIS / extend / quote; `enforce.pol`; policy attested TRUSTED |
| [`k3-lax/`](k3-lax/) | `PHASE=lax tools/pc/k3_secpol.sh` | 2026-11-15 | `K3 lax RESULT: PASS` | weaker policy → `verify.log` NOT TRUSTED |
| [`k4/`](k4/) | `tools/pc/k4_qnx_resmgr.sh` | 2026-11-15 | `K4 RESULT: PASS` | `/dev/tpm0` contract 11/11, concurrency, non-root denied, quote TRUSTED |
| [`k5/`](k5/) | `tools/pc/k5_qnx_stack.sh` | 2026-11-15 | `K5 RESULT: PASS` | QNX `tabrm` + tpm2-tools on qtpm, unseal refused after tamper (0x99D), 4 verifier scenarios, driver restart |
