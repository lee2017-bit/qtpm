# qtpm results log

Only things that actually ran are recorded here. Each entry: date, command, what was observed.

## 2026-11-14 — K0: qtpm on QNX 8.0 (QEMU TCG + swtpm) — PASS

- Command: `tools/pc/k0_qnx_tpm.sh`
- QNX 8.0.0 x86_64 in QEMU (TCG, no KVM) with swtpm on `tpm-tis`.
- `qtpm info/startup/random/pcrread/measure/quote` succeeded; host verifier result TRUSTED.
- Report: `~/qtpm-k0/report-20261114-234936/`

## 2026-11-15 — K1: QNX's own TCG stack in SDP 8.0 (recon)

- Commands: `tools/pc/k1_tcg_recon.sh` (first run, `--qfim=yes`), then `QFIM=no tools/pc/k1_tcg_recon.sh`.
- Report: `~/qtpm-k0/k1-20261115-001004/k1_report.txt`

### What the installed SDP contains (x86_64)
- Present (upper half): `sbin/tabrm` (TPM access broker / resource manager, registers `/dev/tpmrm0`),
  `lib/dll/tabrm_rm_mod_intel.so` (RM module, built from tpm2-abrmd), client TCTI `libtcti_tabrm.so`,
  tpm2-tss `libtss2-{esys,sys,mu,rc,tctildr}.so`, `libtss2_helper.so`, headers under `usr/include/{tss2,tabrm,tss2_helper}`,
  100 `tpm2_*` tools, `etc/sample_tabrm*.cfg`.
- `tabrm` loads a lower TCTI module (`-t <file>`, default `libtabrm_tcti_mod.so`) through the standard `Tss2_Tcti_Info` interface.
- Missing (lower half, i.e. anything that reaches a TPM): `libtabrm_tcti_mod.so`, `libtcti_tpm_driver_base.so`,
  `tpm_mod_crb.so`, any TIS module, `libtcti_tpm_dev.so`, `libtcti_ibmswtpm2.so`, `libibmtss.so`, `tabrmshare`.

### mkqnximage
- `--qfim=yes` rejected: requires the "Internal - Security - Framework for Integrity Measurement (QFIM)" package (not public).
- `--tcg=cmdline` accepted. Its template configures `tabrm` with `libtcti_ibmswtpm2.so.1` (software TPM simulator) and mentions,
  commented out, a "TPM driver framework" (`libtcti_tpm_driver_base.so.1` + board driver, e.g. `tpm_mod_crb.so` for CRB devices).

### Boot (QEMU TCG + swtpm on tpm-tis)
- `tabrm` starts, then fails: `Can't load TCTI module libtcti_ibmswtpm2.so.1 (Library cannot be found)` →
  `resource manager initialization failed`. No `/dev/tpmrm0`.
- In the same image `qtpm -t tis info` / `random 8` work: `vendor 0x1014 device 0x0001 rev 0x01 interface_id 0x00082100`.

### Conclusion (positioning)
- Case (a): QNX ships the broker and tools but, in this SDP, no lower layer that talks to a TIS TPM.
  qtpm's target: `/dev/tpm0` (qtpmd) + a lower TCTI module for `tabrm`, so QNX's own `tabrm` and `tpm2-tools` run on top of qtpm.
- Not yet checked: whether 8.0.x updates in QNX Software Center add the driver framework / a TIS module.
  The template comment only names a CRB module.

## 2026-11-15 — QNX Software Center check (read-only)

- `qnxsoftwarecenter_clt -listUpdates` → `no updates`. Installed `com.qnx.qnx800.target.security.tcg/0.3.0.00600T202507302003L` is the newest listed.
- `-listAccessible` shows one TPM package that is accessible but **not installed**:
  `com.qnx.qnx800.target.security.tcg.tpm.driver.base=0.3.0.00600T202507302003L` (likely the "TPM driver framework" named in the mkqnximage template).
- Its file list could not be read without myQNX sign-in. Whether it contains a TIS module or only CRB is unknown until installed.
- Listings saved in `~/qtpm-k0/qsc-20261115-001455/`.
- 2026-11-15 00:25 install attempt (`-installPackage ...tcg.tpm.driver.base`, CLI without myQNX sign-in) failed:
  `HttpUnauthorizedException: Request requires authorization` on the package download (dependency `com.qnx.qnx800.osr.libyuv` also). Nothing was installed.
- 2026-11-15 retry with myQNX sign-in: installed `tcg.tpm.driver.base/0.3.0.00600T202507302003L` (+ `osr.libyuv`).
  New files: `x86_64/lib/dll/tcti_tpm_driver_base.so` (and aarch64le), `etc/sample_tcti_tpm_driver_base.cfg`. Nothing else.
  - It is a TCTI module ("TPM 2.0 driver as a TCTI module", exports `Tss2_Tcti_Info`) that `dlopen`s a board HW module,
    default `tpm_mod.so`, via a private entry point `tpm_mod_if_exchange` (versioned, no public header; needs
    init/fini/command_send/response_receive/command_cancel/get_status/...).
  - No HW module is shipped in any package visible to this account: no TIS, no CRB.
  - So on QEMU x86 (tpm-tis) the QNX stack still cannot reach a TPM. Not booted: without a HW module it can only fail.

### Updated conclusion
- Still case (a). qtpm fills the missing bottom with **documented** interfaces only (no reverse-engineering of the private HW-module ABI):
  `tpm2-tools → libtcti_tabrm → tabrm (/dev/tpmrm0) → libtss2-tcti-qtpm.so (standard TCG TCTI) → /dev/tpm0 (qtpmd) → TIS MMIO`.
- Fair wording for the README: "QNX 8.0 ships the TPM broker, TSS and tools, and a driver framework that needs a board HW module;
  no TIS module is publicly available. qtpm provides a TIS driver as a resource manager and a standard TCTI so the QNX stack runs on it."

## 2026-11-15 — K4: qtpmd (`/dev/tpm0` resource manager) on QNX 8.0 — PASS

- Command: `tools/pc/k4_qnx_resmgr.sh` (QEMU TCG + swtpm on tpm-tis; host regression first: ALL SCENARIOS AS EXPECTED).
- Report: `~/qtpm-k0/k4-20261115-004919/k4_report.txt`. QNX build with qcc: no warnings.
- Guest: `QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64`.
- `qtpmd -S -v -U 98:98`: maps the TIS window, sends Startup(CLEAR)+SelfTest, registers `/dev/tpm0`
  (`crw------- root root`), drops abilities (MEM_PHYS, IO, INTERRUPT, PATHSPACE, MEM_ADD, MEM_PEER, FORK, SPAWN, SETUID, SETGID; locked)
  and runs as uid 98 (`pidin`: uid 98).
- Via `qtpm -t dev` (every command through `/dev/tpm0`): random 16, pcrread 10, measure 10 `/data/qtpm/app.bin`, quote → host verifier
  `VERDICT: TRUSTED` (all 7 checks PASS).
- 4 concurrent clients × 5 GetRandom: 20/20 ok. qtpmd's log shows one command at a time from different pids.
  (The single-threaded dispatch loop is what serialises; the test shows no failure under concurrency.)
- Malformed writes refused: 6-byte write → rc 1; 10-byte command whose header size ≠ length → `Invalid argument`.
- Non-root client (`on -u 100:100`): `/dev/tpm0` refused (open fails); raw TIS also refused (mapping fails without MEM_PHYS).
  CLI messages are generic ("I/O error", "no TPM found") — to be made precise.
- Quote needed one TPM-requested retry (`TPM_RC_RETRY` 0x922), handled by the command layer.
- Not tested yet: `poll()`/`O_NONBLOCK`, partial reads by a client, secpol policy (so far plain POSIX mode bits).

## 2026-11-15 — K4 rerun: `/dev/tpm0` device contract + explicit permission errors — PASS

- Command: `tools/pc/k4_qnx_resmgr.sh`. Report: `~/qtpm-k0/k4-20261115-005700/k4_report.txt`. Quote via `/dev/tpm0`: `VERDICT: TRUSTED`.
- New `tests/dev_contract.c` run on QNX against qtpmd, 11/11 ok:
  idle read → 0; idle poll → POLLOUT only (0x2); O_NONBLOCK idle read → EAGAIN; 4097-byte write → EINVAL;
  GetRandom write → 12; poll after write → POLLIN|POLLOUT (0x3); second write before read → EBUSY;
  other open file sees no response (read 0); partial reads 4+6+10 = one 20-byte response, rc 0;
  after full read → no POLLIN, read 0; next command works.
- Non-root client now reports the cause: `/dev/tpm0` → `permission denied`; raw TIS → `permission denied` (new `QTPM_E_PERM`).
- All earlier K4 checks still ok (concurrency 20/20, malformed writes refused, qtpmd uid 98).

## 2026-11-15 — K5: QNX's own TCG stack on qtpm, sealing, tamper scenarios, driver restart — PASS

- Command: `tools/pc/k5_qnx_stack.sh` (one boot, QEMU TCG + swtpm on tpm-tis). Report: `~/qtpm-k0/k5-20261115-013526/k5_report.txt`.
- New: `src/tcti_qtpm.c` → `libtss2-tcti-qtpm.so`, a standard TSS2 TCTI (`Tss2_Tcti_Info`) over `/dev/tpm0`.
- Stack that ran: `tpm2-tools (QNX SDP) → libtcti_tabrm → tabrm (/dev/tpmrm0, uid 40) → libtss2-tcti-qtpm.so → /dev/tpm0 (qtpmd, uid 98) → TIS`.
  `/dev/tpm0` is `crw-rw---- root 40`: only root and tabrm's group may open it.
- Via tabrm: `tpm2_getrandom`, `tpm2_pcrread sha256:4,10`, `tpm2_getcap properties-fixed` ok. Directly via the qtpm TCTI: `tpm2_getrandom` ok.
- Sealing with QNX's tpm2-tools through tabrm: `createprimary` (ECC, owner) → `pcrread`/`createpolicy --policy-pcr sha256:10` →
  `create` (sealed "factory network key") → `load` → `unseal -p pcr:sha256:10` returns the key.
  After the tampered logic is measured into PCR10: `Esys_Unseal(0x99D) - tpm:session(1):a policy check failed`. Key not released.
- Quotes taken on QNX, checked on the host verifier: good boot TRUSTED; tampered logic NOT TRUSTED; forged log (tampered load hidden)
  NOT TRUSTED; replayed answer (old quote, new nonce) NOT TRUSTED. 4/4 as expected.
- Driver restart: `slay -9 qtpmd` → clients fail; restart qtpmd → `qtpm -t dev` works, PCR10 unchanged (TPM state survives).
  **Limitation found:** tabrm does not recover by itself after qtpmd restarts (`tcti:IO failure`); restarting tabrm fixes it.
- Observation from a first, faulty run (test bug: TPM2TOOLS_TCTI leaked to later commands, so tools bypassed tabrm and talked to
  `/dev/tpm0` directly): `tpm2_load` and qtpm's own CreatePrimary failed with `0x902 out of memory for object contexts`.
  Without the broker, transient objects pile up in the TPM's few slots — the reason the tabrm layer matters.

## 2026-11-15 — K2: UEFI measured boot of the QNX IFS (11/17 gate) — PASS

- Command: `tools/pc/k2_uefi_pcr.sh`. Report: `~/qtpm-k0/k2-20261115-021620/k2_report.txt`.
- `mkqnximage --boot-mode=uefi` builds the IFS itself as an EFI application (`EFI/BOOT/BOOTx64.EFI`, PE32+, no relocations).
  QEMU (`pc` machine, TCG) + Ubuntu OVMF 2022.02 (`OVMF_CODE_4M.fd`) + swtpm on tpm-tis. PCR0–7 read on QNX with `qtpm -t tis pcrread`.
- **Problem found and worked around:** with the stock load address (`[image=20m]`, ImageBase 0x1400000) OVMF cannot load the IFS
  (`BdsDxe: failed to load Boot0002 ... Not Found`, falls back to the EFI shell) — the fixed address overlaps memory OVMF itself uses.
  A local snippet `definitions.~99qtpm` (`#define __BOOT_ADDR__ 64m`) moves it to 0x4000000; then QNX boots via UEFI.
  (A first attempt with `-machine q35` booted the IFS but found no system partition: devb-eide with AHCI; the `pc` machine works.)
- Boots: A1 and A2 = same image, B = one file inside the IFS changed (`/proc/boot/qtpm_marker.txt` "A" → "B").
  - PCR0–3, 6, 7: identical in A1, A2, B (firmware/config, not the IFS).
  - **PCR4: A1 = A2 = `b1077916…c7b3`, B = `e4484f62…25dc`** → OVMF measures the whole IFS (EFI application) into PCR4,
    reproducibly, and any change inside the IFS changes PCR4.
  - PCR5 also differs in B: the disk was rebuilt (new GPT); PCR5 covers the GPT, not the IFS.
- Consequence for the verifier: the golden PCR4 is per IFS build (the IFS embeds its build time), so it must be recorded at release.

## 2026-11-15 — K3: QNX security policy (secpol) around the TPM — PASS (13/13)

- Commands: `PHASE=gen tools/pc/k3_secpol.sh` (`--secpol=develop`, secpolgenerate records the policy), then
  `tools/pc/secpol_derive.py generated.pol enforce.pol`, then `PHASE=enforce tools/pc/k3_secpol.sh` (`--secpol=secure`).
  Reports: `~/qtpm-k0/k3-gen-20261115-021620/`, `~/qtpm-k0/k3-enforce-20261115-021845/k3_report.txt`.
- qtpmd now uses `secpol_resmgr_attach()` and, with `-P`, checks every command against the custom class `qtpm`
  (`use`, `extend`, `quote`, `unseal`, `admin`) with `secpol_check_permission()` before it reaches the TPM.
- Recorded policy (gen): `qtpmd_t` gets `mem_phys:0xFED40000-0xFED44FFF` (exactly the TIS window), `pathspace`,
  `allow_attach /dev/tpm0`; `tabrm_qtpm_t` gets `channel_connect:qtpmd_t` and `qtpm:use`; `attest_t` gets `qtpm:{use extend quote}`.
  Opening `/dev/tpm0` itself is gated by the `channel_connect:qtpmd_t` ability.
- Enforced policy = recorded policy minus, for `intruder_t` only: `mem_phys`, `qtpm:extend`, `qtpm:quote`;
  plus `mount_point 0:40 { u::rw g::rw } /dev/tpm0;`.
- Secure mode (policy id `9266935a`, immutable): qtpmd_t maps TIS and serves `/dev/tpm0` (owner/mode "set by policy");
  tabrm, attest_t (GetRandom, PCR_Extend, Quote) and tpm2-tools work. `intruder_t` runs as **uid 0** and still:
  raw TIS mapping → `permission denied`; GetRandom → allowed; PCR_Extend → `qtpmd: ... cc 0x182 denied by policy (qtpm:extend)`;
  Quote → `qtpmd: ... cc 0x158 denied by policy (qtpm:quote)`.
- Pitfalls found: in develop mode, our types must be declared in a `secpolused` snippet (with `--policy=<file>` they were
  rejected: `on: Security type invalid`).

## 2026-11-15 — K5 rerun with TCTI reconnect — PASS

- Report: `~/qtpm-k0/k5-20261115-021939/k5_report.txt`. Same checks as K5 above, all ok, verifier 4/4.
- `libtss2-tcti-qtpm.so` now reopens `/dev/tpm0` (same fd number via `dup2`) when the driver has gone away, and returns to
  IDLE after an I/O error. Result: after `slay -9 qtpmd` and a qtpmd restart, **tabrm recovers by itself**
  (`tpm2_getrandom` through tabrm: rc 0). The limitation recorded in the first K5 run is fixed.
- While qtpmd is down, tools fail cleanly (`tcti:IO failure`); a command in flight at the moment the driver dies is lost
  and has to be resent by the caller.

## 2026-11-15 — K3b: remote attestation of the security state (secpol policy in force) — PASS

- Commands: `PHASE=enforce tools/pc/k3_secpol.sh`, then `PHASE=lax tools/pc/k3_secpol.sh`.
  Reports: `~/qtpm-k0/k3-enforce-20261115-022048/k3_report.txt` (14/14), `~/qtpm-k0/k3-lax-20261115-022120/k3_report.txt`.
- On QNX, `attest_t` measures the app into PCR10 and the compiled policy in force (`/proc/boot/secpol.bin`) into PCR11,
  then quotes PCR10+11. Golden = app.bin + the strict policy's `secpol.bin` from the image build.
- Strict policy (enforce): `VERDICT: TRUSTED` (7/7 checks).
- Weaker policy (lax = the recorded policy with the intruder's rights still in it), same app, same verifier golden:
  `[FAIL] all measured software known-good — unknown /proc/boot/secpol.bin (a2ee86b2…)` → `VERDICT: NOT TRUSTED`.
  In that boot the intruder (root, intruder_t) could again map TIS and get quotes — exactly what the verifier now detects.
- Limit (honest): the policy is measured by a user-space step after boot, not by firmware. With UEFI boot (K2), PCR4 covers
  the whole IFS, which contains `secpol.bin` in secure mode; a single run combining UEFI + secure policy + PCR4 golden was not done.

## 2026-11-15 — Narrated demo (`tools/pc/demo.sh`) — as expected (2 runs)

- One boot (QEMU TCG + swtpm on tpm-tis), QNX console streamed live; same building blocks as K5. Boot + steps: 31 s.
- On QNX: qtpmd (uid 98) serves `/dev/tpm0` (`crw-rw---- root 40`), tabrm (uid 40) serves `/dev/tpmrm0`; `tpm2_getrandom`
  through tabrm; app measured into PCR10; network key sealed to PCR10 with tpm2-tools; unseal returns the key; quote 1;
  modified logic measured; unseal → `Esys_Unseal(0x99D) ... a policy check failed`; quote 2.
- Host verifier: answer 1 TRUSTED; answer 2 NOT TRUSTED (`unknown /data/qtpm/app_v2.bin`); answer 2 with the tampered load
  removed from the log NOT TRUSTED (`log does not replay to the signed PCR digest`).
- Transcript: `docs/evidence/demo/demo_output.txt`.
- Also fixed: `tools/pc/k3_secpol.sh` and `k4_qnx_resmgr.sh` had lost their executable bit.

## 2026-11-15 — K4 regression after the secpol/TCTI changes — PASS

- Report: `~/qtpm-k0/k4-20261115-022218/k4_report.txt`. Host regression ALL SCENARIOS AS EXPECTED; on QNX all K4 checks ok,
  device contract 11/11, quote via `/dev/tpm0` TRUSTED (qtpmd now attaches with `secpol_resmgr_attach`; no policy in this image).
- Test-harness fix: the scripts started QEMU in a subshell, so `kill` hit the subshell and left QEMU running (one stale QEMU from
  K0 was found and stopped). All `tools/pc/k*.sh` now `exec` QEMU.
