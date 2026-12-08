# Demo video — script, scenes and captions (v3)

- **Length:** 2:48.2 (limit 3:00). 1920×1080, 24 fps, H.264 (BT.709) + AAC, loudness −16 LUFS, true peak ≤ −1.5 dBTP.
- **Narration:** English, synthetic voice (Piper TTS, voice "Norman", public-domain training data).
  Each narration line was checked with speech recognition (Whisper small and medium, normal and 0.7× speed)
  and re-synthesised or reworded where a word was misheard.
- **Captions:** burned in, and as a separate file `qtpm_captions.srt` (upload it to YouTube as English subtitles).
- **Honesty rules used in the video**
  - Context scenes are labelled **ILLUSTRATION** or **ARCHITECTURE**.
  - Result scenes are labelled **RECORDED RUN · LOG REPLAY**: the terminal lines are copied unedited from the raw
    logs in `docs/evidence/` (recorded on QNX 8.0 in QEMU x86_64 with swtpm on `tpm-tis`, 2026-11-15) and revealed
    in steps; nothing is typed or re-run for the video. Each scene names its log file at the top.
  - The only overlays on result scenes are the three verdict summary chips in scene 7, which restate the
    `VERDICT:` lines shown above them.
  - If a real-time terminal recording of `tools/pc/demo.sh` (`script --log-timing`) becomes available, scenes 4–7
    can be replaced by that recording; the narration stays the same.

## YouTube upload
- **Title:** qtpm — TPM 2.0 driver and remote attestation for QNX OS 8.0 (QNX Global Hackathon)
- **Uploaded:** https://youtu.be/bsky76ox15U (links left out of the description: YouTube asks for channel verification for external links). **Visibility:** Public. **Subtitles:** upload `qtpm_captions.srt` (English).
- **Description:**
  > Was this machine controller changed since we installed it? qtpm lets a QNX 8.0 device prove it with its TPM:
  > a /dev/tpm0 resource manager, QNX's own tabrm and tpm2-tools on top, sealed keys, remote attestation and
  > secpol-controlled TPM access. Results shown are replays of recorded runs on QNX 8.0 (QEMU x86_64 + swtpm);
  > Narration: synthetic voice (Piper TTS).

## Scenes
### 1. `hook` — 0:00.0–0:18.1 (18.1 s) · *Illustration*

- **Screen:** Factory line; a USB stick changes max_speed 0.50 → 5.00 on the controller; the operator screen still shows 0.50 · Normal; Stuxnet panel.
- **Source:** —
- **Narration / captions:**
  - A machine controller runs the same logic for years.
  - If someone quietly changes it, asking the controller is not proof. Compromised software can answer anything.
  - Stuxnet, uncovered in 2010, reprogrammed industrial controllers and hid the altered code from the engineers who checked.

### 2. `tpm` — 0:18.1–0:32.4 (14.4 s) · *Illustration*

- **Screen:** Controller board with a TPM 2.0 chip; panels: private key never leaves the chip; PCRs extend-only (PCR10 = SHA256(PCR10 ‖ measurement)).
- **Source:** —
- **Narration / captions:**
  - Many industrial PCs and controllers ship a TPM 2.0 security chip.
  - Its private key never leaves the chip,
  - and its measurement registers (PCRs) can be extended by software, but never rewritten.

### 3. `gap` — 0:32.4–0:58.1 (25.7 s) · *Architecture*

- **Screen:** docs/architecture.svg; the TCTI + qtpmd layer is highlighted.
- **Source:** docs/architecture.svg
- **Narration / captions:**
  - QNX 8.0 already ships a TPM broker (tabrm) and the standard tpm2-tools.
  - But nothing in it reaches a TIS TPM. qtpm adds the missing layer:
  - qtpmd, a QNX resource manager at /dev/tpm0, and a standard TCTI, so QNX's own stack runs on it.

### 4. `boot` — 0:58.1–1:22.9 (24.8 s) · *Recorded run · log replay*

- **Screen:** uname, qtpmd start (vendor 0x1014, uid now 98), tabrm start, ls -l /dev/tpm0 /dev/tpmrm0, pidin, tpm2_getrandom.
- **Source:** docs/evidence/demo/demo_output.txt
- **Narration / captions:**
  - This is a recorded run of QNX 8.0 in QEMU, with a TPM emulator on the TIS interface.
  - qtpmd maps the TPM registers, serves /dev/tpm0 and gives up root.
  - QNX's tabrm runs on top, and the standard tpm2-tools reach the TPM.

### 5. `seal` — 1:22.9–1:36.7 (13.7 s) · *Recorded run · log replay*

- **Screen:** cat app.bin (max speed 0.50), measure into PCR 10, tpm2_createprimary/pcrread/createpolicy/create/load, tpm2_unseal → factory-net-psk-7f3a91c2.
- **Source:** docs/evidence/demo/demo_output.txt
- **Narration / captions:**
  - The controller loads its logic, and qtpm measures it into PCR 10.
  - At the factory, the plant network key is sealed to that value.
  - After a normal start, the TPM gives back the key.

### 6. `attack` — 1:36.7–1:50.0 (13.3 s) · *Recorded run · log replay*

- **Screen:** cat app_v2.bin (max speed 5.00), measure into PCR 10, tpm2_unseal → ERROR: Esys_Unseal(0x99D) … a policy check failed.
- **Source:** docs/evidence/demo/demo_output.txt
- **Narration / captions:**
  - Now the logic is replaced: max speed 0.50 becomes 5.00 m/s.
  - The TPM refuses to release the key. The modified controller cannot join the plant network.

### 7. `verify` — 1:50.0–2:04.5 (14.5 s) · *Recorded run · log replay*

- **Screen:** Three verifier outputs side by side + summary chips: TRUSTED / NOT TRUSTED (unknown app_v2.bin) / NOT TRUSTED (forged log).
- **Source:** docs/evidence/demo/demo_output.txt
- **Narration / captions:**
  - In the control room, the operator sends a fresh challenge and checks the signed answer.
  - Before the attack: TRUSTED. After the attack: NOT TRUSTED.
  - A forged measurement list, hiding the change, is also rejected.

### 8. `secpol` — 2:04.5–2:20.9 (16.4 s) · *Recorded run · log replay*

- **Screen:** Root process of type intruder_t: TIS mapping, PCR_Extend and Quote denied by policy.
- **Source:** docs/evidence/k3-enforce/k3_report.txt
- **Narration / captions:**
  - QNX security policy (secpol) decides who may use the TPM.
  - Even a superuser (root) process of an untrusted type cannot map the TPM, extend a PCR or get a quote. qtpmd checks every command.

### 9. `uefi` — 2:20.9–2:35.0 (14.1 s) · *Recorded run · values*

- **Screen:** PCR 0/2/4/5/7 for image A vs image B; PCR 4 highlighted; notes: image A booted twice gives identical PCRs (A1 = A2); PCR 5 also changes (GPT rebuilt).
- **Source:** docs/evidence/k2/A1.pcr, A2.pcr, B.pcr
- **Narration / captions:**
  - Booted through UEFI, the firmware measures the whole QNX boot image (IFS).
  - Same image, same PCR 4. Change one file inside it, and PCR 4 changes.

### 10. `closing` — 2:35.0–2:48.2 (13.2 s) · *Title*

- **Screen:** qtpm · open-source TPM 2.0 system service for QNX OS 8.0 · Apache-2.0 · github.com/lee2017-bit/qtpm · docs/evidence, docs/RESULTS.md
- **Source:** —
- **Narration / captions:**
  - qtpm: an open-source TPM 2.0 system service for QNX 8.0, Apache-2.0.
  - Every result in this video comes from a recorded run, with its raw log in the repository.
