#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Parse the QNX serial console captured during K5.

usage: parse_k5.py SERIAL_LOG OUT_DIR
Writes OUT_DIR/k5_section.log and one file per data block (Q1.txt, Q2.txt,
EV1.txt, EV2.txt, SLOG.txt), prints one line per on-device check (plus info
lines that are observations, not pass/fail). Exit 0 if all checks passed,
1 if some failed, 2 if no markers were found."""
import os
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1bc|\r")
BLOCKS = ("Q1", "Q2", "EV1", "EV2", "SLOG")


def first_block(lines, begin, end):
    out, inside = [], False
    for ln in lines:
        if not inside and ln.strip() == begin:
            inside = True
            continue
        if inside and ln.strip() == end:
            return out
        if inside:
            out.append(ln)
    return out if inside else None


def main():
    serial, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    lines = ANSI.sub("", open(serial, errors="replace").read()).split("\n")
    sec = first_block(lines, "QTPM_K5_BEGIN", "QTPM_K5_END")
    if sec is None:
        print("no QTPM_K5_BEGIN marker found")
        return 2
    open(os.path.join(out, "k5_section.log"), "w").write("\n".join(sec) + "\n")
    for b in BLOCKS:
        body = first_block(sec, f"QTPM_{b}_BEGIN", f"QTPM_{b}_END") or []
        body = [l for l in body if l.strip()]
        open(os.path.join(out, f"{b}.txt"), "w").write("\n".join(body) + ("\n" if body else ""))

    cmds = []   # (command, [output lines], rc)
    i = 0
    while i < len(sec):
        ln = sec[i]
        if ln.startswith("QTPM_CMD "):
            cmd, outl, rc = ln[9:].strip(), [], None
            i += 1
            while i < len(sec) and not sec[i].startswith(("QTPM_CMD ", "QTPM_RC ")):
                outl.append(sec[i].strip())
                i += 1
            if i < len(sec) and sec[i].startswith("QTPM_RC "):
                rc = int(sec[i][8:].strip() or -1)
                i += 1
            cmds.append((cmd, outl, rc))
            continue
        i += 1

    def find(prefix, nth=0):
        hits = [c for c in cmds if c[0].startswith(prefix)]
        return hits[nth] if len(hits) > nth else (prefix, [], None)

    def tag(name):
        for ln in sec:
            if ln.startswith(name + " "):
                return ln[len(name) + 1:].strip()
        return ""

    def rc0(prefix, nth=0):
        return find(prefix, nth)[2] == 0

    hex32 = lambda c: any(re.fullmatch(r"(0x)?[0-9a-f]{32}", l) for l in c[1])
    secret = "factory-net-psk-7f3a91c2"
    unseal_ok, unseal_bad = find("unseal-before-tamper"), find("unseal-after-tamper")
    p_before, p_after = tag("QTPM_P10_BEFORE"), tag("QTPM_P10_AFTER")
    checks = [
        ("qtpmd started (-U 98:98 -g 40 -m 0660)", rc0("qtpmd -S")),
        ("/dev/tpm0 is crw-rw---- (root + group 40 only)", tag("QTPM_DEV").startswith("crw-rw----")),
        ("QNX tabrm started with libtss2-tcti-qtpm.so", rc0("tabrm -C") and tag("QTPM_TABRM_DEV")[:1] in ("c", "n")),
        ("later tpm2-tools use tabrm (TCTI not leaked)", tag("QTPM_TCTI_NOW") == "libtcti_tabrm.so.1"),
        ("tpm2_getrandom via tabrm -> qtpmd", rc0("tpm2_getrandom --hex 16", 0) and hex32(find("tpm2_getrandom --hex 16", 0))),
        ("tpm2_pcrread via tabrm", rc0("tpm2_pcrread sha256:4,10")),
        ("tpm2_getcap via tabrm", rc0("tpm2_getcap")),
        ("tpm2_getrandom via qtpm TCTI directly", rc0("tpm2_getrandom --hex 16", 1) and hex32(find("tpm2_getrandom --hex 16", 1))),
        ("measure good logic + quote 1", rc0("/system/bin/qtpm -t dev measure 10 /data/qtpm/app.bin") and rc0("qtpm quote N1")),
        ("seal key to PCR10 (createprimary/createpolicy/create/load)",
         all(rc0(p) for p in ("tpm2_createprimary", "tpm2_pcrread -Q", "tpm2_createpolicy", "tpm2_create -Q", "tpm2_load"))),
        ("unseal before tamper returns the key", unseal_ok[2] == 0 and any(secret in l for l in unseal_ok[1])),
        ("measure tampered logic + quote 2", rc0("/system/bin/qtpm -t dev measure 10 /data/qtpm/app_v2.bin") and rc0("qtpm quote N2")),
        ("unseal after tamper is refused", unseal_bad[2] not in (None, 0) and not any(secret in l for l in unseal_bad[1])),
        ("clients fail while qtpmd is down", find("dev-after-kill")[2] not in (None, 0)),
        ("qtpmd restart: clients work again", rc0("dev-after-restart")),
        ("TPM state survives driver restart (PCR10 same)", bool(p_before) and p_before == p_after),
        ("tabrm recovers by itself after qtpmd restart (TCTI reconnect)", rc0("tabrm-after-qtpmd-restart")),
        ("tabrm restart after qtpmd restart: tools work", rc0("tabrm-after-tabrm-restart")),
    ]
    for name, ok in checks:
        print(f"{'ok  ' if ok else 'FAIL'}  {name}")
    for prefix in ("unseal-after-tamper", "tabrm-after-kill", "tabrm-after-qtpmd-restart"):
        c = find(prefix)
        print(f"info  {prefix}: rc={c[2]} {' | '.join(l for l in c[1] if l)[:300]}")
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
