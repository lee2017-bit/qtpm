#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Parse the QNX serial console captured during K4 (qtpmd, /dev/tpm0).

usage: parse_k4.py SERIAL_LOG OUT_DIR
Writes OUT_DIR/k4_section.log, quote.json, events.jsonl and prints one line per
check. Exit 0 when every check passed, 1 when some failed, 2 when no markers."""
import os
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1bc|\r")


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
    sec = first_block(lines, "QTPM_K4_BEGIN", "QTPM_K4_END")
    if sec is None:
        print("no QTPM_K4_BEGIN marker found")
        return 2
    open(os.path.join(out, "k4_section.log"), "w").write("\n".join(sec) + "\n")
    quote = first_block(sec, "QTPM_QUOTE_BEGIN", "QTPM_QUOTE_END") or []
    events = first_block(sec, "QTPM_EVENTS_BEGIN", "QTPM_EVENTS_END") or []
    open(os.path.join(out, "quote.json"), "w").write("\n".join(quote) + ("\n" if quote else ""))
    open(os.path.join(out, "events.jsonl"), "w").write("\n".join(l for l in events if l.strip()) + ("\n" if events else ""))

    def output_of(prefix):
        for i, ln in enumerate(sec):
            if ln.startswith("QTPM_CMD " + prefix):
                res = []
                for nxt in sec[i + 1:]:
                    if nxt.startswith(("QTPM_CMD ", "QTPM_RC ")):
                        break
                    res.append(nxt.strip())
                return res
        return []

    def tag(name):
        for ln in sec:
            if ln.startswith(name + " "):
                return ln[len(name) + 1:].strip()
        return ""

    conc = re.match(r"ok=(\d+) total=(\d+)", tag("QTPM_CONC"))
    devt = re.match(r"pass=(\d+) fail=(\d+)", tag("QTPM_DEVTEST"))
    for l in output_of("dev_contract"):
        if l.startswith(("ok  ", "FAIL")):
            print("   contract:", l)
    checks = [
        ("qtpmd serving /dev/tpm0", tag("QTPM_DEV").startswith("c")),
        ("qtpmd runs as non-root", re.search(r"uid now [1-9]", "\n".join(sec)) is not None),
        ("random via /dev/tpm0", any(re.fullmatch(r"[0-9a-f]{32}", l) for l in output_of("qtpm -t dev random 16"))),
        ("pcrread via /dev/tpm0", any(re.fullmatch(r"[0-9a-f]{64}", l) for l in output_of("qtpm -t dev pcrread 10"))),
        ("measure via /dev/tpm0", any(l.startswith("measured ") for l in output_of("qtpm -t dev measure"))),
        ("quote via /dev/tpm0", bool(quote)),
        ("4 concurrent clients x5, all ok", bool(conc) and conc.group(1) == conc.group(2) and int(conc.group(2)) > 0),
        ("short write rejected", tag("QTPM_BADWRITE_SHORT") not in ("", "0")),
        ("header/length mismatch rejected", tag("QTPM_BADWRITE_SIZE") not in ("", "0")),
        ("/dev/tpm0 contract (dev_contract)", bool(devt) and devt.group(2) == "0" and int(devt.group(1)) > 0),
        ("non-root client denied /dev/tpm0", tag("QTPM_NONROOT_DEV").startswith("1 ") and "permission denied" in tag("QTPM_NONROOT_DEV")),
        ("non-root client denied raw TIS", tag("QTPM_NONROOT_TIS").startswith("1 ") and "permission denied" in tag("QTPM_NONROOT_TIS")),
    ]
    for name, ok in checks:
        print(f"{'ok  ' if ok else 'FAIL'}  {name}")
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
