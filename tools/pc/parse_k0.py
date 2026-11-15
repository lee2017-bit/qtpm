#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Parse the QNX serial console captured during K0 and decide PASS/FAIL.

usage: parse_k0.py SERIAL_LOG OUT_DIR
Writes OUT_DIR/k0_section.log, quote.json, events.jsonl; prints a summary and
exits 0 on PASS (info + startup + random all worked), 1 otherwise. Only the
first marker block is used (the console may show the block twice when output
is mirrored to /dev/ser1)."""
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
    text = ANSI.sub("", open(serial, errors="replace").read())
    lines = text.split("\n")
    sec = first_block(lines, "QTPM_K0_BEGIN", "QTPM_K0_END")
    if sec is None:
        print("no QTPM_K0_BEGIN marker found")
        return 2
    open(os.path.join(out, "k0_section.log"), "w").write("\n".join(sec) + "\n")
    quote = first_block(sec, "QTPM_QUOTE_BEGIN", "QTPM_QUOTE_END") or []
    events = first_block(sec, "QTPM_EVENTS_BEGIN", "QTPM_EVENTS_END") or []
    open(os.path.join(out, "quote.json"), "w").write("\n".join(quote) + ("\n" if quote else ""))
    open(os.path.join(out, "events.jsonl"), "w").write("\n".join(l for l in events if l.strip()) + ("\n" if events else ""))

    def output_of(cmd_prefix):
        for i, ln in enumerate(sec):
            if ln.startswith("QTPM_CMD " + cmd_prefix):
                res = []
                for nxt in sec[i + 1:]:
                    if nxt.startswith(("QTPM_CMD ", "QTPM_RC ")):
                        break
                    res.append(nxt)
                return res
        return []

    info = any("vendor 0x" in l for l in output_of("qtpm -t tis info"))
    start = any("TPM started and self-tested (tis)" in l for l in output_of("qtpm -t tis startup"))
    rand = any(re.fullmatch(r"[0-9a-f]{32}", l.strip()) for l in output_of("qtpm -t tis random 16"))
    for l in output_of("qtpm -t tis info"):
        print("info:", l)
    print(f"info={'ok' if info else 'FAIL'} startup={'ok' if start else 'FAIL'} random={'ok' if rand else 'FAIL'} "
          f"quote={'present' if quote else 'missing'}")
    return 0 if (info and start and rand) else 1


if __name__ == "__main__":
    sys.exit(main())
