#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Derive the enforced policy from the policy that secpolgenerate recorded (K3 gen).

usage: secpol_derive.py GENERATED.pol ENFORCE.pol

The generated policy grants every type what it used during the recording run,
including the deliberate intruder (a root process of type intruder_t). This
script removes exactly the intruder's TPM rights and nothing else:
  - mem_phys (raw access to the TIS register window)
  - qtpm:{extend quote unseal admin}  (it keeps qtpm:use, e.g. GetRandom)
and adds a mount_point rule so /dev/tpm0's owner/mode come from the policy.
Every change is printed so the diff is visible in the report."""
import re
import sys

src, dst = sys.argv[1], sys.argv[2]
text = open(src).read()
out, changes = [], []
block = None
for line in text.splitlines():
    m = re.match(r"\s*allow\s+(\S+)\s+(\S+):(\S+)\s*\{", line)
    if m:
        block = m.groups()
    if block and block[0] == "intruder_t":
        if block[2] == "ability" and re.match(r"\s*mem_phys:", line):
            changes.append(f"removed from intruder_t ability: {line.strip()}")
            continue
        if block[2] == "qtpm" and line.strip() in ("extend", "quote", "unseal", "admin"):
            changes.append(f"removed from intruder_t qtpm: {line.strip()}")
            continue
    if line.strip().startswith("};"):
        block = None
    out.append(line)
out += ["", "# qtpm: /dev/tpm0 owner root, group 40 (tabrm), set by policy instead of qtpmd -m/-g",
        "mount_point 0:40 { u::rw g::rw } /dev/tpm0;"]
changes.append("added: mount_point 0:40 { u::rw g::rw } /dev/tpm0;")
open(dst, "w").write("\n".join(out) + "\n")
for c in changes:
    print("policy change:", c)
if not any("mem_phys" in c for c in changes) or not any("quote" in c for c in changes):
    print("expected intruder_t rules not found in the generated policy", file=sys.stderr)
    sys.exit(1)
