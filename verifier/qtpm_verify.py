#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""qtpm remote attestation verifier (runs on the operator's side, not on QNX).

  enroll  QUOTE.json  --out device.json          record the device's attestation key
  golden  FILE...     --out golden.json          record known-good software hashes
  verify  --device device.json --golden golden.json --quote QUOTE.json
          --log EVENTS.jsonl --nonce HEX         check a fresh quote from the device

verify answers three questions and prints a verdict:
  1. Is it the enrolled device?   (quote signed by the enrolled TPM key)
  2. Is the answer fresh?         (our nonce is inside the signed quote)
  3. Is its software known-good?  (event log replays to the signed PCR digest,
                                   and every measured item is on the allowlist)
"""
import argparse
import hashlib
import json
import struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

TPM_GENERATED_VALUE = 0xFF544347
TPM_ST_ATTEST_QUOTE = 0x8018
TPM_ALG_SHA256 = 0x000B
TPM_RH_ENDORSEMENT = 0x4000000B


class Reader:
    def __init__(self, b):
        self.b, self.o = b, 0

    def take(self, n):
        if self.o + n > len(self.b):
            raise ValueError("truncated TPMS_ATTEST")
        v = self.b[self.o:self.o + n]
        self.o += n
        return v

    def u8(self): return self.take(1)[0]
    def u16(self): return struct.unpack(">H", self.take(2))[0]
    def u32(self): return struct.unpack(">I", self.take(4))[0]
    def u64(self): return struct.unpack(">Q", self.take(8))[0]
    def tpm2b(self): return self.take(self.u16())


def parse_attest(raw):
    r = Reader(raw)
    a = {"magic": r.u32(), "type": r.u16(), "signer": r.tpm2b(), "extra": r.tpm2b()}
    a["clock"], a["reset_count"], a["restart_count"], a["safe"] = r.u64(), r.u32(), r.u32(), r.u8()
    a["firmware"] = r.u64()
    sels = []
    for _ in range(r.u32()):
        alg, size = r.u16(), r.u8()
        bits = r.take(size)
        mask = sum(bits[i] << (8 * i) for i in range(size))
        sels.append((alg, mask))
    a["pcr_select"] = sels
    a["pcr_digest"] = r.tpm2b()
    if r.o != len(raw):
        raise ValueError("trailing bytes in TPMS_ATTEST")
    return a


def ak_public(x_hex, y_hex):
    nums = ec.EllipticCurvePublicNumbers(int(x_hex, 16), int(y_hex, 16), ec.SECP256R1())
    return nums.public_key()


def replay(events, mask):
    """Recompute PCR values from the event log (PCRs start at zero)."""
    pcrs = {}
    for ev in events:
        p = ev["pcr"]
        if not (mask >> p) & 1:
            continue
        cur = pcrs.get(p, bytes(32))
        pcrs[p] = hashlib.sha256(cur + bytes.fromhex(ev["digest"])).digest()
    return {p: pcrs.get(p, bytes(32)) for p in range(24) if (mask >> p) & 1}


def load_events(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def cmd_enroll(args):
    q = json.load(open(args.quote))
    dev = {"ak": q["ak"]}
    json.dump(dev, open(args.out, "w"), indent=2)
    print(f"enrolled device key {q['ak']['name'][:20]}... -> {args.out}")


def cmd_golden(args):
    allow = {}
    for path in args.files:
        allow[hashlib.sha256(open(path, "rb").read()).hexdigest()] = path
    json.dump({"allow": allow}, open(args.out, "w"), indent=2)
    print(f"{len(allow)} known-good item(s) -> {args.out}")


def cmd_verify(args):
    dev = json.load(open(args.device))
    golden = json.load(open(args.golden))["allow"]
    q = json.load(open(args.quote))
    events = load_events(args.log)
    checks = []

    def check(name, ok, detail=""):
        checks.append((name, ok, detail))

    # 1. identity: the quote must come from the enrolled key, and be signed by it
    same_key = q["ak"]["x"] == dev["ak"]["x"] and q["ak"]["y"] == dev["ak"]["y"]
    check("enrolled device key", same_key, "" if same_key else "quote key differs from enrolled key")
    attest = bytes.fromhex(q["attest"])
    try:
        sig = encode_dss_signature(int(q["sig_r"], 16), int(q["sig_s"], 16))
        ak_public(dev["ak"]["x"], dev["ak"]["y"]).verify(sig, attest, ec.ECDSA(hashes.SHA256()))
        check("TPM signature", True)
    except (InvalidSignature, ValueError) as e:
        check("TPM signature", False, f"invalid ({type(e).__name__})")

    try:
        a = parse_attest(attest)
    except ValueError as e:
        check("quote structure", False, str(e))
        return report(checks)
    check("quote structure", a["magic"] == TPM_GENERATED_VALUE and a["type"] == TPM_ST_ATTEST_QUOTE,
          "not a TPM-generated quote" if a["magic"] != TPM_GENERATED_VALUE else "")
    # The quote carries the key's *qualified* name: for a primary key it is
    # nameAlg || SHA-256(hierarchy handle || Name)  (TPM 2.0 Part 1, 16).
    name = bytes.fromhex(dev["ak"]["name"])
    qualified = b"\x00\x0b" + hashlib.sha256(struct.pack(">I", TPM_RH_ENDORSEMENT) + name).digest()
    check("signer name", a["signer"] == qualified, "quote was not produced by the enrolled key")

    # 2. freshness
    check("fresh (nonce)", a["extra"].hex() == args.nonce.lower(), "nonce mismatch: replayed or stale quote")

    # 3. software state
    sel = [m for alg, m in a["pcr_select"] if alg == TPM_ALG_SHA256]
    mask = sel[0] if sel else 0
    replayed = replay(events, mask)
    digest = hashlib.sha256(b"".join(replayed[p] for p in sorted(replayed))).digest()
    check("event log matches TPM", digest == a["pcr_digest"],
          "log does not replay to the signed PCR digest (log edited or incomplete)")
    unknown = [ev for ev in events if (mask >> ev["pcr"]) & 1 and ev["digest"] not in golden]
    check("all measured software known-good", not unknown,
          "; ".join(f"unknown {ev['name']} ({ev['digest'][:12]}...)" for ev in unknown))

    print(f"  boot counter: resetCount={a['reset_count']} restartCount={a['restart_count']}")
    return report(checks)


def report(checks):
    ok = all(c[1] for c in checks)
    for name, good, detail in checks:
        print(f"  [{'PASS' if good else 'FAIL'}] {name}" + (f" — {detail}" if detail and not good else ""))
    print("VERDICT:", "TRUSTED" if ok else "NOT TRUSTED")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll"); e.add_argument("quote"); e.add_argument("--out", required=True)
    g = sub.add_parser("golden"); g.add_argument("files", nargs="+"); g.add_argument("--out", required=True)
    v = sub.add_parser("verify")
    for k in ("device", "golden", "quote", "log", "nonce"):
        v.add_argument("--" + k, required=True)
    args = ap.parse_args()
    if args.cmd == "enroll":
        return cmd_enroll(args)
    if args.cmd == "golden":
        return cmd_golden(args)
    return cmd_verify(args)


if __name__ == "__main__":
    sys.exit(main() or 0)
