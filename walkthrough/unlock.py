#!/usr/bin/env python3
"""
unlock.py  --  decrypt the OWASP Gauntlet walkthrough.

The walkthrough is sealed with AES-256-GCM. The key is derived from ALL of the
flags, so you can only read it after you have genuinely captured every one.

TWO WAYS to get the key:
  1. Capture all flags, submit them on the in-app Scoreboard, then press
     "Reveal walkthrough key" (POST /scoreboard/unlock). Copy the hex key.
  2. Compute it yourself:  sha256( "".join(sorted(all_flag_values)) )

Usage:
    python unlock.py --key <64-hex-key>
    python unlock.py --flags "FLAG{a} FLAG{b} ..."     # space/comma separated
"""
import os
import sys
import hashlib
import argparse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # AES-256-GCM

HERE = os.path.dirname(os.path.abspath(__file__))
ENC  = os.path.join(HERE, "walkthrough.enc")


def key_from_flags(text):
    parts = [p.strip() for p in text.replace(",", " ").split() if p.strip()]
    return hashlib.sha256("".join(sorted(parts)).encode()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", help="64-char hex key")
    ap.add_argument("--flags", help="all captured flags, space/comma separated")
    ap.add_argument("--out", default=os.path.join(HERE, "walkthrough.md"))
    args = ap.parse_args()

    if args.flags:
        key_hex = key_from_flags(args.flags)
    elif args.key:
        key_hex = args.key.strip()
    else:
        ap.error("provide --key or --flags")

    try:
        key = bytes.fromhex(key_hex)
        assert len(key) == 32
    except Exception:
        print("[-] key must be 64 hex characters (32 bytes).")
        sys.exit(1)

    blob = open(ENC, "rb").read()
    nonce, ct = blob[:12], blob[12:]        # 12-byte nonce + (body + tag)
    try:
        pt = AESGCM(key).decrypt(nonce, ct, None)
    except Exception:
        print("[-] Decryption/authentication failed.")
        print("    The key is wrong -> you have not captured every flag yet,")
        print("    or a flag value is mistyped. Keep hacking. No shortcuts. ;)")
        sys.exit(2)

    with open(args.out, "wb") as f:
        f.write(pt)
    print("[+] Walkthrough decrypted -> %s" % args.out)
    print("-" * 60)
    print(pt.decode(errors="replace")[:600] + "\n... (truncated, see file)")


if __name__ == "__main__":
    main()
