#!/usr/bin/env python3
# OFFLINE key verification — NO device interaction, zero risk.
#
# Given a captured RPMB frame (a genuine get-write-counter response, or a built
# write-request frame) and a candidate 32-byte key, check whether
#     HMAC-SHA256(key, frame[228:512]) == frame[196:228]  (the device MAC).
# An exact match is cryptographic proof you hold the eMMC's REAL RPMB key — do
# this BEFORE ever attempting an authenticated write.
#
# Usage:
#   verify-key.py <frame.bin> <key>
#     <frame.bin> : a captured frame or capture buffer (e.g. getwc-frame.bin from
#                   patch-getwc.py, or a 32..512+ byte dump). A 512-byte frame, or
#                   a larger capture with a small header, both work.
#     <key>       : 64 hex chars, or a path to a 32-byte key file (e.g. plkey.bin
#                   from patch-getwc.py's SRAM read, sliced to the first 32 bytes).
import sys, hmac, hashlib

RPMB_TYPES = (b"\x02\x00", b"\x00\x02", b"\x00\x03", b"\x03\x00")  # get-wc / write req/resp

def load_key(s):
    try:
        with open(s, "rb") as f:
            raw = f.read()
        stripped = bytes(c for c in raw if not chr(c).isspace())
        if not all(chr(c) in "0123456789abcdefABCDEF" for c in stripped):
            return raw[:32]           # binary key file
    except OSError:
        pass
    return bytes.fromhex("".join(s.split()))[:32]

def find_frame(buf):
    if len(buf) == 512:
        return buf
    for off in range(0, max(1, len(buf) - 511)):
        if buf[off + 510:off + 512] in RPMB_TYPES:
            return buf[off:off + 512]
    return buf[4:4 + 512]             # fallback: assume a 4-byte header

def main():
    if len(sys.argv) != 3:
        print("usage: verify-key.py <frame.bin> <key-hex-or-keyfile>"); sys.exit(2)
    buf = open(sys.argv[1], "rb").read()
    key = load_key(sys.argv[2])
    if len(key) != 32:
        print("error: key must be exactly 32 bytes (64 hex chars)"); sys.exit(2)
    fr = find_frame(buf)
    mac, region = fr[196:228], fr[228:512]
    calc = hmac.new(key, region, hashlib.sha256).digest()
    print("frame type    =", fr[510:512].hex())
    print("write counter =", fr[500:504].hex())
    print("device MAC    =", mac.hex())
    print("HMAC(key,..)  =", calc.hex())
    if calc == mac:
        print("\nMATCH — this is the eMMC's real RPMB key. Safe to inject + verify a dry-run write.")
        sys.exit(0)
    print("\nNO MATCH — wrong key (or wrong frame). Try the SRAM-resident key from diag-sram.py,")
    print("and confirm you captured a real get-wc response (result 0x0000).")
    sys.exit(1)

if __name__ == "__main__":
    main()
