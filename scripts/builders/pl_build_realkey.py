#!/usr/bin/env python3
# Build the "real key" payload: embed YOUR device's actual eMMC RPMB key (recovered
# from resident-preloader SRAM at 0x0010a840 and cryptographically verified against
# the captured get-wc MAC with verify-key.py) and copy it into the HMAC key buffer
# 0x40004a0c at init, via a small stub placed in the dead SEJ region (~0x4000316c).
#
# This is write-capable (no capture hook): used by patch-realwrite.py for the real
# authenticated RPMB zero-write. Built from a PRISTINE kamakiri pl.bin.
#
#   usage: pl_build_realkey.py [pl.bin] [out/pl.realkey.bin]
#
# Requires capstone (pip install capstone) only for the disassembly printout.
# OFFSETS BELOW ARE FOR THE k4y0z/xyz amonet pl.bin (Thumb-2, base 0x40001000).
# Re-derive them for your own pl.bin build.
import sys, struct, hashlib
from capstone import *

SRC = sys.argv[1] if len(sys.argv) > 1 else "pl.bin"
DST = sys.argv[2] if len(sys.argv) > 2 else "pl.realkey.bin"
BASE = 0x40001000

# >>> PUT YOUR VERIFIED 32-BYTE KEY HERE (from diag-sram.py + verify-key.py). <<<
# It is per-device; never commit a real key. A genuine key's two 16-byte halves
# differ (it is NOT a doubled CID transform).
KEY = bytes.fromhex("00" * 32)   # <-- PLACEHOLDER
if KEY == b"\x00" * 32:
    sys.exit("set KEY to your SRAM-recovered, HMAC-verified key first (see README).")
assert len(KEY) == 32

d = bytearray(open(SRC, "rb").read()); N = len(d)
def f(va): return va - BASE

def enc_branch(ins_va, target_va, link):
    off = target_va - (ins_va + 4); assert off % 2 == 0
    S = (off >> 24) & 1; I1 = (off >> 23) & 1; I2 = (off >> 22) & 1
    imm10 = (off >> 12) & 0x3FF; imm11 = (off >> 1) & 0x7FF
    J1 = ((~I1) & 1) ^ S; J2 = ((~I2) & 1) ^ S
    hw1 = 0xF000 | (S << 10) | imm10
    hw2 = (0xD000 if link else 0x9000) | (J1 << 13) | (J2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)

assert bytes(d[f(0x4000316c):f(0x4000316c)+2]) == bytes([0x6a, 0x4b]), "not pristine @0x4000316c"
MEMCPY = 0x400016c0
CONT   = 0x4000343a

VA = 0x4000316c
stub  = bytes([0x0b, 0x48])                      # ldr r0,[pc,#0x2c] -> dst_lit @0x319c
stub += bytes([0x03, 0xa1])                      # adr r1,#0xc       -> keydata @0x317c
stub += bytes([0x20, 0x22])                      # movs r2,#0x20
stub += enc_branch(0x40003172, MEMCPY, True)     # bl memcpy
stub += bytes([0x00, 0x24])                      # movs r4,#0
stub += enc_branch(0x40003178, CONT, False)      # b.w 0x4000343a (normal init continues)
assert len(stub) == 0x10
blob = stub + KEY + struct.pack("<I", 0x40004a0c)   # key @0x317c, dst literal @0x319c
assert len(blob) == 0x34
d[f(VA):f(VA)+len(blob)] = blob

open(DST, "wb").write(bytes(d))
print("dst sha:", hashlib.sha256(bytes(d)).hexdigest())
print("size:", len(d), "(unchanged)" if len(d) == N else "CHANGED")

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
print("\n--- stub @0x4000316c ---")
for ins in md.disasm(bytes(d[f(VA):f(VA)+0x10]), VA):
    print("  %08x %-10s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
