#!/usr/bin/env python3
# Build the "get-wc capture" payload: adds a capture hook so you can read back the
# DEVICE's own get-write-counter response frame (which carries the device-computed
# HMAC) WITHOUT ever performing an RPMB write. patch-getwc.py uses it; the captured
# frame then feeds verify-key.py offline.
#
# The embedded key in the base does NOT matter here: get-wc is a read, and the hook
# forces a nonzero return so the write handler's 'cbz' at 0x40002f64 is never taken
# -> the real eMMC write (0x40002fbe) is never reached. So build from any loadable
# pl.bin variant with the key-inject stub (e.g. pl.realkey.bin); the capture is
# unconditionally zero-write regardless.
#
# Mechanism: get-wc frame_prep (0x40002d0c) receives the device response via rpmb_recv;
# at 0x40002d84 the 0x208-byte response sits at sp+0x40. We overwrite 4 bytes there
# with 'b.w stub' into a stub in the dead SEJ region; the stub memcpy's sp+0x40 (0x208)
# to spare global 0x40004b00, forces r4=0xff and branches to get-wc's epilogue
# (0x40002d62) so the handler returns nonzero.
#
#   usage: pl_build_getwc.py [pl.realkey.bin] [out/pl.getwc.bin]
#
# OFFSETS ARE FOR THE k4y0z/xyz amonet pl.bin (Thumb-2, base 0x40001000). Re-derive.
import sys, struct, hashlib
from capstone import *

SRC = sys.argv[1] if len(sys.argv) > 1 else "pl.realkey.bin"
DST = sys.argv[2] if len(sys.argv) > 2 else "pl.getwc.bin"
BASE = 0x40001000

CAP_DST  = 0x40004b00   # spare global: unreferenced gap, far below stack
CAP_LEN  = 0x208        # exactly the buffer get-wc memset'd at sp+0x40 (520 bytes)
FRAME_OFF = 0x40        # response buffer offset from sp at the hook point
MEMCPY   = 0x400016c0
HOOK_VA  = 0x40002d84   # mov r4,r0 ; cbz r0,#0x40002d94   (4 bytes overwritten)
STUB_VA  = 0x400031a0   # first free byte after the key-inject stub (0x316c..0x31a0)
EPILOG   = 0x40002d62   # get-wc epilogue: mov r0,r4 ; add sp,#0x24c ; pop {..,pc}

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
def movw(rd, imm16):
    imm4 = (imm16 >> 12) & 0xF; i = (imm16 >> 11) & 1; imm3 = (imm16 >> 8) & 7; imm8 = imm16 & 0xFF
    return struct.pack("<HH", 0xF240 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)
def ldr_pc(rt, cur_va, lit_va):
    pc = (cur_va + 4) & ~3; off = lit_va - pc; assert off >= 0 and off % 4 == 0 and off < 1024
    return struct.pack("<H", 0x4800 | (rt << 8) | (off // 4))
def add_sp(rd, imm):
    assert imm % 4 == 0 and imm < 1024
    return struct.pack("<H", 0xA800 | (rd << 8) | (imm // 4))

# sanity: hook site pristine, and a key-inject stub is present in the base
assert bytes(d[f(HOOK_VA):f(HOOK_VA)+4]) == bytes([0x04, 0x46, 0x28, 0xb1]), "hook site not pristine @0x40002d84"
assert bytes(d[f(0x4000316c):f(0x4000316c)+2]) == bytes([0x0b, 0x48]), "key-inject stub missing @0x4000316c (wrong base?)"

LIT_VA = STUB_VA + 0x14
stub  = ldr_pc(0, STUB_VA + 0x00, LIT_VA)
stub += add_sp(1, FRAME_OFF)
stub += movw(2, CAP_LEN)
stub += enc_branch(STUB_VA + 0x08, MEMCPY, True)
stub += struct.pack("<H", 0x2400 | (4 << 8) | 0xFF)   # movs r4,#0xff
stub += enc_branch(STUB_VA + 0x0E, EPILOG, False)      # b.w epilogue
assert len(stub) == 0x12
stub += struct.pack("<H", 0xBF00)                      # nop (align)
stub += struct.pack("<I", CAP_DST)
assert len(stub) == 0x18

d[f(STUB_VA):f(STUB_VA)+len(stub)] = stub
d[f(HOOK_VA):f(HOOK_VA)+4] = enc_branch(HOOK_VA, STUB_VA, False)
assert len(d) == N, "size changed!"
open(DST, "wb").write(bytes(d))
print("dst sha:", hashlib.sha256(bytes(d)).hexdigest())
print("size:", len(d), "(unchanged)" if len(d) == N else "CHANGED!")

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
print("\n--- capture stub @0x%08x ---" % STUB_VA)
for ins in md.disasm(bytes(d[f(STUB_VA):f(STUB_VA)+0x14]), STUB_VA):
    print("  %08x %-10s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
