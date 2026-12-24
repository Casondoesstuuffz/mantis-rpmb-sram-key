#!/usr/bin/env python3
# Build the "write-frame capture" payload: the real-key payload PLUS a zero-write
# hook that captures the authenticated WRITE request frame pl.bin builds (with your
# real key) right after the HMAC is computed but BEFORE it is sent to the eMMC.
#
# This is the final safety gate before the irreversible write (patch-wcap.py uses
# it): verify OFFLINE that pl.bin produces a VALID write MAC + correct counter with
# the real key in the buffer -- WITHOUT performing any write.
#
# Write handler (0x40002ef8): get-wc -> build req_type=3 write frame at sp+0x168 ->
# bl 0x40002e74 (HMAC, fills MAC) -> @0x40002fba -> bl 0x40002992 (SEND). We overwrite
# the 4 bytes at 0x40002fba with 'b.w stub'; the stub copies the finished frame
# (sp+0x168, 0x208 bytes) to 0x40004b00, forces r4=0xff and branches to the handler's
# error epilogue 0x40002f6e -> returns WITHOUT sending. Unconditionally zero-write.
#
#   usage: pl_build_wcap.py [pl.realkey.bin] [out/pl.realkey.wcap.bin]
#
# OFFSETS ARE FOR THE k4y0z/xyz amonet pl.bin (Thumb-2, base 0x40001000). Re-derive.
import sys, struct, hashlib
from capstone import *

SRC = sys.argv[1] if len(sys.argv) > 1 else "pl.realkey.bin"   # real-key base
DST = sys.argv[2] if len(sys.argv) > 2 else "pl.realkey.wcap.bin"
BASE = 0x40001000
d = bytearray(open(SRC, "rb").read()); N = len(d)
def f(va): return va - BASE

CAP_DST  = 0x40004b00
CAP_LEN  = 0x208
FRAME_OFF = 0x168       # write frame offset from sp in the write handler
MEMCPY   = 0x400016c0
HOOK_VA  = 0x40002fba   # mov r1,sb ; mov r0,r6   (4 bytes, just before the send)
STUB_VA  = 0x400031a0   # free dead region (after the real-key stub 0x316c..0x31a0)
ERR_EPI  = 0x40002f6e   # write-handler epilogue: mov r0,r4 ; add sp,#0x374 ; pop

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
def ldr_pc(rt, cur, lit):
    pc = (cur + 4) & ~3; off = lit - pc; assert off >= 0 and off % 4 == 0 and off < 1024
    return struct.pack("<H", 0x4800 | (rt << 8) | (off // 4))
def add_sp(rd, imm):
    assert imm % 4 == 0 and imm < 1024
    return struct.pack("<H", 0xA800 | (rd << 8) | (imm // 4))

# sanity: base is the real-key payload (key-inject stub present) and the hook site is pristine
assert bytes(d[f(HOOK_VA):f(HOOK_VA)+4]) == bytes([0x49, 0x46, 0x30, 0x46]), "hook site not 'mov r1,sb;mov r0,r6' @0x40002fba"
assert bytes(d[f(0x4000316c):f(0x4000316c)+2]) == bytes([0x0b, 0x48]), "base is not the real-key payload (key-inject stub missing @0x4000316c)"

LIT = STUB_VA + 0x14
stub  = ldr_pc(0, STUB_VA + 0x00, LIT)
stub += add_sp(1, FRAME_OFF)
stub += movw(2, CAP_LEN)
stub += enc_branch(STUB_VA + 0x08, MEMCPY, True)
stub += struct.pack("<H", 0x2400 | (4 << 8) | 0xFF)   # movs r4,#0xff
stub += enc_branch(STUB_VA + 0x0E, ERR_EPI, False)    # b.w error epilogue
assert len(stub) == 0x12
stub += struct.pack("<H", 0xBF00)                     # nop pad
stub += struct.pack("<I", CAP_DST)
assert len(stub) == 0x18

d[f(STUB_VA):f(STUB_VA)+len(stub)] = stub
d[f(HOOK_VA):f(HOOK_VA)+4] = enc_branch(HOOK_VA, STUB_VA, False)
assert len(d) == N
open(DST, "wb").write(bytes(d))
print("dst sha:", hashlib.sha256(bytes(d)).hexdigest())

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
print("\n--- hook @0x%08x ---" % HOOK_VA)
for ins in md.disasm(bytes(d[f(HOOK_VA):f(HOOK_VA)+4]), HOOK_VA):
    print("  %08x %-10s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
print("--- wcap stub @0x%08x ---" % STUB_VA)
for ins in md.disasm(bytes(d[f(STUB_VA):f(STUB_VA)+0x14]), STUB_VA):
    print("  %08x %-10s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
