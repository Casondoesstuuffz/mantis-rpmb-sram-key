#!/usr/bin/env python3
# PHASE 1 (ZERO WRITES): build + capture the authenticated RPMB write-request frame
# that pl.bin produces WITH THE REAL KEY, and verify it offline. Proves the real
# write would be accepted, without writing anything.
#
# Requires payload pl.realkey.wcap.bin (real key injected + write-frame capture hook
# at 0x40002fba that copies the finished frame to 0x40004b00 and forces an error
# return, so rpmb_send is never reached).
#
# Exit 0 = VERIFY PASS (frame MAC valid under the real key AND rpmb block0 unchanged).
# Non-zero = fail/abort -> the orchestrator will NOT proceed to the real write.
import time, os, binascii, hmac, hashlib
from common import Device
from logger import log
from load_payload import load_payload, load_pl_payload
from functions import *

ZEROS   = b"\x00" * 0x100
# --- UNIT/PAYLOAD-SPECIFIC: these addresses/hooks are for ONE unit + these pl.bin builds.
#     Re-derive for YOUR device/payloads (decompiler like Ghidra or REA). See the repo README. ---
CAP     = 0x40004b00
CAPLEN  = 0x208
HOOK    = 0x40002fba
KEYBUF  = 0x40004a0c
REALKEY = bytes.fromhex("00"*32)  # <-- PLACEHOLDER: put YOUR SRAM-recovered key here
OUT     = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wframe.bin")
PASS    = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wcap.PASS")

def hx(b): return binascii.hexlify(b).decode()

def read_mem(dev, addr, n):
    # device mem_read is word-based: needs a 4-aligned base and a size that is a
    # multiple of 4. Read an aligned window and slice out [addr, addr+n).
    base = addr & ~3
    end  = (addr + n + 3) & ~3
    raw  = dev.mem_read(base, end - base)
    return raw[addr - base: addr - base + n]

def main(dev):
    try: os.remove(PASS)
    except OSError: pass
    if dev.preloader: load_pl_payload(dev)
    else: load_payload(dev)

    dtid = dev.idme_read(b"device_type_id").rstrip(b"\x00").decode("utf-8")
    log("device_type_id = " + dtid)
    if dtid != "AKPGW064GI9HE":
        log("WRONG DEVICE"); dev.reboot(); os._exit(2)
    log("mantis confirmed")

    switch_user(dev); gpt = parse_gpt(dev); log("gpt ok" if "lk" in gpt else "bad gpt")
    switch_boot0(dev); switch_user(dev)

    hook = read_mem(dev, HOOK, 4)
    log("hook @0x%08x = %s (expect 00f0f1b8 = b.w wcap-stub)" % (HOOK, hx(hook)))
    if hook != bytes.fromhex("00f0f1b8"):
        log("!!! wcap hook not present - wrong payload. ABORT (no write issued)."); dev.reboot(); os._exit(3)
    key = read_mem(dev, KEYBUF, 0x20)
    log("key buffer @0x%08x = %s" % (KEYBUF, hx(key)))
    if key != REALKEY:
        log("!!! key buffer != real key. ABORT."); dev.reboot(); os._exit(3)

    rpmb_pre = dev.rpmb_read()
    log("rpmb block0 BEFORE = %s ..." % hx(rpmb_pre[:16]))

    log("=== firing rpmb_write to BUILD+CAPTURE the write frame (hook forces error -> NO write) ===")
    try:
        dev.rpmb_write(ZEROS)
    except Exception as e:
        log("rpmb_write returned/raised %r (expected)" % e)
    time.sleep(0.3); dev.kick_watchdog()

    cap = dev.mem_read(CAP, CAPLEN)
    with open(OUT, "wb") as f: f.write(cap)
    log("captured %d bytes -> %s" % (len(cap), OUT))
    for i in range(0, len(cap), 32):
        log("  +%03x %s" % (i, hx(cap[i:i+32])))

    # locate the write REQUEST frame: req/resp type 0x0003 (BE) at [510:512]
    off = next((o for o in range(len(cap)-511) if cap[o+510:o+512] == b"\x00\x03"), None)
    if off is None:
        off = 4
        log("WARN: type 0x0003 not found; assuming frame @+0x4")
    fr = cap[off:off+512]
    mac = fr[196:228]; region = fr[228:512]
    calc = hmac.new(REALKEY, region, hashlib.sha256).digest()
    log("write frame @+0x%x  type=%s wcounter=%s addr=%s blkcnt=%s" %
        (off, fr[510:512].hex(), fr[500:504].hex(), fr[504:506].hex(), fr[506:508].hex()))
    log("frame MAC            = %s" % mac.hex())
    log("HMAC(realkey,region) = %s" % calc.hex())
    data_is_zero = (fr[228:484] == b"\x00"*256)

    rpmb_post = dev.rpmb_read()
    unchanged = (rpmb_pre == rpmb_post)
    log("rpmb block0 AFTER  = %s ... (unchanged=%s)" % (hx(rpmb_post[:16]), unchanged))

    ok = (calc == mac) and unchanged and data_is_zero
    log("mac_valid=%s  data_zero=%s  zero_write=%s" % (calc==mac, data_is_zero, unchanged))
    if ok:
        log("=== VERIFY PASS: pl.bin builds a VALID authenticated zero-write frame with the real key. ===")
        with open(PASS, "w") as f: f.write("PASS\n")
        dev.reboot(); os._exit(0)
    else:
        log("=== VERIFY FAIL - NOT proceeding to any real write. ===")
        dev.reboot(); os._exit(4)

if __name__ == "__main__":
    check_modemmanager()
    dev = Device(); dev.find_device(); main(dev)
