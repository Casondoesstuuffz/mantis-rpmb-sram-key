#!/usr/bin/env python3
# PHASE 2 (IRREVERSIBLE): perform the REAL authenticated RPMB zero-write of block0
# using the real key (payload pl.realkey.bin). Read-back gated. STOPS after the RPMB
# step - it does NOT flash any bootloader (that brick-risk stays a separate step).
#
# Only run after PHASE 1 (patch-wcap.py) printed VERIFY PASS. An explicit on-device
# "POINT OF NO RETURN" Enter-gate guards the write. Ctrl-C there aborts, unchanged.
#
# Note: zeroing block0 is restorable later with the same key (rewrite the original
# AMZN header), but the write counter will have incremented either way.
import time, os, binascii
from common import Device
from logger import log
from load_payload import load_payload, load_pl_payload
from functions import *

ZEROS   = b"\x00" * 0x100
# --- UNIT/PAYLOAD-SPECIFIC: these addresses/hooks are for ONE unit + these pl.bin builds.
#     Re-derive for YOUR device/payloads (decompiler like Ghidra or REA). See the repo README. ---
KEYBUF  = 0x40004a0c
HOOK_GW = 0x40002d84   # must be pristine (0446 = mov r4,r0) in v5 - i.e. NO capture hook
REALKEY = bytes.fromhex("00"*32)  # <-- PLACEHOLDER: put YOUR SRAM-recovered key here
ORIG_B0 = bytes.fromhex("414d5a4e010000000200020101005e63")  # AMZN... header (first 16B), for reference

def hx(b): return binascii.hexlify(b).decode()

def read_mem(dev, addr, n):
    # device mem_read is word-based: needs a 4-aligned base and a multiple-of-4 size.
    base = addr & ~3
    end  = (addr + n + 3) & ~3
    raw  = dev.mem_read(base, end - base)
    return raw[addr - base: addr - base + n]

def main(dev):
    if dev.preloader: load_pl_payload(dev)
    else: load_payload(dev)

    dtid = dev.idme_read(b"device_type_id").rstrip(b"\x00").decode("utf-8")
    log("device_type_id = " + dtid)
    if dtid != "AKPGW064GI9HE":
        log("WRONG DEVICE"); dev.reboot(); os._exit(2)
    log("mantis confirmed")

    switch_user(dev); gpt = parse_gpt(dev)
    if not all(k in gpt for k in ("lk", "tee1", "boot")): raise RuntimeError("bad gpt")
    switch_boot0(dev); switch_user(dev)

    # ensure this is the plain real-key payload (NOT the wcap capture payload)
    gw = read_mem(dev, HOOK_GW, 2)
    key = read_mem(dev, KEYBUF, 0x20)
    log("key buffer @0x%08x = %s" % (KEYBUF, hx(key)))
    log("getwc site @0x%08x = %s (expect 0446 = pristine, i.e. no capture hook)" % (HOOK_GW, hx(gw)))
    if key != REALKEY:
        log("!!! key buffer != real key. ABORT (no write)."); dev.reboot(); os._exit(3)

    rpmb = dev.rpmb_read()
    log("rpmb block0 = %s ..." % hx(rpmb[:16]))
    if rpmb == ZEROS:
        log("rpmb already zeroed - nothing to do."); dev.reboot(); os._exit(0)
    log("rpmb starts with AMZN? %s" % (rpmb[0:4] == b"AMZN"))

    g = UserInputThread(msg="\n* * * POINT OF NO RETURN * * *\n"
        "About to perform the REAL authenticated RPMB zero-write of block0 with the\n"
        "verified key. This is the anti-rollback downgrade. NO bootloader flash happens\n"
        "here. Press Enter to proceed, or Ctrl+C to abort (device unchanged).")
    g.start()
    while not g.done:
        dev.kick_watchdog(); time.sleep(1)

    for attempt in range(1, 6):
        log("rpmb zero-write attempt %d/5 ..." % attempt)
        dev.rpmb_write(ZEROS)
        time.sleep(0.4); dev.kick_watchdog()
        rb = dev.rpmb_read()
        log("  read-back = %s ..." % hx(rb[:16]))
        if rb == ZEROS:
            log("")
            log("################################################################")
            log("#  RPMB BLOCK0 ZEROED on attempt %d - authenticated write WORKED #" % attempt)
            log("################################################################")
            log("Anti-rollback header is now zero. Bootloader flash is the NEXT, separate step.")
            dev.kick_watchdog(); dev.reboot(); os._exit(0)
        time.sleep(0.6); dev.kick_watchdog()

    log("rpmb NOT zeroed after 5 attempts; last = %s. Device unchanged." % hx(rb[:16]))
    dev.reboot(); os._exit(5)

if __name__ == "__main__":
    check_modemmanager()
    dev = Device(); dev.find_device(); main(dev)
