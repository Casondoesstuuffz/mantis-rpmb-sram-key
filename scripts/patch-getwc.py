#!/usr/bin/env python3
# STEP 1 get-wc MAC capture. ZERO WRITES BY CONSTRUCTION.
#
# Requires the v4 "get-wc capture" payload (pl.getwc.bin) to be the loaded pl.bin.
# That payload hooks get-wc right after the device response is received, copies the
# 0x208-byte response frame to spare global 0x40004b00, then FORCES the write
# handler's get-wc to return an error - so the real eMMC RPMB write (0x40002fbe) is
# NEVER reached, under any key outcome. We fire get-wc with ONE rpmb_write(ZEROS),
# then mem_read the captured frame and save it for offline analysis (getwc_analyze.py).
#
# No gate, no flash. Reads only. Reboots at the end.
import time, os, binascii
from common import Device
from logger import log
from load_payload import load_payload, load_pl_payload
from functions import *

ZEROS    = b"\x00" * 0x100
# --- UNIT/PAYLOAD-SPECIFIC: these addresses/hooks are for ONE unit + these pl.bin builds.
#     Re-derive for YOUR device/payloads (decompiler like Ghidra or REA). See the repo README. ---
CAP_ADDR = 0x40004b00
CAP_LEN  = 0x208
KEY_ADDR = 0x40004a0c
HOOK_VA  = 0x40002d84
# Runs inside the Docker container as root, where ~ is /root (not mounted). The
# kamakiri tree is bind-mounted at /k, cwd is /k/modules -> write there so it
# persists on the host at .../kamakiri/modules/getwc-frame.bin (run-getwc.sh then
# copies it out to ~/fire-kamakiri/native/getwc-frame.bin).
OUT_BIN  = os.path.join(os.path.dirname(os.path.abspath(__file__)), "getwc-frame.bin")

def hx(b): return binascii.hexlify(b).decode()

def main(dev):
    if dev.preloader:
        load_pl_payload(dev)
    else:
        load_payload(dev)

    dtid = dev.idme_read(b"device_type_id").rstrip(b"\x00").decode("utf-8")
    log("device_type_id = " + dtid)
    if dtid != "AKPGW064GI9HE":
        log("WRONG DEVICE: " + dtid); exit(1)
    log("mantis confirmed")

    log("Check GPT"); switch_user(dev)
    gpt = parse_gpt(dev)
    log("gpt = {}".format(gpt))
    log("Check boot0"); switch_boot0(dev); switch_user(dev)

    # sanity: confirm the v4 payload is actually loaded (hook present)
    hook = dev.mem_read(HOOK_VA, 4)
    log("hook @0x%08x = %s (expect 00f00cba = b.w capture-stub)" % (HOOK_VA, hx(hook)))
    if hook != bytes.fromhex("00f00cba"):
        log("!!! v4 hook NOT present - pl.bin is not the capture payload. ABORTING (no commands sent).")
        dev.reboot(); return
    key = dev.mem_read(KEY_ADDR, 0x20)
    log("injected key @0x%08x = %s (dup=%s)" % (KEY_ADDR, hx(key), key[:16] == key[16:]))

    # --- SRAM probe: resident-preloader regions that may hold the REAL eMMC key ---
    outdir = os.path.dirname(os.path.abspath(__file__))
    for addr, size, label, fn in [
        (0x0010a840, 0x60, "preloader_keybuf", "plkey.bin"),      # preloader RPMB key buffer (+slack)
        (0x00102cd0, 0x60, "mmc_card_struct",  "cardstruct.bin"), # CID@+0x24, CSD nearby
    ]:
        try:
            dd = dev.mem_read(addr, size)
            log("%-16s @0x%08x = %s" % (label, addr, hx(dd)))
            with open(os.path.join(outdir, fn), "wb") as f:
                f.write(dd)
        except Exception as e:
            log("%-16s @0x%08x read FAILED: %r" % (label, addr, e))

    # pre-state, read-only
    try:
        rpmb_pre = dev.rpmb_read()
        log("rpmb block0 BEFORE = %s ..." % hx(rpmb_pre[:16]))
    except Exception as e:
        log("rpmb_read (pre) failed: %r" % e); rpmb_pre = None
    cap_pre = dev.mem_read(CAP_ADDR, 16)
    log("capture buf BEFORE = %s" % hx(cap_pre))

    log("=== firing get-wc via ONE rpmb_write (NO eMMC write occurs: v4 forces error) ===")
    try:
        dev.rpmb_write(ZEROS)   # fire-and-forget: triggers write handler -> get-wc -> hook
    except Exception as e:
        log("rpmb_write returned/raised %r (expected-ish; continuing to read capture)" % e)
    time.sleep(0.3)
    dev.kick_watchdog()

    cap = dev.mem_read(CAP_ADDR, CAP_LEN)
    log("captured %d bytes" % len(cap))
    log("FRAME HEX (this log is the record even if the file save fails):")
    for i in range(0, len(cap), 32):
        log("  +%03x %s" % (i, hx(cap[i:i + 32])))
    try:
        with open(OUT_BIN, "wb") as f:
            f.write(cap)
        log("saved -> %s" % OUT_BIN)
    except Exception as e:
        log("file save FAILED (%r) - reconstruct from FRAME HEX above / getwc.log" % e)

    # prove no write happened: rpmb block0 must be unchanged
    try:
        rpmb_post = dev.rpmb_read()
        log("rpmb block0 AFTER  = %s ..." % hx(rpmb_post[:16]))
        if rpmb_pre is not None:
            log("rpmb UNCHANGED: %s" % (rpmb_pre == rpmb_post))
    except Exception as e:
        log("rpmb_read (post) failed: %r" % e)

    log("=== DONE. Zero writes. Reboot. Analyze with: getwc_analyze.py %s ===" % OUT_BIN)
    dev.reboot()

if __name__ == "__main__":
    check_modemmanager()
    dev = Device(); dev.find_device(); main(dev)
