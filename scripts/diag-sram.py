#!/usr/bin/env python3
# READ-ONLY. Reads preloader SRAM (still resident) for the eMMC CID and the
# preloader's derived RPMB key. No writes, no gate, reboot at end.
import binascii, struct
from common import Device
from logger import log
from load_payload import load_payload, load_pl_payload
from functions import *

# --- UNIT/FIRMWARE-SPECIFIC: these addresses are for ONE unit (Fire OS 6.2.8.1). Re-derive for
#     YOUR device (a decompiler such as Ghidra or REA helps). See the repo README. ---
CID_ADDR   = 0x00102cf4   # mmc_card_struct(0x00102cd0) + 0x24
CARD_ADDR  = 0x00102cd0
PLKEY_ADDR = 0x0010a840   # preloader RPMB key buffer (CID_ws||CID_ws if derived)

def rd(dev, addr, size, label):
    try:
        data = dev.mem_read(addr, size)
        log("%-24s @0x%08x [%d] = %s" % (label, addr, size, binascii.hexlify(data).decode()))
        return data
    except Exception as e:
        log("%-24s @0x%08x FAILED: %r" % (label, addr, e)); return None

def wordswap16(b16):
    return b"".join(struct.pack(">I", struct.unpack("<I", b16[i:i+4])[0]) for i in range(0,16,4))

def main(dev):
    if dev.preloader: load_pl_payload(dev)
    else: load_payload(dev)
    log("=== READ-ONLY preloader-SRAM probe (no writes) ===")
    rd(dev, 0x40001000, 0x10, "sanity image_start")
    card = rd(dev, CARD_ADDR, 0x40, "mmc_card_struct")
    cid  = rd(dev, CID_ADDR, 0x10, "eMMC CID")
    plk  = rd(dev, PLKEY_ADDR, 0x20, "preloader key 0x10a840")
    if cid and cid != b"\x00"*16:
        cid_ws = wordswap16(cid)
        cand = cid_ws + cid_ws
        log("  CID nonzero -> candidate key = CID_ws||CID_ws = %s" % binascii.hexlify(cand).decode())
        log("  CID manufacturer id (byte0) = 0x%02x" % cid[0])
    else:
        log("  CID is zero/unavailable here")
    if plk and plk != b"\x00"*32:
        log("  preloader key is NONZERO; dup=%s" % (plk[:16]==plk[16:]))
    else:
        log("  preloader key buffer is zero (not derived in download mode)")
    log("=== done; reboot (no writes) ==="); dev.reboot()

if __name__ == "__main__":
    check_modemmanager()
    dev = Device(); dev.find_device(); main(dev)
