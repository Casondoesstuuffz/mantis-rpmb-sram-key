# mantis RPMB key recovery — finishing the amonet/kamakiri unlock when "RPMB downgrade fails"

Recovering the **real eMMC RPMB key from preloader SRAM** to complete the amonet/kamakiri
bootloader unlock on a Fire TV Stick 4K 1st-gen (**mantis**, MT8695) whose RPMB anti-rollback
downgrade silently fails — the "rpmb downgrade fails for unknown reason" wall.

> Educational / defensive reverse-engineering of a device I own. The scripts are kamakiri
> payload-build modules (they import amonet/kamakiri's `common.py` etc.) — see Credits.
> **The embedded RPMB key is per-device; the copies here are placeholders. Recover your own.**

> ⚠️ **Read this before trying it on your own unit.**
> - **Tested on exactly one mantis** (Fire OS 6.2.8.1). I have no data on how it behaves on any
>   other unit or firmware — addresses and key handling may differ.
> - **Non-zero chance of bricking.** This performs an authenticated RPMB write and (afterward) a
>   bootloader downgrade/flash. It can brick your stick. You do this entirely at your own risk.
> - **Budget an afternoon or two.** It's careful, iterative work — find your addresses, capture a
>   `get-wc` frame, verify the key offline, *then* write — not a one-click tool.
> - **Start read-only:** run **`scripts/diag-sram.py`** first. It only *reads* SRAM and tells you
>   whether your unit's RPMB key is even resident there (and whether it looks like a real key vs a
>   CID-derived one). If nothing verifiable is resident, stop — this path won't help you, and you
>   risk nothing by checking.

## What's in this repo (and what isn't)

This repo is **one missing piece**, not a full unlock kit. It gets you past the RPMB anti-rollback
wall; everything else is the normal amonet/kamakiri flow with the upstream tooling.

**In here:**
- This write-up (diagnosis + the SRAM key-recovery method).
- `scripts/` — on-device kamakiri modules: `diag-sram.py` (read-only SRAM probe), `patch-getwc.py`
  (capture a get-wc frame), `patch-wcap.py` (dry-run + verify), `patch-realwrite.py` (the real RPMB
  zero-write) — plus `verify-key.py` (offline verifier, runs standalone).
- `scripts/builders/` — redacted builders that patch a stock `pl.bin` into the payloads above.
- `LICENSE` (GPL-3.0).

**NOT in here (you supply these):**
- **The base amonet/kamakiri tooling and `pl.bin`** — download separately; these scripts drop into
  that tree.
- **The built `pl.*.bin` payloads** — you build them (builders + your own verified key); never
  shipped, since they'd embed a per-device key.
- **Any real key/CID/MAC** — the scripts carry placeholder (`00…`) values only.
- **The rest of the unlock** — flashing `tz`/`lk`/`microloader`, TWRP, Magisk/root, de-bloat, Wi-Fi,
  etc. Those are the standard amonet steps and are **out of scope**; this repo stops at the
  authenticated **RPMB zero-write** (the step that was failing).

## TL;DR

On some mantis units the standard unlock runs fine right up to the **RPMB anti-rollback
downgrade**, then the authenticated RPMB write is silently rejected and the unlock stalls. The
cause on at least one unit: the eMMC's RPMB authentication key is **not** the value the tooling
expects to derive — it's a **factory-programmed key**. But the **stock preloader leaves that real
key resident in SRAM**, and the kamakiri payload doesn't overwrite that region. So you can **read
the real key straight out of SRAM over USB**, prove it's correct **offline** (zero writes), inject
it into `pl.bin`, and the authenticated RPMB downgrade then succeeds on the first try. Entirely
USB-only — no Bluetooth remote, no teardown.

**This method is perfect if you're stuck on the OOBE "pair a remote" screen and/or no longer have a
remote** — the whole thing runs over USB from a host, so you never pair or tap anything on the device.

## What you will need

**Hardware**
- A Fire TV Stick 4K 1st-gen (**mantis**, MT8695) on which kamakiri's preloader-USB route still
  runs (efused units are fine — see caveats; 6.2.8.0+ eFuse / `VM190+` serials are not).
- A **host computer**. The on-device exploit (kamakiri) expects **Linux** — a native Linux box, a
  Linux VM, or WSL2 with USB passthrough. The offline tools here (`verify-key.py`, the builders)
  run on any OS.
- A USB data cable; the stick enumerates as preloader-USB `0e8d:2000`.

**Downloads**
- **amonet / kamakiri for mantis** — the base unlock tooling and its `pl.bin` (from the XDA mantis
  unlock thread / upstream). This repo's scripts drop into that tree.
- A disassembler/decompiler to re-derive offsets for your `pl.bin`: **Ghidra** (free) or REA.
- (For the steps after RPMB, out of scope here: mantis **TWRP** and **Magisk**.)

**Install**
- Linux (Debian/Ubuntu): `sudo apt install python3 python3-pip git`  — plus `sudo apt install
  docker.io` if you run kamakiri via its Docker container.
- macOS: `brew install python git`
- Windows: `winget install Python.Python.3 Git.Git`  (then do the device step in WSL2 / a Linux VM)
- Python dep for the **payload builders** (`scripts/builders/`): `pip install capstone`
  (`pip3` on macOS). `verify-key.py` needs only the Python 3 standard library.
- Linux udev rules so the device is reachable without root: one for MediaTek preloader
  `idVendor=0e8d` (the exploit), and `idVendor=1949` for Fire ADB after unlock.

The on-device `diag-sram.py` / `patch-*.py` run **inside** the kamakiri tree (they import its
`common`, `load_payload`, `functions`); `verify-key.py` and the builders run standalone.

## Background

mantis unlock downgrades `tz`/`lk` to vulnerable versions, but the SoC won't boot older images
unless the RPMB **anti-rollback** counter/header is cleared first. Clearing it is an
**authenticated** eMMC RPMB write: every RPMB frame carries an HMAC-SHA256 over `frame[228:512]`
keyed with the eMMC's provisioned RPMB key. Get the key wrong and the eMMC rejects the write — no
error beyond "it didn't take". That's the failure mode here.

## Symptom

- kamakiri handshake, payload load, GPT/boot0/rpmb reads: all fine.
- RPMB block0 still reads the stock `AMZN ...` header after the "downgrade"; re-reads never show
  zeros. No crash, no obvious error. Retries don't help.

## Diagnosis — the key isn't derivable

Capturing a **genuine `get-write-counter` response** (a read; zero writes) gives a real
`(message, MAC)` pair. With that you can brute-force the key **entirely offline**:

- Tried **233 CID-derivation variants** (per-word vs whole-16 byteswap, doubled `CID_ws||CID_ws`,
  raw `CID||CID`, reversed, …) across **hundreds of HMAC-region offsets**, plus exotic public seeds
  (the `device_type_id`, ascii-hex CID, the `AMZN` header), all against the captured MAC with
  HMAC-SHA256. **No match.**

Conclusion: the provisioned RPMB key is **not** derived from the public CID on this unit — it's a
**factory/hardware secret**. A MAC can't be forged, so no amount of frame/counter tweaking helps.

> **The trap:** the stock preloader's *code* really does compute a CID-derived key
> (`doubled(per-word-byteswap(CID))`) and even uses it for its own in-firmware anti-rollback write —
> so decompiling the preloader makes it look like you've found the key. You haven't: the eMMC's
> *provisioned* key can be a different factory secret. **Trust a captured-MAC check, not the
> derivation code.**

## The breakthrough — the real key is resident in SRAM

The **stock preloader** loads the real RPMB key into an SRAM buffer during boot. The kamakiri
payload loads at `0x40001000` and **does not clobber the low `0x0010xxxx` SRAM region** the stock
preloader used. So the real key is still sitting there when your payload runs — you just read it.

On the unit documented here (Fire OS 6.2.8.1):

- Preloader RPMB key buffer: **`0x0010a840`** (first 32 bytes = the key).
- `mmc_card_struct` (CID at `+0x24`): around **`0x00102cd0`**.

**These addresses are firmware/unit-specific — a starting point, not gospel.** If they differ on
your build, dump a window of the `0x0010xxxx` region and look for a 32-byte value that verifies.

### Prove it offline before writing anything

1. Capture the `get-wc` response frame (read-only). Note its MAC at `frame[196:228]`.
2. Read the candidate key from SRAM via the payload's `mem_read`.
3. Compute `HMAC-SHA256(candidate_key, frame[228:512])` and compare to the device MAC.
4. **Exact match = cryptographic proof** you hold the real key. Run
   **`scripts/verify-key.py <frame.bin> <key>`** for this — it's offline and touches no device.

Tip: it's a **real 32-byte key**, not a doubled 16-byte CID transform — the two halves differ.

**Why this is safe:** in the payload the RPMB write handler fires get-wc *first* and only reaches
the actual eMMC write if get-wc returns 0 (`cbz`). A wrong key is rejected at get-wc, so **no write
is ever attempted** — which is also why a failed attempt leaves RPMB block0 unchanged. The capture
runs additionally force an error return, so they're zero-write by construction.

### `mem_read` gotcha

The payload's `mem_read` is **word-based**: it needs a **4-byte-aligned address** and a **size
that's a multiple of 4**, or it returns short ("read fail"). Read an aligned window and slice:

```python
def read_mem(dev, addr, n):
    base = addr & ~3
    end  = (addr + n + 3) & ~3
    raw  = dev.mem_read(base, end - base)
    return raw[addr - base : addr - base + n]
```

## Finishing the unlock

*This repo's scripts cover steps 1–3 (up to and including the RPMB zero-write — the step that was
failing). **Step 4 is the normal amonet flow and is not part of this repo** — use the upstream
amonet/kamakiri tooling for it.*

1. **Inject the real 32-byte key** into `pl.bin`'s HMAC key buffer (`0x40004a0c` on the k4y0z/xyz
   amonet payload). The payload has no runtime mem-write, so you inject by **patching the payload
   binary** (an init-time stub that `memcpy`s the embedded key), not by writing it live.
2. **Dry-run the write (zero writes):** hook the RPMB write path *after* the HMAC wrapper fills the
   MAC but *before* the send, copy the built request frame to a spare SRAM global, and force an
   error return so nothing is sent. Confirm offline that `HMAC(realkey, frame[228:512]) ==
   frame[196:228]` and the data block is zeros — proof the write will be accepted **without
   touching the eMMC**.
3. **Real write (point of no return):** run the real-key `pl.bin`, authenticated zero-write of RPMB
   block0, read-back-gated. On a correct key it zeroes on the first attempt.
4. From there it's the **standard amonet flow (not included here)**: flash downgraded
   `tz`/`lk`/`lk-payload`/`microloader`, force fastboot, flash TWRP, boot it, flash Magisk — all
   with the upstream tooling. USB-only throughout.

## Scripts

The on-device scripts are kamakiri modules — drop them into your kamakiri tree (they import its
`common.py`, `load_payload`, etc.) and run over preloader-USB (`0e8d:2000`). `verify-key.py` is
standalone (offline, stdlib only); the builders live in `scripts/builders/` (see below).

| Script | What it does | Writes? |
|---|---|---|
| `scripts/diag-sram.py` | Read the resident preloader SRAM — eMMC CID and the RPMB key buffer | No |
| `scripts/patch-getwc.py` | Capture a genuine `get-write-counter` response frame (for offline HMAC) | No |
| `scripts/patch-wcap.py` | Inject the key, dry-run the RPMB write, capture the frame, verify HMAC offline | No |
| `scripts/patch-realwrite.py` | The real authenticated zero-write of RPMB block0 (read-back gated) | **Yes** |
| `scripts/verify-key.py` | Offline (no device): HMAC-check a candidate key against a captured frame | No |

> `patch-wcap.py` and `patch-realwrite.py` have a `REALKEY = bytes.fromhex("<32-byte-key>")`
> placeholder. Put **your** SRAM-recovered key there after verifying it with the offline HMAC
> check. Never commit a real key.

**Payloads are not bundled.** The scripts `load` kamakiri `pl.bin` variants — `pl.getwc.bin`
(get-wc capture hook), `pl.realkey.wcap.bin` (real key + write-frame capture hook) and
`pl.realkey.bin` (plain real key) — which you build yourself in your kamakiri tree. The hook
virtual addresses and opcode magics in the scripts (`0x4000xxxx`, `00f00cba`, `00f0f1b8`) are
specific to those builds; re-derive them if yours differ.

## Setup & building the payloads

These are **kamakiri modules**: they `import common`, `load_payload`, `functions`, etc., so run
them from inside a kamakiri checkout (the usual amonet/kamakiri Docker or venv) over preloader-USB
(`0e8d:2000`). `verify-key.py` is the exception — pure stdlib, runs offline anywhere.

The `pl.*.bin` payloads the scripts `load` are **patched kamakiri `pl.bin` variants you build
yourself** (not bundled — they'd embed a key and are tied to one `pl.bin` build). On the k4y0z/xyz
amonet `pl.bin` (Thumb-2, load base `0x40001000`):

- **`pl.realkey.bin`** — your verified 32-byte key written to the key buffer `0x40004a0c` by a stub
  placed in the dead SEJ region (`~0x4000316c`) that `memcpy`s the embedded key, then falls through
  to normal init.
- **`pl.realkey.wcap.bin`** — the above **plus** a 4-byte `b.w` hook over the post-HMAC site
  (`0x40002fba`) into free space (`0x400031a0`) that copies the built write frame to `0x40004b00`
  and forces an error return → the capture run performs **no write**.
- **`pl.getwc.bin`** — a hook over the get-wc return site (`0x40002d84`) that captures the get-wc
  response frame and forces a nonzero return so the write is never reached.

Re-derive every offset for your own `pl.bin` with a disassembler (capstone) / decompiler (Ghidra,
REA) — they will differ if your payload build differs.

Redacted **builder scripts** are in **`scripts/builders/`** (`pl_build_realkey.py`,
`pl_build_wcap.py`, `pl_build_getwc.py`; `pip install capstone`). Set your verified key in
`pl_build_realkey.py` first, then build in order: `pl.realkey.bin` → `pl.realkey.wcap.bin` /
`pl.getwc.bin` (the latter two take the real-key payload as their base).

## Caveats / safety

- **SRAM addresses and the key are per-unit / per-firmware.** Don't hardcode someone else's values
  — finding yours usually means disassembling your preloader / `pl.bin` in a decompiler such as
  **Ghidra** (or a tool like **REA**).
- Zeroing RPMB block0 is **reversible with the key** (rewrite the original `AMZN` header), but the
  write counter increments.
- This only helps units where **kamakiri can still run**. It does **not** defeat the 6.2.8.0+
  **eFuse** downgrade block, and 4K units with serials **VM190 or higher** ship with BootROM
  DL-mode disabled. Check your serial/firmware first.
- **Always do the offline HMAC verification before any authenticated write** (`verify-key.py`).
- Runs over the **preloader-USB interface** (`0e8d:2000`), so it still applies on **efused units**
  where the BROM (`0e8d:0003`) won't enumerate — as long as kamakiri's preloader route runs.

## Using an AI coding agent

Honestly, an AI agent like **Claude Code** or **Codex** will be your best friend for this project.
It's great for the fiddly parts — finding your unit's SRAM addresses (likely via a decompiler like
Ghidra or REA), wiring up the `get-wc`
capture, computing the offline HMAC verification, iterating on payload hooks. Let it do the
grunt-work, but **you stay in the loop**: never let it issue an authenticated or otherwise
irreversible write until the offline HMAC check has passed, and read each step before it runs.

Starter prompt (edit to fit your setup):

> I'm unlocking my Amazon Fire TV Stick 4K 1st-gen (mantis, MT8695) with amonet/kamakiri over
> preloader-USB. It reaches the RPMB anti-rollback downgrade and the authenticated write silently
> fails. Per https://github.com/Casondoesstuuffz/mantis-rpmb-sram-key the real RPMB key may be
> resident in preloader SRAM. Help me, one careful step at a time: (1) run the read-only
> `diag-sram.py` to see whether my unit's RPMB key is resident in SRAM and whether it's
> CID-derived or a real factory key; (2) if it's present, capture a genuine `get-wc` response
> frame with ZERO writes and verify the candidate key offline with HMAC-SHA256 over
> `frame[228:512]` against the captured MAC; (3) ONLY if that verification passes, do a dry-run
> capture of the write frame first, then walk me through the real authenticated RPMB zero-write.
> My firmware version is `<FILL IN>` and my kamakiri tree is at `<FILL IN>`. Do not run any write
> until the offline HMAC check passes, and explain each command before you run it.

## Credits

Built on **amonet / kamakiri** (xyz\`, chaosmaster) and the broader mantis unlock community,
including **R0rt1z2's amonet-koboreru** and the XDA mantis unlock thread. This repo only adds the
**SRAM key-recovery step** for the "RPMB downgrade fails" case. Licensed **GPL-3.0** to match upstream
amonet/kamakiri (see [`LICENSE`](LICENSE)); see upstream for the base tooling.
