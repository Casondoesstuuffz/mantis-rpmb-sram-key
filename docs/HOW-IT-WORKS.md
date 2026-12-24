# How it all works — a deep technical explainer

A closer look at the mechanism behind [the README](../README.md): the RPMB trust model, why the
key wasn't derivable, where the real key hides in memory, and exactly how each script captures,
proves, injects and uses it.

> 🎬 **Prefer to watch?** A ~4-minute narrated explainer video of all of this is in this folder:
> [`mantis-rpmb-explainer.mp4`](mantis-rpmb-explainer.mp4).

> **Conventions in this document**
> - **Real code** blocks are lifted from the scripts in this repo (keys redacted to placeholders).
> - Blocks labelled **PSEUDOCODE (illustrative — not runnable)** describe what the on-device machine
>   code *does* in plain terms. They are for understanding only; the authoritative logic is the
>   assembly the builders emit in [`scripts/builders/`](../scripts/builders).
> - All addresses (`0x4000xxxx`, `0x0010xxxx`) are for the k4y0z/xyz amonet `pl.bin` on one mantis
>   unit (Fire OS 6.2.8.1). They are **per-build / per-unit** — re-derive your own.
>
> This was researched and written by **Anthropic Claude Opus** in Claude Code, on hardware the owner
> controls. See the README's ownership disclaimer before trying any of it.

---

## 0. The whole method at a glance

```mermaid
flowchart TD
    A[Unlock stalls:<br/>RPMB anti-rollback write<br/>silently rejected] --> B{Is the key<br/>derivable from<br/>the public CID?}
    B -->|Tried 233 variants<br/>× many offsets| C[No match —<br/>it's a factory secret]
    C --> D[But the stock preloader<br/>left the real key in SRAM<br/>and kamakiri didn't overwrite it]
    D --> E[Read the key from SRAM<br/>over USB — read-only]
    E --> F[Capture a signed get-wc frame<br/>read-only, zero writes]
    F --> G{HMAC-SHA256 key, frame<br/>== device MAC?}
    G -->|No| E
    G -->|Yes: cryptographic proof| H[Inject key into pl.bin<br/>by patching the binary]
    H --> I[Dry-run: build the write frame,<br/>capture it, DON'T send — verify offline]
    I --> J[Real authenticated zero-write<br/>of RPMB block0 — first try]
    J --> K[Standard amonet flow<br/>flash / TWRP / Magisk<br/>— out of scope here]
```

Everything up to and including step **J** is what this repo covers. Steps **E–I** touch the device
only with **reads**; the first and only write is **J**, and by then you've already proven it will
succeed.

---

## 1. The RPMB trust model — why a key is needed at all

mantis's unlock downgrades `tz`/`lk` to exploitable versions. The SoC refuses to boot downgraded
images until the **anti-rollback** record in the eMMC's **RPMB** area is cleared. RPMB
(*Replay-Protected Memory Block*) is a small region of the flash chip whose writes are
**authenticated**: every 512-byte RPMB frame carries an
**[HMAC-SHA256](https://en.wikipedia.org/wiki/HMAC)** computed over part of the
frame, keyed with a secret the eMMC was provisioned with at the factory.

```mermaid
sequenceDiagram
    participant H as Host payload
    participant E as eMMC RPMB
    H->>H: build frame (data + write counter + nonce)
    H->>H: MAC = HMAC-SHA256(key, frame[228:512])
    H->>E: send frame (with MAC)
    E->>E: recompute HMAC with ITS provisioned key
    alt MACs match
        E->>E: perform the write, bump counter
        E-->>H: result = 0x0000 (OK)
    else MACs differ
        E-->>H: reject — no write
        Note over H,E: "it just didn't take" — the failure mode
    end
```

If your key is wrong, the eMMC rejects the frame and nothing is written — **no error beyond "the
block didn't change."** That silent rejection is the whole mystery this method solves.

---

## 2. Anatomy of a 512-byte RPMB frame

The authentication covers a fixed slice of the frame. Getting these offsets right is what makes the
offline check possible:

```text
 byte 0                                                          byte 511
 ├───────────────┬──────────┬──────────────────────────────────────────┤
 │  stuff / MAC   │  MAC     │   data | nonce | write-counter | addr |   │
 │  area (0..196) │ 196..228 │   block-count | result | req/resp-type    │
 │                │ 32 bytes │               228 .............. 512      │
 └───────────────┴──────────┴──────────────────────────────────────────┘
                   ▲ the HMAC              ▲ the 284 bytes the HMAC is computed over
                   (frame[196:228])         (frame[228:512])
   frame[500:504] = write counter        frame[510:512] = request/response type
```

That is *exactly* what the offline verifier checks — **real code** from
[`scripts/verify-key.py`](../scripts/verify-key.py):

```python
fr = find_frame(buf)
mac, region = fr[196:228], fr[228:512]
calc = hmac.new(key, region, hashlib.sha256).digest()
...
if calc == mac:
    print("MATCH — this is the eMMC's real RPMB key.")
```

A 256-bit HMAC matching over 284 bytes is not a coincidence: a match **proves** the candidate key
is the one the eMMC uses.

---

## 3. Why the key wasn't derivable — "the trap"

On most MediaTek devices the RPMB key is derived from the public eMMC **CID**. The obvious move is
to decompile the preloader, copy its key-derivation, and reproduce the key. On this unit that path
is a dead end — and worse, it *looks* like it works.

```mermaid
flowchart LR
    CID[Public eMMC CID] --> DER["preloader code:<br/>doubled(byteswap(CID))"]
    DER --> PKW[Preloader's OWN<br/>in-firmware RPMB write]
    PKW -.looks like the key.-> TRAP{{The trap}}
    FAC[Factory provisioning] --> PROV[eMMC's PROVISIONED key<br/>— a hardware secret]
    PROV --> AUTH[What the eMMC actually<br/>checks your MAC against]
    TRAP -.but.-> AUTH
    style TRAP fill:#5b2333,stroke:#e06c9f,color:#fff
```

The preloader's code really does compute a CID-derived key and really does use it — but only for
**its own** anti-rollback write earlier in boot. The key the eMMC checks *your* frame against is a
different, factory-programmed secret. The lesson: **trust a captured-MAC check, not the derivation
code.**

How thoroughly was derivation ruled out? Entirely offline, against one captured MAC:

| Search axis | Space tried |
|---|---|
| CID transforms | per-word byteswap, whole-16 byteswap, `doubled(CID_ws)`, raw `CID‖CID`, reversed, … (**233 variants**) |
| HMAC region offset | hundreds of candidate `(start,len)` windows |
| Exotic public seeds | `device_type_id`, ascii-hex CID, the `AMZN` header |
| **Result** | **zero matches** → key is not a function of public data |

---

## 4. The memory picture — where the real key hides

The breakthrough is a layout accident. The stock preloader loads the real RPMB key into low SRAM
during boot. The [kamakiri](https://github.com/xyzz/amonet) payload loads **high** (`0x40001000`) and never touches the low
`0x0010xxxx` region — so the key is still sitting there, intact, when your payload runs:

```text
   SRAM / TCM address space
   0x0010_2cd0 ┌─────────────────────────────┐  ← mmc_card_struct (CID at +0x24)
               │  stock preloader working data│
   0x0010_a840 │  ███ real RPMB key (32 B) ███│  ← still resident! read it here
               ├─────────────────────────────┤
               │            ... gap ...        │
   0x4000_0000 ├─────────────────────────────┤
   0x4000_1000 │  kamakiri pl.bin (your code) │  ← loads here, high — no overlap
   0x4000_316c │   └ injected key stub        │
   0x4000_4a0c │   └ HMAC key buffer          │
   0x4000_4b00 │   └ spare global (capture)   │
               └─────────────────────────────┘
```

Because the two regions don't overlap, "exploit runs" and "key is still in memory" are both true at
the same time. You read 32 bytes at `0x0010a840` over USB and you're done — no write, no risk.

One wrinkle: the payload's `mem_read` is **word-based** (4-byte aligned address, length a multiple
of 4). **Real code** from the README's helper:

```python
def read_mem(dev, addr, n):
    base = addr & ~3
    end  = (addr + n + 3) & ~3
    raw  = dev.mem_read(base, end - base)
    return raw[addr - base : addr - base + n]
```

---

## 5. Capture, then prove — offline, with zero writes

Before writing anything you (1) capture a genuine signed frame and (2) check your key against it on
the host. The capture is a **read-only** RPMB request (`get-write-counter`); a hook copies the
device's signed response to a spare SRAM global so the host can read it back:

```mermaid
sequenceDiagram
    participant Host
    participant PL as pl.getwc.bin on device
    participant E as eMMC RPMB
    Host->>PL: run get-wc payload
    PL->>E: get-write-counter (a READ)
    E-->>PL: signed response frame (carries device MAC)
    PL->>PL: hook copies frame → 0x40004b00, forces nonzero return
    Note over PL,E: nonzero return ⇒ write path never taken
    Host->>PL: mem_read(0x40004b00, 0x208)
    Host->>Host: verify-key.py: HMAC(key, frame[228:512]) == MAC ?
```

Why is this *guaranteed* safe? The payload's write handler calls get-wc **first** and only reaches
the eMMC write if get-wc returned `0` — a single `cbz` (compare-and-branch-if-zero) decides it:

```mermaid
flowchart TD
    S[write handler entry] --> G[call get-wc]
    G --> C{"result == 0?  (cbz)"}
    C -->|no — wrong key, or<br/>capture forced nonzero| X[skip the send →<br/>NO WRITE]
    C -->|yes — key verified| W[build frame, HMAC, send → write]
    style X fill:#14532d,stroke:#4ade80,color:#fff
```

A wrong key fails at get-wc, so the write is never attempted — which is also why a failed attempt
leaves RPMB block0 byte-for-byte unchanged. The capture payloads additionally *force* a nonzero
return, so they are zero-write by construction.

---

## 6. Injecting the key into `pl.bin`

The payload has **no runtime memory-write primitive**, so you can't just poke the key into the HMAC
buffer live. Instead you **patch the payload binary**: drop a tiny stub into a dead code region that,
at init time, copies an embedded key into the HMAC key buffer `0x40004a0c`, then falls through to
normal startup.

**PSEUDOCODE (illustrative — not runnable):**

```text
# runs once, at payload init, from the dead SEJ region 0x4000316c
memcpy(dst = 0x40004a0c,     # the HMAC key buffer pl.bin reads from
       src = &embedded_key,  # 32 bytes stored right after this stub
       n   = 0x20)
r4 = 0                       # keep init's expected "ok" state
goto 0x4000343a              # continue normal payload init
```

That is assembled by **real code** in [`scripts/builders/pl_build_realkey.py`](../scripts/builders/pl_build_realkey.py)
— the Thumb-2 encoder and the stub it lays down:

```python
def enc_branch(ins_va, target_va, link):
    off = target_va - (ins_va + 4); assert off % 2 == 0
    S = (off >> 24) & 1; I1 = (off >> 23) & 1; I2 = (off >> 22) & 1
    imm10 = (off >> 12) & 0x3FF; imm11 = (off >> 1) & 0x7FF
    J1 = ((~I1) & 1) ^ S; J2 = ((~I2) & 1) ^ S
    hw1 = 0xF000 | (S << 10) | imm10
    hw2 = (0xD000 if link else 0x9000) | (J1 << 13) | (J2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)

VA = 0x4000316c
stub  = bytes([0x0b, 0x48])                   # ldr r0,[pc,#0x2c] -> dst literal @0x319c
stub += bytes([0x03, 0xa1])                   # adr r1,#0xc       -> key bytes  @0x317c
stub += bytes([0x20, 0x22])                   # movs r2,#0x20     ; 32
stub += enc_branch(0x40003172, MEMCPY, True)  # bl memcpy
stub += bytes([0x00, 0x24])                   # movs r4,#0
stub += enc_branch(0x40003178, CONT, False)   # b.w 0x4000343a (normal init continues)
blob = stub + KEY + struct.pack("<I", 0x40004a0c)   # key @0x317c, dst literal @0x319c
```

So the patched byte layout at `0x4000316c` is: **[16-byte stub] [32-byte key] [4-byte dst
pointer]**. When `pl.bin` later computes an RPMB MAC, it reads the key from `0x40004a0c` — now your
real key.

---

## 7. The dry-run write capture — the last gate before the point of no return

Even with a verified key, you confirm the *actual write frame* `pl.bin` builds is correct before
sending it. A 4-byte hook is placed **after** the HMAC wrapper fills in the MAC but **before** the
send. It copies the finished frame to the spare global and bails out with an error, so nothing is
transmitted:

```mermaid
flowchart TD
    A[write handler builds<br/>req_type=3 frame at sp+0x168] --> B[bl HMAC wrapper<br/>fills frame MAC]
    B --> H["HOOK @0x40002fba<br/>(was: mov r1,sb; mov r0,r6)"]
    H --> C[memcpy frame → 0x40004b00<br/>0x208 bytes]
    C --> D["r4 = 0xff (force error)"]
    D --> E[b.w error epilogue 0x40002f6e<br/>→ return WITHOUT sending]
    E --> F[host mem_read 0x40004b00<br/>verify-key.py on the captured frame]
    style H fill:#5b2333,stroke:#e06c9f,color:#fff
    style E fill:#14532d,stroke:#4ade80,color:#fff
```

**PSEUDOCODE (illustrative — not runnable):**

```text
# hook fires right after the real MAC is written into the frame
memcpy(0x40004b00, sp + 0x168, 0x208)   # stash the fully-built write frame
r4 = 0xFF                               # non-zero → handler treats it as failure
goto 0x40002f6e                         # error epilogue: return, DO NOT send
```

Now run `verify-key.py` on that captured frame. If `HMAC(realkey, frame[228:512]) == frame[196:228]`
**and** the data block is zeros, the real write is guaranteed to be accepted — and you proved it
**without touching the eMMC**. (The builder for this is
[`pl_build_wcap.py`](../scripts/builders/pl_build_wcap.py).)

---

## 8. The real write, and finishing

Only now do you run the real-key payload for an actual authenticated **zero-write** of RPMB block0.
It's read-back-gated, and on a correct key it zeroes on the first attempt. The anti-rollback wall is
gone.

From there it's the **standard amonet flow and not part of this repo**: flash the downgraded
`tz`/`lk`/`lk-payload`/`microloader`, force fastboot, flash [TWRP](https://twrp.me/), boot it, flash
[Magisk](https://github.com/topjohnwu/Magisk) — all with the upstream tooling, all over USB.

---

## Appendix — how you dump the stick over USB

Everything above assumes you can *read* the stick's memory and eMMC from a host. Here's how that
channel actually works — it's all **reads**, over one USB cable, no case opened.

**1. The stick talks to the host as a preloader.**
mantis boots its MediaTek **preloader**, which exposes a USB device — vendor/product **`0e8d:2000`**.
On an efused unit the BootROM download port (`0e8d:0003`) is gone, but the preloader port still
enumerates on its own when the stick powers up with the cable attached — no button combo. On Linux,
a `udev` rule for `idVendor=0e8d` lets you open it without root.

**2. kamakiri loads a payload into SRAM, which becomes your command channel.**
The kamakiri handshake exploits the preloader and loads `pl.bin` to `0x40001000`. Once it's running,
the payload answers a small command set over USB. **Real code** (from
[`scripts/diag-sram.py`](../scripts/diag-sram.py)):

```python
from common import Device
from load_payload import load_payload, load_pl_payload

dev = Device(); dev.find_device()        # waits for the preloader (0e8d:2000)
if dev.preloader: load_pl_payload(dev)   # kamakiri handshake -> payload resident in SRAM
else:             load_payload(dev)
```

**3. The payload's read primitives — this is "the dump".**

| Call | What it reads over USB |
|---|---|
| `dev.mem_read(addr, n)` | **arbitrary memory** — SRAM, TCM, the payload's own buffers. Word-based: 4-byte-aligned `addr`, `n` a multiple of 4. This is how the key is recovered. |
| `dev.rpmb_read()` | RPMB block0 (to confirm the anti-rollback header, and that it's unchanged). |
| `parse_gpt(dev)` | the GPT partition table — offsets/sizes of every partition. |
| `switch_user(dev)` / `switch_boot0(dev)` | select which eMMC hardware partition (main user area vs boot0) subsequent reads target. |
| `dev.idme_read(b"...")` | Amazon `idme` fields, e.g. `device_type_id` (used to confirm you're on a mantis). |

Dumping SRAM for the key is just a `mem_read`. **Real code** — the read-only probe loop
([`diag-sram.py`](../scripts/diag-sram.py)) and the SRAM capture ([`patch-getwc.py`](../scripts/patch-getwc.py)):

```python
def rd(dev, addr, size, label):
    data = dev.mem_read(addr, size)                  # <-- the USB read
    log("%-24s @0x%08x [%d] = %s" % (label, addr, size, data.hex()))
    return data

rd(dev, 0x00102cd0, 0x40, "mmc_card_struct")         # CID lives at +0x24
rd(dev, 0x0010a840, 0x20, "preloader RPMB key")      # the 32 bytes you're after
```

```python
# dump SRAM regions straight to files on the host, for offline analysis
for addr, size, fn in [(0x0010a840, 0x60, "plkey.bin"),      # key buffer (+slack)
                       (0x00102cd0, 0x60, "cardstruct.bin")]: # CID / CSD
    open(fn, "wb").write(dev.mem_read(addr, size))

rpmb_pre = dev.rpmb_read()                           # RPMB block0 — a read
```

**4. To dump a whole partition** instead of a memory window, read the GPT, pick the entry, select
the hardware partition, and pull its range with the eMMC read helpers from the kamakiri tree:

```text
PSEUDOCODE (illustrative — not runnable):
  switch_user(dev)                 # target the main user area
  gpt = parse_gpt(dev)             # {name: (start_lba, size), ...}
  start, size = gpt["boot"]        # pick a partition
  blob = emmc_read(dev, start, size)   # read its blocks over USB
  open("boot.img","wb").write(blob)
```

**Everything in this appendix is read-only.** `mem_read`, `rpmb_read`, `parse_gpt` and `idme_read`
only *fetch* data; the scripts reboot the stick at the end and never issue a write. The single
authenticated write in this whole method is §8 — and only after the offline proofs pass.

## Map of the scripts to these steps

| Step above | Script | Writes to eMMC? |
|---|---|---|
| §4 read the key | [`scripts/diag-sram.py`](../scripts/diag-sram.py) | No |
| §5 capture signed frame | [`scripts/patch-getwc.py`](../scripts/patch-getwc.py) → built by [`builders/pl_build_getwc.py`](../scripts/builders/pl_build_getwc.py) | No |
| §2/§5 prove offline | [`scripts/verify-key.py`](../scripts/verify-key.py) | No (no device at all) |
| §6+§7 inject + dry-run | [`scripts/patch-wcap.py`](../scripts/patch-wcap.py) → [`builders/pl_build_wcap.py`](../scripts/builders/pl_build_wcap.py) | No |
| §8 real write | [`scripts/patch-realwrite.py`](../scripts/patch-realwrite.py) → [`builders/pl_build_realkey.py`](../scripts/builders/pl_build_realkey.py) | **Yes — the only write** |
