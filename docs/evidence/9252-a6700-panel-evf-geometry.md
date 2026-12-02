# E9252 - ILCE-6700 panel/EVF geometry provenance and the opt-in `0x92840747` cmd `0x016a` reply

Date 2026-11-30. Static provenance search plus one simulator boot line. No
camera, USB, SD, host `/dev/mem` or service mode; no Ghidra server was started
(the Code Mode Ghidra tools were unavailable this session, so every claim below
comes from `llvm-objdump`, capstone, the raw bytes and the existing analysis
artifacts). Follows E9248 (the icdt `0x2a` reply, whose run froze at this
request) and E9250 (the full decode of the request, the sender and the
consumer).

Labels: **[O]** observed in bytes, disassembly, a receipt or a published
document read directly; **[I]** inference; **[A]** assumption / documented
value chosen rather than firmware-observed; **[U]** unknown.

## 1. Result in brief

1. **[O] No captured input carries the panel/EVF geometry as a firmware
   table.** Every named input was searched for the four size fields in the
   reply's own layout (`+0x08/+0x0a/+0x0c/+0x0e` as u16 pairs) and for the
   dot/pixel constants (`921600`, `1036800`, `2359296`, `786432`, `3686400`,
   `307200`) and the pair `(345600, 786432)`: zero contiguous
   `{720,480,1024,768}` struct in either order, as u16 or u32, in any of the
   24 files. The appFw property descriptor table (`.data.rel.ro 0x499fd9c`)
   has no geometry default for `0x14f0..0x14f6`.
2. **[O] The nearest local constants are diagnostics, video modes or buffer
   sizes, not device geometry** (section 3): `720x480` appears as the NTSC
   timing/mode row and in the settings blob, `640x480` as the OSD/framebuffer
   and GPE draw size, and the only 1,036,800 in the CP firmware is a DMM unit
   *byte size* with no width/height field. None of them is a panel or EVF
   descriptor.
3. **[O] The CP does not hold a table either.** `cpapp-b.bin` has the
   `MSG_ID_INFRABB_VDF_DISP_GET_DEVICE_INFO` command (decimal id `140`,
   record at file `0xbeeed0`, handler VA `0x694aba`); that handler builds the
   **same** ADF command id `0x016a` for qid `0x92840747` with a `0x508`-byte
   body and forwards it. The geometry therefore belongs to the display agent
   behind `0x92840747`, whose firmware is not among the captured images
   (`libDpro_EVF.so`, the display owner named by `libIMDB.so`, is also absent
   from the 86-of-200 local extraction).
4. **[A] The values are therefore DOCUMENTED, not firmware-observed**: Sony's
   published ILCE-6700 specification gives the EVF as 2,359,296 dots
   ("1.0 cm (0.39 type) electronic viewfinder (XGA OLED)") and the LCD as
   1,036,800 dots ("7.5 cm (3.0-type) type TFT"). Divided by the three
   subpixels of one pixel these are 786,432 = **1024x768** (EVF) and
   345,600 = **720x480** (LCD panel). Units are **pixels**, not dots, which
   is what the consumer's u16 fields and `%dx%d` log read.
5. **[I] Aspects from the grids**: panel 720:480 = 3:2 -> enum `3`; EVF
   1024:768 = 4:3 -> enum `1` (enum from the consumer's own log switch and
   the sender's clamp tables; section 4).
6. **[O] `cp-adf-016a-reply` is implemented as a new opt-in boolean (default
   off, `cp-peer=on` required, stage 3 only).** It matches the 8-byte request
   byte-exactly, keeps the ring ack, and publishes the 0x12-byte reply through
   the existing CP->AP path in the same order (descriptor, tail, flag,
   doorbell). Every other `0x92840747` shape keeps the existing verdict.
7. **[O] The boot line answered it and advanced one boundary.** The AP
   consumer received and retired the reply (`absorbed AP receive-ack ... dst=
   0x81cf61d0 ... retired`) and the head moved past `0x016a` to the next
   request, `0x92840747` cmd `0x0118` len 22 (`vdf_set_panel_out`, the exact
   message E9250 section 9 predicted). **No second GPE draw** executed
   (draw count 1), so no capture run and no visible-content claim.

## 2. Inputs and identities

| Input | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/analysis/usr_full/lib/appFw.so` (consumer/sender) | `e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3` |
| `artifacts/a6700-boot/analysis/usr_full/lib/libObj.so` | `a8103e850d638df2939536fb1a2fcc041320920aa3c024f7db48bc4b5b07b8a9` |
| `artifacts/a6700-boot/analysis/usr_full/bin/im.elf` | `5171f576d8b76cfbf15581389183b390c445bd6ff9dd97fd6668c5f64e77dc91` |
| `artifacts/a6700-boot/av-cam.bin` | `d31bdf03e736da47a1195170e8a72a00a3559ee594ac99799e070d5fa30080ad` |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` (CP firmware, flat ARM32, VA = file + `0x108000`) | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` (CP DMM config) | `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `artifacts/a6700-boot/cp-fw/SysSound.bin` | `b60c99ceffe4ec1f0b6eee90b4449eecbcc7a7fc3603b046ce26162ad7a53cad` |
| `artifacts/a6700-boot/run/fat/Backup.bin` (stock AppConfig) | `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| `artifacts/a6700-boot/cxd90057.dtb` | `c5735ad9c6da8c48fb24eeee0bb743d07c486a47d5db19bef13b5eaea24ad280` |
| `artifacts/a6700-boot/images/nflasha*.bin` (15 images) | `2f716d79...`, `af7a40a2...`, `19ea9c50...`, `845b6631...`, `537e671e...`, `0135c947...`, `5e943385...`, `8dfa61a1...`, `99a7cca5...`, `865b341e...`, `f12fa369...` and the rest as recorded by E9216 |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (before this change) | `bdc04d0edeeb16ef0dc67ec60882e80766eda740573d6c64a3293c78446b1f94` |
| `docs/evidence/9250-a6700-adf-016a.md` | the decode this record builds on |
| `tests/test_a6700_cp_seq_reply.py` (before this change) | `26d97f586b5b52cbfb6e63df6ab61985cdae9ec706e59d6eb961284fb4ec9192` |

Absent from the extraction (so absence here is not absence on the camera):
`libDpro_EVF.so` (the `evf_init` module `libIMDB.so` names) and `libMpApp.so`.

## 3. Provenance search

### 3.1 Method

All searches are offline byte/structure scans (scratch Python under the session
temporary directory, `capstone` 5.0.7 from the venv) plus `llvm-objdump` and
`strings`. For each input the scan looked for

* `struct.pack('<HHHH', 720, 480, 1024, 768)` and the `1024,768,720,480`
  order, and the same as four u32 words, in either order;
* the pixel/dot pair constants `(345600, 786432)` and `(786432, 345600)` and
  `(1036800, 2359296)` in either order;
* each candidate pair alone (`720x480`, `640x480`, `1024x768`, `1280x960`,
  `960x640`) with a hex context dump at every hit;
* the dot constants `921600`, `1036800`, `2359296`, `786432`, `3686400`,
  `307200` with a hex context dump at every hit.

### 3.2 Hits and why each one is not the geometry

| File / offset | Bytes found | What it actually is | Verdict |
| --- | --- | --- | --- |
| `appFw.so` `.rodata 0x3635080` | `1024,768` at `0x3635097` | 8-byte records `{0xec03xxxx, small int}` with values 991, 992, 993, ...; the pair straddles two records | not geometry |
| `appFw.so` `.rodata 0x40cca40`, `0x40cf0b0` | `1024,768` | command/flag byte tables (`0x03e0/0x0400` stride data) | not geometry |
| `appFw.so` `.data.rel.ro 0x499fd9c` | the `0x14f0..0x14f6` descriptor records | 24-byte `{id, flags, 0, name*, 0, 0/1}`; no numeric default (final word 1 for `0x14f0/0x14f1/0x14f3/0x14f4`, 0 for `0x14f2/0x14f5/0x14f6`, meaning [U]) | **no default geometry** |
| `libObj.so 0x1f36e0`, `0x1f3890` | `1024,768` | u16 lookup tables of small indices (0..6); the match straddles two entries | not geometry |
| `av-cam.bin 0x3f324e` | `640x480` | OSD/video size list (adjacent pairs 720x1440, 1080x1920, 1080x2048) | not panel/EVF |
| `cpapp-b.bin 0xbfead4` | `720x480` | video **mode** table `{(height<<16)|width, id}`: 720x240, 720x288, **720x480**, 720x576, 1920x540, 1280x720, 1920x1080, 3840x2160, 4096x2160, 7680x4320, 8192x4320 | NTSC mode, not panel |
| `cpapp-b.bin 0xdfea14` | `720x480` + 32/22/22/16 | display **timing** record (the file's `H.Active [Dot]`/`H.Blank [Dot]` strings) | NTSC timing, not panel |
| `cpapp-b.bin 0xfbd8f0`, `0xfbdb58` | `720x480`/`480x720` | scaling/ratio table rows | not geometry |
| `cp-fw/DmmCfg.bin 0x2370` | `0x000fd200` = 1,036,800 | CP DMM unit record `{0x10f, 0, unit 0x0c, unit-id 0x5b7/0x5b8, size}`: a **byte size**, no width/height fields | [I] consistent with a 720x480x3 buffer, cannot supply the u16 fields |
| `DmmCfg.bin 0x2078` | `0x0004b000` = 307,200 | same record shape, another unit byte size | not geometry |
| `Backup.bin 0x4e28e` (= `nflasha2 0x7e2c8e`) | `01 00 d0 02 e0 01` | settings blob record `{..., u16 1, u16 720, u16 480}` (SD size entry); `nflasha3 0x3e2732` carries the bare `720x480` pair inside a different parameter blob. Neither has an EVF pair or a `0x12` layout | not a device descriptor |
| `SysSound.bin` | - | no hits at all | - |
| `cxd90057.dtb` | `786432`, `2359296` | big-endian FDT cell streams (dumped context: cells `0x0c`, `0x54`, ...); the little-endian match straddles two cells and no node carries panel/EVF geometry | not geometry |

Result of the exact-layout scan: **zero hits** in every file for a contiguous
panel+EVF geometry struct, in both field orders and both widths, and zero hits
for the pixel/dot pair constants.

### 3.3 The CP forwards the same query instead of holding a table [O] code, [I] role

`cpapp-b.bin` has a 12-byte record table at file `0xbeeea0`:

```
file 0xbeeed0: 45 c6 fa 00 | 58 1f f2 00 | bb 4a 69 00
               "140"       "MSG_ID_INFRABB_VDF_DISP_GET_DEVICE_INFO"
```

i.e. `{decimal message id, name string, function VA}`; the name string sits at
VA `0xf21f58`. The function is Thumb code at VA `0x694aba` (file `0x58caba`):

```
694ad0  movw r5, #0x747
694ad4  movw r4, #0x6bfc
694ad8  mov.w r2, #0x508
694ae0  movt r5, #0x9284        ; r5 = 0x92840747
694ae4  movt r4, #0x16e         ; r4 = 0x016e6bfc (message pointer slot)
694aec  bl   0x559190           ; [I] alloc/queue a message for that qid
694b02  movs r1, #0x20
694b0a  movs r1, #0xd
694b0e  movs r1, #0x6a
694b14  movs r1, #5
694b18  movs r1, #8
694b1c  movs r1, #0x80
        ; header bytes become 0d 20 6a 01 08 05 01 80
694b26  blx  0x612240           ; [I] memcpy(msg+8, stack, 0x500)
```

The header is `{u16 0x200d, u16 0x016a, u16 0x0508, u16 0x8001}`: the **same
command id** as the AP's request but with a `0x508` length [O]. [I] The CP
therefore asks the display agent behind `0x92840747` for the same device info
rather than answering from a table. Note also that the literal `0x92840747`
never appears
as a 32-bit data word in `cpapp-b.bin` (the CP builds it with `movw`/`movt`),
so a plain byte search for the qid finds nothing; and `cpapp-b.bin` contains
none of the appFw strings (`infra_wrapper_bb`, `adf_set_hdmi_format`,
`panel_size_x`), so this is the CP's own ADF client code, not an embedded copy
of the AP userland.

## 4. Chosen values, labels and units

| Reply field | Value | Label | Source |
| --- | --- | --- | --- |
| `+0x08` panel x | 720 | **[A] documented** | Sony ILCE-6700 spec: LCD 1,036,800 dots / 3 = 345,600 = 720x480 |
| `+0x0a` panel y | 480 | **[A] documented** | same |
| `+0x0c` EVF x | 1024 | **[A] documented** | Sony ILCE-6700 spec: EVF 2,359,296 dots, "XGA OLED" / 3 = 786,432 = 1024x768 |
| `+0x0e` EVF y | 768 | **[A] documented** | same |
| `+0x10` panel aspect | 3 (3:2) | **[I]** from 720:480 | log-only byte |
| `+0x11` EVF aspect | 1 (4:3) | **[I]** from 1024:768 | published as `evf_aspect` `0x14f3` |

Source description: Sony's ILCE-6700 specification and help guide, Viewfinder
"1.0 cm (0.39 type) electronic viewfinder (XGA OLED)" / "Number of Dots:
2 359 296 dots"; LCD "7.5 cm (3.0-type) type TFT" / "Number of Dots:
1 036 800 dots" (`sony.com/electronics/support/e-mount-body-ilce-6000-series/
ilce-6700/specifications`, `helpguide.sony.net/ilc/2320/v1/en/contents/
221h_specifications_ilc2320.html`). The conversion is exact RGB-dot
arithmetic: 2,359,296 / 3 = 786,432 and 1,036,800 / 3 = 345,600.

Units: **pixels** (the dot counts are subpixel counts). Both grids fit u16 and
the consumer's `%dx%d` log; a dot count would not (2,359,296 > 65535), so the
reply must carry the grid.

Rejected candidates: `921600` = 640x480x3 (0.92M dots, not the published
1.04M), `1280x960` (3.69M dots, the 9.4M-class panels are not this camera),
and the OSD size 640x480 (the GPE draw surface, not the panel).

Aspect enum [O] from the consumer's log switch (`.rodata 0x4081e4c` =
`00 0e 11 14`, `0x4081e50` = `0c 1b 1e 21`, format strings `0x4081e84`
NONE / `0x4081eaf` 4:3 / `0x4081eda` 16:9 / `0x4081f05` 3:2 / `0x4081f30`
UNKNOWN, and the EVF set at `0x4081f64..0x4082035`) and the sender's clamp
tables (`.rodata 0x40a5ec8` = `00 0f 0a 0d`, `0x40a5ecc` = `07 10 0b 0e`,
identity for 0..3, everything else clamped to 1): `0 = NONE, 1 = 4:3,
2 = 16:9, 3 = 3:2`.

Correction to E9250 section 4.2: the guest's own `panel_aspect` config path
(`0x190af94` -> `*(u32 *)(0x363b350 + 4 * *(u32 *)0x4f21310)`) reads index 10
(file image) from the table `[1,2,2,1,2,2,1,2,1,1,2,0]` = 2, and the body's
switch maps **2 to "[aspect 16:9]"**, not 3:2. The shipped index selects the
16:9 class in the body's own enum; whether the config table uses a different
enum is [U]. This byte is independent of the reply (E9250 section 1.3) and is
not used here.

## 5. Contract implemented

New machine property `cp-adf-016a-reply` (boolean, default off; hard error
without `cp-peer=on`; a stage < 3 note and no replies below stage 3; the
flag-off verdict is byte-identical to the E9248 state).

* **Matcher** (`a6700_cp_adf016a_is_request`): `dst == 0x92840747`,
  `len == 8`, `rawlen >= 8`, `w0 == 0x016A200D`, `w1 == 0x80010008`. The two
  header words cover all eight bytes `0d 20 6a 01 08 00 01 80` and `len 8`
  forbids extra bytes, so it is exact with no AP DRAM re-read.
* **Ordering**: the matcher runs inside the existing
  `case A6700_CP_SEQ_HDMI_QID: case A6700_CP_ADF_QID:` **before** the
  cp-seq table dispatch, so with both flags on the `0x016a` row wins and the
  `0x032f` HDMI row still works. Any other `0x92840747` shape falls through to
  the unchanged cp-seq tripwire (flag on) or the unchanged generic / ADF
  refusal (flag off).
* **Ack + reply**: the shared publisher runs the ring ack first, then the
  reply descriptor, tail, flag and doorbell (unchanged code path, one
  `need_msg` list, one descriptor writer, one tail writer). Reply:
  len `0x12`, `dst = request src`, `src = 0x92840747`.
* **Body** (`a6700_cp_adf016a_build_reply`, zeroed first):
  `+0x08` u16 720, `+0x0a` u16 480, `+0x0c` u16 1024, `+0x0e` u16 768,
  `+0x10` u8 3, `+0x11` u8 1; `+0x00..+0x07` stay zero (the caller never
  reads them, E9250 section 5).
* **Bound** [A]: at most 8 replies; the 9th exact request trips visibly
  (`cp-adf-016a TRIPWIRE`, no ack, no reply, the request stays queued). A
  reply-qid-0 request is also a named tripwire.
* **Observability**: a one-time "ADF request (dst 0x92840747) queued ...
  cp-adf-016a-reply=on" scan line, a "replied ADF 0x016a panelevf device
  info ... {panel 720x480, evf 1024x768, aspects 3/1 [A] published doc
  values}" line, and an " adf-016a replies %u trips %u" heartbeat suffix
  (all flag-gated).

No other destination, shape or flag-off path changes.

## 6. Commands

```
# provenance: exact-layout scan over the 24 inputs (u16 and u32, both orders)
$HOME/qemu-a6700-build/venv/bin/python - <<'EOF'
import struct, glob
files = ["artifacts/a6700-boot/analysis/usr_full/lib/appFw.so",
         "artifacts/a6700-boot/analysis/usr_full/lib/libObj.so",
         "artifacts/a6700-boot/analysis/usr_full/bin/im.elf",
         "artifacts/a6700-boot/av-cam.bin",
         "artifacts/a6700-boot/cp-fw/cpapp-b.bin",
         "artifacts/a6700-boot/cp-fw/DmmCfg.bin",
         "artifacts/a6700-boot/cp-fw/SysSound.bin",
         "artifacts/a6700-boot/cxd90057.dtb",
         "artifacts/a6700-boot/run/fat/Backup.bin"] + \
        sorted(glob.glob("artifacts/a6700-boot/images/nflasha*.bin"))
pats = {"u16": struct.pack("<HHHH", 720, 480, 1024, 768),
        "u16r": struct.pack("<HHHH", 1024, 768, 720, 480),
        "u32": struct.pack("<IIII", 720, 480, 1024, 768),
        "u32r": struct.pack("<IIII", 1024, 768, 720, 480),
        "px": struct.pack("<II", 345600, 786432),
        "dots": struct.pack("<II", 1036800, 2359296)}
for f in files:
    d = open(f, "rb").read()
    for n, p in pats.items():
        if p in d:
            print(f, n, hex(d.find(p)))
print("done")
EOF

# provenance: context dump at each hit (scratch helper, 16 bytes/line)
$HOME/qemu-a6700-build/venv/bin/python dump.py <file> <offset> <len>

# provenance: the CP get-device-info handler (Thumb, capstone)
$HOME/qemu-a6700-build/venv/bin/python csdis.py \
  artifacts/a6700-boot/cp-fw/cpapp-b.bin 0x108000 0x694ab0 0x80 thumb

# provenance: the guest panel-aspect config path
llvm-objdump -d --start-address=0x190af94 --stop-address=0x190afb8 \
  artifacts/a6700-boot/analysis/usr_full/lib/appFw.so

# build (single lock/exit shell) and snapshot
LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done
sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"
ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64

# tests
$HOME/qemu-a6700-build/venv/bin/python -m unittest \
  tests.test_a6700_cp_seq_reply tests.test_a6700_cp_dmm_reply \
  tests.test_a6700_cp_icdt_reply tests.test_a6700_cp_adf_reply -q

# boot line
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img \
  $HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/run-cp-panelevf1 \
  --machine-opts gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,cp-opt-reply=on,cp-capid-reply=on,cp-capidtbl-reply=on,cp-seq-reply=on,cp-dmm-reply=on,cp-osd-reply=on,cp-icdt-reply=on,cp-adf-016a-reply=on \
  --timeout 180 --keep-big-logs
```

(full argv: `run-cp-panelevf1/summary.json`)

Build result: clean, `qemu-system-aarch64` sha256
`954aa8ac134dd9637713c94631e2d8e9e87ab7fdde96ff20071ac24a86410429`, snapshot
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-954aa8ac` (same
hash).

Test result: `Ran 71 tests in 0.048s / OK` (the three existing CP reply
modules plus the new `tests/test_a6700_cp_adf_reply.py`, 15 tests). The
changed file hashes are in section 9.

## 7. Run table

| Run | Properties | Head at end | Draws | Outcome |
| --- | --- | --- | --- | --- |
| `run-cp-icdt1` (E9248, previous boundary) | E9216 stage-3 set + `cp-icdt-reply=on` | idx 1, `0x92840747` len 8 cmd `0x016a`, 61 trips | 1 | request never answered; head frozen at `0x016a` |
| `run-cp-panelevf1` (this record) | E9216 stage-3 set + `cp-icdt-reply=on` + `cp-adf-016a-reply=on` | idx 5, `0x92840747` len 22 cmd `0x0118`, 61 trips | 1 | `0x016a` acked + answered with 18 bytes, reply retired by the AP, head advanced to the `0x0118` request |

`run-cp-panelevf1` facts (wall 180.1 s, guest t=172.010639 s, ended by
timeout; one QEMU, no other instance was running):

| Item | Value |
| --- | --- |
| dir | `artifacts/a6700-boot/analysis/run-cp-panelevf1` |
| `model.log` sha256 | `8bf6181e4fb61ab70896c5f5f8e7d215d7ece86d9979a205996e29cd7bcbc31c` |
| `uart0.log` sha256 | `5c7843ff88075a29151e65cdbe3bafe348cc0ba25b00d20053a948dc39d4b4c4` |
| `summary.json` sha256 | `c1f59af2b128b5c1e77893350a9840a100e5884459aae8af77bc2532e1e4b52a` |
| counters | acks 67, msgs 15, refused 61, `adf-016a replies 1 trips 0`, `seq replies 1/1` |
| GPE draws | 1 (`a6700-gpe0: draw #1 fill16 op=0xe1 640x480 src=0x0 dst=0x38fb4100`, model.log:468) |
| frame capture | none (no second draw, so no capture run and no image claim) |

Exact model-log lines (line numbers in `model.log`):

```
490: a6700-cp: arrival ch 0 mode 0 idx 4: dst=0x92840747 len=8 src=0x81cf61d0
     pay16: 0d 20 6a 01 08 00 01 80
491: a6700-cp: peer ack ch 0 mode 0: dst=0x92840747 len=8 src=0x81cf61d0
     w0=0x016a200d w1=0x80010008 status 0 (acks 67, head 4->5)
492: a6700-cp: replied ADF 0x016a panelevf device info (reply qid 0x81cf61d0):
     message 18 bytes {panel 720x480, evf 1024x768, aspects 3/1 [A] published
     doc values} to qid 0x81cf61d0 published (payload pool PA 0x600000000,
     ring tail 15, msgs 15, adf-016a replies 1)
493: a6700-cp: arrival ch 0 mode 0 idx 5: dst=0x92840747 len=22 src=0x81cf6194
     pay16: 0d 20 18 01 16 00 01 80 03 01 00 00 00 00 00 00
494: a6700-cp: cp-seq TRIPWIRE ch 0 mode 0 head=5 tail=6 dst=0x92840747
     len=22 src=0x81cf6194 w0=0x0118200d w1=0x80010016: SEQ 0x92840747: not
     the adf_set_hdmi_format 0x032f row (...) (trips 1); no ack, no reply,
     request stays queued
530: a6700-cp: absorbed AP receive-ack ch 0 mode 0: msg buffer 0
     dst=0x81cf61d0 delivery status 0, payload pulled=1; retired
```

Line 530 is the proof that the AP consumed the reply (it acknowledges the
message addressed to the request's src `0x81cf61d0`), and the `0x0118`
request at line 493 is the guest's next step in the same sequence, exactly
the send-only `vdf_set_panel_out` message E9250 section 9 names.

## 8. Next boundary

`0x92840747`, `len 0x16`, cmd `0x0118`, `src 0x81cf6194`, payload
`0d 20 18 01 16 00 01 80 03 01 00 00 00 00 00 00 00 01 00 00 01 00`
(ring idx 5, head 5, tail 6 at the first trip; 61 trips by t=80 s, then the
ring stops changing). It is the send-only `vdf_set_panel_out` command; per the
decode note (`cp-seq-rpc-family-decode.md` section 6.1) its completion is
`0x1118` and it is a send-only command, so answering `0x016a` advanced the
head to it but cannot make it complete. Behind it the ring also holds
`0x92840747` cmd `0x013d` (len 10, src `0x81cf61d2`), cmd `0x0159` (len 10,
src `0x81cf61cd`) and cmd `0x014c` (len 40, src `0x81cf61cd`) - all the same
ADF family, each needing its own receipt before any of them can be modelled.

No second GPE draw occurred; nothing on the display path changed. The
`0x0118` request is the exact next cheat point, and it is not answered by this
record.

## 9. Files changed

| File | Change | sha256 after |
| --- | --- | --- |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` | new `cp-adf-016a-reply` property, matcher, reply builder, dispatch branch, publisher branch, tripwire class, scan/heartbeat lines, init guard + stage note | `3eec36e0c86dae58141142523db3fc4358f1d057cd23b6317db62c8bd5e5a29b` |
| `tests/test_a6700_cp_adf_reply.py` | new: property/default-off/stage gate, exact matcher, 0x12-byte layout, sourced values, single publisher/ack ordering, scan/heartbeat gating, contract-comment pins | `b3da054c1727bec17eefb9a7a9a603aa026e1a575c92132566142df52f67d969` |
| `tests/test_a6700_cp_seq_reply.py` | one pin updated: `test_flag_off_refusal_is_unchanged_for_both_qids` asserted "nothing precedes the seq gate"; the new flag-gated `0x016a` gate legitimately precedes it, so the test now asserts the sequence verdicts are unchanged and that the only pre-seq `return` is the flag-gated exact-match answer | `8732de0c737b4471c27ea8e0afd351fde806a606550e21c2ddc089d4dff1db18` |

Not touched by this record: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c`,
`tools/research/a6700_cp_run.py`, `tests/test_a6700_cp_run.py`,
`tests/test_a6700_cp_icdt_reply.py`, `tests/test_a6700_cp_dmm_reply.py`,
shared docs, `README.md`, `docs/CURRENT_STATE.md`, `docs/INDEX.md`,
`docs/map/**`, `docs/images/**`, the evidence records 9245-9251 and every
other run directory. (Other agents working in the same checkout modified
some shared docs concurrently; none of those edits are part of this record.)
Nothing is committed.

## 10. Limits and open issues

1. **The values are documented, not observed.** [A] Sony's published dot
   counts are an external source; the pixel grids are the exact RGB-subpixel
   division, but no captured firmware or CP reply confirms that this camera
   reports exactly these six numbers. A real CP answer for `0x016a` (a
   physical capture) would supersede this record; that was the only fully
   non-fabricated source E9250 identified and it is still unavailable.
2. **The EVF aspect is the panel aspect (4:3), not the 3:2 finder image.** The
   command is a device-capability query and the EVF panel is XGA (4:3); the
   alternative would report the display area rather than the device. This is
   [I]; if a real reply differs, only `evf_aspect` (`0x14f3`) changes.
3. **The panel-aspect byte is log-only** (`+0x10` is never published; the
   guest's own `panel_aspect` `0x14f0` comes from its config, now known to
   read index 10 -> 2 -> "[aspect 16:9]" in the body's switch, correcting
   E9250's "3:2"). A wrong value here changes one log line, not a property.
4. **Absence is bounded by the extraction.** `libDpro_EVF.so` and
   `libMpApp.so` are missing from the 86-of-200 local extraction, and the
   display agent behind `0x92840747` is not in any captured image. The
   negative result is "not in the captured inputs", not "not on the camera".
5. **No second draw, no pixels.** The reply unblocks one more request step
   only; the transparent 640x480 OSD A/B frame of E0657/E9250 is unchanged.
   The next boundary is the send-only `0x0118`.
6. The bound of 8 replies is [A]; the sender has no timeout and never
   retries, so a repeating request means the enclosing sequence re-ran.
