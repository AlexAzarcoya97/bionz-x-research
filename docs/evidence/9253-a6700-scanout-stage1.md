# E9253 - ILCE-6700 stage-1 `display-scanout=on`: a fail-closed tap on the guest's own GPE draw destination, and why it is not a panel model

Date: 2026-11-30. Branch `feat/a6700-cp-sim-e9245`. **Static design and read-only static
analysis only.** No QEMU run, no gdb, no camera, no USB, no SD, no host `/dev/mem`, no Ghidra
import or re-analysis, no machine/runner/test edit. The only files written are this evidence
file and two git-ignored analysis outputs (`scanout_static_probe.py`,
`scanout-static-probe.log`). Labels: **[O]** observed in instruction bytes, data words or a
recorded guest measurement/log; **[I]** inference from [O] facts; **[A]** assumption (a chosen
value, not derived); **[U]** unknown.

Governing documents: `artifacts/a6700-boot/analysis/display-output-path.md` sections 1, 2.2 and
4; `panel-scanout-static.md` sections 4-8; `gpe-draw-static.md` sections 2-6;
`gpe-draw-contract-verify.md`; `frame-loop-readiness.md`; `docs/evidence/9216-a6700-cp-reply-chain-first-draw-and-framebuffer-capture.md`
sections 2.3, 5, 7 and 9; `tools/research/a6700_fbdump.py`;
`emulators/qemu-a6700/hw/arm/sony-a6700.c` (read-only, uncommitted working tree being edited by
other agents); `docs/evidence/9249-a6700-pciedma-cp-transfer.md` and
`docs/evidence/9251-a6700-adf-async-completions.md` for the current upstream boundary.

---

## 0. Result in brief

1. **[O] The AP has no display controller register file this machine can observe.** The UI
   surface is a **DMM MA-unit buffer** obtained through a kernel object (unit `0x403`, offset
   `0x100`), not through MMIO. `grm::FrameBuffer::initialize` calls a 0x118-byte user-space
   MA-unit wrapper (`0x1212c0`) that returns a handle; three field queries
   (`0x12180c`/`0x1216a8`/`0x121644`) yield the unit number and the surface address, and
   `BMP_CreateFromPhys` (its own error string names the class) wraps that physical address in a
   GRM bitmap with `stride = width` (section 2).
2. **[O] The only guest-written surface descriptor the machine can see is the GPE draw
   destination.** `a6700_gpe_draw_execute` already receives `dst` (`PE[0xB12]`), `w`/`h`
   (`PE[0xB13]`), the pixel stride (`PE[0xB14]` pad + width) and the pixel format (opcode
   `0xE1` = 16 bpp RGBA4444) from the guest's own CMF command ring, and it writes the pixels
   through `address_space_rw` at `A6700_RAM_BASE + dst`. In every receipt that reaches a draw,
   the guest's first draw is a full-surface `640x480` fill16 at `dst=0x38fb4100`,
   `stride=640` (five independent runs, section 5 A2).
3. **Chosen design: (b), adapted.** The literal "display controller surface registers" do not
   exist locally, so the tap latches the guest's own **GPE draw descriptor** at draw completion,
   keeps at most two surface windows (the decoded double buffer), and writes a bounded snapshot
   of the whole window plus a SHA-256 receipt. A QEMU graphic console (a) shows the same
   latched window; it is a viewer of guest DRAM, not a second pixel source. The stage-0
   `a6700_fbdump` capture loop (c) stays as the independent cross-check and is unchanged
   (section 3).
4. **[O] Fail-closed edges are already in the model and the design keeps them:** translucent,
   blend, unknown-opcode and out-of-DRAM draws produce **no completion** today, so no snapshot
   is taken for a draw whose pixels the model did not write. The tap adds no MMIO, no IRQ, no
   DMA, no guest RAM write and no host-drawn pixel; a refused descriptor produces a log line
   and **no file**.
5. **[I/A] The design is a diagnostic memory view, not firmware compatibility** (AGENTS.md
   section 1) and not a panel/EVF scanout model. The final scanout owner is still unresolved
   (`libDpro_EVF.so` is absent; av-cam only composes into a DMM image and notifies the
   dataflow). Every receipt and log line says so.
6. Acceptance is observer-free: draw #1 all-zero is **not** content; a content claim needs a
   non-zero snapshot with a recorded draw count and SHA-256 (section 5).

---

## 1. Inputs and identities

| Input | SHA-256 | Use |
| --- | --- | --- |
| `analysis/usr_full/lib/libObj.so` | `a8103e850d638df2939536fb1a2fcc041320920aa3c024f7db48bc4b5b07b8a9` | all AP-side disassembly below |
| `analysis/usr_full/lib/libgpe.so` | `f2d0ab0b6c2c2b07805f53d24ff2cdffc375dd5c773454586aaefb8e6f8db141` | draw descriptor construction (already decoded; cited) |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` | `29fc1b1c77898ce5a3a5e9179adb2f7652d125df892a2d03d3c2aa57fb4b72a6` (uncommitted working tree, 8,688 lines) | what the machine models |
| `tools/research/a6700_fbdump.py` | `24832938949da8a7eb3a9a43f08aea3dd3bc204ba78fee16f3a07bd55bbc52c8` | existing stage-0 capture/converter |
| `tools/research/a6700_run.py` | `d6329d5c888472713a3fc5cdd450bdf40c78f6c3b489905885e4b582599bab6c` | launcher (`-display none`, `-icount shift=1,sleep=off`) |
| `~/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64` | `e11644a91157a537967d8bcfa7308232090fe3c2fc0b6ad533abee9f6bc3e5d8` | build facts (`CONFIG_FRAMEBUFFER`, `CONFIG_PIXELOPS`, `CONFIG_TRACE_LOG`, `CONFIG_COCOA`) |
| Receipt `run-cp-seq-cap1` | `fb/a6700-ui-osd.receipt.json` | stage-0 capture of `draw #1`; raw SHA `34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f` |

Disassembly tool: `capstone 5.0.7` + `pyelftools` in `~/qemu-a6700-build/venv`, driven by
`artifacts/a6700-boot/analysis/scanout_static_probe.py` (new, git-ignored). Address convention:
**ELF VA with image base 0**; the Ghidra/HTTP names in older notes are ELF VA + `0x100000`
(e.g. `FUN_00211bc4` = VA `0x111bc4`). Only `libObj.so` was disassembled this round; no Ghidra
program was opened.

---

## 2. Decoded AP display output chain

### 2.1 The FBRM manager builds two `grm::FrameBuffer` slots over MA unit `0x403`

**[O]** `FBRM` init (`0x1115c0`) allocates `0x98` bytes and calls
`grm::FrameBuffer::initialize(0x403, 0x100)`
(`0x1111638`: `mov x0, x20`; `0x111163c: mov x2, #0x100`; `0x1111640: mov w1, #0x403`;
`0x1111648: bl 0x111bc4`). The string at the error path of `0x111bc4` is literally
`GRM_Error grm::FrameBuffer::initialize(uint32_t, size_t)`.

**[O]** `initialize` (`0x111bc4`, full listing in the probe log) loops over **two** slots,
`0x20` bytes apart (`x19 = s+0x20`, `add x19, x19, #0x20`, loop while `x19 != s+0x60`). Per
slot it calls:

| VA | Call | Observed result field |
| --- | --- | --- |
| `0x1212c0` | open MA unit `{unit at local+8}` → writes a 0x118-byte object handle | slot `+0x08` (at `s+0x20`/`s+0x40`) |
| `0x12180c` | handle → `u32` | slot `+0x10` (at `s+0x28`/`s+0x48`) |
| `0x1216a8` | handle → `u64` (local `[x29+0x58]`) | consumed by the next call |
| `0x121644` | handle + that `u64` → `u64` (local `[x29+0x60]`) | slot `+0x18` = value + `offset` (`0x100`) |

**[O]** After the loop, `[s+0x60] = s+0x18` and `[s+0x68] = s+0x38` (front/back descriptors);
`0x111d48`/`0x111d54` store width (`u16`) at `+0x10`, height (`u16`) at `+0x12`, and the colour
preference (`u32`) at `+0x14`.

**[O]** `0x12180c` reads `[obj+0x40]` (`0x1220c0`: `ldr w0, [x0, #0x40]`); the MA object's
`+0x40` is filled from an open-descriptor field (`0x1220dc`: `ldr w0, [x20, #0x20]; str w0,
[x19, #0x40]`), so it is a unit property (the unit number is the plausible identity **[I]**,
not proven here). `0x1216a8` reads `[obj+0x58]` and requires the object
state `[obj+0x20] == 0x10` and `[obj+0x70] != 0` (`0x121efc`). `0x121644` → `0x121e84`
translates a value through a table at `obj+0x48` with `0x121ac4`:

```
[obj+0x10] = range start (u64), [obj+0x20] = range size, [obj+0x18] = mapped base
0x121ac4: if key in [start, start+size) return mapped_base + (key - start) else 0
```

So the slot's `+0x18` is `mapped_base(unit base) + 0x100`, or, if the range is expressed the
other way round, `phys_base + 0x100`. **[I]** which direction the range holds (PA→VA or
VA→PA) is not proven; the authoritative physical address is the GPE draw's `dst` (2.4).

### 2.2 The MA unit is kernel state, not an MMIO register file

**[O]** `0x1212c0` allocates `0x118` bytes, calls `0x121c1c`, `0x1220dc(unit)` and
`0x122be4(obj)`, and returns a handle. `0x122be4` walks a process-local registry list and
inserts the object; `0x1220dc` copies a unit descriptor into the object. `libObj.so` imports
`mcmn_dmm_alloc`, `mcmn_dmm_free`, `mcmn_dmm_getextent` (`.dynsym` value `0`, undefined).
**[O]** `GetDmmMemInfo` (`0x120cb0`) is exactly this path: `(unit, out*)` → `0x1212c0`.

**Consequence [O/I]:** the MA unit has **no memory-mapped register page at all** in this
machine's address map, and the DMM allocator is a kernel service. A model-side tap cannot
"read the MA-unit surface registers"; there is nothing to latch there. `display-output-path.md`
open item 1 (run-time unit-`0x403` table) is therefore not a missing MMIO model, it is
unavailable host-visible state.

### 2.3 The surface is created from a physical address with `stride = width`

**[O]** `FrameBuffer::update` (`0x111d70`) reads `width` (`ldrsh [s+0x10]`), `height`
(`ldrh [s+0x12]`), `colorpref` (`ldr [s+0x14]`) and the slot physical address
(`ldr x4, [x20, #0x18]`), then calls `0x10d21c` — whose own error string is
`BMP_Error grm::bmp::BMP_CreateFromPhys(short int, short int, BMP_PixelFormat, BMP_YUVMode,
off_t, short int, BMP_Rectangle, void**, BMP_PixelSortingOrder, BMP_PixelStartPosition)` —
with `x5 = width` as the 6th argument. **[O]** The exported wrapper
`GRM_bitmapCreateFromPhys` (`0x119edc`) forwards the same six arguments:
`0x119f68: mov x4, x23` (physical address), `0x119f64: mov w5, w24` (stride).

**[O]** The bitmap's physical address is a first-class field:
`GRM_bitmapGetPhysicalAddress` (`0x11a0ec`) → `0x10d670` = `BMP_GetPhysicalAddress(Bitmap,
off_t*)`, which dispatches through the bitmap vtable (`ldr x2, [x0]; ldr x2, [x2, #0x60]; blr
x2`). **[O]** the GRM client (`gpe-draw-static.md` 3) computes the draw's destination byte
address as `bitmap_physical_address + (x + y*stride_px)*bpp` and `libgpe` serialises it into
`PE[0xB12]`, which is why the draw line's `dst` is the surface's physical address.

**[U]** The `colorpref` (1 vs 2) → `BMP_PixelFormat` mapping (`display-output-path.md` open
item 3) is still unresolved, so the surface format cannot be read from this path. The tap uses
the **executed GPE opcode's** bytes-per-pixel instead (2.4), which is what actually wrote the
bytes.

### 2.4 GPE draw destination: the descriptor the machine already has

**[O]** (model + `gpe-draw-static.md` sections 2-4): every FillRect/BitBlit programs
`PE[0xB07]` colour, `PE[0xB10]` opcode, `PE[0xB11]` source byte address, `PE[0xB12]`
destination byte address, `PE[0xB13] = (w-1) | ((h-1) << 16)`, `PE[0xB14] = srcPad | (dstPad <<
16)`; the destination stride in pixels is `dstPad + width` (no stride register). The GRM client
computes `dst = surface_phys + (x + y*stride_px)*bpp`, so a draw's `dst` is the top-left pixel
of that draw, and only a full-surface draw has `dst == surface base`.

**[O]** `a6700_gpe_draw_execute` (`sony-a6700.c:951`) decodes those registers, writes the
pixels through `a6700_gpe_mem_rw` → `address_space_rw(&address_space_memory,
A6700_RAM_BASE + pa, ...)` (`:843`), increments `draw_count`/`fill_count`/`blit_count`, logs
`a6700-gpe%u: draw #%llu %s op=0x%02x %ux%u src=0x%08x dst=0x%08x sstride=%u dstride=%u`
(`:1042`) and only then sets the completion bit `status[0] |= 0x01000000` (`:1047`), which
drives GIC INTID 54 (SPI 22) that the library's `cglWaitIntrOnMC` waits on.

**[O]** Opcode → destination bytes per pixel: `0xE1`/`0x03` = 2 (RGBA4444, R in bits 15..12),
`0xE0`/`0x01`/`0x00` = 4 (`0xRRGGBBAA` stored little-endian), `0xE2` = 1, `0x08`/`0x18` =
2/4 conversion. 16-bpp colour packing is `R<<12 | G<<8 | B<<4 | A` (the model's 32→16
conversion at `:924` proves the nibble order).

**[O]** Five independent run directories (`run-cp-seq1`, `run-cp-seq-cap1`, `run-cp-seq-final2`,
`run-cp-icdt1`, `run-cp-osd2`) all contain exactly one draw:
`draw #1 fill16 op=0xe1 640x480 src=0x00000000 dst=0x38fb4100 sstride=640 dstride=640`.
The destination is stable across boots **[O]**; the two-slot double buffer means a second base
will appear when the frame loop advances **[I]**.

### 2.5 What a scanout would be, and what the machine actually models

**[O]** No av-cam function programs a panel/EVF base; `vdt_flow_osd_mix` composes through the
VFX/AIF fabric into a DMM image and notifies the dataflow with a unit handle + offset
(`panel-scanout-static.md` 2.3-2.5, 5.4). The only address-shaped write seen in that direction
is `0xF30A1000 +0x2A0 <- 0x0146E000` with `+0x2A4 <- 0x00760905`
(`display-output-path.md` section 3); its meaning is **[I]** an AIF window seed, not a decoded
scanout base.

| Address window | What it is | Modelled by `sony-a6700`? |
| --- | --- | --- |
| `0x4_0000_0000` + `ram_size` | guest DRAM (high alias); low 32-bit alias used by GPE/DMA | **real** RAM (`:8064`) |
| `0xF3090000`, `0xF3190000` | GPE0/GPE1 register page, 4 KiB | **real** behind `gpe-execute`/`gpe-draw` (`:8227`, `:8229`); PE registers are plain storage, ring/doorbell/status are functional |
| `0xF3402000` | SYSV frame clock/status (INTID 69) | **real** behind `sysv-clock=on` (`:8113`); frame clock only, no pixels |
| `0xF280C000`, `0xF280D000` | AIF channel config / control (run-draw-2 writes) | `a6700-f2` **read-zero, writes dropped, no storage** (`:8112`) |
| `0xF30A1000 +0x2A0/+0x2A4` | AIF/clk aperture, address-shaped writes | `a6700-f2` read-zero, no storage |
| `0xF3001000/1100`, `0xF3011000/1100`, `0xF3101000/1100` | VFX register pages (layer rects, start strobe) | `a6700-f2` read-zero, no storage |
| `0xF3400000` | HTP clock/reset | `a6700-f2` read-zero (SYSV page overlaid at priority 1) |
| MA unit `0x403` | kernel DMM object, no MMIO | **not modelled** and not mappable |

**Consequence [O]:** every display-adjacent page outside the GPE and SYSV is a *drop* register
that reads zero. A tap "on the VFX/AIF registers" today would latch only zeros, and a tap on
the MA unit has no address. The GPE draw path is the only guest-owned pixel contract the
machine can observe end to end.

---

## 3. Stage-1 design decision: (a) vs (b) vs (c)

| Option | What it gives | Why it is not sufficient alone |
| --- | --- | --- |
| (a) QEMU `DisplaySurface`/graphic console fed by the real surface | a headless `screendump -f png` and an interactive `-display cocoa` view | a console needs base/width/height/stride/format. With no scanout register decoded, those values are operator input, and there is no event that says *which* draw produced the frame. That is a host-selected view, not a guest-selected surface. |
| (b) model-side tap on display-controller surface registers + bounded snapshot | exact guest descriptor + SHA + draw count | the literal registers do not exist (2.2, 2.5). Adapted (b) latches the **GPE draw destination**, which is guest-written and already decoded. |
| (c) external stage-0 capture loop (`a6700_fbdump capture`) | independent, already implemented, read-only | host poll with operator geometry; cannot record the draw count at capture time (the open question E9216 section 7 leaves), can tear mid-frame, and cannot be triggered by the guest. |

**Decision: (b) adapted is the authoritative mechanism; (a) is its viewer; (c) is retained
unchanged as the independent verifier.** This supersedes the stage-1 sketch in
`display-output-path.md` section 4, whose `scanout-base`/`scanout-width`/`scanout-height` were
operator inputs: here the window is guest-derived, and operator geometry survives only as the
optional stage-1b override (4.1).

Justification from the decoded contract:

1. The guest's own composition path writes pixels through the GPE command ring; the machine
   executes those commands and knows `dst/w/h/stride/bpp` and the completion event. That is a
   *guest-written descriptor*, not a host choice.
2. The pixel source is guest DRAM, and the bytes are exactly the bytes the model's execution of
   the guest command produced. The tap copies them; it never invents, composites, clears or
   zero-fills.
3. The event (`status 0x01000000`, the bit the guest itself waits on) gives the draw count and
   makes the snapshot atomic with the draw under the runner's single-threaded TCG
   (`-icount shift=1,sleep=off` disables MTTCG [O `a6700_run.py:89-94`]).
4. The console is then only a renderer of the same window, so a PNG from `screendump` can be
   compared against the raw snapshot instead of being trusted.

**What this is not:** no MMIO device, no interrupt, no DMA, no VFX/AIF or panel model, no
guest-visible state change, no compatibility claim. The property name `display-scanout=on` is
the gap-survey item; the log prefix states `DIAGNOSTIC draw-destination tap`.

---

## 4. Exact model contract (design; not implemented this round)

### 4.1 Machine properties (`sony_a6700_machine_class_init`, next to `gpe-draw` `:8439`)

| Property | Type | Default | Contract |
| --- | --- | --- | --- |
| `display-scanout` | bool | **off** | create the tap device and (unless `scanout-console=off`) its graphic console. Off = byte-identical machine, no console, no files, no new log lines. |
| `scanout-dir` | str | empty | **required** when `display-scanout=on`; must be an existing directory, no `,`/`=`/control characters. `error_report` + `exit(1)` otherwise (same style as the `cp-*` init checks `:7983-8063`). The model never creates it. |
| `scanout-max-frames` | uint32 | `64` | maximum snapshot files written; clamped to `[1, 1024]`; after the limit one log line and no further writes (counters keep counting). |
| `scanout-console` | bool | **on** | create `QemuConsole` head 0 and show the last accepted window. `-display none` remains valid; `screendump` still works. |
| `scanout-base`, `scanout-width`, `scanout-height`, `scanout-stride`, `scanout-format` | uint64/uint32/str | `0`/empty | optional **stage-1b fixed window** (`[A]`). All-or-none; if set, the tap uses that window instead of the first-draw latch, every receipt says `geometry_source: "operator[A]"`, and no automatic latch happens. Not needed for the acceptance rows below. |

Validation in `sony_a6700_init` before device creation: `display-scanout=on` requires
`scanout-dir`; the fixed-window group must be complete and internally consistent
(`width>0`, `height>0`, `stride>=width`, `format` in {`rgba4444`,`rrggbbaa32`},
`base + stride*bpp*height <= ram_size`), else `error_report` + `exit(1)`.

### 4.2 Device state (`TYPE_A6700_SCANOUT`, plain `TYPE_DEVICE` with a console)

```c
#define A6700_SCANOUT_MAX_SURFACES 2          /* the decoded FBRM double buffer */
#define A6700_SCANOUT_MAX_BYTES    (16 * MiB) /* hard cap on one window */

typedef struct A6700ScanoutSurface {
    bool     latched;
    uint32_t base;          /* low DRAM alias PA, as the guest programmed it */
    uint32_t width, height; /* pixels */
    uint32_t stride_px;     /* dstride of the latching draw */
    unsigned bpp;           /* 2 = rgba4444, 4 = 0xRRGGBBAA LE */
    uint64_t bytes;         /* stride_px * bpp * height, validated */
    uint64_t draws;         /* accepted draws into this window */
} A6700ScanoutSurface;

typedef struct A6700Scanout {
    DeviceState parent;
    QemuConsole *con;
    MemoryRegion *mem;              /* DEFINE_PROP_LINK("memory", ..., machine->ram) */
    char *dir;                      /* scanout-dir */
    uint32_t max_frames;
    A6700ScanoutSurface surf[A6700_SCANOUT_MAX_SURFACES];
    int      active;                /* last accepted surface, or -1 */
    bool     fixed;                 /* stage-1b operator window */
    uint64_t capture_index;         /* snapshots written */
    bool     io_failed;             /* stop retrying a failing dir */
    bool     limit_logged;
    struct { uint64_t span, bpp, stride, overflow, third, write; } refused;
} A6700ScanoutState;
```

Reset (`device_class_set_legacy_reset`): zero all surfaces, `active = -1`, zero counters and
`capture_index`; console invalidated. Reset never deletes files.

VMState (version 1): every scalar above except `con`, `mem`, `dir`, `io_failed`; `surf[]` as a
fixed array. `post_load`: if `active >= 0`, resize the console to that window and invalidate.
No host pointers, no file handles. The device must not add a migration blocker (unlike
`cp-peer`, `:8196`).

### 4.3 Trigger and hook point

There is **no capture-triggering register** other than the ones the GPE already models:

- `PE[0xB10]` opcode, `PE[0xB11]` src, `PE[0xB12]` dst, `PE[0xB13]` w/h, `PE[0xB14]` pads,
  `PE[0xB07]` colour (command words read from the CMF ring in DRAM);
- CMF ring `+0x70` base, `+0x74` entries, `+0x78` doorbell, `+0x80` enable (GPE MMIO);
- completion `+0x14`/`+0x108` status bit `0x01000000`, INTID 54.

Hook: in `a6700_gpe_draw_execute`, after the pixels are written and the counters incremented,
**before** `s->status[0] |= A6700_GPE_SYNC_BIT` (`:1047`), call

```c
void a6700_scanout_draw(A6700ScanoutState *tap, unsigned gpe, uint64_t draw_count,
                        uint32_t dst, uint32_t w, uint32_t h, uint32_t dstride,
                        unsigned dbpp, unsigned op, const char *kind);
```

Plumbing: `a6700_create_gpe(..., A6700ScanoutState *tap)` stores the pointer in `A6700Gpe`
(NULL on the default machine); `sony_a6700_init` creates the tap before the GPEs. Both GPEs get
the pointer (the sink records `gpe`), and the sink is shared. No QOM lookup on the hot path.

Ordering guarantees: the hook runs after the model has written every row of the draw
(`a6700_gpe_fill`/`a6700_gpe_blit` return only after the last row) and before the guest can
observe completion, so the snapshot is the post-draw surface. Under the runner's STTCG no other
vCPU can be writing the window concurrently [O `a6700_run.py:89-94`].

### 4.4 Latch and accept rules (fail-closed)

```
a6700_scanout_draw(tap, gpe, draw_count, dst, w, h, dstride, bpp, op, kind):
  if (!tap) return;
  if (bpp != 2 && bpp != 4)                        { refuse_bpp;   return; }
  if (!w || !h || dstride < w)                      { refuse_span;  return; }
  bytes = (uint64)dstride * bpp * h;                /* whole window, overflow-safe */
  end   = (uint64)dst + (uint64)(h-1) * dstride * bpp + (uint64)w * bpp;
  if (bytes > MAX_BYTES || end > ram_size)           { refuse_overflow; return; }
  if (!fixed):
      for each latched surface s:
          if bpp == s.bpp && dstride == s.stride_px
             && dst >= s.base && end <= s.base + s.bytes:
                 accept(s); return;
      if a free slot exists:
          latch new surface {base = dst, width = w, height = h,
                             stride_px = dstride, bpp, bytes}   /* first draw at a new base */
          accept(new); return;
      refuse_third; return;
  else:
      if inside the fixed window and bpp matches      { accept(fixed); return; }
      refuse_span; return;
accept(s):
      s.draws++;
      if (capture_index >= max_frames) { log once; return; }
      snapshot shot = read_window(s);   /* guest DRAM -> buffer, no zero fill */
      hash = sha256(shot); analyse(shot);
      write <dir>/surf<i>-c<capture_index:04>-draw<count>-<w>x<h>-<fmt>.raw and .json;
      on write error: log once, io_failed = true, return (no receipt, no index bump)
      capture_index++; active = i; console resize/invalidate
```

Rules and their labels:

- **[O]** Two slots exist (2.1), so at most two windows; a third distinct base is refused with
  a log line. This prevents a stray draw from turning into an unbounded set of surfaces.
- **[I]** The first draw at a previously unseen base is the guest's full-surface clear, so its
  rectangle is the window. Observed for slot A (`draw #1` is `640x480` at `stride=640`); for
  slot B it is unproven. If a later draw falls outside the latched window, that surface stops
  producing snapshots (log + counter); the tap never silently re-latches or grows the window.
- **[O]** A stride or bpp change on the same window is refused, not reinterpreted: the guest
  would be using a different layout.
- **[O/I]** The snapshot always reads the **whole window**, never just the draw rectangle, so a
  widget draw's snapshot includes every earlier draw into that buffer. The tap does not
  composite anything.
- **[U]** Whether the buffer at `dst` is slot `+0x18` or `+0x38` (front/back) is not identified;
  the receipt records `surface_index`, `base` and `gpe`, not a slot name.

### 4.5 Surface validation summary

| Check | Refusal |
| --- | --- |
| `bpp` in {2,4} (rgba4444 / `0xRRGGBBAA` LE) | `unsupported bpp` (8-bpp `0xE2` fills are a concrete case) |
| `w>0`, `h>0`, `dstride >= w` | `invalid span` |
| `bytes <= 16 MiB`, `end <= ram_size` (64-bit) | `out of range` |
| window must contain the draw span, same stride/bpp | `window mismatch` |
| at most 2 latched windows | `no free surface` |
| snapshot limit | `snapshot limit reached` (once) |
| host write error | `snapshot write failed` (once), `io_failed` |

A refusal always increments a counter and writes one `error_printf` line (first occurrence per
class), and **never** produces a file. There is no path that writes a zero-filled, invented or
partially-filled frame.

### 4.6 Output files and receipt

Files go to `<scanout-dir>` (recommended `<rundir>/scanout`):

```
surf0-c0000-draw0000000000000001-640x480-rgba4444.raw
surf0-c0000-draw0000000000000001-640x480-rgba4444.json
```

`receipt.json` (all fields mandatory; `null` where unknown):

```json
{
  "tool": "a6700-scanout tap (E9253)",
  "labels": ["diagnostic draw-destination tap, not a panel/scanout model",
             "pixels are guest DRAM bytes written by the model's execution of the guest GPE command"],
  "qemu_version": "10.0.0",
  "machine": "sony-a6700",
  "geometry_source": "guest draw descriptor | operator[A]",
  "surface_index": 0,
  "base_pa": "0x38fb4100",
  "width": 640, "height": 480, "stride_px": 640, "bytes_per_pixel": 2,
  "format": "rgba4444",
  "window_bytes": 614400,
  "gpe": 0,
  "draw_count": 1,
  "draws_on_surface": 1,
  "capture_index": 0,
  "trigger": {"op": "0xe1", "kind": "fill16", "dst_pa": "0x38fb4100",
              "w": 640, "h": 480, "dstride": 640, "sstride": 640, "src_pa": "0x00000000"},
  "guest_time_ns": 15210000000,
  "raw_file": "surf0-c0000-draw0000000000000001-640x480-rgba4444.raw",
  "raw_sha256": "34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f",
  "raw_bytes": 614400,
  "analysis": {"all_zero": true, "uniform": true, "first_pixel": "0x0000",
               "nonzero_pixels": 0, "total_pixels": 307200},
  "is_content": false,
  "fbdump_command": "python3 -m tools.research.a6700_fbdump convert <raw> --format rgba4444 --width 640 --height 480 --stride 640 --out <png>"
}
```

`is_content` is a derived, declared rule: `true` only when `nonzero_pixels > 0`. `uniform` is
reported separately so a solid fill can be named as a fill, not as UI content. The values above
are illustrative and match the draw-#1 stage-0 receipt where known; only a real run's receipt is
evidence. SHA-256 uses
`g_compute_checksum_for_data(G_CHECKSUM_SHA256, ...)` (glib); the receipt is written with
`g_file_set_contents` (atomic replace). The raw file is written first, then the receipt, so a
receipt always names an existing raw.

Per-snapshot log line (via `error_printf`, which the runner's `run.out` → `model.log` filter
`a6700-` keeps; `a6700_run.py:204`):

```
a6700-scanout: snapshot c0000 surf 0 GPE0 draw #1 640x480 rgba4444 base=0x38fb4100
  stride=640 bytes=614400 sha256=34c698... all_zero=1 nonzero=0/307200
```

### 4.7 Console/view

- `graphic_console_init(dev, 0, &a6700_scanout_ops, s)` at realize when
  `display-scanout=on && scanout-console=on`.
- `gfx_update`: if `active < 0` or the guest has not latched a window, return (log the idle
  state once). Otherwise, if the console surface is not (width,height), `qemu_console_resize`.
  Read the window row by row with `address_space_rw` into a line buffer, convert with the same
  nibble rules (`rgb_to_pixel32` from `ui/pixel_ops.h`) and `dpy_gfx_update_full(con)`.
- **Chosen over `framebuffer_update_memory_section`/`framebuffer_update_display`** because the
  helper enables `DIRTY_MEMORY_VGA` logging on `machine->ram` and stores a
  `MemoryRegionSection` in the device (a non-vmstate pointer); a full-window read at display
  refresh rate (≤ 614 KB) is cheaper than the extra state and has no migration side effect.
  `CONFIG_FRAMEBUFFER` is therefore **not** needed; `install_machine.sh`'s Kconfig
  (`:16-24`) needs no change, and `ui/pixel_ops.h` is a header-only helper (no config symbol).
- Alpha is dropped by the 32-bpp xRGB console (transparent pixels render black); the raw
  receipt keeps RGBA4444 alpha and `a6700_fbdump` keeps it in the PNG. This difference is
  recorded in every receipt.

### 4.8 Launcher change (owner: the runner stream, not this round)

`tools/research/a6700_run.py` keeps `-display none` but, when the operator passes
`display-scanout=on` and no `scanout-dir`, must create `<rundir>/scanout` before QEMU starts and
append `scanout-dir=<rundir>/scanout` to `--machine-opts` (comma-free absolute path). The
existing `--hmp`/`--snapshot-at` socket is enough for `pmemsave`/`screendump`.

### 4.9 Logging policy

- snapshot / latch / refusal lines: `error_printf` with the `a6700-scanout:` prefix, bounded
  (one per snapshot, one per refusal class).
- no `qemu_log_mask` for anything an acceptance row needs: the build has `CONFIG_TRACE_LOG`
  [O `config-host.h:376`], so plain `qemu_log` happens to print, but no acceptance row may
  depend on that accident.
- never a line that calls an all-zero or refused window a "frame".

---

## 5. Acceptance rows (observer-free; none executed this round)

Common run (future, owned by the implementation round):

```
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img \
~/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/run-scanout-1 --machine-opts \
  gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,cp-dmm-reply=on,cp-opt-reply=on,cp-capid-reply=on,cp-capidtbl-reply=on,cp-seq-reply=on,cp-osd-reply=on,cp-icdt-reply=on,display-scanout=on,scanout-dir=$PWD/artifacts/a6700-boot/analysis/run-scanout-1/scanout \
  --timeout 240 --snapshot-at 240
```

| # | Precondition | Observation | PASS | FAIL |
| --- | --- | --- | --- | --- |
| A0 | default machine (property not passed), same boot as the current baseline | `summary.json.command`, `model.log`, `summary.json.device_prefixes` | no `a6700-scanout:` line, no `scanout/` directory, no console, command identical to the flag-off baseline | any new line/file/prefix |
| A1 | `display-scanout=on`, boot stops before the frame loop (e.g. a run that never reaches `draw #`) | console (if enabled) + log | one `console idle / waiting for a guest surface` line, `capture_index == 0`, **zero** files | any `.raw`/`.json` |
| A2 | `display-scanout=on`, boot reaches `draw #1` at `dst=0x38fb4100` | `scanout/surf0-c0000-…json` + `model.log` + a stage-0 `pmemsave` of the same window on the frozen run | receipt has `draw_count=1`, `op=0xe1`, `base_pa=0x38fb4100`, `640x480`, `stride_px=640`, `bytes_per_pixel=2`, `all_zero=true`, `nonzero_pixels=0`; `raw_sha256` **equals** `34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f` (the E9216 capture) **and** equals the same-run `pmemsave` SHA. `is_content=false`. | hashes differ, or the row is reported as content |
| A3 | the upstream boundaries (`E9249`, `E9250`, `E9251`) let the frame loop run past `draw #1` | newest receipt | `nonzero_pixels > 0`, `uniform=false`, `draw_count >= 2`, a SHA-256, and the PNG produced by the receipt's `fbdump_command` shows non-uniform content (operator-checked; the machine-checkable part is the count, hash and pixel statistics) | only a uniform fill is claimed as UI content; a frame without a draw count/hash |
| A4 | `draw` outside the latched window, or a `bpp`/`stride` mismatch (stage-1b fixed window makes this deterministic) | log + counters | one refusal line, counter incremented, no file for that draw, earlier files intact | a snapshot of a wrong or partial window |
| A5 | `scanout-max-frames=4` with more draws | directory | exactly 4 `.raw`/`.json` pairs, one `snapshot limit reached` line, later draws counted but not written | more files, or no limit line |
| A6 | guest stalled at the next RPC freeze (no further draws) with QEMU still running; `screendump` over the HMP socket (read-only, like `pmemsave`) | `screendump <png> -f png` vs `a6700_fbdump convert <last tap raw>` | RGB equal per pixel (alpha ignored; at draw #1 both are black) | any differing pixel |
| A7 | every row above | receipts | no gdbstub, no monitor `stop`/`cont`; only `pmemsave`/`screendump` | any observer that changes guest state |

Notes for the rows:

- **A2 depends on the draw descriptor being unchanged.** Five run directories show the same
  descriptor, but if a boot allocates the surface elsewhere the constant is skipped and only
  the same-run `pmemsave` comparison applies (do not retune the expected hash). The `pmemsave`
  comparison also requires that the guest has not drawn again between the tap's snapshot and
  the capture; in the current freeze state the surface is static, otherwise compare against the
  tap receipt alone and record the capture-time draw count.
- **A3 is the milestone that requires visible content**, and it is downstream of
  `E9249`/`E9250`/`E9251`; nothing in this design can produce content from draw #1.
- Runs with `display-scanout=on` are **not timing receipts** (the snapshot write is
  synchronous, ≤ 64 × window bytes); compare IC counts/gate times only against flag-off runs.
- A1/A2/A4 are reachable today; A3/A6-with-content are not.

---

## 6. The existing stage-0 capture stays valid

- `tools/research/a6700_fbdump.py` is unchanged. `capture` still requires an HMP socket and a
  PA, still refuses guest time < 6 s, still sends only `pmemsave`, and still writes a raw +
  receipt + PNG from the same conversion rules.
- The tap's raw file has exactly the layout `stride_px * bpp * height` starting at `base`, so
  `a6700_fbdump convert <tap.raw> --format rgba4444 --width 640 --height 480 --stride 640
  --out <png>` produces the same RGBA image as the stage-0 capture of the same bytes.
- The tap receipt carries that command (`fbdump_command`), so no conversion logic is duplicated
  in C and no new converter needs a test to agree with the old one.
- `a6700_fbdump` presets are untouched; `a6700-ui-osd` still has an unknown PA and still
  requires `:PA`.
- Stage 0 remains the **independent reader** for A2: two different host mechanisms (`pmemsave`
  over HMP, and an in-model read of the same guest PA) must produce the same SHA-256.

---

## 7. Open questions, assumptions and corrections

1. **[U]** Which FBRM slot (`+0x18` front or `+0x38` back) is `0x38fb4100`, and what the second
   slot's base/geometry is. The tap does not need it (it keys windows by base), but a receipt
   cannot name the slot.
2. **[U/I]** Whether the MA-unit query chain's `0x1216a8` value is the unit's physical base and
   `0x121644` maps PA→VA or VA→PA (2.1). The GPE `dst` is the authoritative PA regardless.
3. **[U]** `colorpref` (1 vs 2) → `BMP_PixelFormat`; the tap uses the GPE opcode's bpp instead.
   A 32-bpp UI surface would be handled as `rgba8888` if a 32-bpp op executes.
4. **[I]** The first draw at a new base is the full-surface clear. Proven for slot A (`draw #1`
   covers the whole 640×480 surface); unproven for slot B and for later frames. If it is wrong,
   the surface is refused (fail closed), not guessed.
5. **[U]** The meaning of the `0xF30A1000 +0x2A0/+0x2A4` writes and of the VFX/AIF layer
   registers; the panel owner (`libDpro_EVF.so`) is absent. Until one of these is decoded, no
   register-driven scanout tap can be written.
6. **[A]** The SYSV frame rate (16.683 ms) is still a placeholder; the tap does not use it.
7. **[U]** Whether any guest path draws into a buffer that is not an FBRM slot (e.g. the VFX
   output image). The tap only sees GPE draws, so such a buffer cannot appear.
8. **[A]** A `QemuConsole` created under `-display none` supports `screendump -f png` (standard
   QEMU behaviour; verify in A6).
9. **Correction to a source comment (not edited this round):** `sony-a6700.c:546` says
   `0xF30A0000` "is the separate work-DMA fill engine". `panel-scanout-static.md` section 4.3
   refutes that (it is only a six-instance descriptor table entry, never accessed at boot; its
   sibling `0xF30A1000` is the AIF/clk aperture). The comment should be corrected when the
   machine file is next touched, so a future tap does not chase a non-existent fill engine.
10. **[A]** The tap's refusal to withhold guest completion on a host I/O error is deliberate:
    a diagnostic must not change guest progress. A missing snapshot is the fail-closed result.

---

## 8. Next boundary

1. Implement the tap (machine file) + the runner directory creation, then run A0/A1/A2/A4/A5.
   A2 settles E9216 section 7's open question (was draw #1 a zero-colour clear or untouched
   DRAM?) with a recorded draw count, a hash and an independent `pmemsave`.
2. After `E9249`/`E9250`/`E9251` let the frame loop continue, run A3/A6: the first non-zero
   frame with a draw count and hash is the stage-1 "visible frame" milestone.
3. Then decode the present message consumer (`MpOsdTransSetMpOsdData` body `+0x08`, `+0x10`,
   `+0x20`) and the second slot, so the tap can key windows by FBRM slot instead of by base.
4. Only after the VFX/AIF layer or the panel owner is decoded may a stage-2 tap latch its
   descriptor from guest-written registers. Until then the first-draw latch is the honest
   limit, and the property remains a diagnostic.

---

## 9. Reproduction (exact commands run this round)

```sh
cd "$(git rev-parse --show-toplevel)"   # run every command below from the repository root

# 1. Static probe (new, git-ignored): AArch64 disassembly of the AP display chain.
~/qemu-a6700-build/venv/bin/python \
  artifacts/a6700-boot/analysis/scanout_static_probe.py \
  artifacts/a6700-boot/analysis/usr_full/lib/libObj.so \
  0x1115c0,50 0x111bc4,60 0x111d48,8 0x111d54,8 0x111d70,70 0x10d21c,60 0x119edc,45 \
  0x1212c0,35 0x12180c,20 0x1216a8,20 0x121644,30 0x121e84,35 0x121ac4,15 \
  0x11a0ec,8 0x11a078,8 0x11a2e8,8 \
  > artifacts/a6700-boot/analysis/scanout-static-probe.log

# 2. Symbols used to identify the wrappers.
~/qemu-a6700-build/venv/bin/python - <<'PY'
import io
from elftools.elf.elffile import ELFFile
p = 'artifacts/a6700-boot/analysis/usr_full/lib/libObj.so'
e = ELFFile(io.BytesIO(open(p, 'rb').read()))
for secname in ('.dynsym', '.symtab'):
    sec = e.get_section_by_name(secname)
    if sec is None:
        continue
    for s in sec.iter_symbols():
        n = s.name
        if n and any(k in n.lower() for k in
                     ('bmp', 'bitmap', 'phys', 'framebuffer', 'dmm', 'getdmm')):
            print(f"{s['st_value']:#x} {s['st_size']:#x} {n}")
PY

# 3. Machine facts and receipt facts.
grep -n "A6700_RAM_BASE\|a6700_gpe_draw_execute\|A6700_GPE_SYNC_BIT;\|a6700-f2\|a6700_create_gpe(sysmem\|gpe-draw" \
  emulators/qemu-a6700/hw/arm/sony-a6700.c
grep -n "framebuffer_update_memory_section\|framebuffer_update_display\|graphic_console_init" \
  ~/qemu-a6700-build/qemu-10.0.0/hw/display/framebuffer.h \
  ~/qemu-a6700-build/qemu-10.0.0/include/ui/console.h
grep -n "CONFIG_TRACE_LOG\|CONFIG_COCOA\|CONFIG_PNG" \
  ~/qemu-a6700-build/qemu-10.0.0/build/config-host.h

# 4. Draw receipts (five independent runs, one draw each, identical descriptor).
grep -rh "a6700-gpe0: draw #" artifacts/a6700-boot/analysis/*/model.log | sort | uniq -c
```

No QEMU process, Ghidra server or ninja build was started.

---

## Appendix - probe excerpts (full log: `analysis/scanout-static-probe.log`)

```
0x111163c: mov  x2, #0x100                      ; FrameBuffer::initialize(unit, offset)
0x1111640: mov  w1, #0x403
0x1111648: bl   #0x111bc4

0x111c10: bl   #0x1212c0   ; open MA unit -> slot handle (+0x20 / +0x40)
0x111c40: bl   #0x12180c   ; handle -> u32 (+0x28 / +0x48)
0x111c64: bl   #0x1216a8   ; handle -> u64 (unit base [I])
0x111c8c: bl   #0x121644   ; handle + base -> mapped value
0x111cac: add  x1, x1, x22 ; + offset (0x100)
0x111cb0: stur x1, [x19, #-0x10]  ; slot +0x18 = surface address
0x111ccc: str  x1, [x20, #0x60]   ; front descriptor = slot0
0x111cd4: str  x1, [x20, #0x68]   ; back descriptor  = slot1

0x111df0: ldrsh w0, [x19, #0x10]  ; width
0x111df8: ldrh  w1, [x19, #0x12]  ; height
0x111e00: ldr   w2, [x19, #0x14]  ; colorpref
0x111e14: ldr   x4, [x20, #0x18]  ; slot surface address (BMP CreateFromPhys off_t)
0x111e18: bl    #0x10d21c         ; BMP_CreateFromPhys(..., off_t, stride=w5, ...)

0x10d248: "BMP_Error grm::bmp::BMP_CreateFromPhys(short int, short int, BMP_PixelFormat,
          BMP_YUVMode, off_t, short int, BMP_Rectangle, void**, BMP_PixelSortingOrder,
          BMP_PixelStartPosition)"

0x10d670: "BMP_Error grm::bmp::BMP_GetPhysicalAddress(Bitmap, off_t*)"
0x121ac4: ldr x3,[x0,#0x10]        ; range start
          mov x2,#0               ; default result 0
          cmp x3,x1; b.hi done    ; key < start -> 0
          ldr x4,[x0,#0x20]       ; range size
          add x4,x3,x4; cmp x1,x4; b.hs done  ; key >= end -> 0
          ldr x2,[x0,#0x18]       ; mapped base
          sub x1,x1,x3; add x2,x1,x2          ; base + (key - start)
done:     mov x0,x2; ret
```
