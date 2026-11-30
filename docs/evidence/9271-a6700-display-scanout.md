# E9271 - ILCE-6700 `display-scanout=on` stage-1 tap: implementation, Ghidra cross-check and the draw-#1 receipt

Date: 2026-11-30. Branch `feat/a6700-cp-sim-e9245`. Simulator/host tooling only: no
camera, USB, SD, host `/dev/mem` or service mode. Design: **E9253**. This record
implements that design and runs it once. Labels: **[O]** observed in a run,
decompile or source fact; **[I]** inference from [O]; **[A]** assumption (a chosen
value); **[U]** unknown.

---

## 0. Result in brief

1. **[O] The tap is implemented and fires exactly once at draw #1.** `run-cp-scanout1`
   (and its cross-check twin `run-cp-scanout1-fb`, section 6.2) each log
   `a6700-scanout: latched window 0 base=0x38fb4100 640x480 rgba4444 stride=640
   bytes=614400 at draw #1` followed by one
   `a6700-scanout: snapshot c0000 surf 0 GPE0 draw #1 ...`.
2. **[O] The snapshot hash equals E9216's stage-0 capture and the same-run
   `pmemsave`:** raw SHA-256
   `34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f`, 614,400 bytes,
   `all_zero=1 uniform=1 nonzero=0/307200`, `is_content=false`. Draw count: **1**.
3. **[O] The console viewer works under `-display none`.** `screendump ... -f png`
   returns a 640x480 PNG whose RGB is pixel-identical to the tap raw converted by
   `a6700_fbdump` (0 mismatched pixels of 307,200, 0 non-black pixels, so it is the
   tapped window and not QEMU's "Guest has not initialized the display" placeholder).
4. **[O] Ghidra confirms every E9253 surface assumption** (section 2): the two-slot
   `grm::FrameBuffer`, the slot's surface-address field (object `+0x30`/`+0x50`,
   later `mapped_base + 0x100`) as the physical address, `stride = width` passed to
   `BMP_CreateFromPhys`, and `GRM_bitmapGetPhysicalAddress` dispatching to the
   bitmap's own getter. Two refinements are recorded: `BitmapImpl::create`
   asserts `rowPixels % 16 == 0`, and colorpref `6` is rejected outright.
5. **[O] The 32-bpp pipe is not exercised** (no 32-bpp draw in either run), and
   **A3 is untouched**: nothing here produces content. Draw #1 is the transparent
   clear, and the frame loop still stops at the RPC freeze E9216/E9249 describe.
6. **[O] `a6700_fbdump capture` cannot take an absolute path:** HMP parses
   `pmemsave`'s size as a C expression, so a `/` in the file argument is read as
   division (`invalid char 'U' in expression` for `/Users/...`). The cross-check run
   therefore exists and was started with the run's `fb/` directory as QEMU's cwd so
   the file argument is `tapcross.raw` (no `/`). Reproduced without a boot
   (section 6.2). `screendump` is unaffected (its file argument is a plain string).

---

## 1. Contract as implemented

### 1.1 Machine properties (`emulators/qemu-a6700/hw/arm/sony-a6700.c`)

| Property | Type | Default | Contract |
| --- | --- | --- | --- |
| `display-scanout` | bool | **off** | Creates the tap and, unless `scanout-console=off`, its graphic console. Off = zero-initialised field, `A6700Gpe.scanout = NULL`, no console, no files, no `a6700-scanout:` line. |
| `scanout-dir` | str | empty | **Required** with `display-scanout=on`; must be an existing directory (`g_file_test(..., G_FILE_TEST_IS_DIR)`) and must not contain `,` `=` `"` `\` or control characters. `error_report` + `exit(1)` otherwise. The machine never creates it. Giving it without `display-scanout=on` is also refused. |
| `scanout-max-frames` | uint32 | `64` | Clamped in the setter to `[1, 1024]`; after the limit one `snapshot limit reached` line, later draws are counted and not written. |
| `scanout-console` | bool | **on** | `graphic_console_init(NULL, 0, &a6700_scanout_console_ops, tap)`; the console shows the last tapped window. Without `CONFIG_PIXMAN` the tap logs a refusal and the raw+JSON receipt stays authoritative. |
| `scanout-base` / `-width` / `-height` / `-stride` / `-format` | uint64/uint32/uint32/uint32/str | `0`/empty | Stage-1b `[A]` fixed window, all-or-none: `scanout-format` selects it and then base/width/height/stride are required; `stride >= width`; bytes `<= 16 MiB`; `base + bytes <= ram_size`. Formats: `rgba4444` (2 bpp) or `rgba8888`/`rrggbbaa32` (4 bpp, `0xRRGGBBAA` LE). Receipts then say `geometry_source: "operator[A] fixed window"`. |

Validation runs before GIC/DRAM creation, so a bad option never builds the machine.

### 1.2 Hook point and ordering

`a6700_gpe_draw_execute` now carries the opcode's destination bytes per pixel
(`0xE1`/`0x03`/`0x08` = 2, `0xE0`/`0x01`/`0x00`/`0x18` = 4, `0xE2` = 1) and calls

```c
a6700_scanout_draw(s->scanout, s->id, s->draw_count, op, kind, dst, w, h,
                   dstride, dbpp, src, sstride);
```

**after** `a6700_gpe_fill`/`a6700_gpe_blit` returned (every row written), **after** the
`a6700-gpe%u: draw #%llu` log line, and **before** `s->status[0] |=
A6700_GPE_SYNC_BIT` / `a6700_gpe_update`. Both GPEs get the same pointer; the default
machine passes `NULL`. No MMIO, IRQ, DMA, QOM lookup or guest write is added.

### 1.3 Latch and refusal rules (fail-closed)

- `bpp != 2 && bpp != 4` -> `unsupported destination bpp`, no file.
- `w == 0 || h == 0 || dstride < w` -> `invalid span`, no file.
- `bytes = dstride*bpp*h > 16 MiB` or `end = dst + (h-1)*dstride*bpp + w*bpp > ram_size`
  -> `outside the 16 MiB cap or DRAM`, no file.
- A draw is accepted into a latched window when `bpp` and `dstride` match and
  `dst >= base && end <= base + bytes`. Otherwise: if it **overlaps** a latched
  window it is a layout change on that window and is refused (`different layout`);
  else it latches a free slot (max 2, the decoded FBRM double buffer); a third
  distinct base is refused (`no free surface (two windows latched)`).
- Every refusal increments a per-class counter and prints one `a6700-scanout:` line
  (first occurrence per class) through `error_printf`; no file is produced.

### 1.4 Snapshot

Whole window (never just the draw rectangle), read-only through
`address_space_rw(&address_space_memory, A6700_RAM_BASE + base, ..., false)`.
Files under `scanout-dir`:

```
surf<i>-c<NNNN>-draw<16-digit draw count>-<w>x<h>-<fmt>.raw
surf<i>-c<NNNN>-draw<16-digit draw count>-<w>x<h>-<fmt>.json
```

The raw file is written first, then the JSON (so a receipt always names an existing
raw). The JSON carries `geometry_source`, `surface_index`, `base_pa`, `width`,
`height`, `stride_px`, `bytes_per_pixel`, `format`, `window_bytes`, `gpe`,
`draw_count`, `draws_on_surface`, `capture_index`, `guest_time_ns`, `trigger`
(`op`/`kind`/`dst_pa`/`w`/`h`/`dstride`/`sstride`/`src_pa`), `raw_file`,
`raw_sha256`, `raw_bytes`, `analysis` (`all_zero`, `uniform`, `first_pixel`,
`nonzero_pixels`, `total_pixels`), `is_content`, `is_content_rule`,
`console_viewer` and `fbdump_command`.

`is_content` is exactly `nonzero_pixels > 0 && draw_count >= 2`; `uniform` is
reported separately so a solid fill is named as a fill. One `a6700-scanout:` log
line per snapshot names capture index, surface, GPE, draw count, geometry, base,
stride, bytes, SHA-256, the three statistics and `is_content`.

### 1.5 Console viewer

`a6700_scanout_blit` builds a `qemu_create_displaysurface(width, height)` (default
32-bpp xRGB), converts each visible pixel with the same nibble rules as the raw
path (`rgb_to_pixel32(r,g,b)`; RGBA4444 nibbles `x0x11`; 32-bpp `v>>24`/`v>>16`/`v>>8`)
and calls `dpy_gfx_replace_surface` + `dpy_gfx_update_full`. Alpha is dropped in the
viewer, kept in the raw file and in `a6700_fbdump`'s PNG. The viewer never writes
guest memory; `gfx_update`/`invalidate` re-read the latched window read-only.

### 1.6 Not model state

Nothing in the tap is in any `VMStateDescription` and no migration blocker is added;
the tap only reads DRAM and writes host files. (With `cp-peer=on` snapshots stay
blocked for the unrelated reason E9215 recorded.)

---

## 2. Ghidra cross-check of the E9253 surface path [O]

Read-only Ghidra over HTTP on the shared `a6700-headless` project, program
`libObj.so`, image base `0x100000` (so Ghidra address = ELF VA + `0x100000`; the
exported `GRM_bitmapGetPhysicalAddress` is a thunk at `0x15d490` and a body at
`0x21a0ec`, matching ELF VA `0x11a0ec`). No rename, no retype, no save, no
re-analysis. The decompiler noted its usual
AARCH64-variant caveat; the code below is self-consistent with the ELF disassembly
E9253 recorded.

| Ghidra address | ELF VA | Name | What it shows |
| --- | --- | --- | --- |
| `0x211bc4` | `0x111bc4` | `FUN_00211bc4` = `GRM_Error grm::FrameBuffer::initialize(uint32_t, size_t)` (assert string) | Two slots at `param_1+0x20`/`+0x40`, `0x20` apart, loop ends at `param_1+0x60`; per slot `0x2212c0` (open MA unit, `operator_new(0x118)`), `0x22180c` (-> `u32` at slot `+0x08`), `0x2216a8` (-> `u64`), `0x221644` (translate), then `slot[2] = window_base + param_3` and a final `*(param_1+0x60) = param_1+0x18`, `*(param_1+0x68) = param_1+0x38`. |
| `0x211d70` | `0x111d70` | `bool grm::FrameBuffer::update()` (assert string) | Reads width `*(short*)(p+0x10)`, height `*(u16*)(p+0x12)`, colorpref `*(u32*)(p+0x14)`, 2 probes `p+0xd834` (destroy), then loops `lVar3 = p+0x18; lVar3 += 0x20` to `p+0x58` calling `FUN_0020d21c(width, height, colorpref, 0, *(u64*)(lVar3+0x18), width, 0, &bitmap, 0, 0)`. |
| `0x20d21c` | `0x10d21c` | `BMP_Error grm::bmp::BMP_CreateFromPhys(short int, short int, BMP_PixelFormat, BMP_YUVMode, off_t, short int, BMP_Rectangle, void**, BMP_PixelSortingOrder, BMP_PixelStartPosition)` (assert string) | Rejects `param_3 == 6`; otherwise `operator_new(0xb8)` + `FUN_0020fc2c(w,h,fmt,yuv,sorting,start)` + `FUN_00210028(bitmap, phys, stride, rect)`; stores the bitmap out-param only on success. |
| `0x210028` | `0x100028` | `BMP_Error grm::bmp::BitmapImpl::create(off_t, short int, BMP_Rectangle)` (assert string) | Asserts `0 == rowPixels % PRODUCT_BITMAP_ROW_PIXEL_ALIGNMENT` where `PRODUCT_BITMAP_ROW_PIXEL_ALIGNMENT` is `0xf` in the mask -- i.e. **the stride in pixels must be a multiple of 16**. Stores the physical address at `lVar3+0x28` and calls `0x221360(phys,...)` and `0x2215e0(handle, phys, ...)`. |
| `0x21a0ec` | `0x11a0ec` | `GRM_bitmapGetPhysicalAddress` | `FUN_0020d670();` only. |
| `0x20d670` | `0x10d670` | `FUN_0020d670` = `BMP_Error grm::bmp::BMP_GetPhysicalAddress(Bitmap, off_t*)` (assert string) | Asserts the bitmap, then `(**(code**)(*bitmap + 0x60))()`, the vtable getter -- no arithmetic on the pointer. |
| `0x2212c0` | `0x1212c0` | `FUN_002212c0` (MA-unit open / `GetDmmMemInfo`) | `operator_new(0x118)`, `0x221c1c`, `0x2220dc(obj, unit)`, `0x222be4(obj)`; returns `-3` on NULL args. No MMIO anywhere in it. |
| `0x221efc` / `0x221e84` / `0x221ac4` | `0x121efc`/`0x121e84`/`0x121ac4` | unit-base query, translation, range map | `[obj+0x20] == 0x10 && [obj+0x70] != 0` gate, `*out = [obj+0x58]`; translation returns `mapped_base + (key - start)` for `key in [start, start+size)`, else `0`. |

**Confirmations** (no correction to E9253):

- two slots, front/back at `+0x60`/`+0x68`, each slot's surface address at slot
  `+0x10` (object `+0x30`/`+0x50`) -- the tap's two-window maximum is grounded;
- the surface address handed to `BMP_CreateFromPhys` is the slot field itself
  (later `mapped_base + 0x100`), and the **stride argument is the width in pixels**,
  so the surface stride equals the width unless a caller passes another value;
- `BMP_GetPhysicalAddress` returns the value the bitmap stored (the physical
  address, `+0x28` of the impl), which is what `libgpe` serialises into `PE[0xB12]`;
- the pixel format is an enum passed straight through (`colorpref`), with `6`
  rejected and the width/height as `short`/`u16`.

**Refinements recorded:**

1. **[O]** `BitmapImpl::create` asserts `rowPixels % 16 == 0`; a guest surface
   stride is therefore a multiple of 16 pixels (640 qualifies). The tap does not
   require it (it is not the guest), and no receipt would be affected.
2. **[O]** `BMP_CreateFromPhys` rejects `BMP_PixelFormat == 6` before allocating;
   the colorpref -> format -> bpp mapping is still **[U]** (E9253 open item 3), which
   is exactly why the tap uses the executed GPE opcode's bpp and not `colorpref`.
3. **[O]** `initialize` does not check `param_3` (the `0x100` offset) against the
   mapped range; the mapping chain returns `0` outside a range, so a mis-mapped
   surface would appear as physical address `0x100`, not as an error. The tap never
   reads that field: it uses the draw's `dst`.

---

## 3. Commands

```sh
cd /Users/simon/Fastdev/bionz-x-research

# build (one shell invocation, serialized on the build lock)
LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done; \
  trap 'rmdir "$LOCK"' EXIT; \
  sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"; \
  ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64

# snapshot (full sha256 917466c8350ee69e47432a353742a2d35972982773a0871ea90d3b609901f29b)
cp "$HOME/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64" \
   artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-917466c8

# option smoke checks (no boot: machine init only, -S, no -kernel needed for the
# failing ones; the console line is printed before the "-kernel is required" error)
Q=artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-917466c8
$Q -M sony-a6700,display-scanout=on -display none -m 4G
$Q -M sony-a6700,display-scanout=on,scanout-dir=/nonexistent/x -display none -m 4G
$Q -M sony-a6700,scanout-dir=/tmp -display none -m 4G
$Q -M sony-a6700,display-scanout=on,scanout-dir=$T/scanout,scanout-console=off,scanout-max-frames=0 ...
$Q -M ... ,scanout-max-frames=2000 ...
$Q -M ... ,scanout-width=640 ...
$Q -M ... ,scanout-format=rgba4444,scanout-base=0x38fb4100,scanout-width=640,scanout-height=480,scanout-stride=640 ...
$Q -M ... ,scanout-format=bogus,...       # refused
$Q -M ... ,scanout-format=rgba8888,...,scanout-stride=320   # refused (stride < width)

# focused tests
$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_scanout -q
$HOME/qemu-a6700-build/venv/bin/python -m unittest \
  tests.test_a6700_scanout tests.test_a6700_cp_run tests.test_a6700_run -q

# run 1 (authoritative receipt)
RUN=$PWD/artifacts/a6700-boot/analysis/run-cp-scanout1
mkdir -p "$RUN/scanout"
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img \
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-917466c8 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run "$RUN" --machine-opts \
"gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,cp-opt-reply=on,cp-capid-reply=on,cp-capidtbl-reply=on,cp-seq-reply=on,cp-dmm-reply=on,cp-osd-reply=on,cp-icdt-reply=on,cp-adf-016a-reply=on,cp-dmatx=on,cp-adf-async=on,display-scanout=on,scanout-dir=$RUN/scanout,scanout-max-frames=8" \
  --timeout 100 --snapshot-at 22 --keep-big-logs

# run 1-fb (cross-check twin): the same boot started with QEMU's cwd = $RUN/fb so the
# HMP pmemsave file argument has no '/' (see section 6.2)
cd artifacts/a6700-boot/analysis/run-cp-scanout1-fb/fb && \
PYTHONPATH=/Users/simon/Fastdev/bionz-x-research \
A6700_EMMC=/Users/simon/Fastdev/bionz-x-research/artifacts/a6700-boot/emmc-full-live2.img \
QBIN=/Users/simon/Fastdev/bionz-x-research/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-917466c8 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run \
  /Users/simon/Fastdev/bionz-x-research/artifacts/a6700-boot/analysis/run-cp-scanout1-fb \
  --machine-opts "<same options>" --timeout 100 --snapshot-at 22 --keep-big-logs

# same-run stage-0 cross-check (read-only pmemsave over the live HMP socket)
cd artifacts/a6700-boot/analysis/run-cp-scanout1-fb/fb
PYTHONPATH=/Users/simon/Fastdev/bionz-x-research $HOME/qemu-a6700-build/venv/bin/python \
  -m tools.research.a6700_fbdump capture ../hmp.sock --out-dir . --pa 0x38fb4100 \
  --format rgba4444 --width 640 --height 480 --name tapcross --uart-log ../uart0.log

# console view (read-only), then pixel comparison with PIL from the venv
PYTHONPATH=$PWD $HOME/qemu-a6700-build/venv/bin/python - <<'PY'
import sys; sys.path.insert(0,'.')
from pathlib import Path
from tools.research.a6700_run import hmp_command
run = Path('artifacts/a6700-boot/analysis/run-cp-scanout1-fb')
print(repr(hmp_command(run/"hmp.sock", f"screendump {run}/fb/screendump.png -f png")[-200:]))
PY

# hashes
shasum -a 256 emulators/qemu-a6700/hw/arm/sony-a6700.c tests/test_a6700_scanout.py \
  artifacts/a6700-boot/analysis/run-cp-scanout1/scanout/* \
  artifacts/a6700-boot/analysis/run-cp-scanout1-fb/scanout/* \
  artifacts/a6700-boot/analysis/run-cp-scanout1-fb/fb/tapcross.raw \
  artifacts/a6700-boot/analysis/run-cp-scanout1-fb/fb/screendump.png \
  artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-917466c8
```

Build: clean, only `sony-a6700.c` recompiled and the link. No foreign QEMU was
killed; every run used its own process group. No gdbstub, no monitor
`stop`/`cont`/`savevm` beyond the runner's own `--snapshot-at` watcher (which
recorded `(qemu) ` and changed nothing the tap depends on).

---

## 4. Run table

| Run | Purpose | Result |
| --- | --- | --- |
| `run-cp-scanout1` | A2: draw #1 receipt | 1 draw, 1 latch, 1 snapshot, 1 pair of files; raw SHA-256 `34c69899...`; `is_content=0`. Killed at the 100 s timeout (the frame loop is frozen after draw #1, E9216 section 9). |
| `run-cp-scanout1-fb` | A2 cross-check + A6: same-run `pmemsave` and `screendump` | identical tap receipt (same SHA-256); `pmemsave` raw SHA-256 identical; console PNG 640x480, 0/307200 RGB mismatches. |
| option smoke checks | property contract | 9 invocations, all accounted for in section 3: three fail-closed refusals, clamp 0->1 and 2000->1024, fixed window accepted and refused as designed. |

Neither boot reached a second draw: both model logs contain exactly one
`a6700-gpe0: draw #` line, matching the E9216/E9249 upstream boundary.

---

## 5. Snapshot statistics and hash [O]

Run 1, `scanout/surf0-c0000-draw0000000000000001-640x480-rgba4444.json`:

| Field | Value |
| --- | --- |
| `geometry_source` | `guest draw descriptor` |
| `surface_index` / `gpe` | 0 / 0 |
| `base_pa` | `0x38fb4100` |
| `width x height`, `stride_px`, `bytes_per_pixel`, `format` | 640x480, 640, 2, `rgba4444` |
| `window_bytes` / `raw_bytes` | 614400 / 614400 |
| `draw_count` / `draws_on_surface` / `capture_index` | 1 / 1 / 0 |
| `trigger` | `op=0xe1`, `kind=fill16`, `dst_pa=0x38fb4100`, `640x480`, `dstride=640`, `sstride=640`, `src_pa=0x00000000` |
| `guest_time_ns` | 28892081152 (28.892 s) |
| `raw_sha256` | `34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f` |
| `analysis` | `all_zero=true`, `uniform=true`, `first_pixel=0x0000`, `nonzero_pixels=0`, `total_pixels=307200` |
| `is_content` | `false` |

Same-run `pmemsave` of the same window (`fb/tapcross.receipt.json`, mode `capture`,
`pmemsave 0x438fb4100 614400 tapcross.raw`, guest time 30.06 s): raw 614,400 B,
SHA-256 `34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f`,
`all_zero=True`, `nonzero_pixels=0/307200`. **Two independent host mechanisms (the
in-model read at the completion point and an HMP `pmemsave` 1.2 s later) produced the
same bytes**, so the tap's post-draw read is the same window the monitor sees and
draw #1 left every visible pixel zero.

That equality does **not** by itself decide E9216 section 7's question ("a zero-colour
clear or untouched DRAM?"): a 16-bpp fill of colour `0x0000` and never-written zero
DRAM are indistinguishable by reading the bytes. What is now settled is the part the
tap can settle: the model's fill covered the whole window (no partially written row,
no stale non-zero byte anywhere in 614,400), the destination is the same physical
window in both boots, and the completion-driven read needs no monitor and no operator
geometry.

The identical raw hash in run 1 and run 1-fb (two separate boots) shows the
descriptor and the bytes are stable, not a per-run artifact.

---

## 6. Console result

### 6.1 It works and matches the raw file [O]

`screendump <run>/fb/screendump.png -f png` returned only `(qemu) ` (no error) and
produced a 972-byte, 640x480 PNG. Comparison against the tap raw converted by
`a6700_fbdump.convert_to_rgba` over all 307,200 pixels:

```
rgb-mismatched pixels: 0 of 307200
screendump nonblack px: 0
tap first rgba 00000000   screendump first rgb 000000
```

Zero non-black pixels matters: QEMU's `graphic_console_init` starts with a
placeholder surface that draws "Guest has not initialized the display (yet)." (white
text). The dump contains no such text, so `screendump` read the surface the tap
replaced, i.e. the guest window. At draw #1 both images are black, so the equality is
necessary-but-weak evidence; the strong statement is that the console shows the
tapped window and not the placeholder.

Under `-display none` a graphic console is still created and `screendump` works
(the console has no `DisplayChangeListener`, so `gfx_update` is never called; the
snapshot path replaces the surface itself). Alpha is dropped in the viewer (`xRGB`),
kept in the raw file.

### 6.2 Why there is a second run directory [O]

`a6700_fbdump capture` builds `pmemsave <ram_base+pa> <size> <path>`. HMP parses the
size argument (`size:i`) with its expression parser, so any `/` in the file argument
is read as a division operator:

```
(qemu) pmemsave 0x438fb4100 4096 /var/folders/.../x.raw
invalid char 'v' in expression
```

Reproduced **without a boot** (`-S`, `-kernel`/`-dtb` given, no disk): a relative
argument without `/` (`x.raw`) succeeds, an absolute path fails at the character after
the first `/`. E9216's capture worked because it passed a relative path from the repo
root. Consequences recorded here:

- the tap receipt is untouched: it is an in-model read and never uses HMP;
- the cross-check run was started with QEMU's cwd at its `fb/` directory and
  `pmemsave ... tapcross.raw` was used, which the tool accepts unchanged;
- `screendump` is unaffected (its file argument is a plain string, so the absolute
  path above is fine);
- a future `a6700_fbdump` change could avoid the second run by writing the raw file
  through a `/`-free path, but that file belongs to the stage-0 tool stream and was
  not edited here.

---

## 7. Tests [O]

`tests/test_a6700_scanout.py` (new, 32 source-level tests; the machine has no C unit
harness, so it pins the source like `tests/test_a6700_cp_dmatx.py`):

- **Properties/defaults**: `display-scanout` bool off and not set in
  `instance_init`; `scanout-dir` string property; `scanout-max-frames` uint32 with
  default 64 and the `[1, 1024]` clamp in the setter; `scanout-console` on by default;
  the four uint fixed-window properties plus `scanout-format`; no `VMSTATE` line
  mentions `scanout`.
- **Validation/bounds**: `scanout-dir` requires `display-scanout=on`; the directory
  is required and must already exist (the machine never creates it -- `g_mkdir` is
  absent); `,`, `=`, `"`, `\` and control characters refused; the fixed window is
  all-or-none with bpp from the format name, `stride >= width`, the 16 MiB cap and
  `base + bytes <= ram_size`; every check runs before DRAM/GIC creation.
- **Tap rules**: early return for a NULL/disabled tap; bpp, span and 16 MiB/DRAM
  refusals with no file; at most two windows, the overlap/layout refusal before a
  latch and the third-window refusal; the snapshot limit line; per-surface draw
  counters; read-only `address_space_rw(..., false)` and no `, true)`,
  `a6700_gpe_mem_rw`, `memory_region_init` or `qemu_set_irq` in the reader or the
  snapshot; raw written before JSON; the documented file-name template; SHA-256 over
  `surf->bytes`; `is_content = nonzero > 0 && draw_count >= 2` and its rule string;
  every receipt field; the `a6700_fbdump` command; exactly one
  `a6700-scanout: snapshot` line; the pixman-gated console with its logged refusal.
- **Hook ordering**: `a6700_scanout_draw` is called after the draw log line and
  before `s->status[0] |= A6700_GPE_SYNC_BIT`, after `if (!ok)` (i.e. after the last
  row), with the descriptor arguments; per-opcode destination bpp; the GPE factory
  takes the tap and the default machine passes `NULL` to both GPEs; the completion
  path is unchanged (`s->status[0] |= A6700_GPE_SYNC_BIT;` still appears once).

Results:

```
tests.test_a6700_scanout                                32 tests, OK
tests.test_a6700_scanout + test_a6700_cp_run + test_a6700_run   88 tests, OK
```

Collateral check over every test module that reads `sony-a6700.c` (488 tests): 4
failures, all in code this round did not touch and all caused by other agents'
uncommitted edits in the same working tree -- `test_a6700_link_backend` expects
`s->status[1] |= BIT(16 + q);` (present at `HEAD`, replaced by
`a6700_pciedma_complete(s, 1, BIT(16 + q))` in the working tree),
`test_a6700_cp_dmatx`'s heartbeat suffix, and `test_a6700_cp_tdlaif`'s closed pages
(that test reads `sony-a6700-cp.c`, which this round did not edit). They are
recorded here rather than hidden; nothing in them mentions the tap.

---

## 8. Hashes

| Input/output | SHA-256 |
| --- | --- |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (this round) | `f6d94b2b47e7b15657c983d39f4da0ab0dccf41ab429db83468a3c873c42cc9d` |
| `tests/test_a6700_scanout.py` (new) | `ed75564ec52e0e59cb6400020f3a1ab9e1364067c00a0871d4ae1bbfd7219b9e` |
| `qemu-system-aarch64-917466c8` | `917466c8350ee69e47432a353742a2d35972982773a0871ea90d3b609901f29b` |
| `run-cp-scanout1/scanout/...raw` | `34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f` |
| `run-cp-scanout1/scanout/...json` | `fa2088c0a3d4bba6060444a3920385e72ef3a0578e4cd4aa8a779c9d03b86c61` |
| `run-cp-scanout1/model.log` | `0d39761a723ad434cf0696d94483b6a5d5ff3cd487370f18ae8e1d0db8a78e47` |
| `run-cp-scanout1/uart0.log` | `09c1ab6eb7f1bc26ba59547d71900f98995d2403e064c0685431de77b9f3f00e` |
| `run-cp-scanout1/summary.json` | `2c493718b27ff498356c6db8aa7cd06fe79db576924cc9c5d10da64339d9fa63` |
| `run-cp-scanout1/summary.txt` | `9b3dcc27a9b5bacf63d82a35384d1867fe463e42795f259f38915e23a0890345` |
| `run-cp-scanout1-fb/scanout/...raw` | `34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f` |
| `run-cp-scanout1-fb/scanout/...json` | `4b73f3d099c6a5d81288eea7af6970bc814498f5958840b02a36aac72bf12ac3` |
| `run-cp-scanout1-fb/fb/tapcross.raw` (pmemsave) | `34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f` |
| `run-cp-scanout1-fb/fb/tapcross.receipt.json` | `c5d89a9463c7f07ed8210bbcb87a604e8579ef8a0a0f5087a5315a08a788ab6b` |
| `run-cp-scanout1-fb/fb/screendump.png` | `441da7236f6ffdd8fb4cdfa2d9ce7b8d8df8cf2f7a8e82c530714d92266ce613` |
| `run-cp-scanout1-fb/model.log` | `36844694f23de468d3c67fd014a49a175614517581edf2371e796742a358759e` |
| `run-cp-scanout1-fb/uart0.log` | `993af5e8f02a19fab6be8094acafb7f4d7313b90cc60381c24e63058aefd44c7` |
| `run-cp-scanout1-fb/summary.json` | `0fec6f8caac8ffdfcbf5152f75334f017785c6fb5410d3c51bfdce4b7b777bbd` |
| `run-cp-scanout1-fb/gates.json` | `f3581dad1c759075ee92370bb64d71114d65cd9be48d0bf9f6df1c38f03ee297` |

The two `scanout` JSONs differ only in the run path inside `fbdump_command` (checked
with `diff` after stripping digits).

---

## 9. Acceptance rows

| # | Status | Evidence |
| --- | --- | --- |
| A0 | **[I]** default-off unchanged | The property is a zero-initialised bool; `ms->display_scanout ? &ms->scanout : NULL` passes `NULL` to both GPEs so `a6700_scanout_draw` returns at its first test; the console is created only inside `if (ms->display_scanout)`; every log line is inside the tap. No flag-off boot was repeated this round; the existing stage-3 receipts (e.g. `run-cp-adfasync2`) have no `a6700-scanout` device prefix. A flag-off boot belongs to the final-verification round. |
| A1 | **[I]** boot that never reaches a draw | Same code argument: with no draw the latch and snapshot paths never run, so no file and no `snapshot` line. Not exercised this round (both boots reach draw #1). |
| A2 | **[O] PASS** | Section 5: `draw_count=1`, `op=0xe1`, `base_pa=0x38fb4100`, 640x480, `stride_px=640`, `bytes_per_pixel=2`, `all_zero=true`, `nonzero_pixels=0`; `raw_sha256` equals the E9216 constant **and** the same-run `pmemsave`; `is_content=false`. |
| A3 | **[O] NOT REACHED** | No non-zero draw exists: one draw per boot, all-zero window. Nothing in this record is content. |
| A4 | **[I]** wrong-geometry refusal | Every refusal class is implemented and source-pinned (section 7); the fixed window makes it deterministic. The two boots produced no refusal because the only draw matches its own latch. Not exercised live. |
| A5 | **[I]** max-frames limit | Setter clamp and limit path pinned by tests and by the option smoke checks (`0 -> 1`, `2000 -> 1024`). Not exercised with more than one draw. |
| A6 | **[O] PASS (weak)** | `screendump` PNG equals the tap raw over all 307,200 pixels (RGB), and contains no placeholder text. At draw #1 both are black, so the row's strength is "the console shows the tapped window". |
| A7 | **[O] PASS** | No gdbstub, no `stop`/`cont`; only `pmemsave` and `screendump` (and the runner's own `savevm` watcher) touched the monitor. |

---

## 10. Open issues and next boundary

1. **[U]** Whether the tap's `gfx_update` is ever called under `-display none` (it is
   not: no `DisplayChangeListener`). With a real `-display cocoa` the viewer path
   would be exercised; that is an operator check, not needed for the receipt.
2. **[I]** The stage-1b fixed window is implemented and validated but was not used
   for a draw: the only draw matches the latch. Its acceptance (A4) needs a second
   draw or a deliberately wrong window.
3. **[U]** The second FBRM slot (`0x1212c0`/`+0x38`) has not produced a draw in any
   receipt, so the second tap slot is unexercised. The tap will key it by base when it
   appears.
4. **[O]** A3 remains downstream of E9249/E9251/E9250: draw #2 needs the frame loop to
   pass the RPC freeze. The tap is ready to record it (max-frames 8 in the receipt
   run), and `is_content` cannot become true at draw #1 by construction.
5. **[O]** `a6700_fbdump`'s absolute-path limitation (section 6.2) is a tool bug worth
   a one-line fix (write through a `/`-free relative path or escape the argument),
   owned by the stage-0 tool stream, not edited here.
6. **[A]** `is_content` is a declared rule, not a perceptual one: a two-draw uniform
   fill would be `is_content=true` and `uniform=true`. The `uniform` field exists so a
   reader never mistakes a fill for UI content; a future round may tighten the rule
   after the first real frame.
