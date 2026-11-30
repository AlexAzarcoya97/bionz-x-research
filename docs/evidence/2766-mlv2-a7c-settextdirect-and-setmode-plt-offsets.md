# E2766 — Mod Loader v2 `a7c` target: the `setTextDirect` and `setMode` PLT offsets were 0x40 too low

Date: 2026-11-30. Offline static analysis and an offline build. No camera, no emulator run.
Corrects the two `SET_TEXT` / `SET_MODE` rows of
[E9203](9203-ilce-7c-qemu-and-mlv2-port.md) section 2; E9203 itself is not rewritten.

## Short answer

- [C] `MLV2_TARGET_A7C` in `tools/native_camera/mlv2/mlv2.h` (and `CONSTANTS` in
  `tools/native_camera/mlv2/a7c_layout.py`) gave `MLV2_SET_TEXT_OFF = 0x181c44` and
  `MLV2_SET_MODE_OFF = 0x188b3c`. In the ILCE-7C `viewUnified2.so` that `a7c_layout.py` pins
  (SHA-256 `1e524d4e…e2abe`), the PLT entries of the two imports are at `0x181c84`
  (`GEN_Label::setTextDirect(char const*)`) and `0x188b7c`
  (`ux::wgtsys::Widget::setMode(WidgetMode)`): 0x40 higher, four 16-byte PLT entries.
- [C] The old values are not PLT entry starts. `0x181c44` is 8 bytes into the entry of
  `ux::wgtsys::WidgetBase::setAnimate(bool)` (entry `0x181c3c`), and `0x188b3c` is 8 bytes into the
  entry of `ACT_LabelCaptureTime::cast(ux::wgtsys::Widget*)` (entry `0x188b34`): the second ARM
  instruction of another import's stub.
- [C] The loader calls `MLV2_VIEW_BASE + offset + 1`, i.e. in Thumb state at the entry's
  `bx pc; nop` veneer. With the old values the two `setTextDirect` calls of `core.bin` (Mods tab
  row text) and the `setMode` call of `shim.bin` would enter another stub's ARM code in Thumb state.
  What that executes was not analysed.
- [C] The repository's own check already disagrees with the old values:
  `a7c_layout.verify()` on the pinned file raises `LayoutMismatch: SET_TEXT: +0x181c44 is …,
  expected a PLT stub`, so `tests/test_mlv2_a7c_layout.py` fails when the file is present
  (`A7C_BINS_ROOT`). Without the file, which is the case in CI, that test class is skipped.
- [I] Not run on an ILCE-7C, and not run in `qemu-a7c` after the change. E9203 records the guard
  install (`MLV2_RESULT=0 changed=1`) and E9204 the menu keys; neither records the Mods tab rows
  being drawn, which is where these calls run.

## Inputs

| Input | Size | SHA-256 | Where it comes from |
| --- | ---: | --- | --- |
| ILCE-7C 2.00 `viewUnified2.so` (Sony CE Linux 8.2.6.0, system version `39119_05.2021111501`) | 13,600,200 | `1e524d4e97e6f0a1fc45e45dbbabec2f5d1a84d59d27e2d22e76f5fad73e2abe` | an owner's dump; equal to `VIEWUNIFIED2_SHA256` in `a7c_layout.py`. Not in the repository |
| Controls: `viewUnified2.so` of ILCE-6400 2.00 (8.2.5.7 updater and an 8.2.6.0 dump), ILCE-6400A 1.01, ILCE-6100 | | the files the repository's `ilce_6400`, `ilce_6400a` and `a6100` targets are built for | read only |

## Method

1. Map each `R_ARM_JUMP_SLOT` of `.rel.plt` to its GOT slot, and each PLT entry (optional Thumb
   veneer `bx pc; nop`, then ARM `add ip, pc, #a`; `add ip, ip, #b`; `ldr pc, [ip, #c]!`) to the GOT
   slot it loads. Done twice: with the repository's `tools.research.elf32_lite.Elf32Image.plt_map()`
   and with a separate decoder (pyelftools for the relocations). Both give the same entries.
2. Look up the two symbols the loader calls, and find which entry contains each old offset.
3. Control: the same method on the four control files gives exactly the offsets the repository
   already uses for those targets.
4. Build `mlv2 --target a7c` before and after the change (Ubuntu 24.04 container,
   `arm-linux-gnueabi-gcc` 13.3, `libc6-dev-armel-cross`) and look for the call targets, computed
   at the reference base `0x155e6000`, in `core.bin` and `shim.bin`.

## Results

| Import | Old offset | What is at the old offset | Correct PLT entry | GOT slot |
| --- | --- | --- | --- | --- |
| `_ZN9GEN_Label13setTextDirectEPKc` | `0x181c44` | `+8` inside the entry of `_ZN2ux6wgtsys10WidgetBase10setAnimateEb` | `0x181c84` | `0xb83560` |
| `_ZN2ux6wgtsys6Widget7setModeENS1_10WidgetModeE` | `0x188b3c` | `+8` inside the entry of `_ZN20ACT_LabelCaptureTime4castEPN2ux6wgtsys6WidgetE` | `0x188b7c` | `0xb8561c` |

Controls (same decoder, entry of `setTextDirect` / `setMode`):

| Target | Decoded | In `mlv2.h` |
| --- | --- | --- |
| `ilce_6400` (8.2.5.7 and 8.2.6.0 files) | `0x14f6d0` / `0x155a68` | same |
| `ilce_6400a` | `0x14f8dc` / `0x155c9c` | same |
| `a6100` | `0x150030` / `0x1563c8` | same |

The pinned ILCE-7C file has 2,719 PLT entries for 2,719 `.rel.plt` relocations; 1,064 of them
carry the Thumb veneer.

Build check (`mlv2 --target a7c`, both builds exit 0):

| Address the loader calls | Old build | New build |
| --- | --- | --- |
| `setTextDirect`: `0x155e6000 + offset + 1` | `0x15767c45`, 2 literals in `core.bin` | `0x15767c85`, 2 literals in `core.bin` |
| `setMode`: `0x155e6000 + offset + 1` | `0x1576eb3d`, 1 literal in `shim.bin` | `0x1576eb7d`, 1 literal in `shim.bin` |

## Change

- `tools/native_camera/mlv2/mlv2.h`: `MLV2_SET_TEXT_OFF 0x181c84`, `MLV2_SET_MODE_OFF 0x188b7c`
  for `MLV2_TARGET_A7C`.
- `tools/native_camera/mlv2/a7c_layout.py`: the same two values; `verify()` now also requires the
  PLT entry at each offset to import the expected symbol (`Elf32Image.plt_map()`). The 4-byte
  veneer alone cannot tell one import from another: 1,064 entries share it.
- `tests/test_mlv2_a7c_layout.py`: new expected offsets; a file-gated test that an entry of another
  import (`0x181c3c`) and the old value are refused; a test that always runs and checks that the
  `MLV2_TARGET_A7C` block of `mlv2.h` and `a7c_layout.CONSTANTS` hold the same two values.

## Reproduce

```sh
# with the pinned ILCE-7C viewUnified2.so in DIR (never commit it)
A7C_BINS_ROOT=DIR python -m unittest tests.test_mlv2_a7c_layout -v   # fails on main (2 errors), passes here
python - DIR/viewUnified2.so <<'PY'
import sys
from pathlib import Path
from tools.research.elf32_lite import Elf32Image
plt = Elf32Image.from_file(Path(sys.argv[1])).plt_map()
for va, name in sorted(plt.items()):
    if name in ('_ZN9GEN_Label13setTextDirectEPKc', '_ZN2ux6wgtsys6Widget7setModeENS1_10WidgetModeE'):
        print(hex(va), name)
PY
```

## Not established

- Behaviour on an ILCE-7C camera or in `qemu-a7c`, before or after the change.
- What the old call targets executed.
- `a6100_layout.verify()` has the same prefix-only PLT check. Its two values are right (controls
  above), so it was not changed here.
