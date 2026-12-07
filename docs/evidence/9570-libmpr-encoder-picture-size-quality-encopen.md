# E9570 - libmpr.so M2D picture-size table, quality conversion table and EncOpen gates

2026-12-06. Offline analysis of the packaged ILCE-6400 2.00 updater `libmpr.so`. No camera, USB, service mode or network access. No firmware byte string is reproduced below; only addresses, instruction text, numeric table bytes and log line ids are recorded.

MPR11/MPR16 already place `GetPictureSize` as gate A and give its enum bound. This record completes the three M2D decode units that were still at dump level: the full 13-entry resolution table, the 12-entry `CnvRecQualityMBtoMPR` conversion with its three overrides, and the six-gate order of `EncOpen` with its global outputs and return codes.

## Inputs

| Input | Identity |
| --- | --- |
| `libmpr.so` | `.../0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so`, 12,740,352 B, SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `.text` | address `0x193560`, size `0x7CA814` |
| disassembler | Capstone 5.0.7, Thumb mode, `skipdata=True` |
| ELF sections | pyelftools 0.33, `.dyn`/`.rel.dyn` section map for the two global literals |

## Method

The three functions were disassembled from their `.ARM.exidx` row starts. The `tbb` tables were read as raw bytes at the address following the 4-byte table-branch instruction, and each entry was resolved to the target block and then to the constant stored or the call made there. The EncOpen gate order was read from the six `bl` sites and their `beq`/`cbz` failure edges.

## Results

### 1. `GetPictureSize 0x87F6AC`

Arguments: `r0` = enum value, `r1` = out width (`u16`), `r2` = out height (`u16`). The bound is `cmp r0, #0xC; bhi 0x87F732` (`0x87F6B2`), so `0..12` enter the table and `>= 13` takes the error path.

Table bytes at `0x87F6BA` (13 entries): `07 0D 10 16 3C 1C 1F 25 2B 2E 3C 3C 34`.

| Enum | Target | Width x height |
| --- | --- | --- |
| 0 | `0x87F6C8` | 1280 x 720 |
| 1 | `0x87F6D4` | 1440 x 1080 |
| 2 | `0x87F6DA` | 1920 x 1080 |
| 3 | `0x87F6E6` | 3840 x 2160 |
| 4 | `0x87F732` | error: no write |
| 5 | `0x87F6F2` | 720 x 480 |
| 6 | `0x87F6F8` | 720 x 576 |
| 7 | `0x87F704` | 640 x 480 |
| 8 | `0x87F710` | 800 x 480 |
| 9 | `0x87F716` | 640 x 360 |
| 10 | `0x87F732` | error: no write |
| 11 | `0x87F732` | error: no write |
| 12 | `0x87F722` | 480 x 270 |

A success path stores width with `strh r3,[r1]`, height with `strh r3,[r2]`, then `movs r0,#1` at `0x87F72E` and returns `1`. The error path logs through `0x7CB218`/`0x7CB1D4` (the second call carries `r1 = 8` and `r2 = enum`) and returns `0` at `0x87F74E`; neither output is written.

### 2. `CnvRecQualityMBtoMPR 0x8B7B38`

Arguments: `r1` = `r4`, `r2` = `rb`/`sb` (mode, `1..12`), `r3` = `r8`, stack `[r7+0x20]` = `r6`, `[r7+0x24]` = flag pointer, `[r7+0x28]` = out pointer. Entry stores `1` through the flag pointer (`0x8B7B4C`). If `r2 - 1 > 0xB`, it clears the flag (`0x8B7B88-0x8B7B8A`) and returns without writing the out word.

Table bytes at `0x8B7B5A` (12 entries, indexed by `r2 - 1`): `08 06 17 0B 17 17 0D 0F 11 13 15 15`.

| Mode `r2` | Target | Out quality |
| --- | --- | --- |
| 1 | `0x8B7B6A` | `0x36` |
| 2 | `0x8B7B66` | `0x38` |
| 3 | `0x8B7B88` | flag cleared, no store |
| 4 | `0x8B7B70` | `0x34` |
| 5 | `0x8B7B88` | flag cleared, no store |
| 6 | `0x8B7B88` | flag cleared, no store |
| 7 | `0x8B7B74` | `0xC2` |
| 8 | `0x8B7B78` | `0xC3` |
| 9 | `0x8B7B7C` | `0xBD` |
| 10 | `0x8B7B80` | `0xBE` |
| 11 | `0x8B7B84` | `0xC5` |
| 12 | `0x8B7B84` | `0xC5` |

Three overrides run after the table:

| Condition | Site | Out quality |
| --- | --- | --- |
| `r4 == 8 && r2 == 8` | `0x8B7B96-0x8B7BA2` | `0xC4` |
| `r6 in {0xE, 0xF} && r2 == 4` | `0x8B7BA4-0x8B7BB4` | `0x33` |
| `r6 in {0xE, 0xF} && r2 == 7` | `0x8B7BB6-0x8B7BBE` | `0x31` |
| `r4 == 7 && r6 == 0xF && r2 == 9 && r8 == 7` | `0x8B7BC0-0x8B7BE0` | `0xC1` |

The tail logs line ids `0x1C8C`, `0x1C8D`, `0x1C8E`, `0x1C8F` and `0x1C90` through `0x8AE4F0` (`0x8B7BE2-0x8B7C1E`) and tail-calls the last log with the out quality. The out pointer receives the table or override value; the flag pointer receives `1` only when a table entry was taken and was not cleared.

### 3. `EncOpen 0x87FAB0`

`r0` is the parameter block. Entry calls `0x87F8B8` (`ShowEncOpenParam`, log-only) at `0x87FABC`, then copies two words to the `.bss` globals:

| Global | Literal site | Value stored |
| --- | --- | --- |
| `0xCEEBF4` | `0x87FAC2` (`ldr r3,[pc,#0x104]` -> `0x87FBC8`) | `[param+0x28]` |
| `0xCEEFE8` | `0x87FAC8` (`ldr r1,[pc,#0x100]` -> `0x87FBCC`) | `[param+0x38]` |

Both literal words carry `R_ARM_RELATIVE` relocations (type 23) at `0x87FBC8` and `0x87FBCC`; the stored pointers are `.bss` addresses, not code addresses. The function then builds a stack copy of the parameter fields (`+0x20`, `+0x24`, `+0x28`, `+0x2C`, `+0x30`, `+0x34`, `+0x38`, `+0x3C`, `+0x40`, `+0x48`; bytes `+0x10`, plus fixed bytes `2`, `3`, `1`) and runs the gates in this order:

| Order | Call | Arguments | Failure target |
| --- | --- | --- | --- |
| 1 | `0x87F6AC` `GetPictureSize` | `[param+8]`, `&w` (`r7+0x3C`), `&h` (`r7+0x3E`) | `0x87FBBA` |
| 2 | `0x87F5F4` | `[param+0x14]`, `r7+0x4D` | `0x87FBBA` |
| 3 | `0x87F64C` | `[param+0x1C]`, `r7+0x4E` | `0x87FBBA` |
| 4 | `0x87F5D8` | `[param+0x18]`, `r7+0x4F` | `0x87FBBA` |
| 5 | `0x87F474` | `[param+4]`, `&a` (`r7+0x64`), `&b` (`r7+0x60`) | `0x87FBBA` |
| 6 | `0x35F450` | `r7+4`, `[r7+0x64]`, `[r7+0x60]`, `0`, `1`, `1` | `0x87FBBA` |

Success returns `0` at `0x87FBB6`; every failed gate returns `5` at `0x87FBBA`. Gate 1 is the only resolution-table consumer in this path, and it is called with the block's `[+8]` object, not with the block itself.

## Spot checks

| Check | Observation |
| --- | --- |
| `0x87F6AC` bound | `cmp r0,#0xC` at `0x87F6B2`, `bhi 0x87F732` at `0x87F6B4`, `tbb [pc,r0]` at `0x87F6B6`, table at `0x87F6BA`. |
| `0x87F6AC` success | `strh r3,[r1]` and `strh r3,[r2]` at `0x87F708-0x87F72C`, `movs r0,#1` at `0x87F72E`. |
| `0x8B7B38` table base | `tbb [pc,r2]` at `0x8B7B56`, table at `0x8B7B5A`, `cmp r2,#0xB` / `bhi` at `0x8B7B52-0x8B7B54`. |
| `0x8B7B38` flag | `strb r2,[r3]` with `r2 = 1` at `0x8B7B4C`; clear at `0x8B7B88-0x8B7B8A`; out store at `0x8B7B6C` (`str r3,[r5]`). |
| `0x87FAB0` gate order | `bl` sites at `0x87FB1E`, `0x87FB3E`, `0x87FB4C`, `0x87FB58`, `0x87FB9C`, `0x87FBB2`, matching the table above. |
| `0x87FAB0` returns | `movs r0,r4` (`r4 = 0`) at `0x87FBB6`; `movs r0,#5` at `0x87FBBA`. |

## Failures and negative results

- **`GetPictureSize` is not an export.** It is absent from the E2749 dynamic-export ledger; the M2D shard reaches it through the `mprlib-encopen-abi` item's call edge, not through a row. Its out-of-range path writes neither output and returns `0`, so a zero return and a zero pair are not distinguishable from the out words alone.
- **Three quality modes deliberately do not convert.** Modes 3, 5 and 6 clear the flag and leave the out word untouched; a caller that treats the out word as always written would read stale data. The flag is the only discriminator.
- **The `0x87F8B8` body is log-only and not decoded.** It reads the parameter fields listed above and emits them; it does not validate or write them. No gate depends on its return.
- **`0x8B7B38`'s callers are not decoded here.** The function's argument meanings (`r4`, `r6`, `r8`) are inferred from the comparison constants and the out/flag pointers, not from a caller.

## Reproduce

```python
from pathlib import Path
import capstone
p = Path(".../nflasha15_unpacked/lib/libmpr.so")
d = p.read_bytes()
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.skipdata = True
for lo, hi in [(0x87F6AC, 0x87F760), (0x8B7B38, 0x8B7C40), (0x87FAB0, 0x87FBD0)]:
    for i in md.disasm(d[lo:hi], lo):
        print(f"{i.address:08x}: {i.mnemonic:9s} {i.op_str}")
print(d[0x87F6BA:0x87F6BA+13].hex(" "))
print(d[0x8B7B5A:0x8B7B5A+12].hex(" "))
```

The two global literals were checked with `ELFFile.iter_segments()` and `.rel.dyn`: `0x87FBC8` and `0x87FBCC` both carry `R_ARM_RELATIVE` and point into `.bss`.

## Not established

- The meaning of the `0x36`, `0x38`, `0x34`, `0xC2`, `0xC3`, `0xBD`, `0xBE`, `0xC5`, `0xC4`, `0x33`, `0x31` and `0xC1` quality codes beyond their numeric values.
- Which callers pass which `(r4, r6, r8)` combinations into `0x8B7B38`, and whether the three pass-through modes are intentionally "already MPR" values.
- The semantics of the five `0x87F5F4`, `0x87F64C`, `0x87F5D8`, `0x87F474` validators and of `0x35F450`; this record fixes only their order, arguments and pass/fail polarity.
- The consumer of the two `.bss` globals written by `EncOpen`.

## Files

- `docs/libmpr-map/shards/M2D_mprlib_encoder_params.json` - `mprlib-encopen-abi` evidence and notes extended.
- `docs/map/sources/libmpr.toml` - MPR22.
