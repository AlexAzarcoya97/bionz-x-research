# E9569 - libmpr.so M2C resolution category mapping and M2PS numbering mode

2026-12-06. Offline analysis of the packaged ILCE-6400 2.00 updater `libmpr.so`. No camera, USB, service mode or network access. No firmware byte string is reproduced below; only addresses, instruction text, numeric arguments and log line ids are recorded.

The M2C shard (`AVCHD`/`M2PS` codec and movie control) has no ABI item; the tracked rule is to grade it through claims. Three exported functions form a closed decode: `GetVideoResolutionSub 0x7B1698`, `GetVideoResolution 0x7B174C` and `SetM2psNumberingMode 0x768CA4`. This record fixes their argument use, branch structure, out-parameter values and failure tails.

## Inputs

| Input | Identity |
| --- | --- |
| `libmpr.so` | `.../0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so`, 12,740,352 B, SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `.text` | address `0x193560`, size `0x7CA814` |
| disassembler | Capstone 5.0.7, Thumb mode, `skipdata=True` |
| interpreter | `/Users/taylptrsn/bionz-x-research/venv/bin/python` |

## Method

Each function was disassembled from its `.ARM.exidx` row start after confirming the Thumb prologue at that address. Indirect targets were resolved from the literal pool with the Thumb `ldr` rule `((addr + 4) & ~3) + imm`. The three functions were then read instruction by instruction; the mapping below is the complete straight-line branch graph, not a sampled decompilation.

## Results

### 1. `GetVideoResolutionSub 0x7B1698`

Arguments: `r0` = object, `r1` = context word forwarded unchanged, `r2` = out pointer. Entry writes `0xFF` to `*r2` (`0x7B169E-0x7B16A2`).

It calls the category getter `0x6820B8` four times with `r0 = [obj+0x3C]`, `r1 = ctx`, `r2` = category `0, 1, 2, 3`, and output slots at `r7+0xC`, `r7+8`, `r7+4`, `r7+0` respectively (`0x7B16B8`, `0x7B16CC`, `0x7B16DC`, `0x7B16EC`). Any non-zero getter result jumps to the common `0x7B1724` tail with `*r2` still `0xFF`.

Mapping from the four slots (slot 0 = category 0, slot 1 = category 1, slots 2/3 = categories 2/3):

| Slot state | Result written to `*out` |
| --- | --- |
| all four zero | `0` (`0x7B171C`) |
| slot 0 non-zero, slots 1-3 zero | `1` (`0x7B1704`) |
| slot 1 non-zero, slots 0, 2, 3 zero | `2` (`0x7B1712`) |
| any other combination | `3` (`0x7B1720`) |

The common tail loads two literals and calls `0x7B7C36` with `r1 = 0x1A5` and line id `0x0CA2` (`0x7B1724-0x7B1736`). The function's caller-visible return code is not part of the contract graded here; the out parameter is.

### 2. `GetVideoResolution 0x7B174C`

Arguments: `r0` = object, `r1` = context, `r2` = out pointer. Entry writes `0xFF` to `*r2` (`0x7B1752-0x7B1754`).

| Condition | Path |
| --- | --- |
| `[obj+0x3C] == 0` | `0x7871F2(obj+0x10, format, flag)` at `0x7B176E`, then branch to `0x7B17A0`; no resolution getter runs. |
| `[obj+0x3C] != 0` | `r0 = [obj+0xC]`, `r3 = [[r0]]`, `r3 = [r3+0x170]`, `blx r3` (`0x7B1774-0x7B177C`). |
| virtual result `0` | `0x7871F2` again at `0x7B1788`, log line `0x04CA` with `r1 = 0x195` at `0x7B179C`, then `0x7B17A0`. |
| virtual result non-zero | `0x7B1698(obj, ctx, out)` at `0x7B17AA`; its return becomes the value logged at `0x7B17B0`. |

Both surviving paths converge on the log call at `0x7B17BE` with `r1 = 0x195` and line id `0x04D3`; the out parameter is the value produced by `0x7B1698` or the initial `0xFF`.

### 3. `SetM2psNumberingMode 0x768CA4`

Arguments: `r0` = object, `r1` = mode. The entry emits two trace records through `0x785E88`/`0x785DD6` with ids `0x0C12`/`0x0C13` and `(u16)mode` (`0x768CB2-0x768CD2`), then a gated print through `0x7871F2` (`0x768CD6-0x768CDC`).

| Step | Test | Failure observation |
| --- | --- | --- |
| 1 | `0x799500(obj, 0xC)` must return `0` (`0x768CE0-0x768CE8`) | log `0x0C1E`, trace `0x0C20`, then common tail |
| 2 | mode must be `<= 1` (`cmp r8,#1; bls 0x768D5A`, `0x768D1C-0x768D20`) | log `0x0C29`, trace `0x0C2B`, then common tail |
| 3 | `0x79980C(obj, 0)` must return `0` (`0x768D5A-0x768D64`) | log `0x0C34`, trace `0x0C36`, then common tail |
| 4 | store `mode` to `[obj+0xC08]` (`0x768D98`), then `0x799854(obj)` must return `0` (`0x768D9C-0x768DA4`) | log `0x0C44`, trace `0x0C46`, then common tail |
| 5 | success | log `0x0C4A` at `0x768DDE`, return `r6 = 0` at `0x768DF0` |

All failure paths branch to `0x768D52`, which calls `0x784634` and returns its result at `0x768DF2`; that helper's return is not decoded here. The store to `[obj+0xC08]` happens only after steps 1-3 pass, and step 4 can still fail after the store.

## Spot checks

| Check | Observation |
| --- | --- |
| `0x7B1698` mapping | `0x7B16F8 cbz r3,#0x7B1708` (slot 0); `0x7B16FC`/`0x7B1700` reject slots 2/3 before `movs r3,#1` at `0x7B1704`; `0x7B170C`/`0x7B1710` reject slots 2/3 before `adds r3,#2` at `0x7B1712`; `0x7B171C str r0,[r5]` writes `0`. |
| `0x7B174C` virtual slot | `ldr r0,[r0,#0xC]` at `0x7B1774`, `ldr r3,[r0]` at `0x7B1776`, `ldr.w r3,[r3,#0x170]` at `0x7B1778`, `blx r3` at `0x7B177C`. |
| `0x7B174C` nil path | `ldr r3,[r0,#0x3C]` at `0x7B1758`, `cbnz r3,#0x7B1774` at `0x7B1764`; the nil path calls `0x7871F2` at `0x7B176E`. |
| `0x768CA4` step bounds | `movs r1,#0xC` at `0x768CE2`; `cmp.w r8,#1` at `0x768D1C`; `str.w r8,[r4,#0xC08]` at `0x768D98`; `mov r0,r6` at `0x768DF0`. |
| `0x768CA4` failure tail | all four failure branches reach `0x768D52`; the tail is `bl 0x784634` at `0x768D54` and `b 0x768DF2` at `0x768D58`. |

## Failures and negative results

- **`0x7B1698` is not executed to completion here.** The category getter `0x6820B8` reaches a `mrc p15` in the linked `libc.so.6` at offset `+0x7ABB8` in the earlier user-space replay; the probe's backing state is therefore not decoded. This record grades the branch graph, not the getter's source.
- **`0x768CA4` stops on an unbound import.** The linked-set replay stops at `osal_valloc_msg_wait`; the three `0x799*` gates and `0x784634` are not executed. Their pass/fail polarity is read from the branch conditions, not from a run.
- **`0x7B17E4` is a separate function.** It is a real Thumb function (`push {r4,r5,r6,r7,lr}`) with callers `0x72C76E`, `0x735478`, `0x738596` and `0x775F5E`, and is not part of the three-function group above.

## Reproduce

```python
from pathlib import Path
import capstone
p = Path(".../nflasha15_unpacked/lib/libmpr.so")
d = p.read_bytes()
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.skipdata = True
for lo, hi in [(0x7B1698, 0x7B174C), (0x7B174C, 0x7B17E4), (0x768CA4, 0x768E00)]:
    for i in md.disasm(d[lo:hi], lo):
        print(f"{i.address:08x}: {i.mnemonic:9s} {i.op_str}")
```

## Not established

- What `0x6820B8` reads at `[obj+0x3C]` and which four categories it returns; the mapping above is the consumer side only.
- Which callers select resolution codes `0..3`, and whether the AVCHD and M2PS record paths share the same four categories.
- The semantics of the `[obj+0xC08]` field beyond "numbering mode"; no consumer of that slot is decoded here.
- The return value of the common failure helper `0x784634` and of the log helper `0x7B7C36`.

## Files

- `docs/map/sources/libmpr.toml` - MPR20/MPR21 and frontier F04.
- `docs/libmpr-map/shards/M2C_avchd_m2ps_codec.json` - no ABI item is added; the shard remains graded through the claims above.
