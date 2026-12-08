# E9568 - libmpr.so mp4lib box-writer chain, fourcc literals and relocation negatives

2026-12-06. Offline analysis of the packaged ILCE-6400 2.00 updater `libmpr.so`. No camera, USB, service mode or network access. No firmware byte string is reproduced below; only addresses, instruction text and 32-bit word values are recorded.

The M2B shard had two DECOMPILED ABI items: the tkhd/stsd width-height writer contract (`E0795:M2B:writer-chain`) and the XAVC S multiplexer import (`E0795:M2B:dead-import`). MPR13 had already located the seven tkhd literal sites and the serializer `0x836FA4`. This record decodes the caller chain upward from that serializer through the trak, mvhd and moov builders to the generic box-frame emitters, enumerates the box-type literals with their byte order, and records three bounded reachability negatives.

## Inputs

| Input | Identity |
| --- | --- |
| `libmpr.so` | `.../0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so`, 12,740,352 B, SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `.text` | file offset/address `0x193560`, size `0x7ca814` |
| disassembler | Capstone 5.0.7, `CS_ARCH_ARM` + `CS_MODE_THUMB`, `skipdata=True` |
| ELF tables | pyelftools 0.33 (`ELFFile`, `iter_sections`, `iter_segments`, `.rel.dyn`) |
| interpreter | `/Users/taylptrsn/bionz-x-research/venv/bin/python` |

The file is the same pinned build used by E2741/E2747; the SHA-256 above was recomputed before the decode below.

## Method

1. Read the pinned file once into memory and disassemble each named function from its confirmed prologue (each address is an `.ARM.exidx` row start or a `BL` target with a Thumb `push`/`push.w`).
2. Resolve Thumb `ldr rN, [pc, #imm]` and `ldr.w` literals with `tgt = ((addr + 4) & ~3) + imm`, then read the literal word from the mapped file offset.
3. Resolve `tbb [pc, rN]` tables as one-byte entries at the address following the 4-byte `tbb` instruction.
4. Census every aligned `bl`, `b.w` and 16-bit `b` in `.text` whose decoded target equals a writer address; the census is a byte scan over the whole section, not only the functions listed here.
5. Read `.dynsym` FUNC symbols and `.rel.dyn` relocations with pyelftools; compare every `R_ARM_RELATIVE` relocated word with the target set and with target `| 1`.

## Results

### 1. Emitter and dispatch layer

| Address | Decode |
| --- | --- |
| `0x800004` | Virtual call through `[r0+8]`; returns `0x101` when the callee returns nonzero, else `0` (`movw r3,#0x101` at `0x80001a`, `it ne`/`movne` at `0x800020`). |
| `0x80002e` | Dispatches the same way through `[r0+0xc]`; the failure return is the `0x101` convention of `0x800004`. |
| `0x800186` | Virtual call through `[r0+0x34]` with `r0 = [r0]` and the two stack arguments; returns the callee result. |
| `0x818f04` | If `r1 == 0` returns `0`; otherwise `b.w 0x80002e` (no result adjustment). |
| `0x818f1a` | Emits a length/value pair: skips `0x800004` when `r1 == 0` or `(r4 \| r5) == 0`, stores the pair to `[r8]`, accumulates into `[r6]`, and returns `0` at `0x818f7a`. A `0x800004` failure returns its `0x101`. |
| `0x818ff2` | Box-frame emitter: calls `0x818f04` at `0x819024`; on failure returns the code. Calls `0x800186` at `0x81903e` for the payload. Selects the size field from `[r8]`: `1` = 32-bit, `2` = 64-bit, anything else = 1-byte. Emits the pair through `0x818f1a` at `0x8190fe`; output pair at `[r7+0x54]`, accumulator at `[r7+0x58]`. |
| `0x819146` | Box builder that adds 8 to the size pair and calls `0x818ff2` at `0x819186`; writes the pair to `[r8]`. Null `r0`, `r1` or `r8` returns `1` at `0x81919c`. |

Error returns of `0x818ff2` converge at `0x81913a-0x819142`: `1` for null `r0`/`r1` (`0x81912c`), `r3` = `1` for a selector greater than 2 (`0x819132`), and `2` for `(r4 | r5) == 0` (`0x819136`); a propagated `0x818f04` failure returns that code (`0x81902c` -> `0x81913a`).

### 2. moov writer `0x7F9580`

`0x7F9580` requires `[r0+0x38]` and then `[+0x60]` non-null (else `2` at `0x7F9774`), allocates `0x90` bytes with `0x7FFB64` (`0x7F95C2`; failure `0x100` at `0x7F9778`), and builds the movie descriptor with `0x81FAC6` (`0x7F95D8`). It then emits, in order:

| Site | Call | Box |
| --- | --- | --- |
| `0x7F9604` | `0x818FF2` with literal `0x7F97A0` | `moov` frame |
| `0x7F962A` | `0x835AB0` | `mvhd` builder |
| `0x7F964E` | `0x81F19C` (from `[r5+0x68]`) | `ainf` |
| `0x7F9674` | `0x81F6A0` (from `[r5+0x6C]`) | `iods` |
| `0x7F9698` | `0x81CDC0` (from `[r5+0x70]`) | `meta` |
| `0x7F96CC` | `0x8307E4` | per-trak loop over `r8 = [r5+0x74]`, advance `[r8+0x1AC]`, index `1..sl` |
| `0x7F9712` | `0x818FF2` with literal `0x7F97A4` | top-level `trak` frame |
| `0x7F9736` | `0x837238` | `tkhd` builder inside that frame |

After the second frame the writer adds the frame size and the `[r3+8]` word of `[r8+0x70]` to the output pair at `[fp]` (`0x7F9746-0x7F9762`). The post-loop checks are: `[r8+0x70]` non-null (else `0x200` at `0x7F977E`). Null `r0`/`r1`/`fp` return `1` (`0x7F9790`/`0x7F9768`/`0x7F976E`); the two missing descriptor nodes return `2`; the allocation failure returns `0x100`. Cleanup is `0x81B9BE` (`0x7F9788`).

### 3. Builders below the movie level

| Function | Decode |
| --- | --- |
| `0x835AB0` `mvhd` | `0x70` payload when `[r4] == 1`, else `0x64` (`0x835AE0-0x835AF2`); `0x819146` at `0x835AF6`; box frame via `0x818FF2` at `0x835B20`; body writer `0x835886` at `0x835B40`; output pair `[sl]`, accumulator `[sb]`; null `r0`/`r1`/`r4` returns `1` at `0x835B6E`. |
| `0x837238` `tkhd` | `0x60` payload when `[r4] == 1`, else `0x54` (`0x837268-0x83727A`); `0x819146` at `0x83727E`; box frame at `0x8372A8`; serializer `0x836FA4` at `0x8372C8`; output pair `[sl]`, accumulator `[sb]` (`0x8372CE-0x8372F0`); null `r0`/`r1`/`r4` returns `1` at `0x8372F6`. |
| `0x8307E4` `trak` | Box frame via `0x818FF2` at `0x83082C`, then body `0x83069C` at `0x83085C`. |
| `0x83069C` `trak` body | `0x837238` at `0x8306E0`, `0x818A78` at `0x830708`, `0x8305E4` at `0x830730`, `0x81A67C` at `0x830758`, `0x833A94` at `0x830782`, `0x8333B0` at `0x8307AC`, in that order. |
| `0x836FA4` `tkhd` serializer | Copies the `0x60`-byte descriptor from `desc+8`, sets the version byte and size high byte, writes width from `[r7+0x54]` big-endian at payload `+0x24` (`0x8371AE`) and height from `[r7+0x58]` at `+0x28` (`0x8371C4`), emits through `0x818F1A` at `0x8371F6`, output/accumulator at `[r7+0xF8]`. |

### 4. Box-type literal matrix

The literal word is the four-character code in **big-endian wire order**; the four bytes stored at the literal address are the reverse of the wire code. Reading the stored bytes as a little-endian word therefore yields the wire code's numeric value (`moov` -> `0x6D6F6F76`), not the value to copy byte-for-byte into an MP4 header.

| Literal address | Stored bytes | LE word | Wire 4CC |
| --- | --- | --- | --- |
| `0x7F97A0` | `76 6F 6F 6D` | `0x6D6F6F76` | `moov` |
| `0x7F97A4`, `0x830898` | `6B 61 72 74` | `0x7472616B` | `trak` |
| `0x837304`, `0x82F2A4` | `64 68 6B 74` | `0x746B6864` | `tkhd` |
| `0x835B7C` | `64 68 76 6D` | `0x6D766864` | `mvhd` |
| `0x81F240` | `66 6E 69 61` | `0x61696E66` | `ainf` |
| `0x81F744` | `73 64 6F 69` | `0x696F6473` | `iods` |
| `0x81CE74` | `61 74 65 6D` | `0x6D657461` | `meta` |
| `0x818B1C` | `63 6E 65 73` | `0x73656E63` | `senc` |
| `0x830698` | `66 65 72 74` | `0x74726566` | `tref` |
| `0x81A730` | `73 74 64 65` | `0x65647473` | `edts` |
| `0x833B40` | `61 69 64 6D` | `0x6D646961` | `mdia` |
| `0x833464` | `64 69 75 75` | `0x75756964` | `uuid` |
| `0x82F2A0` | `44 48 54 4D` | `0x4D544844` | `MTHD` |

`0x82F2A4` is the selector constant loaded by the tkhd writer, not a second tkhd builder. `0x830898` and `0x830698` are the two trak/tref literals in the same pool.

## Spot checks

| Check | Observation |
| --- | --- |
| `0x818FF2` call sites | `bl 0x818F04` at `0x819024`, `bl 0x800186` at `0x81903E`, `bl 0x818F1A` at `0x8190FE`; the null-argument branch targets `0x81912C` from `0x819010`/`0x819016`. |
| `0x819146` | `adds r2,r2,r4` / `adc r3,r3,r5` with `r2=8,r3=0` at `0x81916E-0x819174`, then `strd r2,r3,[r8]` at `0x819196`. |
| `0x7F9580` frame calls | literals `0x7F97A0` at `0x7F95E8` (`ldr r3,[pc,#0x1B4]`) and `0x7F97A4` at `0x7F9704` (`ldr r3,[pc,#0x9C]`); both feed `0x818FF2` (`0x7F9604`, `0x7F9712`). |
| `0x83069C` order | six `bl` sites at `0x8306E0`, `0x830708`, `0x830730`, `0x830758`, `0x830782`, `0x8307AC`, matching the table above. |
| `0x837238` version branch | `ldrb r3,[r4]` + `cmp r3,#1` at `0x837268`, `movs r2,#0x60` at `0x837274` vs `movs r2,#0x54` at `0x837278`. |
| `0x835AB0` version branch | `ldrb r3,[r4]` + `cmp r3,#1` at `0x835AE0`, `movs r2,#0x70` at `0x835AEC` vs `movs r2,#0x64` at `0x835AF0`. |

## Failures and negative results

- **No branch caller of `0x7F9580`.** A full `.text` scan of aligned `bl`, `b.w` and 16-bit `b` found zero direct callers. This is a reachability negative, not proof that the function is dead: a computed call, a table entry outside `.dynsym`, or a caller in another object is not excluded by this scan.
- **No dynamic FUNC export near the writers.** `.dynsym` holds 3,287 FUNC symbols; none lies within `0x400` of `0x7F9580`, `0x81FAC6`, `0x8307E4`, `0x83069C`, `0x835AB0`, `0x837238`, `0x836FA4`, `0x8309C0`, `0x818FF2`, `0x819146`, `0x818F04`, `0x818F1A`, `0x81F6A0`, `0x81F19C`, `0x81CDC0`, `0x81CEE0`, `0x81F028`, `0x81F244`, `0x81FA60`, `0x8305E4`, `0x818A78`, `0x833A94` or `0x8333B0`.
- **No relocated pointer to the chain.** `.rel.dyn` has 167,961 entries: 166,652 `R_ARM_RELATIVE` (type 23), 1,305 type 2 and 4 type 21. Zero `R_ARM_RELATIVE` relocated words equal any of the addresses above or `address | 1`. The writer chain is therefore not entered through a relocated function pointer in `.data`/`.got`.
- **`0x7B17E4` is not a writer.** It is a real Thumb function (`push {r4,r5,r6,r7,lr}`) with callers `0x72C76E`, `0x735478`, `0x738596` and `0x775F5E`; it is in no shard or linked ledger row and is not part of this chain.

## Reproduce

```python
from pathlib import Path
import capstone
p = Path(".../nflasha15_unpacked/lib/libmpr.so")
d = p.read_bytes()
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.skipdata = True
for lo, hi in [(0x818F04, 0x8191E0), (0x7F9580, 0x7F97B0),
               (0x83069C, 0x8307E4), (0x835AB0, 0x835B80),
               (0x837238, 0x837304)]:
    for i in md.disasm(d[lo:hi], lo):
        print(f"{i.address:08x}: {i.mnemonic:9s} {i.op_str}")
```

The branch census and the `.dynsym`/`.rel.dyn` comparisons were run as a scratch script over the same pinned file; the literal words in the matrix above are the four bytes at each address read directly from the file.

## Not established

- Who calls `0x7F9580`: its zero direct callers leave open a computed or cross-object entry.
- Which code populates the tkhd descriptor slots that `0x836FA4` serializes; MPR17/F02 remain open and this record does not identify the populating writer.
- The internals of `0x81FAC6`, `0x81F19C`, `0x81F6A0`, `0x81CDC0`, `0x81CEE0`, `0x81F028`, `0x81F244`, `0x81FA60`, `0x8305E4`, `0x818A78`, `0x833A94` and `0x8333B0`: only their call edges and box-type literals are placed here.
- Whether the captured camera build (`bb31351C...`) uses the same chain; the cross-build delta is per-site (MPR14), so no address is translated here.

## Files

- `docs/libmpr-map/shards/M2B_xavcs_mp4_muxer.json` - `tkhd-stsd-writer-abi` and `xavc-multiplex-abi` evidence extended with this record.
- `docs/map/sources/libmpr.toml` - MPR18/MPR19 and frontier F02 evidence.
