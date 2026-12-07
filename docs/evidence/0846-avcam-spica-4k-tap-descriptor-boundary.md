# E0846 — av-cam 4K SPICA tap descriptor is stored at `0x64351e44` and has no statically encoded reader

- **Date:** 2026-12-06
- **Target:** stock ILCE-6400 v2.00 `av-cam.bin`, 16,674,456 B, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, flat `ORIL` at base `0x635c6000`.
- **Method:** static Capstone 5.0.7 decode of the original Thumb-2 image: targeted disassembly of the loader, the `VD_Pre` caller and the LoadMgr query, plus a whole-code census over `0x635c6000..0x63d66000` (3,137,308 decoded instructions). Read-only; no execution, no emulator, no camera contact.
- **Labels:** [C] read from instructions or bytes, [I] inference.

## Question

Frontier F01 asks which SPICA engine input the four `/usr/sabin/spica_musashi_mov_4k_*` tap files feed. The loader entry `0x6398e8a8` and the `spica_4k_sizes` state at `0x6435fe90` are already known (E0602, E0604). Does the descriptor built from those files reach a `0xF3810000` / `0xF3910000` register write, or does the static trace stop at an instruction boundary?

## Result

**The trace stops at a write-only store.** The four-file descriptor is assembled in `VD_Pre` and written to a 16-byte field at `0x64351e44` (object `0x64350f04` + `0xf40`). No statically encoded instruction in the av-cam code range reads that field, and the SPICA initialization path receives unit id and coordinates, not the tap record.

| Step | Address | Observation |
| --- | --- | --- |
| Outer mode gate | `0x639294cc..0x639294d6` | `[0x64350eb4]` (`0x64350ea0 + 0x14`) equal to 4 or 5 enters the descriptor block; any other value takes the fallback at `0x6392955a` |
| Loader call | `0x639294fe` | `bl 0x63d46830`; `0x63d46830` is `b.w 0x6398e8a8` (no direct `bl` edge to the loader exists in the index) |
| Paths and sizes | `0x6398e8a8..0x6398e9d4` | Copies 4 × 96 B path strings to `r1 + 0`, `+0x60`, `+0xc8`, `+0x128`; writes sizes `[r1+0xc0]=0xbb80`, `[r1+0xc4]=0x9c40`, `[r1+0x188]=0xbb80`, `[r1+0x18c]=0x9c40` |
| LoadMgr init-once | `0x63929502` | `bl 0x63920df8`; sets a one-time flag and returns the singleton |
| Record query | `0x63929594` | `bl 0x63920e44`, out buffer `r8 = sp+0xb8` |
| Load record | `0x63929598` | `ldm.w r8, {r0, r1, r2, r3}` |
| Field offset | `0x6392959c` | `add.w r7, r7, #0xf40` |
| Store | `0x639295a0` | `stm.w r7, {r0, r1, r2, r3}` → 16 bytes at `0x64351e44` |

### Loader and path sets [C]

The loader is called with `r0 = sp+0x414` (a two-field config) and `r1 = sp+0xcc` (the destination). The config's byte at `+0` comes from `[0x64350f04+0x1066]` and its word at `+4` from `[0x64350f04+0x9bc]`.

- When `cfg[+4] == 4`, the loader copies the primary 4K set in slot order: `y_step1` `0x63f2c469`, `c_step1` `0x63f2c3a9`, `y_step2` `0x63f2c4c9`, `c_step2` `0x63f2c289`.
- Otherwise it copies an alternate pair for slots 0/1 and the same step-2 slots for slots 2/3: `spica_musashi_mov_interlace_*` when `cfg[0] != 0` and a global byte equals 1, else the non-4K `spica_musashi_mov_*` pair.
- The four size stores at `+0xc0/+0xc4/+0x188/+0x18c` are unconditional. The separate halfword write that updates `spica_4k_sizes` (VA `0x6435fe90`, four `uint16`) is gated on `[0x6435cc38+0x1c] & 0x10` or `[0x6435cc38+0x1f] == 0xd`.

### LoadMgr record shape [C]

`0x63920e44` zeroes 0x10 bytes at the output, validates that the handle holds four entries (`0x6391fea8` compares the handle's `uint16` count at `+0x14` against 4), enumerates four 8-byte `{addr, size}` entries at `sp+0x38` through `0x63d3cce4` / `0x63d3cb1e`, and writes:

- `out[0x0] = entry0.addr`
- `out[0x4] = entry0.size + entry1.size`
- `out[0x8] = entry2.addr`
- `out[0xc] = entry2.size + entry3.size`

On a failed query the output stays zeroed, but the caller still loads and stores the four zero words. [I] If the four entries follow the loader's slot order, the 4K record is `{addr(y1), 88,000, addr(y2), 88,000}`, because the two luma+chroma pairs are 48,000 + 40,000 bytes. The table-to-file binding is inferred from the four-entry count and the four paths the loader just wrote; it is not separately observed.

### Both branches write the same field [C]

The object base is `0x64350f04` in both the loader branch and the fallback:

- Loader branch: literal `0xa27a1c` at `0x63929bd4`, `add r7, pc` at `0x639294e4`.
- Fallback branch: literal `0xa27992` at `0x63929be0`, `add r7, pc` at `0x6392956e`. The neighbouring literal at `0x63929bdc` belongs to `r3` and resolves to `0x6434ca54`, not to the record object.

Both branches converge at `0x63929594` with `r8 = sp+0xb8`, so the 16-byte field is written on both paths.

### Whole-code census [C]

| Check | Hits | In the record window |
| --- | --- | --- |
| Direct displacement `+0xf40..+0xf4f` from any base | 20 | 0; none in `0x63920000..0x63930000` |
| `add rX, rY, #0xf40..0xf4f` | 5 | 1, the store site `0x6392959c` itself |
| Absolute 32-bit pointer to `0x64351e44` or `0x64350f04` | 0 | — |
| PC-relative `ldr` + `add pc` (and `adr`) resolved targets | 100,647 | 0 in `0x64350f04+0xf00..+0xf60` |
| `movw`/`movt` constructed values | 722 | 0 in that window |
| `VD_Pre` accesses in `+0xf30..+0xf60` | 15 | 0 at `+0xf40..+0xf4f` |

The five `add` hits are `0x6375b958`, `0x6392959c`, `0x63988ada`, `0x63988af4` and `0x63b084c8`. The pair inside `0x63988310` (`YC: GetBaseData`) is unrelated: that function has no callers and is not called by `VD_Pre` (`0x63927134`). Within `VD_Pre`, the neighbouring field accesses resume at `+0xf50`, `+0xf54`, `+0xf58` and `+0xf5c`, so the 16-byte slot is isolated.

### SPICA initialization does not receive the record [C]

`0x63a1b9f4` takes the unit id (0 or 1), selects the register pair, and tail-branches to `0x63a1b284` with `r0 = r4+4` and `r1` = unit id. `0x63a1a104` consumes a coordinate config from `[r1]`, `[r1+4]`, `[r1+8]`, `[r1+0xc]`, `[r1+0x14]`; it passes `[r1+8]` and `[r1+0xc]` (the x/y pair) to `0x63d709c4` at `0x63a1a15a` for the monomials. Neither function references `0x64351e44` or `0x64350f04`, and no call site passes the record buffer. The `aif_drv` rows `0x33..0x38` are channel rows (E5001, E6004), not the tap buffers.

**Boundary:** the last instruction that carries the descriptor is `0x639295a0` (`stm.w r7, {r0..r3}`). The next statically encoded access to `0x64351e44` does not exist in the av-cam code range under the six forms tested. The 4K tap files therefore do not reach a named SPICA engine input through this path.

## Inputs and tools

| Item | Identity |
| --- | --- |
| Image | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, 16,674,456 B, `90d515cf…` |
| Index | `artifacts/analysis/avcam-map/avcam_map.sqlite`, `57e38301…` (caller and size cross-checks only) |
| Harness | `artifacts/tests/spica-4k-tap-boundary-2026-12-06/scan_tap_boundary.py`, SHA-256 `4a347db38336a4435961fb2159f5936b5af56ded9e1fa413f74995e59030ee81` |
| Receipt | `artifacts/tests/spica-4k-tap-boundary-2026-12-06/receipt.json`, SHA-256 `1d8f3bd0bd7bdae053d60b8565117f20fd0f8b3a39aa15b9813535162bf6cda4` |
| Python | `/Users/taylptrsn/bionz-x-research/venv/bin/python` (Capstone 5.0.7; file reads only) |

## Instructions and policy

- Every cited address is an original Thumb-2 address in the stock image. The harness disassembles the image in place and writes only the receipt; it does not copy firmware bytes into the repository.
- PC-relative literals use the Thumb-2 convention `literal = ((site+4) & ~3) + disp`; string targets use `add_site + 4 + literal`. Both conventions were checked against the four `/usr/sabin/...` paths before the scan was accepted.
- No result depends on an emulated return, a synthesized register value, or a camera read. The claim is a static negative with an explicit scope.

## Assumptions

- [I] The four LoadMgr entries are the four tap files, and entries 0/1 and 2/3 are contiguous spans; this is why `0x63920e44` adds the two sizes rather than reading a second address. The four-entry count and the immediately preceding four-path loader support the binding but do not observe it.
- [I] The outer field `[0x64350eb4] == 4 or 5` selects the 4K/4K-variant path; the mode's user-facing name is not established.
- [C] The negative is bounded to the encoded forms tested: direct displacement, immediate add, absolute 32-bit literal, PC-relative literal plus `add pc`, `adr`, and `movw`/`movt`. Split-constant address construction, runtime relocation, DMA, and another module reading shared memory are not excluded.

## Boundary and failure modes

- The descriptor is written; its consumer, if any, is not statically encoded in the av-cam code range. This is not a claim that the hardware cannot read the field, only that no av-cam instruction does so in the tested forms.
- The loader's alternate path sets mean the record can describe the interlace or non-4K tap pairs as well as the 4K pair. The `spica_4k_sizes` halfword update is separately gated and does not prove which path ran at runtime.
- A failed LoadMgr query leaves the record zeroed while the store still executes; a runtime zero record is therefore not evidence that the store was skipped.

## Repeatability

The harness was run twice. Both runs produced a byte-identical `receipt.json` (`1d8f3bd0…`). The command is:

```text
venv/bin/python artifacts/tests/spica-4k-tap-boundary-2026-12-06/scan_tap_boundary.py
```

## Next boundary

Find the consumer, or show there is none. Three bounded options:

1. Run the existing Unicorn/`VD_Pre` replay and set a watchpoint on `0x64351e44` after `0x639295a0`; record whether any original instruction or modelled DMA reads it.
2. Follow the four LoadMgr entries at runtime and dump the record contents to confirm the `{addr, 88,000, addr, 88,000}` shape for a 4K mode.
3. If no av-cam consumer exists, search the other `CXD90045` bodies and the non-av-cam modules for a reader of the same physical address before naming any engine input.
