# E4024 - S2B `IDT` variadic argument contracts for the 108 consumers above the E4019 replay range

- **Date:** 2026-11-30
- **Status:** `verified` (offline static decode plus six independent per-band red-teams; no runtime, no camera)
- **Slot:** Shard `2B` (`S2B_sensor_readout.json`), item `IDT`
- **Predecessor:** E4019 (407 formats / 452 sites / 163 consumers on `dd8f8d0c`).
- **State:** no change: the tag stays `DECOMPILED` (section 6).

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size / base | `16,803,048` bytes, base `0x635c6000` |
| Disassembler | capstone 5.0.7, Thumb (`loop/tools/avdis.py`) |
| Site census | `docs/avcam-map/idt-site-ledger.jsonl` (452 rows, E4019) |
| Consumer table | `docs/avcam-map/idt-consumers.jsonl` (163 rows, E4019) |
| New ledger | `docs/avcam-map/idt-vararg-ledger.jsonl` (278 rows, this record) |

## 2. Question

E4019 attributed every `[IDT]` site to a consumer and recorded what each consumer validates or dumps, but
it did not record the values handed to the variadic logger. Its stated next step, replaying the consumers
outside the E4011 replay range (`0x63b28224..0x63b415f8`), needs exactly those argument shapes. E4019's
note says 110 consumers / 280 sites outside that range; the committed ledgers split them into **108
consumers / 278 sites above `0x63b415f8`** (this slice) and the two low-VA sites in `0x63777138` and
`0x6377832a`. This record supplies the shapes for the 108/278: the format register, the
last writer of each of `r1..r3`, the `[sp+off]` words used by longer formats, and the number of `%`
conversions the format expects.

The remaining 174 sites are below the threshold (55 functions): 172 sit inside the E4011 replay range and 2
belong to `0x63777138`/`0x6377832a`, so they are out of this slice.

## 3. Method

1. **Fixed bands.** The 108 consumers were sorted by function VA and cut into six contiguous bands of
   45-49 sites (15/12/18/26/22/15 functions). One read-only worker per band re-derived every site from the
   image bytes: `ldr [pc]` literal plus the same-register `add Rd,pc` (`target = word + add_va + 4`), target
   equal to the ledger's `string_va`, and text equal to the image bytes.
2. **Contract.** For each site the worker found the transfer that consumes `r0` as the format (normally
   `bl 0x637732f8`, sometimes a tail `b.w 0x637732f8`), walked backwards to the last write of `r1`, `r2`,
   `r3` on that path, and recorded every `[sp+off]` store that supplies a stack vararg. `conversions` counts
   the format's `%` directives (`%%` excluded). Path-dependent values list every defining VA separated by
   `|`; values the function never writes are marked `caller-provided` with `defined_at: "none"`.
3. **Merge.** One mechanical merge (`loop/scratch`, not committed) required exactly one row per ledger site
   in the six bands, byte-equal `string_va`/`text`/`function_va`/`tagged`, ordered `r1..r3` slots, a valid
   `defined_at` inside the enclosing function (tolerance 0x20 bytes for pre-prologue entries; a `|` list
   for path-dependent values, or `none` with a note for caller-inherited values), and a `conversions` count
   equal to the format's specifier count. It reports 278/278 rows, 0 duplicates, 0 extras.
4. **Red-team.** Six independent `avcam-verifier` runs, one per band, re-enumerated the sites from the raw
   image, re-decoded every pair and target, and read the argument setup of at least ten rows per band
   (all stack-arg, multi-conversion, tail-call and path-dependent rows). One operand attribution was refuted
   and corrected: the two `Input Parameter` sites `0x63f8c780`/`0x63f8c7c4` take their `r1`/`r2` from
   different value pairs (`[r4+0x10]`/`[r4+0x12]` vs `[r4+0x1e]`/`[r4+0x20]`) because `0x63b43cfa` splits
   the paths; the first draft merged them. All other operands, slots and conversion counts were upheld.

Row shape (one JSON object per line):

```json
{"string_va":"0x63f8d5ad","ldr_va":"0x63b49454","add_va":"0x63b49458","function_va":"0x63b49450",
 "tagged":true,"text":"[IDT]: 4cmap:%X","callee_va":"0x637732f8","fmt_reg":"r0","conversions":1,
 "args":[{"slot":"r1","source":"word [r4+0x3c], r4=0x643edd14 bss","defined_at":"0x63b4945a"}],
 "stack_args":[],"gate":"none","notes":"..."}
```

## 4. Result

| Band | Functions | Sites | tagged | newline (`tagged:false`) | rows with stack args | conversions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 15 | 46 | 46 | 0 | 5 | 65 |
| 2 | 12 | 46 | 46 | 0 | 4 | 71 |
| 3 | 18 | 49 | 45 | 4 | 2 | 71 |
| 4 | 26 | 46 | 40 | 6 | 10 | 83 |
| 5 | 22 | 46 | 45 | 1 | 1 | 66 |
| 6 | 15 | 45 | 45 | 0 | 11 | 107 |
| **Total** | **108** | **278** | **267** | **11** | **33** | **463** |

All 278 sites transfer to `0x637732f8`; `fmt_reg` is `r0` everywhere. 33 rows pass 64 stack words.
Conversion distribution: 0 -> 48 rows, 1 -> 108, 2 -> 74, 3 -> 15, 4 -> 15, 5 -> 7, 6 -> 10, 7 -> 1.
The eleven newline-terminated formats in this slice are the `0x63f8d258..0x63f8e19d` family E4019 found
missing from `string`/`string_tag`; five more of the sixteen remain below the threshold.

## 5. Findings

- **Call shape.** 262 sites reach the logger by `bl` and 16 by a tail `b.w` after the epilogue. The argument
  contract is uniform: `r0` is the format, `r1-r3` the first three varargs, `[sp+0]`, `[sp+4]`, ... the rest.
- **Pre-prologue entries.** `0x63b49334` is the true entry of the indexed `0x63b49338` (`cmp r0,#1`;
  `mov r1,r0` at `0x63b49336` supplies the `%d`); the correction is in the `0x63b49344` row. Likewise
  `0x63b4b060` is a separate function merged into the `0x63b4b03c` extent by the index; its two sites keep
  the ledger's `function_va` and say so in `notes`.
- **Path-dependent operands.** One row has more than one defining VA (`0x63b45eec`, `r2` = SemGet return,
  literal 0, or `r5`). Path-specific setup is also recorded for `0x63b46cc0`, `0x63b47654`, `0x63b4c3c2`,
  `0x63b4ec36`, `0x63b4a4e6`/`0x63b4a57a` and the two `mov r1,r0` pre-prologues above.
- **Firmware quirks worth keeping for replay.** `0x63b4fe92` prints a stale `r1` = width `[r4+0xb4]`, not
  the tested rate; `0x63b4f4da` has four `%f` but sets up only three doubles (`r2:r3` and `[sp]` both `d7`,
  no `[sp+0x18]` store); `0x63b4eec4` prints leftovers of the size check; `0x63b50806`/`0x63b5080a` are
  skipped because the only branch into the block (`b #0x63b50810` at `0x63b502f8`) lands after them.
- **Opaque inputs named, not resolved.** The `0x643edd14`/`0x643edf1c` map block, the `0x645c1798` state
  object, the AF AE struct at `sp+0xdc` and several caller blocks are recorded as addresses/offsets; their
  field meanings are not claimed here.

## 6. Limits and state

This is a static contract, not a replay. It does not prove runtime reachability, the values at run time, or
the consumer's return handling. The tag therefore stays `DECOMPILED`: the next step is the replay of these
108 consumers with the shapes recorded here, and only a complete both-outcome coverage with no stubs can
promote it to `SPEC_READY`.

## 7. Reproducibility

Re-derive a row with the inputs in section 1: decode the indexed function linearly with capstone Thumb,
resolve `ldr [pc]` + `add Rd,pc` as `word + add_va + 4`, then walk backwards from the `0x637732f8` transfer
to the last write of each argument register. Mechanical checks on the committed state:
`python3 loop/tools/avcam.py verify` (0 FAIL, 0 WARN) and `python3 loop/tools/avcam.py checks` (3/4; the
sole failure is the pre-existing local `E0219` `AGENTS.md` archive guardrail that also fails on
`origin/main`).
