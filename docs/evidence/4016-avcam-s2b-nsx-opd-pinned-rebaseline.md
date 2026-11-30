# E4016 - S2B `NSX_OPD` re-baselined on `dd8f8d0c`

- **Date:** 2026-11-30
- **Status:** `verified` (offline static re-derivation plus bounded in-image Unicorn replay; no camera)
- **Slot:** Shard `2B` (`S2B_sensor_readout.json`)

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256` = the same SHA-256) |
| Disassembler | capstone 5.0.7, Thumb; Unicorn 2.1.4 |

This record re-baselines Shard `2B` tag `NSX_OPD` on the pinned image. The earlier
`E0563`/`E4007`/`E4009` note described the `90d515cf` map build and its function VAs
(`0x6376761c..0x6376897c`, `0x63767774`, `0x63768740`); those addresses do not carry this
consumer set on `dd8f8d0c`. The item state stays `DECOMPILED`: neither the static read nor
the replay reached the full local instruction and both-outcome branch coverage that
`SPEC_READY` requires.

## 2. Method

1. Two read-only workers re-derived every `[NSX_OPD]` site from the image bytes: decode
   `LDR`/`LDR.W Rt,[pc,#imm]`, read the literal at `((LDR+4)&~3)+imm`, find the next
   same-`Rt` `ADD`/`ADD.W` carrying the PC operand, and compute the target. Each target was
   checked to be the exact start of a `string_tag='NSX_OPD'` row.
2. Both workers read the enclosing function bodies in full (disassembly; decompiler output
   only as a reading aid) and reported callers, callees, argument structure, globals and
   MMIO, branch gates and the condition for each report.
3. Each worker ran a bounded Unicorn replay from `av-cam.bin` alone: image mapped RWX, a
   scratch stack and heap, zeroed `0xf3000000`/`0xf3020000`/`0xf3030000`, with the logger
   and a few hardware helpers replaced by in-memory trampolines recorded as stubs. The
   receipts list local instruction coverage, both-outcome branches, faults, foreign PCs and
   stub hits.
4. One independent read-only verifier per worker re-derived the sites with its own decoders,
   re-read the bodies, re-ran the receipts and checked every headline claim. Corrections are
   folded into this record and the shard note.

## 3. Tag accounting and sites

- The index holds **59** `[NSX_OPD]` strings.
- **58** are referenced by **59** `LDR`/`LDR.W` + `ADD(,pc)` sites in **14** functions; whole-image
  aligned-word scans found **0** absolute string pointers.
- `0x63f0818a` `"[NSX_OPD]: FRM start unknown %d"` has **no site** anywhere: no PIC pair, no
  4-byte word, no `string_ref`/`string_pointer` row. It is an orphan in this build.
- `0x63f0496a` `"[NSX_OPD]: [ddl_set_rcraw_params] StillDepth param err."` has two sites,
  `0x637774d0` and `0x637774f2`; the second is statically unreachable (the flag is re-read
  after it was proven non-zero).
- `0x63f04836` `"[IDT]: PBL SET_LOOP ERROR. R0."` is loaded inside `0x63777138` at
  `0x637772cc`. It is an `IDT` string and is not part of the 59.

## 4. Consumers

| function | bytes / true extent | sites | role |
| --- | --- | ---: | --- |
| `0x63775f64` | 36 | 1 | `IDT[0x10][1]` fetch wrapper; `0x63c11654` returns `r0` unchanged; logs and returns 0 on null |
| `0x63776334` | 174 / ends `0x637763d0` | 2 | AFMAP window-3 set/start (`AIF_SET_FUNC` / `AIF_START`) |
| `0x6377648c` | 856 | 12 | CC/EC and RCRAW calc (8 args, one on stack); also logs the null in-pointer |
| `0x637767e4` | 476 | 5 | LC calc (9 args) |
| `0x637769c0` | 544 / code to `0x63776bd8` | 2 | FC calc (9 args), returns 0/1/2/3/4/5/6 |
| `0x63776be0` | 80 | 1 | rcraw SGC size calc (six halfwords) |
| `0x63776c30` | 420 / ends `0x63776daa` | 4 | FC set (6 args) |
| `0x63777138` | 676 / pool `0x63777370` | 18 | PBL start/AIF_START, channels W0..W4/R0 (ids `0x12..0x16/0x11`) |
| `0x63777454` | pre-prologue entry of index `0x63777458`, ends `0x6377755a` | 3 | `ddl_set_rcraw_params`; packed still/movie depth, returns 0/1/2 |
| `0x637775c4` | 208 | 1 | FRM calc (`tbb` at `0x6377764e`, bytes `02 02 05 0c`) |
| `0x63777694` | 484 | 2 | FRM set (`tbb` at `0x637777dc`, bytes `02 02 0d 10`) |
| `0x6378735c` | 560 | 6 | FOPD AIF status probe/clear and MMIO commit |
| `0x63787884` | 352 | 1 | FRM set SGC (mode 4 / `0x3e7` log; flag bytes `0x644a07e9/ea`) |
| `0x63787a08` | 82 / ends `0x63787a2e` | 1 | VATR released; tail `0x63787024` stores 1 to `[0xf3021700+0x88]` |

The reports do not go to the Shard-2A discard stub. The consumer calls `0x637732f8`, a real
variadic logger: `push {r0-r3}`, `vsnprintf` into a 0x81-byte buffer through `0x63ace2fc`,
then writer `0x637731bc` at levels 6/2. Callers include the IDT/Astra path: `S:A_KickFOPD`
`0x63b45f1e`, `E:A_KickFOPD` `0x63b462a8`, `E:S_KickFOPD` `0x63b47898` and Astra
`0x63b2dc84`.

MMIO observed in the bodies: `0x63777138` writes `0xf30317cc` (`[r5+0xc]`), `0xf30317d0`
(`[r5+4]`) and `0xf30317b0` (`[cfg+0x5c]`, gated by byte `+0xb` of `[0x645c9a68]`);
`0x6378735c` writes `0xf3020754`/`0xf3020764`/`0xf3020774` = `0x33f3ffff`, then programs
`0x00ffffff` through `0x63786370` and `0x3f` through `0x63786310`/`0x6378631c`, and returns
through the epilogue `pop.w {r2-r8,sb,sl,pc}` at `0x63787556`; `0x63787884` and `0x63787a08`
use the `0xf3021c00`/`0xf3021d00`/`0xf3021e00` descriptor windows and `0xf3021700`.

## 5. Findings recorded

- **Null-report then null dereference.** `0x6377648c` logs its invalid-in-pointer report at
  `0x637764ce` and falls through to `bl 0x637763d8` with `r0 = r5`, then `ldrh r3,[r0,#4]` at
  `0x637763ee`. `0x637769c0` logs its invalid-pointer report at `0x637769fa`/`0x63776a12` and
  falls through to `ldrh r3,[r7]` at `0x63776a22`. The replay faults at addresses 4 and 0.
  This is recorded as firmware behavior, not as a harness defect.
- `0x6378735c` clears AIF bits `1..0x20` when a status probe returns -7 and
  `[0x645c9a68]->byte9 != 0`, then always sets `0x1fc0`.
- `0x63777138` rejects the W2 configuration when both `cfg+0x30` and `cfg+0x40` are non-zero
  (`PBL RCRAW AND SDEV AIF CONFLICT ERROR. W2.`).

## 6. Index corrections

- `string_ref` is incomplete: it has 15 rows for the calc group (none for `0x63775f64` or
  `0x637769c0`, missing 12 of 27 targets) and 9 of 18 rows for `0x63777138`, and no rows for
  `0x63787884` or `0x63787a08`.
- `function.size` over-runs: `0x63776334` truly ends at `0x637763d0` (index says `0xae` to
  `0x637763e2`); `0x63776c30` ends at `0x63776daa`.
- `0x637763d8` is a real function (`0x637763d8-0x63776424`) that the index splits at
  `0x637763e2`.
- `0x63787a08`'s size overshoots into the next function at `0x63787a38`.
- `0x637769c0` is the opposite case: its code ends at `0x63776bd8` and the index extent
  `0x220` to `0x63776be0` (pool included) is correct.

## 7. Replay and why the state stays `DECOMPILED`

| group | functions | local instructions | both-outcome branches | stubs |
| --- | ---: | ---: | ---: | --- |
| calc/LC/FC/CC-EC/RCRAW | 7 | 829/914 (90.7%) | not complete | logger and 9 hardware helpers |
| PBL/AIF/FRM | 7 | 711/908 (78.3%) | 68/108 | logger, `0x63ce452e/4508`, `0x63d5f9f2`, `0x639bfee8/000c` |

Key gaps: `0x63777454` reaches only 24/113 instructions and faults at `0x63c116be` with the
current seed; `0x6378735c` reaches 81/180 with 1/25 branch outcomes and never exercises its
six status probes. The calc group's `0x637769c0` first measurement was truncated by 24
instructions at `0x63776b96`, so 829/914 is the corrected figure. Unexercised calc-group
sites include `0x637765ac-b4` (`out_height<12`), `0x6377665e-64` (ADD/STEP), `0x637766f0`
(spatial idx), `0x6377674e/50` (SHIFT), `0x63776764/66` (S/E), `0x63776912-2c` and
`0x6377693c-54` (LC calc/check logs), `0x63776a70`, `0x63776b34/36`, `0x63776b62`,
`0x63776cf8-d1e` (FC calc/check logs), `0x63776ce4/ce6`, `0x63776d2e-38`.

`0x637765ac-b4` reads the high half of the aspect-table word and looks unreachable for
aspects 0-2; the forced branches still need synthesized descriptor fields. Because the
replay used stubs and no function reached 100% local instruction and both-outcome branch
coverage, the tag cannot be promoted to `SPEC_READY`.

## 8. Assumptions, boundaries and what is not established

- The `0xf3000000`/`0xf3020000`/`0xf3030000` MMIO was mapped as zeroed memory; the replay does
  not model hardware completion.
- The logger and the hardware helpers listed above were stubbed; their downstream effects
  are not part of the receipts.
- Not established: the meaning of `NSX_OPD`/`PBL`/`LC`/`FC`/`SGC`/`VATR` as product names,
  the provenance of the `0x63f0818a` orphan, the full state machine behind the PBL channel
  table, and the remaining branch outcomes listed in section 7.

## 9. Reproducibility

The durable records are this evidence file, the shard note and the committed map claim. The
worker scripts and JSON receipts were untracked scratch for this pass and are not relied on.
The replay can be re-derived with the inputs in section 1 and the method in section 2: decode
each indexed function linearly with capstone Thumb, map the image and a scratch stack/heap in
Unicorn 2.1.4, zero `0xf3000000`/`0xf3020000`/`0xf3030000`, and log local PCs, both-outcome
branches, faults and any trampoline hit. Checks run on the committed state:
`python3 loop/tools/avcam.py verify` (0 FAIL) and `python3 loop/tools/avcam.py checks`
(3/4; the sole failure is the known local `E0219` `AGENTS.md` archive guardrail that also
fails on `origin/main` without this change).
