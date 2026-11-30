# E4027 — S9R `[ERROR]` severity tag: per-site ledger and consumer contracts on `dd8f8d0c`

- **Date:** 2026-11-30
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `9R` (`S9R_residue.json`), item `ERROR` (state stays `DECOMPILED`)
- **Artifacts:** `docs/avcam-map/error-site-ledger.jsonl`,
  `docs/avcam-map/error-consumers.jsonl`,
  `docs/avcam-map/error-untagged-census.jsonl`,
  `tests/test_avcam_s9r_error_ledger.py`

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256` = the same SHA-256) |
| Disassembler | capstone 5.0.7, Thumb |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (every `LDR Rd,[pc,#imm]` + `ADD Rd,pc` pair in the image) |

`string_tag.tag='ERROR'` selects **98** strings: the `[ERROR]` severity token is a
secondary tag, and the strings also carry their subsystem tag (`SDF` 64, `SFRA` 14,
`MC` 8, `RC` 7, `SENS` 6, `SENSER` 2, `VDF` 1, `VEF` 1, `CAMSIG` 1, `SFRS` 1,
`PINSEND` 1).

## 2. Method

1. Six bands of the tag were mapped by six independent workers, one band each,
   partitioned by consumer-function address (`63 / 34 / 34 / 42 / 45 / 52` sites).
   Each worker re-derived every site from the image bytes: decode the `LDR`/`LDR.W`
   literal, read the pool word at `((LDR+4) & ~3) + imm`, follow the same-register
   `ADD`/`ADD.W` with the PC operand, and confirm the target is the exact start of
   an `ERROR`-tagged string; then read the enclosing body in full (disassembly;
   decompiler output only as a reading aid).
2. Each site row records the `LDR`/`ADD` VAs, the true consumer entry and extent,
   the transfer (`bl`/`b`/`b.w`) and its target, the last writer of `r0..r3`, the
   stack words that carry the follow-up report descriptor, and the gate (the
   controlling conditional branch and the condition under which the site runs).
3. One red-team verifier per band re-derived rows with its own decoder, re-read the
   bodies, re-checked every gate VA against the actual conditional branch, and
   checked the consumer contracts. Refuted prose was corrected before commit
   (section 9). The merged `sink`/`sink_chain`/`terminal_va` fields were recomputed
   mechanically by the orchestrator: follow the site's transfer, following
   unconditional tail branches and short linear thunks, until a `bl`/`blx` or a
   known sink is reached.
4. The merged ledger is sorted by `add_va`; the consumer ledger is sorted by
   `fn_va`. `tests/test_avcam_s9r_error_ledger.py` checks the counts, sorting,
   function containment, sink chains, stack-word format, consumer/site agreement
   and the census invariants below.

## 3. Census

- **98** indexed `[ERROR]` strings; **96** of them are referenced by **270** live
  `LDR`+`ADD(,pc)` sites in **126** functions.
- **2** strings have no site anywhere in the image, and Ghidra's own reference
  table has none either:
  `0x63f73a3f` `"[RC][ERROR]     rcct_NormalizeStblzVec Error"` and
  `0x63f73a6c` `"[RC][ERROR]     rcct_CheckSeamlessParamLR Error"`.
- By site (prefix, first bracket token):

  | prefix | sites | prefix | sites |
  | --- | ---: | --- | ---: |
  | `[RC]` | 141 | `[ERROR]` | 4 |
  | `[SDF]` | 79 | `[VEF]` | 2 |
  | `[SFRA]` | 20 | `[VDF]` | 1 |
  | `[MC]` | 14 | `FW: [ERROR]` | 1 |
  | `[SFRS]` | 8 | | |

- By band: `63 / 34 / 34 / 42 / 45 / 52` sites, `8 / 16 / 18 / 20 / 26 / 38`
  consumers.
- The eight `[MC][SENS]`/`[MC][SENSER]` `[ERROR]` strings are consumed in the
  sensor-service cluster `0x639edcb0..0x639ee170`, not in the seven `[MC][SENS]`
  functions of E4009; they are recorded here as `ERROR` sites only.

## 4. Sink model

The sites do not print themselves. Each one loads a format/text into `r0` and then
either calls or tail-branches into one of these terminals:

| terminal | sites | what it is |
| --- | ---: | --- |
| `0x63c26e94` | 251 | discard stub: `push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`; every `[ERROR]` text of these rows is compiled out in this build |
| `0x63d6c718` | 14 | real variadic formatter: `vsnprintf` `0x63ace2fc` into a `0x100` buffer, then writer `0x639e2854(0x57, 0, buf, len)` |
| `0x63b2cbc4` | 4 | real formatter: `vsnprintf` `0x63ace2fc`, then post `0x63d51ed0` |
| `0x6394ec5c` | 1 | real logger inside `0x6394ec3c` (`0x81`-byte buffer, channel 1/3 via `0x6394e4e4`) |

70 sites transfer by tail branch and 63 of them reach the terminal through a join, with 12 distinct first hops:
`0x636b10d6` (28), `0x636b126a` (23), `0x636da790` (2), `0x639edf2a` (2), and one
each of `0x636b1526`, `0x636da592`, `0x636db364`, `0x63754172`, `0x639edda4`,
`0x63a93892`, `0x63b1c424`, `0x63b1da62`.

For the `[RC]` cluster the discarded prefix line is followed by a substantive
diagnostic record: `bl 0x63a1ff10` (16-byte entry builder) or the `0x63a1ff88` join
hands a record to `0x63a1fe74`, which enqueues it in the bounded ring at
`0x643aed04` (`0xccb` slots). 142 of the 270 sites carry 494 stack words that fill
that record (module id, error code, source line, pointers). The record path is not
part of the `ERROR` texts; it is named per row in `notes`.

## 5. The `[RC]` family

141 sites (6 strings) print through the shared line
`0x63f73afe` `"[RC][ERROR]     "` (this one string accounts for 141 sites), usually
preceded by the header `0x63f73938`
`"[RC][ERROR]     ErrCode: 0x%x in %s() [%s (line %d)]"` and followed by the
`0x63a1ff10` record. A `[RC][ERROR]` prefix therefore says nothing by itself: the
same 20 functions of band 4 also print 23 further `[RC][ERROR]` texts that are not
in the `ERROR` tag (section 6).

## 6. Extractor gap (untagged census)

The index's `string`/`string_tag` tables cover only part of the `[ERROR]`-severity
surface. A whole-image pass over every printable run that contains `[ERROR]` or
`ERROR!:` finds **140** further strings with **551** sites that have no
`ERROR` tag row; 6 of them are indexed under a primary tag only, the other 134 have
no `string` row at all (`docs/avcam-map/error-untagged-census.jsonl`, one row per
site). By site: `[RC]` 424, `[SDF]` 100, `[ERROR]` 16, `[VDF]` 4, `[SFRA]` 1, plus six
`FW: ... ERROR!: ...` texts. Examples: `0x63f73fe3`
`"[RC][ERROR]     execCtrl = NULL"`, `0x63f74188`
`"[RC][ERROR]     CalcDcd error!"`, `0x63f73f83`
`"[RC][ERROR]     request = NULL"`. The census is a census only: those rows carry
the site/string/function and the image SHA, not the full `r0..r3` contracts.

## 7. Index corrections

| index row | index | true extent | reason |
| --- | ---: | --- | --- |
| `0x636b0e08` | 198 | 196 | the `LDR` at `0x636b0ecc` belongs to the next routine |
| `0x636b0ece` | 1030 | `0x636b0ecc`+148 B, then two routines | `0x636b0ecc` (148 B, live CATE-header dump with one xref from `0x636b820c`, 0 `ERROR` sites; the 1030 B index row starts 2 B late), `0x636b0f60` (500 B, SDF_INTRA_ERR text switch, 29 sites), `0x636b1154` (384 B, SDF_ERR text switch, 24 sites) |
| `0x636b15d0` | 594 | 588 | real entry `0x636b181c` follows |
| `0x636b397c` | 132 | 136 | the 4-byte row at `0x636b3a00` is a literal-pool word |
| `0x636be5f0` | 392 | 136 | `0x636be678` is a separate entry |
| `0x636d9c68` | 184 | 160 | unindexed accessor `0x636d9d08` |
| `0x636d9e14` | 1474 | 510 | entries `0x636da012`, `0x636da03c`, `0x636da3d4` are swallowed |
| `0x639ee170` | 534 | 484 | accessors `0x639ee354`, `0x639ee36c`, `0x639ee384` |
| `0x6394ec3c` | 36 | 36 | `0x6394ec5c` sits inside it (real logger entry) |
| `0x63a1fe74` | 276 | 156 | the 0x74-byte report builder `0x63a1ff10` is a separate entry |
| `0x63a236ba` | 218 | entry `0x63a236b4`, 224 | three argument loads precede the push |
| `0x63a250ea` | 216 | entry `0x63a250e8`, 216 | three argument loads precede the push |
| `0x63a251c2` | 186 | entry `0x63a251c0`, 188 | three argument loads precede the push |
| `0x63a24dac` | 830 | 828 | true next entry is `0x63a250e8` |
| `0x63a918c6` | 374 | entry `0x63a918c0`, 380 | three argument loads (`0x63a918c0..c4`) precede the push |
| `0x63a8c6a8` | — | entry `0x63a8c6a0`, 60 | pre-push argument loads |
| `0x63a25644` | — | 740 | true next start `0x63a25928` |
| `0x63a9e368` | 50 | 48 | true next start `0x63a9e398` |

Band 6 additionally found pre-push starts at `0x63a25928`, `0x63a259d4`,
`0x63a2742c`, `0x63a92cb8`, `0x63a9e398`, `0x63a9e5f4`, `0x63a9ea94`,
`0x63a9ecbc`, `0x63a9f280`, `0x63a9f520`, `0x63a9fb48` (neighbouring index rows
`0x63a9188c` 52 not 58, `0x63a8c634` 108, `0x63a92bfc` 188 are correspondingly
long), and `0x63b1c3a4` is a real 12-byte getter with no index row. The band-4
extents do not tile the range: `0x63a1b810..0x63a1b9c0` and
`0x63a1dff0..0x63a1f860` hold unindexed code (`0x63a1e10c` holds an untagged
`[RC][ERROR]` site at `0x63a1e18c`).

## 8. Why the tag stays `DECOMPILED`

This is a static decode. 251 of the 270 sites end at the discard stub
`0x63c26e94`, and nothing here was replayed: the linked 6-binary harness of
`tools/research/avcam_linked_*` is bound to the `90d515cf` build (it verifies that
SHA and relocates `liro.ko`/`backup.ko`/`dmm.ko` against it); pointed at
`dd8f8d0c` it does not boot (`Fetch from non-executable memory` during
`k_uipc_init`). `SPEC_READY` therefore needs a replay this image does not have, and
the state stays `DECOMPILED` with the site and consumer contracts recorded.

## 9. Corrections applied after red-team

- Band 2: three `r1` provenance strings cited the wrong `ADD` (`0x636d9c44`,
  `0x636da58c`, `0x639ee0ca` are the true adds); rows `0x63754132`/`0x63754170` had
  `r2`/`r3` attributed to switch-case adds that their `bne` skips; row
  `0x63768d6a`'s `r3` write is conditional; consumer `0x6372fed8`'s `[sp]` block is
  the `0x63a3b278` diagnostic argument, not an argument of `0x63739448`; consumer
  `0x636da70c` gained the real `bl 0x63aa1b04`.
- Band 3: row `0x63a1acca`'s gate now names `cmp r5,#0` (`r5` = return of
  `0x63a27eb8`) instead of the overwritten `0x63d81da8` result; row `0x63a1ab6e`'s
  gate notes that the `0x63d7f262` result is discarded; four role line numbers
  corrected (`0x168`, `0x110`, `0x3d0`, plus line `0x2fc` in `JobSeqRt`).
- Band 4: five gates cited an unconditional `b` and now name the preceding
  conditional branch; row `0x63a1b5f2` tests the `vtable[+0x14]` `blx` return, not
  `0x63a21340`; row `0x63a1db12`'s word compare is at `0x63a1dad8`; row
  `0x63a1dbee`'s first two stack words are one `stm.w`; row `0x63a1ddb2` cites
  `beq.w`.
- Band 6: two gates cited literal-pool words as branches (`0x63a26834`,
  `0x63a93f84`) and were rewritten; the Z== annotation on all 23 `beq`/`bne`
  "not taken" rows was inverted and is fixed (`beq` not taken -> Z==0, `bne` not
  taken -> Z==1); nine consumer `calls` lists gained the real
  `blx 0x63ac7970`/`0x63ac8054` sites; the roles of `0x63a92cb8` (logs when
  `[r3+8]` is non-zero) and `0x63a26938` (15 direct checks plus one vtable `blx`)
  were corrected.
- Band 1: the index row `0x636b0ece` consumer was split into its two real routines
  (`0x636b0f60`, `0x636b1154`); its first routine is the live CATE dump at
  `0x636b0ecc` (148 B, one xref from `0x636b820c`), not a dead one at
  `0x636b0ece`, and `0x636b0e08` is 196 B, not 198; the `bl` at `0x636b77a4` is
  `0x63c26e94`, and `blx r5` is at `0x636b7a10`.
- Orchestrator: `sink`, `sink_chain` and `terminal_va` recomputed mechanically (the
  workers' `local-join` label is preserved as the first hop in `sink_chain`).

## 10. Boundaries and what is not established

- The text of the 251 discard-stub rows is compiled out; no runtime evidence of
  rendering exists.
- `r0..r3` are recorded as the last static writer on the reported path; where a
  register is path-dependent the row says so.
- Band 5's three non-record sites (`0x63a211a0`, `0x63a21618`, `0x63a219cc`) exit
  through the common epilogue with `r0` = error code; 42 of its rows reach
  `bl 0x63a1ff10` with five stack words each (module ids 0x3002..0x3014, 0x4000..0x400f,
  0xa900..0xa904, 0xab00). band 1's `SDF_ERR`/`SDF_INTRA_ERR` switches return text pointers that are
  discarded.
- Not established: what the SDF error codes mean, the `RC` record's consumer, the
  meaning of the `FW:`/`[VDF]` reports, and whether the 140 untagged strings were
  meant to be part of the same tag.

## 11. Reproducibility

`python3 -m unittest tests.test_avcam_s9r_error_ledger -q` checks the committed
artifacts (no image needed). The ledger can be re-derived from section 1 with
capstone 5.0.7 Thumb decoding and the pair index: for each `string_tag.tag='ERROR'`
string take every pair whose target is that VA, then read the body. Checks run on
the committed state: `python3 loop/tools/avcam.py verify` (0 FAIL) and
`python3 loop/tools/avcam.py checks` (3/4; the only failure is the pre-existing
local `E0219` `AGENTS.md` archive guard, which also fails on `origin/main`).

## 12. Cleanup

Worker scratch lived in `loop/scratch/avcam-map/_tmp/band{1..6}/` and
`loop/scratch/avcam-map/_tmp/vband{1..6}/` and was removed with the pass. No
firmware, binary or disk image was added.
