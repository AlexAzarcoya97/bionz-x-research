# E2758 - libmpr.so and libObj.so: E2757's rule with the cited set narrowed to text about the library

2026-12-07. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB, emulator or network access. This record moves internal function rows `unmapped -> located` only, with `tools/research/elf_entry_witness_located.py --record E2758`.

## Question

[E2757](2757-libmpr-libobj-entry-witnessed-internal-rows-located.md) moved an `unmapped` internal function row to `located` when code verifiably enters it at its start. Like [E2751](2751-libmpr-libobj-linked-internal-row-replay.md) and E2753, it left out every row whose address range holds a number "cited" in the repository's text. That skipped 9,631 libmpr rows and 12,626 libObj rows.

E2751's cited set takes every hex or 7-8 digit decimal number in **every** tracked text file. At the base commit that is 7,320 files, and most of them are about other binaries: other camera bodies, av-cam, the CP map. Any of their numbers that happens to fall inside libmpr's or libObj's `.text` marks a row as cited. Sampled rows the narrowing frees (the first number inside each row's range, and the files holding it):

| Row | Library | Number inside the row | Files holding that number |
| --- | --- | --- | --- |
| `0x005f6f90` | libmpr | `0x5f6f96` = 6254486 | `research/zve10/research/firmware/prop_table.tsv` |
| `0x0043ff34` | libmpr | `0x43ff40` = 4456256 | `research/zve10/research/avcam/RE_STATE.md`, `.../pipeline.md`, 1 more |
| `0x0065e5a4` | libmpr | `0x65e618` = 6678040 | `docs/libobj-map/internal-leaf-functions.jsonl` (a libObj address), `research/zve10/.../prop_table.tsv` |
| `0x00a894f4` | libObj | `0xa894fa` = 11048186 | `research/zve10/research/firmware/prop_table.tsv` |
| `0x001d3740` | libObj | `0x1d374e` = 1914702 | `research/zve10/research/firmware/prop_table.tsv` |
| `0x0022ad80` | libObj | `0x22aec0` = 2272960 | `docs/a6700-cp/cp-map/shards/legacy/M6.json` |

None of these files is about libmpr.so or libObj.so, and none names the row's own start address.

## Rule

E2757's rule, unchanged, over the rows E2757 left `unmapped`, with one change to the cited set. A text file counts as a citation source for a library only when its path or content names the library: `libmpr` for libmpr.so, `libobj` for libObj.so, any case. The set is:

- every hex or 7-8 digit decimal number in the tracked text files at the base commit that name the library, outside the generated map directories (E2751's `GENERATED_MAP_DIRS`, its number patterns unchanged);
- every address in the library's own hand-written map ledgers (E2753's `hand_ledger_cited`, unchanged).

E2745's older cited set (every text file at commit `6935d039`) is not added: it is the same broad rule at an earlier commit. The witnesses (E2745 `BL`, E2751 pointer, E2753 tail/call), the order they are tried in and the re-check of every site are E2757's. Nothing is raised above `located`.

## Results

| | libmpr.so (M9R) | libObj.so (O9R) |
| --- | ---: | ---: |
| `unmapped` before (after E2757) | 16,235 | 23,721 |
| tracked text files / files naming the library | 7,320 / 340 | 7,320 / 778 |
| cited `.text` addresses: E2757 (all text) / E2758 (library text) | 47,463 / 6,307 | 71,057 / 14,581 |
| **`unmapped -> located`** | **4,597** | **5,598** |
| by witness: `bl` / `ptr` / `tail` / `call` | 2,541 / 1,430 / 326 / 300 | 2,241 / 2,220 / 701 / 436 |
| left `unmapped`: still cited by library text | 2,138 | 3,440 |
| left `unmapped`: no entry witness | 9,500 | 14,683 |
| `.ARM.exidx` Functions metric (30 %) | 23.45 % -> 26.51 % | 27.56 % -> 29.89 % |
| **overall maturity** | **33.08 % -> 34.00 %** | **40.14 % -> 40.84 %** |

Of the 9,631 libmpr rows E2757 kept as cited, 4,597 are now `located`, 2,138 are still cited and 2,896 have no witness. For libObj's 12,626: 5,598 `located`, 3,440 cited, 3,588 no witness. The no-witness count in the table also includes E2757's own 6,604 and 11,095. Together, E2757 and E2758 move 15,503 libmpr and 23,270 libObj rows to `located`.

## Changes to tools

- `elf_entry_witness_located.py`: a `--record E2757|E2758` switch (default E2757, whose output is unchanged: both E2757 ledgers still reproduce byte for byte). For E2758, the E2757 rows count as graded, and the cited set is `library_cited`. Each record's `apply`/`check` accepts the value after the later record.
- `elf_leaf_specs.entry_witness_rows` now sums the two pinned ledgers (`ENTRY_WITNESS_LEDGERS`; `entry_witness_record_rows` reads one). The count checks of E2745, E2751, E2753 and the export-grading steps that E2757 extended therefore count E2758's rows too, with no further change. All of them were re-run on the updated maps and accepted them without changing anything.

## Ledgers

`docs/libmpr-map/entry-witness-located-cited.jsonl` (4,598 lines, LF SHA-256 `a8550f042890107678a57684d6c2be3de02d2a4f73cf7e042a7821df156ea74e`) and `docs/libobj-map/entry-witness-located-cited.jsonl` (5,599 lines, `5417a02cc214c37527190d6588b3d181639f75875fb18452820f6700bbe9b811`). They use E2757's format (header, then `[row address, witness, shard]`). The header adds the file counts of the cited set.

## Reproducibility

- `scan` then `verify` reproduced both ledgers byte for byte, before and after `apply`. E2757's two ledgers still reproduce with the extended tool.
- `apply` moved 4,597 (M9R) and 5,598 (O9R) rows. A second `apply` changed nothing. Each shard changed in its two count lines only.
- `tests/test_elf_entry_witness_located.py` covers both records.

## Not established

- **Whether this is the right citation rule.** E2751 left cited rows out so that grading would not collide with records that discuss a row. This record assumes a record about a row names the row's library. A file that discusses a libmpr or libObj address without naming the library would now be missed. The 2,138 + 3,440 rows still cited stay `unmapped`. The rule is the maintainers' call, and E2758 can be dropped without touching E2757 (apply order E2757, then E2758).
- **What the functions do.** As in E2757, `located` only says that code enters the row at its start.
- **Other builds.** Only the updater 2.00 image was analysed.

## Reproduce

As E2757, then:

```bash
for L in libmpr libobj; do
  DB="$OUT/idx-$L/${L}_map.sqlite"
  $PY -m tools.research.elf_entry_witness_located scan   $L --record E2758 --db "$DB" --jobs 9 --base-rev $REV
  $PY -m tools.research.elf_entry_witness_located verify $L --record E2758 --db "$DB" --jobs 9
  $PY -m tools.research.elf_entry_witness_located apply  $L --record E2758 --db "$DB"
  $PY -m tools.research.elf_entry_witness_located check  $L --record E2758 --db "$DB"
done
$PY -m tools.research.libmpr_dashboard --out docs/libmpr-map
$PY -m tools.research.libobj_dashboard --out docs/libobj-map
$PY -m tools.research.render_libmpr_status --write
$PY -m tools.research.render_libobj_status --write
```

`REV` is `76e5cd246288ace97f671959614a5167a5809c30`, as in E2757.

## Files

- `tools/research/elf_entry_witness_located.py`, `tools/research/elf_leaf_specs.py`
- `docs/libmpr-map/entry-witness-located-cited.jsonl`, `docs/libobj-map/entry-witness-located-cited.jsonl` (new)
- `docs/libmpr-map/shards/M9R_residue.json`, `docs/libobj-map/shards/O9R_residue.json` (function counts)
- `docs/libmpr-map/libmpr_progress.{json,md}`, `docs/libobj-map/libobj_progress.{json,md}`, `docs/images/libmpr-status.svg`, `docs/images/libobj-status.svg`
- `tests/test_elf_entry_witness_located.py`
