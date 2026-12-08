# E2757 - libmpr.so and libObj.so: internal function rows with a verified entry witness are LOCATED

2026-12-07. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB, emulator or network access. This record moves internal function rows `unmapped -> located` only, with a new tool, `tools/research/elf_entry_witness_located.py`.

## Question

The `.ARM.exidx` function rows of libmpr.so and libObj.so that carry no export (internal rows, shards M9R and O9R) are kept as counts only. Three earlier records graded them:

- [E2745](2745-libmpr-libobj-internal-leaf-and-call-dag-function-contracts.md) graded internal leaves and call-DAG rows.
- [E2751](2751-libmpr-libobj-linked-internal-row-replay.md) examined every other row that has an *entry witness*: a direct `BL` to the row start (E2745's closure) or a relocated Thumb pointer to it (code-loaded when the pointer is a `.text` literal). A row was graded DECOMPILED or SPEC_READY only when its replays came out clean.
- [E2753](2753-libmpr-tail-branch-entry-witnesses.md) / [E2754](2754-libobj-tail-branch-entry-witnesses.md) added tail-branch (`B`/`B.W`) witnesses and graded those rows the same way.

Every row whose replays did not come out clean stayed `unmapped`, although its witness shows that code enters it at that address. That is 27,141 libmpr rows and 41,393 libObj rows, and functions are 30 % of each library's score.

This record grades the witnessed rows one level, `unmapped -> located`, on the witness alone. It is the function-row form of [E2742](2742-libmpr-libobj-tag-string-xrefs.md)'s tag rule: `LOCATED` means a verified code reference, nothing about what the code does.

## Inputs

| Input | SHA-256 |
| --- | --- |
| `nflasha15_unpacked/lib/libmpr.so` (12,740,352 B) | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` (= `denominators.json`) |
| `nflasha15_unpacked/lib/libObj.so` (20,860,436 B) | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` (= `denominators.json`) |
| Row index | `libmpr_indexer build` / `libobj_indexer build` (37,576 / 60,213 function rows) |
| Repository text for the cited set | commit `76e5cd246288ace97f671959614a5167a5809c30` |

Python 3.14.5, Capstone 5.0.7. No code is executed or replayed for this record.

## Rule

An `unmapped` internal row becomes `located` when one of these witnesses enters it at its exact start. All three sources are reused unchanged.

| Witness | Source | What is checked |
| --- | --- | --- |
| `bl <site>` | E2745 `closure_with_pool` | a Thumb `BL` from Thumb-known code whose target is the row start |
| `ptr <place>` | E2751 `pointer_witnesses` | an `R_ARM_RELATIVE` word whose value is the row start with bit 0 set; a word inside `.text` counts only when an `LDR rX, [pc, #imm]` of its own row loads it |
| `tail <site>` / `call <site>` | E2753 `witness_closure` | a Thumb `B`/`B.W` (tail) or `BL` (call) to the row start, decoded from a Thumb-known or already-admitted row, closed level by level |

The first witness in that order is recorded. Every recorded site is checked again on its own: `bl`/`call` must decode as `bl` and `tail` as `b` with the row start as the immediate target, and a `ptr` word must be a relocated word holding `row | 1`. A `.text` pointer without its literal load stops the tool.

The row set is exactly the shards' `unmapped` rows: all unnamed rows minus the E2745, E2751 and E2753/E2754 rows. The tool derives it from the index and the hash-checked ledgers and stops if it differs from the shard counts. Rows with an address cited in repository text are left out, with E2751/E2753's rule unchanged (`internal_cited` plus the hand-written map ledgers). Nothing is raised above `located`, and no row that is already graded changes.

## Results

| | libmpr.so (M9R) | libObj.so (O9R) |
| --- | ---: | ---: |
| `unmapped` before | 27,141 | 41,393 |
| **`unmapped -> located`** | **10,906** | **17,672** |
| by witness: `bl` / `ptr` / `tail` / `call` | 5,774 / 4,313 / 474 / 345 | 6,846 / 9,133 / 800 / 893 |
| left `unmapped`: no entry witness | 6,604 | 11,095 |
| left `unmapped`: address cited in repository text | 9,631 | 12,626 |
| E2753 closure levels | 10 | 17 |
| `.ARM.exidx` Functions metric (30 %) | 16.20 % -> 23.45 % | 20.22 % -> 27.56 % |
| **overall maturity** | **30.91 % -> 33.08 %** | **37.94 % -> 40.14 %** |

Where the `ptr` witnesses sit: libmpr `.rodata` 3,672, `.data` 317, `.text` 283 (each code-loaded) and `.init_array` 41. libObj `.data.rel.ro` 7,132, `.got` 1,343, `.rodata` 305, `.data` 215, `.text` 96 (code-loaded) and `.init_array` 42. libmpr.so is not position-independent (`DT_TEXTREL`, E2742), so its pointer tables are in `.rodata`; libObj.so's are mostly vtables and other `.data.rel.ro` tables, and its `.got` words are the addresses its PIC code loads.

## Worked examples

All re-decodable with Capstone in Thumb mode.

1. libmpr `0x00194adc` (`bl`): `0x00197c80 bl #0x194adc`.
2. libmpr `0x0019412c` (`ptr`): the `.rodata` word `0x0095de3c` carries `R_ARM_RELATIVE` and holds `0x0019412d`.
3. libmpr `0x001a4750` (`tail`): `0x001a23ee b.w #0x1a4750`.
4. libObj `0x001050c8` (`ptr`): the `.data.rel.ro` word `0x0131c004` carries `R_ARM_RELATIVE` and holds `0x001050c9`.
5. libObj `0x00117d40` (`tail`): `0x00117fc8 b.w #0x117d40`.

## Changes to earlier tools

The residue shards keep these rows as counts, so the count checks of the earlier records must know about this ledger. As E2751 and E2753 did before, each gains exactly one accepted value. A new helper, `elf_leaf_specs.entry_witness_rows`, reads this ledger's rows per shard and refuses a file whose LF SHA-256 is not pinned (`ENTRY_WITNESS_SHA256`).

- E2745 `apply_internal`, E2751 `apply_internal` / `check_internal_shards`, E2753 `apply` / `check_shards`: the value after this record (their old "after" minus the E2757 rows) is accepted and left alone.
- E2749 `apply` and E2745's DAG `apply_exports` move an export's function row `located -> ...` only when the shard's `located` count is "settled" (equal to its export addresses whose items are all `LOCATED`). The E2757 rows are now added to that count, so those tools behave as before.
- `libmpr_tail_witnesses.witness_closure` takes an optional precomputed `maps` argument, so this tool does not run E2745's closure twice. Its default is unchanged.

All earlier `apply` and `check` steps were re-run on the updated maps: each accepted them and changed nothing.

## Ledgers

`docs/libmpr-map/entry-witness-located.jsonl` (10,907 lines, 410,317 B, LF SHA-256 `6cc4b69d3e30e0acb261eef92ee067ee464c66c5b5c1bd18404836b362659ba0`) and `docs/libobj-map/entry-witness-located.jsonl` (17,673 lines, 667,228 B, `8e7df8b14ef6f56414a8f40c6b543da642242cd40ae90032b730b1caf55bc9b9`). The first line is a header (rule, base revision, counts by shard, witness and kept reason). Each further line is `[row address, witness, shard]` in address order.

## Reproducibility

- `scan` then `verify` reproduced both ledgers byte for byte, before and after `apply`.
- `apply` moved 10,906 (M9R) and 17,672 (O9R) rows. A second `apply` changed nothing. Each shard changed in its two count lines only.
- `tests/test_elf_entry_witness_located.py` (8 tests). With an indexer build (`LIBMPR_MAP_DB` / `LIBOBJ_MAP_DB`), it takes the counts back out of a copy of the map, applies again and compares; with the updater tree it re-runs the scan and compares the ledger byte for byte.

## Not established

- **What these functions do.** `LOCATED` says that code enters the row at its start, nothing more. The bodies were not decoded or replayed for this record.
- **The 9,631 + 12,626 cited rows.** They are left out by E2751's rule, which has grown with the repository: the base commit's text holds 47,463 (libmpr) and 71,057 (libObj) numbers that fall inside `.text`, many of them addresses from other binaries. Whether a cited-but-ungraded row may still be `LOCATED` is a rule question left to the maintainers.
- **The 6,604 + 11,095 rows with no witness.** They are reached, if at all, through registers, jump tables (`TBB`/`TBH`), refused decodes or A32 code, as E2753 lists.
- **Merged unwind rows** (E2751): a function inside a row that does not start it has no row of its own and is not counted.
- **Other builds.** Only the updater 2.00 image was analysed.

## Reproduce

```bash
PY=venv/Scripts/python.exe
DEV=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev
OUT=artifacts/analysis/entry-witness
REV=76e5cd246288ace97f671959614a5167a5809c30
$PY -m tools.research.libmpr_indexer build "$DEV/nflasha15_unpacked/lib/libmpr.so" --out "$OUT/idx-libmpr"
$PY -m tools.research.libobj_indexer build "$DEV/nflasha15_unpacked/lib/libObj.so" --out "$OUT/idx-libobj"
for L in libmpr libobj; do
  DB="$OUT/idx-$L/${L}_map.sqlite"
  $PY -m tools.research.elf_entry_witness_located scan   $L --db "$DB" --jobs 9 --base-rev $REV
  $PY -m tools.research.elf_entry_witness_located verify $L --db "$DB" --jobs 9
  $PY -m tools.research.elf_entry_witness_located apply  $L --db "$DB"
  $PY -m tools.research.elf_entry_witness_located check  $L --db "$DB"
done
$PY -m tools.research.libmpr_dashboard --out docs/libmpr-map
$PY -m tools.research.libobj_dashboard --out docs/libobj-map
$PY -m tools.research.render_libmpr_status --write
$PY -m tools.research.render_libobj_status --write
LIBMPR_MAP_DB=$OUT/idx-libmpr/libmpr_map.sqlite LIBOBJ_MAP_DB=$OUT/idx-libobj/libobj_map.sqlite \
  $PY -m unittest tests.test_elf_entry_witness_located
```

Runtime on the host used: 42 s (libmpr) and 49 s (libObj) per scan with 9 workers.

## Files

- `tools/research/elf_entry_witness_located.py` (new)
- `tools/research/elf_leaf_specs.py`, `elf_linked_specs.py`, `elf_dag_specs.py`, `libmpr_tail_witnesses.py` (count checks, above)
- `docs/libmpr-map/entry-witness-located.jsonl`, `docs/libobj-map/entry-witness-located.jsonl` (new)
- `docs/libmpr-map/shards/M9R_residue.json`, `docs/libobj-map/shards/O9R_residue.json` (function counts)
- `docs/libmpr-map/libmpr_progress.{json,md}`, `docs/libobj-map/libobj_progress.{json,md}`, `docs/images/libmpr-status.svg`, `docs/images/libobj-status.svg`
- `tests/test_elf_entry_witness_located.py`
