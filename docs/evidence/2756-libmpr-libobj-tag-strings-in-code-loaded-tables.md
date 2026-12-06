# E2756 - libmpr.so and libObj.so [TAG] strings reached through code-loaded data tables

2026-12-06. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB, emulator or network access. This record raises `[TAG]` items from `UNMAPPED` to `LOCATED` only, with a new tool, `tools/research/elf_tag_tables.py`.

## Question

[E2742](2742-libmpr-libobj-tag-string-xrefs.md) made a tag `LOCATED` when one of its strings has a verified code reference: an instruction pattern that forms the string's address, checked by flow-following decoding. It left 108 libmpr.so tags and 28 libObj.so tags `UNMAPPED`. For 102 of the libmpr ones the reason was `data_reference_only`: the string is reached only through relocated pointer words in data. Those words sit in command tables (name, handler, help text such as `Copy File [-r] [-f] [-c]`) and in arrays of string pointers (log category names such as `[COMMON]`, `[REC]`, `[PLAY]`). The code loads the table, not the string.

This record adds one step to E2742's rule: if code loads the start of a table, the strings in that table count as reached.

## Inputs

| Input | SHA-256 |
| --- | --- |
| `nflasha15_unpacked/lib/libmpr.so` (12,740,352 B) | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` (= `denominators.json` and E2742) |
| `nflasha15_unpacked/lib/libObj.so` (20,860,436 B) | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` (= `denominators.json` and E2742) |
| `docs/libmpr-map/tag-xrefs.jsonl` (E2742 ledger, LF) | `edf7dbe837fecc68edee1f540a416093dd241831723c1f283721edc0c9b894d5` |
| `docs/libobj-map/tag-xrefs.jsonl` (E2742 ledger, LF) | `ccebfd889f739a04ad2f45d6bac0db4f5eb5463453a5317010a6213a9618ff2a` |

The tool refuses to run if any of these differ. Python 3.14.5, Capstone 5.0.7. `tools/research/elf_tag_tables.py` imports `elf_tag_xrefs` (E2742) and uses its `Image`, `collect_tag_strings`, `scan_data_refs`, `build_context`, `FlowDecoder`, `scan_candidates` and `verify` unchanged.

## Grading rule

A tag becomes `LOCATED` when one of its relocated pointer words lies inside a data table whose **first address** has a verified code reference. That code reference is found and checked by E2742's own scanner and verifier, with the table start as the target instead of a string. Only `UNMAPPED` items change, and nothing is raised above `LOCATED`.

A table is recognised only in one of two exact layouts:

- **`records`**: consecutive 12-byte records `{string*, handler, string* or 0}`. Both string words are relocated (`R_ARM_RELATIVE`) pointers to NUL-terminated printable text in `.rodata`. The handler is a relocated odd pointer into `.text`, which is what E2742 calls a `code_pointer` (a Thumb function start). The table runs from the first such record (walking back) to a record of three unrelocated zero words, which must come within 1,024 records. The tag's word must be the first or third word of a record.
- **`pointers`**: a run of consecutive relocated string pointers (as above). The run is cut at every address that a relocated literal word in `.text` points to, because code that loads that address may treat it as a separate object. The tag's word belongs to the piece that holds it.

The pointer words themselves are re-derived with E2742's `scan_data_refs` (relocated words outside `.text`), and for every examined tag the set must equal the `data_refs` in E2742's ledger, or the tool stops.

## Results

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| tags examined (`UNMAPPED` after E2742) | 108 | 28 |
| newly `LOCATED` (evidence `["E2756"]`) | **101** | **2** |
| still `UNMAPPED`: no relocated pointer word | 6 | 2 |
| still `UNMAPPED`: pointer word in a table that no verified code loads | 1 | 24 |
| tables found / loaded by verified code / used | 37 / 34 / 34 | 5 / 1 / 1 |
| tables used, by layout | 30 `records`, 4 `pointers` | 1 `pointers` |
| `[TAG]` metric (15 % weight) | 22.29 % -> 24.82 % | 29.36 % -> 29.40 % |
| overall maturity (dashboard) | **30.91 % -> 31.29 %** | 37.94 % -> 37.95 % |

By shard: libmpr M9R 99, M2E 1, M2F 1; libObj O9R 2 (`ENG`, `NUM`). Of the libmpr tags, 89 are reached through `records` tables and 12 through `pointers` tables.

The 93 verified table loads in libmpr.so are all `thumb_ldr_literal_reloc` (an `LDR Rt,[PC,#imm]` of a relocated literal word holding the table start). Their decode starts are `.ARM.exidx` 62, `code_pointer` 18, `BL` target 7 and export 6. Six of the export starts are `MprIfMcmd::*SubCmd` methods (`FileIfSubCmd`, `DebugSubCmd`, `ParseExifSubCmd`, ...), each loading its own sub-command table. libObj.so's one table (`0x01381e58`, 45 pointers) has 9 verified loads, all `thumb_ldr_add_pc`. One libObj candidate was rejected by E2742's reaching-definitions check (`register_redefined`).

Still `UNMAPPED`:

- libmpr, no pointer word: `AppFormat`, `AppFormatSub`, `CMD_FACE_SET`, `CMD_NEXT_PHOTO_MOVIE`, `cache`, `mbpMemMgr`. These are E2742's six `code_reference_unverified` tags (flow decoding does not reach the load), not data references.
- libmpr, table not loaded: `LIBMPR_INFO`. Its words are in three short pointer runs at `0x00ad4474` (2), `0x00ad45e8` (1) and `0x00ad461c` (1), and no verified code loads any of the three starts.
- libObj, no pointer word: `SetDisableTargetMedia`, `direction`.
- libObj, table not loaded: 24 tags in four `records` tables (`0x01355c60`, `0x01357060`, `0x0135a5d4`, `0x0135b56c`). See "Not established".

## Worked examples

1. **libmpr `records` table `0x00c1ebd4`** (61 records). Function `0x0049e808` (decode start `code_pointer`, inside the exidx region `0x0049e6ec`):

   ```
   0x0049e864 ldr   r0, [pc, #0x14]    ; literal 0x0049e87c, R_ARM_RELATIVE, value 0x00c1ebd4
              subs  r1, r5, #1
              mov   r2, r4
              pop.w {r4, r5, r7, lr}
   0x0049e86e b.w   0x007ccd18
   ```

   It tail-calls a dispatcher with (table, argc - 1, argv). The tag `-c` has its pointer word at `0x00c1ebf4`, the third (help) word of the record at `0x00c1ebec`. `-f` and `-r` are in the same help string.
2. **libmpr `pointers` table `0x00967b04`** (14 pointers, log category names). It holds `COMMON` (`0x00967b0c`), `DUB`, `EDIT`, `MEDIA`, `REC`, `PLAY` (M2F), `SAL`, `HIGHLIGHT`, `IMPORT` and `FLUSH`. Exidx function `0x00259718` is an index-to-name lookup over exactly these 14 entries:

   ```
   0x00259718 cmp     r0, #0xd
              push    {r7, lr}
              add     r7, sp, #0
              itet    ls
   0x00259720 ldrls   r3, [pc, #8]          ; relocated literal = 0x00967b04
   0x00259722 ldrhi   r0, [pc, #0xc]        ; out of range: another constant
   0x00259724 ldrls.w r0, [r3, r0, lsl #2]  ; table[r0]
   0x00259728 pop     {r7, pc}
   ```
3. **libmpr single-pointer object `0x00c1b9f8`** (`LOCATION`). The run is cut to one word because `.text` literals point at its start. Verified code loads that start at 53 sites. The first, in exidx function `0x002e5d08`, is `0x002e5d18 ldr r3, [pc, #0x30]` followed by `ldr r1, [r3]`, which reads the string pointer out of the object.

Each site can be re-decoded with Capstone in Thumb mode, as in E2742's "Worked examples".

## Ledgers

`docs/libmpr-map/tag-tables.jsonl` (146 lines, 49,049 B, LF SHA-256 `5cbaa32fc9f80935b60a175221d24a494ca9cab6e126ac836b805574139f9065`) and `docs/libobj-map/tag-tables.jsonl` (34 lines, 9,994 B, LF SHA-256 `f21013ffcfd06f4f151452171979efa0de3e9dcd9d3e42ef8eef4d8d65a33166`). Both are pinned in the tool. Each has:

- a header (inputs, the rule, counts);
- one `table` line per table holding an examined tag's word: start, end, layout, entries and every verified code load of the start (site, kind, decode start and its source, covering export);
- one `tag` line per examined tag: prior and new state, reason when still `UNMAPPED`, and every pointer word with its table and whether that table is loaded.

## Reproducibility

- `build` then `verify` reproduced both ledgers byte for byte.
- `apply` moved 101 libmpr tags and 2 libObj tags. A second `apply` changed nothing.
- Each change is an exact text substitution checked by re-parsing, so every untouched line and the shards' own line endings survive. Taking the E2756 states back out of a copy and applying again reproduces the committed shards byte for byte (`tests/test_elf_tag_tables.py`, `Apply`).
- The tool treats an item that is `LOCATED` with exactly `["E2756"]` as `UNMAPPED`, so `build` on the updated shards gives the same ledger.

## Not established

- **The 24 libObj tags in unloaded `records` tables.** At least one of those tables is loaded by code that E2742's patterns do not cover. [E8504](8504-libobj-o2c-getstillremain.md) reads `ldr r0, [GOT 0x01373408 -> 0x01355c60]` at `0x008834a6`, a load through the GOT. E2742's verifier has no GOT-indirect pattern, so this rule does not count it. Adding one would be a separate, reviewed extension.
- **What the handlers do.** Being in a loaded command table says where a string is used, not what the command does. No handler was decoded for this record, and nothing is raised past `LOCATED`.
- **`LIBMPR_INFO`'s three pointer runs.** Nothing found here loads their starts.
- **Other builds.** Only the updater 2.00 image was analysed.

## Reproduce

```bash
PY=venv/Scripts/python.exe
for L in libmpr libobj; do
  $PY -m tools.research.elf_tag_tables build  $L    # writes docs/<L>-map/tag-tables.jsonl
  $PY -m tools.research.elf_tag_tables verify $L    # rebuilds and compares byte for byte
  $PY -m tools.research.elf_tag_tables apply  $L    # idempotent
  $PY -m tools.research.elf_tag_tables check  $L
done
$PY -m tools.research.libmpr_dashboard --out docs/libmpr-map
$PY -m tools.research.libobj_dashboard --out docs/libobj-map
$PY -m tools.research.render_libmpr_status --write
$PY -m tools.research.render_libobj_status --write
$PY -m unittest tests.test_elf_tag_tables
```

`--tree` points at another extracted `dev` directory; only the bytes are checked.

## Files

- `tools/research/elf_tag_tables.py` (new)
- `docs/libmpr-map/tag-tables.jsonl`, `docs/libobj-map/tag-tables.jsonl` (new)
- `docs/libmpr-map/shards/M2E_ifo_metadata_chapters.json`, `M2F_playback_mon_hdmi.json`, `M9R_residue.json`; `docs/libobj-map/shards/O9R_residue.json`
- `docs/libmpr-map/libmpr_progress.{json,md}`, `docs/libobj-map/libobj_progress.{json,md}`, `docs/images/libmpr-status.svg`, `docs/images/libobj-status.svg`
- `tests/test_elf_tag_tables.py`
