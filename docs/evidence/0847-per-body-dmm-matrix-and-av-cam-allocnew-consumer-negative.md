# E0847: Per-Body DMM Extent/Unit Matrix and the av-cam `0xE0B00` AllocNew Consumer

- **Date:** 2026-12-06
- **Area:** `dmm`, `idtdmm`, `ilce-6400`, `zv-1`, `zv-e10`, `a6400`, `a7c`
- **Status:** `verified-offline` (three `dmm.ko` + `DmmConfig.bin` pairs under isolated original ARM execution) + `verified-offline-negative` (ILCE-6400 and ILCE-7C av-cam `AllocNew` caller scan) + `blocked` (ILCE-7M3 4.04 and ILCE-6400A 1.01 inputs absent)

## 0. Scope

This record closes the offline half of frontier F01 (per-body DMM map) for every body on this host that has both a `dmm.ko` and its package `DmmConfig.bin`, and records the static half of F02 for the two av-cam images that are present. Nothing here is a live allocation, a camera observation, or a `/dev/mem` read. The parser output is configuration, not allocator state; a configured base is not a demonstrated allocation.

Non-inputs, explicitly excluded (identity-checked and refused by the harness): the 1,416-byte `DmmConfig.bin` (`8faf7e63ae0d1bb30a2126a4c0f26c492aeb5dfb4a6dc60b212aea8fe8051cbb`) and the initrd `dmm.ko` (`81146c145802366c1d265ec0e1cbf30ee3c52759dacab822df1bced012a6f126`, 106,048 B).

## 1. Inputs and Method

| Body | `dmm.ko` SHA-256 / size | `DmmConfig.bin` SHA-256 / size | Path root |
| --- | --- | --- | --- |
| ILCE-6400 2.00 | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` / 84,896 B | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` / 77,108 B | `firmware/extracted_a6400/firmware.tar_unpacked/` (`0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko`, `0800_appli/setting/DmmConfig.bin`) |
| ZV-1 2.01 | `845bad66157b4c3792b0f1d0445a871fd8bff7dc29ad2c8e8e3c8d6c17802d0c` / 85,588 B | `9e9e53a789b20bdb7a648e10d99e11a299643811f181aa463f6a6f8aed74e3c7` / 79,232 B | `firmware/extracted_zv1/firmware.tar_unpacked/` (same layout) |
| ZV-E10 2.03 | `7c5e7a64ebf6f5e7ed22b33e09810d9854ed905b309def78792b69de82bd62d4` / 85,588 B | `7dbc9e7b7633fd49f11b68a8d10462cc75c9b48f43f81885e1cdb66870f896fd` / 78,120 B | `artifacts/tests/qemu-cp12/payload/extract/firmware.tar_unpacked/` (same layout) |

`tools/research/dmm_bodies.py` loads each pair by declared SHA-256, runs the two original parser entry points `dmm_ext_tbl_Init` and `dmm_unit_tbl_Init` in Unicorn 2.1.4 with the pre-existing `DmmConfigProbe` helper policy (`__memzero`, `__aeabi_uidiv`), and requires `isolated_function_return` with return value 0 before decoding anything. The pure decoders then read the extent and unit tables that the original code produced. Rule bytes are read from the config at each header's recorded file offset `+0x10..+0x4f`; chain resolution uses only parsed table records.

Limits: the two entry points are exercised in isolation, not as a booted kernel; `dmm_unit_ctrl_Init` is not run after the table parsers; no allocation, open, share, or free is attempted.

## 2. Header Model: `word[2]` Is the Parent

Every extent header is 80 bytes. Consistent with the `/proc/udm/dmm_extents` format string in `dmm.ko` `.rodata` offset `0x4ed` (`id parent attr type table pict_id relation serial address ( base + offset ) size`, row `%04x %04x %08x ...`), `header[2]` is the parent id and `header[3]` is the extent's own id.

- The root header has id `0` and parent `0` (self-root); it is the only self-parent row on all three bodies.
- `0xffffffff` in `header[2]` is the table-end sentinel, not a root marker. `dmm_ext_tbl_Init` (0xb9c8 region) tests `[r5+8]` against `0xffffffff` to stop, and `DmmConfigProbe.tables()` uses the same terminator. The self-root id `0` and the sentinel are distinct facts and must not be conflated.
- Resolver reading: a parent id that names a header follows that header; a parent id that names only a child-row leaf branches to each distinct owning header (the leaf entry records the owner, whose rule bytes count); an id that names both keeps the header reading. Duplicate child rows with the same owner are one branch. The root header's own rule bytes are excluded from a chain-rule intersection because the root is the pool owner, not a sub-extent.

Parent-link classification (all parent ids resolve; zero unresolved on every body):

| Body | Root ids | Header parents | Leaf parents | Parent ids that are also leaf ids |
| --- | --- | --- | --- | --- |
| ILCE-6400 2.00 | `0` | 212 | 155 | 212 |
| ZV-1 2.01 | `0` | 216 | 146 | 216 |
| ZV-E10 2.03 | `0` | 212 | 155 | 212 |

The also-leaf count is not an ambiguity: those ids name a header, so the header reading wins, as the resolver documents.

## 3. Per-Body Matrix

| Quantity | ILCE-6400 2.00 | ZV-1 2.01 | ZV-E10 2.03 |
| --- | --- | --- | --- |
| `dmm_ext_tbl_Init` config cursor | 66,780 | 68,380 | 67,420 |
| `dmm_ext_tbl_Init` instructions | 1,023,000 | 1,052,009 | 1,033,873 |
| `dmm_unit_tbl_Init` config cursor | 77,108 | 79,232 | 78,120 |
| `dmm_unit_tbl_Init` instructions | 211,252 | 222,587 | 218,992 |
| Headers (root / extents) | 368 (1 / 367) | 363 (1 / 362) | 368 (1 / 367) |
| Unit records | 592 | 605 | 610 |
| Root children | 25 | 26 | 25 |
| Rule byte values | `{0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x0a,0x0c,0x12,0x18,0x30,0x60,0xc0}` | same, with `0x16` in place of `0x12` | same as ILCE-6400 |

The 16-value set is body-specific: ZV-1 2.01 uses `0x16` where the other two use `0x12`, and no body uses both. No rule byte other than these values appears.

Active-header count per rule (headers with a nonzero byte at `rule`):

| Body | Rule 0 | Rules 1 | Rules 2–5 | Rules 6–11 | Rules 12–13 | Rules 14–63 |
| --- | --- | --- | --- | --- | --- | --- |
| ILCE-6400 2.00 | 362 | 272 | 272 | 261 | 268 | 261 |
| ZV-1 2.01 | 357 | 259 | 258 | 249 | 256 | 249 |
| ZV-E10 2.03 | 362 | 272 | 272 | 261 | 268 | 261 |

Rule 0 histogram over all headers (root included):

| Byte | ILCE-6400 | ZV-1 | ZV-E10 |
| --- | --- | --- | --- |
| `0x00` | 6 | 6 | 6 |
| `0x01` | 224 | 227 | 221 |
| `0x02` | 48 | 56 | 50 |
| `0x03` | 5 | 5 | 5 |
| `0x04` | 14 | 9 | 15 |
| `0x05` | 13 | 6 | 13 |
| `0x06` | 12 | 5 | 13 |
| `0x07` | 6 | 4 | 6 |
| `0x08` | 7 | 4 | 7 |
| `0x0a` | 5 | 7 | 4 |
| `0x0c` | 2 | 8 | 2 |
| `0x12` | 3 | — | 3 |
| `0x16` | — | 3 | — |
| `0x18` | 9 | 9 | 9 |
| `0x30` | 9 | 9 | 9 |
| `0x60` | 2 | 2 | 2 |
| `0xc0` | 3 | 3 | 3 |

The root header's rule bytes are `00 01 01 01 01 01 00 …`, i.e. rules 1–5 active and rule 0 inactive, on all three bodies. That is consistent with the prior Mass Storage observation that rule 0 leaves the pool unallocated: the root itself does not admit rule 0. The ILCE-6400 and ZV-E10 numeric pattern is identical at the histogram level; ZV-1 differs in the middle rule set and in the `0x0c`/`0x16` rows.

## 4. Closure

| Body | Unit extent refs | Root-terminating chains | Chain-rule paths | Unresolved refs | Cycles | Deepest path | Terminal roots |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ILCE-6400 2.00 | 793 | 1,810 | 29,258 | 19 | 0 | 10 | `0x000` × 1,810 |
| ZV-1 2.01 | 885 | 1,251 | 26,632 | 91 | 108 | 13 | `0x000` × 1,251 |
| ZV-E10 2.03 | 832 | 1,120 | 23,853 | 22 | 0 | 10 | `0x000` × 1,120 |

The 19 ILCE-6400 unresolved refs are one ref each on 19 units, with 19 distinct absent extent ids (`0x2a7`, `0x2ef`, `0x30f`–`0x313`, `0x319`, `0x31f`, `0x326`, `0x37a`, `0x3f4`, `0x471`, `0x472`, `0x486`, `0x4a5`, `0x4bc`, `0x4cf`, `0x54e`). ZV-E10 has 22. ZV-1 has 91 refs over 35 units; the largest groups are units `0x312`–`0x317` (7 refs each) and `0x2eb`–`0x2ee` (6 each), on absent extents `0x446`–`0x44b` (7 each) and `0x40a`/`0x40b` (6 each). These are unit rows whose extent id is absent from the filter table, not a resolver failure.

### 4.1 `0x000e0b00`

The unit exists once on each body and references only extent `0xE4`.

ILCE-6400 2.00, four chains (two rule sets × two tails):

```text
0x0e4 -> 0x263[row:0x0c0] -> 0x44c[row:0x08f] -> 0x033 -> 0x1f1[row:0x000]                       rules [0..5]
0x0e4 -> 0x263[row:0x0c0] -> 0x44c[row:0x08f] -> 0x033 -> 0x1f1[row:0x02b] -> 0x2cf[row:0x000]   rules [0..5]
0x0e4 -> 0x263[row:0x0c0] -> 0x44c[row:0x05a] -> 0x033 -> 0x1f1[row:0x000]                       rules [12,13]
0x0e4 -> 0x263[row:0x0c0] -> 0x44c[row:0x05a] -> 0x033 -> 0x1f1[row:0x02b] -> 0x2cf[row:0x000]   rules [12,13]
```

ZV-E10 2.03, two chains:

```text
0x0e4 -> 0x263[row:0x0c2] -> 0x44c[row:0x091] -> 0x033 -> 0x3be[row:0x02f] -> 0x1ef[row:0x02d] -> 0x2cf[row:0x000]   rules [0..5]
0x0e4 -> 0x263[row:0x0c2] -> 0x44c[row:0x05c] -> 0x033 -> 0x3be[row:0x02f] -> 0x1ef[row:0x02d] -> 0x2cf[row:0x000]   rules [12,13]
```

ZV-1 2.01, three chains:

```text
0x0e4 -> 0x266[row:0x0c1] -> 0x265[row:0x0c0] -> 0x264[row:0x0bf] -> 0x263[row:0x0be] -> 0x262[row:0x097] -> 0x033 -> 0x2af[row:0x032] -> 0x3a6[row:0x000]   rules [0..5,12,13]
0x0e4 -> 0x266[row:0x0c1] -> 0x265[row:0x0c0] -> 0x264[row:0x0bf] -> 0x263[row:0x0be] -> 0x262[row:0x097] -> 0x033 -> 0x2af[row:0x004] -> 0x01d -> 0x03a -> 0x02e -> 0x3be[row:0x02b] -> 0x1ef[row:0x029] -> 0x2cf[row:0x000]   rules [0..5,12,13]
0x0e4 -> 0x266[row:0x0c1] -> 0x265[row:0x01d] -> 0x03a -> 0x02e -> 0x3be[row:0x02b] -> 0x1ef[row:0x029] -> 0x2cf[row:0x000]   all 64 rules
```

The ILCE-6400 and ZV-E10 shapes are the same at the `0x263 -> 0x44c` level but differ in the row used and in the lower tail; ZV-1 inserts an additional `0x266 -> 0x265 -> 0x264 -> 0x263 -> 0x262` climb. No cross-body id equivalence is assumed.

### 4.2 `0x00000280`, `0x00000276`, `0x00000274`

| Body | Unit | Extent | Chain | Rules |
| --- | --- | --- | --- | --- |
| ILCE-6400 | `0x280` | `0x35d` | `0x35d[row:0xf] -> 0x21 -> 0x2ad[row:0x13] -> 0x2b2[row:0x12] -> 0x22 -> 0x2ae[row:0xc] -> 0x4ec[row:0]` | all 64 |
| ILCE-6400 | `0x276` | `0x333` | `0x333[row:0x1e] -> 0x32f[row:0x1c] -> 0x41d[row:0xc] -> 0x4ec[row:0]` | all 64 |
| ILCE-6400 | `0x274` | `0x32e` | `0x32e[row:0x1e] -> 0x32f[row:0x1c] -> 0x41d[row:0xc] -> 0x4ec[row:0]` | all 64 |
| ZV-E10 | `0x280` | `0x35d` | `0x35d[row:0xe] -> 0x21 -> 0x32f[row:0x1e] -> 0x41d[row:0xd] -> 0x4ec[row:0]` | all 64 |
| ZV-E10 | `0x276` | `0x333` | `0x333[row:0x20] -> 0x32f[row:0x1e] -> 0x41d[row:0xd] -> 0x4ec[row:0]` | all 64 |
| ZV-E10 | `0x274` | `0x32e` | `0x32e[row:0x20] -> 0x32f[row:0x1e] -> 0x41d[row:0xd] -> 0x4ec[row:0]` | all 64 |
| ZV-1 | `0x280`, `0x276`, `0x274` | `0x35d`, `0x333`, `0x32e` | no chain (cycle; see §5) | — |

## 5. ZV-1 2.01 Cycles Are Config Data

ZV-1's 108 cycles are not a resolver artifact and are not special-cased. The minimal loop is a genuine three-header parent cycle:

```text
header 0x22  parent 0x2ad  ->  leaf 0x2ad owned by header 0x15
header 0x15  parent 0x2b2  ->  leaf 0x2b2 owned by header 0x14
header 0x14  parent 0x22   ->  header 0x22
```

The child rows are present: header `0x15` owns `0x2ad` (`0x1c0000` rows), header `0x14` owns `0x2b2` (`0x753000`), and header `0x22` names `0x2ad` as parent. All three headers have all 64 rule bytes active (verified: 64 active, zero inactive), so the loop is a complete, live branch rather than an inactive or malformed record. The resolver records the cycle and yields zero root-terminating chains for the affected references; unit `0x280`/`0x276`/`0x274` on ZV-1 are in that set.

The same numeric ids do not form a cycle on ILCE-6400 or ZV-E10: header and leaf ids are per-body namespaces. No cross-body transfer of the `0x2AD`/`0x2B2` meaning is valid.

Cycle totals: 108 cycle branches over 106 distinct units and 106 distinct extents. The largest per-unit count is unit `0x81123` (3); the largest per-extent count is extent `0xae` (3). The remaining cycles are one each.

## 6. Rule-Check Decode Correction

The E0147 rule-check instructions are otherwise correct, but two details are refined here and E0147's symbol attribution is corrected:

- `dmm_ext_ctrl_AllocExtent` is `0xb6fc` (108 B), not `0xa658`. It calls `dmm_ext_ctrl_GetCurrentAllocRule` (`0xb6bc`, 64 B), which reaches the unnamed walker at `0xa658`. The `0xa658` body walks live extent records (`+0x20` id, `+0x44` next, `+0x1c` table pointer) and then performs the rule check.
- The 80-byte rule row is selected by `dmm_ext_tbl_GetExtentTblNameIndex(id)` (`0xbe9c`, 44 B): `cmp r0,#0x400` returns -1 above the bound, else `ldrh [table + 0x644 + 2*index]` with the table literal `0x0315f110`. The walker computes `row = table + 0x50 * name_index` and reads `sl = row[0x10 + rule]`.
- A zero byte rejects. A nonzero byte is then compared against the minimum from `dmm_ext_tbl_GetRuleAttribute` (`0xc108`, 40 B): `cmp r0,#0x3f` returns 0 above the bound, else `ldrb [table + 0x510 + rule]` with the table literal `0x0313b1a0`. `cmp sl, r0; blo` rejects.
- `0xa23c` is a different unnamed helper: `cmp r0,#0x400`, `ldrh [base + 0x5f842 + 2*name_index]` via the literal pair `<0x031175ac, 0xfffff842>`. It is called from the `r8 > 0x3f` branch at `0xa7a8`; it is not the minimum-attribute lookup.

This supersedes the DMM05 claim's attribution and adds the name-index row and minimum check; the core observation that a zero rule byte rejects and that `dmm_unit_ctrl_Alloc` surfaces `-3`/`0xffff` stands.

## 7. av-cam `AllocNew` Static Scan (A6400 2.00, A7C 2.03)

### 7.1 Images and method

| Body | Image | SHA-256 / size | Load base | `AllocNew` |
| --- | --- | --- | --- | --- |
| ILCE-6400 2.00 | `av-cam.bin` (`nflasha3_unpacked`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` / 16,674,456 B | `0x635C6000` | `0x63940284` (392 B, sqlite prologue origin) |
| ILCE-7C 2.03 | `artifacts/a7c-203-inputs/av-cam.bin` | `0c77df5708ce672306a431ec26f4bce41765598b487402fe32eb887f3169c3b9` / 17,398,676 B | `0x635C6000` | `0x63986B44` (same 24-byte prologue) |

Method: Thumb-2 decode over the whole image, a hand-written BL target decoder cross-checked against the sqlite `call_edge` table for the 33 ILCE-6400 sites, a raw little-endian scan for the four bytes `0x000E0B00`, and a check of every hit against the `function` extents of the 28 distinct callers. PC-relative literals were resolved from the image; parameter and stack cases are reported as unresolved where the value is not statically known. `string_ref` was cross-checked for the relevant strings.

The 24-byte prologue is identical at both functions: `2de9f04f a1b0 0546 0f46 bdf8a890 1646`. The ILCE-6400 error strings are `0x63F1E1B5` `AllocNew: ERR_DMM_RET_CODE!: %d, 0x%x, 0x%x, %d` and `0x63F1E22F` `AllocNew: ERR_DMM_HANDLE! 0x%x, 0x%x, %d`; `0x63F18C0A` `FW: Can't get sds face mem`, `0x63F18968` `FW: Can't get sds mem %d`, and `0x63F0D52D` `FW: dmm Err: %d, sds_ycc_handle: %x` are present nearby in rodata. These are log strings, not proof of the failing argument.

### 7.2 ILCE-6400 2.00 result

- 33 `bl` sites to `0x63940284` in 28 distinct caller functions, at `0x63752606`, `0x6375267a`, `0x63757892`, `0x637a2ce8`, `0x637a31aa`, `0x637a31c2`, `0x637a3a8e`, `0x637a3ac0`, `0x6383e94a`, `0x638a6bb2`, `0x638b4d52`, `0x638efaea`, `0x638efd74`, `0x638f2a74`, `0x63936736`, `0x63940bfa`, `0x6394401c`, `0x63944100`, `0x639448ca`, `0x63945e42`, `0x63947736`, `0x63947cca`, `0x63971d68`, `0x63ac5528`, `0x63b1c2a8`, `0x63b2004e`, `0x63b20d02`, `0x63b42882`, `0x63b476a6`, `0x63b4911e`, `0x63bb5af8`, `0x63cfc3bc`, `0x63d368a2`.
- Resolved `r0` arguments are immediates or PC literals `0x292`, `0x2fa`, `0x218`, `0x324`, `0x2b6` (twice), `0x29d` (four), `0x3ac` (five), `0x3af`, `0x3a8`, `0x275`, `0x20f`, `0x1b6`, plus `0x80203264`, `0x80170417`, `0x170571`, `0x80170572`, `0x5056e`, `0x50505`; five sites take `r0`/`r1`/`r7` from a caller, and one site (`0x639448ca`) was not decoded. Every resolved literal is an existing ILCE-6400 unit type.
- **No `0xE0B00` argument at any site.** The raw four-byte value occurs 103 times in the image: 86 in the code region and 17 in data. Eight of the code hits are in the entry/vector area `0x635ccfe4`–`0x635ce3ec`; the data hits include a block at `0x645248b0`–`0x64525634` with 17 `0x000e0b00` words surrounded by N3VDF/string pointers. Zero hits fall inside any of the 28 caller functions. Two hits are within `0x400` of the site `0x638f2a74` (`0x638f2bfc`, `0x638f2c5c`), but that site's argument comes from `r7`, not from those addresses. No `movw`/`movt` pair and no sqlite `literal_ref` in a caller produces `0xE0B00`.

### 7.3 ILCE-7C 2.03 result

- 37 `bl` sites to `0x63986B44`, at `0x63775162`, `0x637751d6`, `0x6377875e`, `0x637ef8a6`, `0x637ef8be`, `0x637efc60`, `0x637f06fe`, `0x637f0730`, `0x6386daa4`, `0x63870424`, `0x638798ca`, `0x638e7272`, `0x638f660a`, `0x63923572`, `0x639338cc`, `0x63933af8`, `0x63936c34`, `0x639667ce`, `0x6397a81e`, `0x639874ba`, `0x6398de30`, `0x6398df70`, `0x6398e7f4`, `0x639900c6`, `0x63991a30`, `0x63992004`, `0x639b9c90`, `0x63b0ad10`, `0x63b63264`, `0x63b67132`, `0x63b67de6`, `0x63b92c10`, `0x63b97ba8`, `0x63b99752`, `0x63bfe942`, `0x63d6109e`, `0x63da8cf2`.
- The resolved argument set repeats the ILCE-6400 constants and adds `0x50a` at `0x639667ce` (`movw r0, #0x50a`). `0x50a` is absent from the ILCE-6400 unit table; no A7C `DmmConfig.bin` or `dmm.ko` is on this host (the 2.03 `emmc.img` partitions are encrypted), so whether `0x50a` is an A7C unit type is unverified.
- The same raw scan found no `0xE0B00` producer in any site window, and no `movw`/`movt` producer.

### 7.4 Conclusion and limits

On the two available av-cam images, the `AllocNew` call sites pass a bounded set of numeric unit types, and `0xE0B00` is not one of the statically resolved arguments. This is a documented negative for these images: it excludes a direct immediate or PC-literal `0xE0B00` at these call sites. It does not exclude a parameter, a table lookup, or a computed value; the parameter sites (`r0`, `r1`, `r7`) and the undecoded site remain open, and the ILCE-7M3 4.04 consumer named by F02 is a different image that is not on this host.

## 8. Blocked Inputs

The ILCE-7M3 4.04 consumer cannot be disassembled here. The previously cited `artifacts/qemu-a7m3-4.04/data-e0791/av-cam.bin` no longer exists, and no file of the recorded size is present anywhere on this host:

| Input | SHA-256 | Size |
| --- | --- | --- |
| ILCE-7M3 4.04 `av-cam.bin` | `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7` | 18,449,784 B |
| ILCE-7M3 4.04 `dmm.ko` | `f0df6a0e335e8a1bf71c01b9a7d1caeefdb8c7353f96ec8c699a0b3c8d6e1ae6` | unrecorded |
| ILCE-7M3 4.04 `DmmConfig.bin` | `3de50aead57d7ceb4d39e0ba75073d0c8c316707d65cbeb42c46faa326685262` | unrecorded |
| ILCE-6400A 1.01 updater/`dmm.ko` | `4560112c05abeb5588950c9adac5a0bb5fc4cbb13cd44bdf8ad46a904ce14f01` | 84,896 B (recorded in E0532) |

E0796's 4.04 parse (363 extents, 588 units; unit `0xE0B00` -> extent `0xE4`, leaf `0x246` 1 MiB, under root `0x5`) remains the only 4.04-specific mapping in the record set and is not re-derived here.

## 9. Alternative Explanations

- The per-body count differences could reflect a different parser version rather than config data. Rejected for this record: each body's pair is parsed by its own `dmm.ko` code under the same probe, and every parser call returns 0 with a full input cursor.
- The ZV-1 cycles could be a header/leaf misreading. Rejected by the explicit parent and child rows in §5 and the 64-active-rule check on all three headers; the ids are per-body and do not cycle on the other bodies.
- The A6400/A7C negative could mean the consumer is absent from those images. That is possible but not established; the scan only excludes a direct `0xE0B00` argument at the `AllocNew` sites.
- The `0xE0B00` data block could be a lookup table used by a computed call. Not decoded; no claim is made.

## 10. Reproduction

```bash
/Users/taylptrsn/bionz-x-research/venv/bin/python -m tools.research.dmm_bodies \
  --bodies artifacts/tests/dmm-bodies-20261206/bodies.json \
  --units 0xe0b00,0x280,0x276,0x274 \
  --out artifacts/tests/dmm-bodies-20261206/matrix.json
/Users/taylptrsn/bionz-x-research/venv/bin/python -m unittest tests.test_dmm_bodies -q
```

The body list, harness log, matrix JSON, and the caller/argument logs are under `artifacts/tests/dmm-bodies-20261206/` (gitignored). The evidence above embeds the decisive numbers; the artifacts are reproducible from the hashed inputs.

## 11. Next

- Stage the ILCE-7M3 4.04 `av-cam.bin`, `dmm.ko`, and `DmmConfig.bin`, plus the ILCE-6400A 1.01 `dmm.ko`, under `firmware/`. Then run the same matrix over the 4.04 pair and decode the `0x6396AE2C` call site's argument and its consumer.
- If the 4.04 consumer remains unresolved, add a call-graph pass from the 28/37 `AllocNew` callers to their argument producers and flag the parameter/table cases for targeted review.
