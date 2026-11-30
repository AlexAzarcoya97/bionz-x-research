# E9311 - A6700 BK4 item `0x00FA007B`: the retail stores carry the sentinel in map A and a real pointer in map B

Date: 2026-11-30. Static local analysis: the BK4 volumes on disk (FAT captures, the CP Data
partition image, the two 4 GiB eMMC images) were parsed with the measured record format, and the
format was cross-checked against the firmware's own reader with read-only Ghidra queries over direct
per-port HTTP (`127.0.0.1:8089`, program `/cp/cpapp-b.bin`). No QEMU run, no camera, USB, SD,
`/dev/mem`, or service mode. No Ghidra write, rename, function creation, or save; no write to a
shared program. This record is left **untracked** for the owner; no map registration, no commit.

Labels: **[O]** observed (a file byte, a Ghidra read/decompile, a measured run);
**[O-neg]** negative observation; **[I]** inference from [O]; **[A]** assumption/choice;
**[U]** unknown.

Builds on [E9301](9301-a6700-bk4-item-7b-consumer.md) (consumer contract of item `0x7B`, window
table, section 12 store trace), [E9309](9309-a6700-bk4-idt-top-statemachine.md) (M1 = this
measurement), [E9233](9233-a6700-cp-backup-generation.md) (two-block generation model, mount
semantics), [E9218](9218-a6700-cp-unit-config-stream-and-init1-progress.md) (`GetConfigData` reads
map A) and [E9300](9300-a6700-caminit-overlay.md) (the `0x6C` overlay run that aborts at `0x2F95A6`).

## Summary

- **The M1 question has a two-part answer, and both parts are measured.** Every BK4 volume on disk
  carries **two** blocks: block 0 (the block the mount installs as **map A**) and the chained block 1
  (**map B**). In **all nine** camera-origin map-A copies (and in the three derived files, apart
  from their documented patch) the six measured items are the all-ones sentinel; in **all six** full
  map-B copies (plus the truncated block 1 of the FAT captures, whose payloads are inside the
  available prefix) they are real values, identical in every copy:
  `0x6C = 0x8_09000000`, **`0x7B = 0x8_09139000`**, `0x179 = 0x8_08D80000`,
  `0x17A = 0x0000000000200000`, `0x17C = 0x8_09479000`, `0x17D = 0x0000000000500000`.
- **So "sentinel or real pointer" is not one value but a block choice.** The active map A value is
  the sentinel [O]; a real retail pointer for `0x7B` exists in the same volume's map B, unchanged
  across every captured generation (FAT, CP Data partition, both eMMC images) [O].
- **The consumer reads map A only** [O, Ghidra decompile of `FUN_00bcd466` / `FUN_00bcceda`: the
  base is loaded from `0x019CA35C`; no map-B global is read]. That makes the emulator's NULL read
  **faithful to the captured store order**: in the E9300 runs map B already held the real values and
  the CP still used map A [O for the map-B content, I for the mount in those runs].
- **Window row 1 maps the measured value to `P = 0x09139000`** (identity, `dst 0`). The consumer's
  remaining requirements are unchanged: `FUN_005F278C` must accept `P`, and `u16[P]` must be
  `0x003D`. `P` is in CP DRAM, outside the CP image, so no static block exists for Ghidra to decode
  [O: `read_memory` fails].
- **Fix-class consequence.** The measured alternative converts `0x7B` from "no derivable value" to
  "one measured value": an 8-byte overlay at file `0x6D94C` with `0x0000000809139000` (the map-B
  payload of the same volume) removes the NULL read and leaves only the runtime producer of the
  `0x3D`-headed block at `0x09139000`. The fix class therefore stays **input-side + producer
  model**, now with the producer's target address named.
- **What this does not settle.** Which block the AP/loader places at `0x04000000` on a real boot
  (E9233 section 8, probe 1) is still [U]. The captured files are the camera's own store; their
  block order is what the emulator mounts.

## 1. Sources, identities, and what each one is

All hashes are SHA-256 of the whole file, computed at record time.

| # | File (repository-relative) | Size | SHA-256 | What it is | Parses | Map pages found |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `artifacts/a6700-boot/run/fat/Backup.bin` | 2,351,065 | `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` | the measured stock capture (E9297/E9300/E9301) | yes, 2 blocks | map A @`0x0`, map B @`0xE4000` |
| 2 | `artifacts/a6700-boot/run/fat/Backup-cho.bin` | 2,351,065 | `a3b62910f0cc36b774091a333de2d2d42e488e25d7bb27c271a4310e10f636d9` | second capture of the same generation (used as the AP-side loader file in the `run-cho*` boots) | yes, 2 blocks | map A @`0x0`, map B @`0xE4000` |
| 3 | `artifacts/a6700-boot/run/fat/Backup.bak` | 2,351,065 | `047c1dfa9b6566cc9dc64ce3f72294d0000a8fed0cbccee1216120e8355e0864` | the camera's `Backup.bak` file (one generation older: word2C `0x10F3` vs `0x10F4`) | yes, 2 blocks | map A @`0x0`, map B @`0xE4000` |
| 4 | `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | 2,351,065 | `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` | E9218 patch of #1 (8 bytes at `0x70364` in map A) | yes, 2 blocks | map A @`0x0`, map B @`0xE4000` |
| 5 | `artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay-mapB.bin` | 2,351,065 | `ccb63c7bca11770f044934ccb52692bdc3df49598b6d62ba2d052933e867144e` | E9300 overlay of #4 (`0x6C` payload at `0x6D8D4`) | yes, 2 blocks | map A @`0x0`, map B @`0xE4000` |
| 6 | `artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay.bin` | 2,351,065 | `1045edd2549af307f6b19e1c9f7e5bbacd5aeed25e80a6295f924068d3aaab76` | stock-based overlay receipt (E9300 run 01) | yes, 2 blocks | map A @`0x0`, map B @`0xE4000` |
| 7 | `artifacts/a6700-boot/analysis/backup_first_page.bin` | 4,096 | `006d1ceb6a882df6596c6c2ace2b6899ae5a234d1e0d57b2ab57df4a35506f9f` | first 4 KiB of the block-0 header | header only (records start at `0x1432`) | map-A header page only |
| 8 | `artifacts/a6700-boot/analysis/backup_page_4092.bin` | 4,092 | `3d4c577f78cb53d510f4ba48b43e7284a9a4ef1d4715d4a95b58a9b6bc662dff` | the same page, 4,092-byte capture | header only | map-A header page only |
| 9 | `artifacts/a6700-boot/images/nflasha2.bin` | 20,971,520 | `af7a40a2ee41279be5a61a714c7e0a6af6583b743d484e22a55abc0e203c39ed` | camera **SYSTEM (Setting)** FAT partition (E9201 capture): holds `Backup.bin` and `Backup.bak` | yes, 4 blocks (two files) | A @`0x794A00` + B @`0x878A00` (`Backup.bak`); A @`0x9D4A00` + B @`0xAB8A00` (`Backup.bin`) |
| 10 | `artifacts/a6700-boot/emmc-full.img` | 4,294,967,296 | `a35527844e76202507ba40e923e868a18f5e20bc343c027db98ccb14e0cdd36d` | canonical 4 GiB eMMC image (assembled from the captured partitions; E9209/E9210) | yes, 4 blocks + 7 non-volume hits | A @`0x1F94A00` + B @`0x2078A00`; A @`0x21D4A00` + B @`0x22B8A00` |
| 11 | `artifacts/a6700-boot/emmc-full-live2.img` | 4,294,967,296 | `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8` | later live eMMC image (the backing file of the AP/CP runs in E9213-E9216) | yes, 4 blocks + 7 non-volume hits | A @`0x1F94A00` + B @`0x2078A00`; A @`0x21D4A00` + B @`0x22B8A00` |
| 12 | `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` | CP image (reader under test, via Ghidra) | n/a | n/a |

Partition images with **no** BK4 volume (magic count 0): `nflasha1`, `nflasha3`, `nflasha4`,
`nflasha6`, `nflasha7`, `nflasha10`, `nflasha11`, `nflasha12`, `nflasha13`, `nflasha18`,
`nflasha22` [O, full-file scan]. Three images contain BK4 magics that are **not** volume blocks
(section 2.2): `nflasha5` (2), `nflasha8` (3), `nflasha15` (2).

`artifacts/a6700-boot/analysis/cp-backup/` already held `measure.txt` (the E9220 mount/record
receipts); it contains no separate BK4 dump.

## 2. Inventory findings

### 2.1 The volume layout: two blocks, map A then map B [O]

Both blocks declare load address `0x04000000`, magic `BK4\0` at `+0x0C`, `0x333` directory entries,
and are chained by `round4k(u32[+0x18] + u32[+0x1C])` (`FUN_00bcd774` mode 0). Block 0 has
`+0x08 = 0x101`, `+0x28 = 1`; the chained block has `+0x08 = 0x100`, `+0x28 = 0`, `+0x2C = 0`.
The mount installs block 0 as **map A** and the chained block as **map B** (E9233 section 4: map A is
always the block at the literal `0x04000000`; map B only if the chain probe accepts `BK4`).

The 2,351,065-byte FAT files end 39 bytes before block 1's declared span (`0x15A000`), so their
block-1 hashes below are over the available 1,417,177 bytes; the full-size block-1 hash is pinned
from the partition images, which carry the whole block.

### 2.2 BK4 magics that are not volumes [O]

- `nflasha5` and `nflasha15`: the magic sits in the AP-side Backup driver's string table
  (`backupCB\0 ... BK4\0BK3\0BK2\0-----\n\0BackupID:%08x (SID:%03x)\n`); the 0x40-byte windows are
  identical to `artifacts/a6700-boot/analysis/backup.ko` at its `BK4` string
  (`backup.ko` SHA-256 `c810893378ff876df11d69c2ce62745817f9329deb84b686dce338aa8a50aab0`).
- `nflasha8`: the three hits are inside the stored `cpapp-b.bin` (CP Data partition), at CP file
  offsets `0x449F44`, `0x449FBC`, `0x44A034` — the inline `BK4\0` comparison literals of the two
  map-register functions `FUN_00551F48` / `FUN_00551FC0` (`BK2\0BK3\0BK4\0` at CP file `0x449F3C`,
  VA `0x551F3C`).
- In all three images the header parse is invalid (directory count `0` or > `0x10000`), so no
  record is read from them.

## 3. The item table

Item ids are `0x00FA00xx` (module `0xFA`, type 8). Offsets are **file offsets in that source**;
the block-relative `off24` is in the `off24` column. Record bytes are the 6-byte
`{u16 tag; u24 offset; u8 type}` entries.

### 3.1 Block 0 = map A, the block the mount installs: all-ones sentinel in every copy [O]

Record bytes and payload offsets are **identical in all nine camera-origin map-A copies** (only
header checksum, `+0x2C` counter, and an unrelated statistics area differ; section 4). The three
derived files (`Backup-mapB.bin` and the two overlays) carry the same records and sentinels; only
their documented `0x70364`/`0x6D8D4` patches differ.

| Item | record bytes | off24 | payload (all copies) | V |
| --- | --- | --- | --- | --- |
| `0x6C` | `00 00 d4 d8 06 08` | `0x6D8D4` | `ff ff ff ff ff ff ff ff` | `0xFFFFFFFFFFFFFFFF` |
| **`0x7B`** | **`00 00 4c d9 06 08`** | **`0x6D94C`** | **`ff ff ff ff ff ff ff ff`** | **`0xFFFFFFFFFFFFFFFF`** |
| `0x179` | `00 00 28 03 07 08` | `0x70328` | `ff ff ff ff ff ff ff ff` | `0xFFFFFFFFFFFFFFFF` |
| `0x17A` | `00 00 30 03 07 08` | `0x70330` | `ff ff ff ff ff ff ff ff` | `0xFFFFFFFFFFFFFFFF` |
| `0x17C` | `00 00 3c 03 07 08` | `0x7033C` | `ff ff ff ff ff ff ff ff` | `0xFFFFFFFFFFFFFFFF` |
| `0x17D` | `00 00 44 03 07 08` | `0x70344` | `ff ff ff ff ff ff ff ff` | `0xFFFFFFFFFFFFFFFF` |

Concrete map-A payload file offsets (same bytes at each):

| Source | `0x6C` | `0x7B` | `0x179` | `0x17A` | `0x17C` | `0x17D` |
| --- | --- | --- | --- | --- | --- | --- |
| `Backup.bin`, `Backup-cho.bin`, `Backup.bak` | `0x6D8D4` | `0x6D94C` | `0x70328` | `0x70330` | `0x7033C` | `0x70344` |
| `nflasha2.bin` @`0x794A00` / @`0x9D4A00` | `0x8022D4` / `0xA422D4` | `0x80234C` / `0xA4234C` | `0x804D28` / `0xA44D28` | `0x804D30` / `0xA44D30` | `0x804D3C` / `0xA44D3C` | `0x804D44` / `0xA44D44` |
| `emmc-full*.img` @`0x1F94A00` / @`0x21D4A00` | `0x20022D4` / `0x22422D4` | `0x200234C` / `0x224234C` | `0x2004D28` / `0x2244D28` | `0x2004D30` / `0x2244D30` | `0x2004D3C` / `0x2244D3C` | `0x2004D44` / `0x2244D44` |

### 3.2 Block 1 = map B (chained): the measured real values, identical in every copy [O]

Module `0xFA` has 596 entries in map A and 602 in map B; 394 and 398 of them resolve to type 8. The
six records:

| Item | record bytes | off24 | payload bytes | V | window | P |
| --- | --- | --- | --- | --- | --- | --- |
| `0x6C` | `00 00 a4 91 06 08` | `0x691A4` | `00 00 00 09 08 00 00 00` | `0x0000000809000000` | row 1 | `0x09000000` |
| **`0x7B`** | **`00 00 1c 92 06 08`** | **`0x6921C`** | **`00 90 13 09 08 00 00 00`** | **`0x0000000809139000`** | row 1 | **`0x09139000`** |
| `0x179` | `00 00 f8 bb 06 08` | `0x6BBF8` | `00 00 d8 08 08 00 00 00` | `0x0000000808D80000` | row 1 | `0x08D80000` |
| `0x17A` | `00 00 00 bc 06 08` | `0x6BC00` | `00 00 20 00 00 00 00 00` | `0x0000000000200000` | none | raw `0x00200000` |
| `0x17C` | `00 00 0c bc 06 08` | `0x6BC0C` | `00 90 47 09 08 00 00 00` | `0x0000000809479000` | row 1 | `0x09479000` |
| `0x17D` | `00 00 14 bc 06 08` | `0x6BC14` | `00 00 50 00 00 00 00 00` | `0x0000000000500000` | none | raw `0x00500000` |

Payload file offsets (block relative `+0xE4000` in the FAT files):

| Source | `0x6C` | `0x7B` | `0x179` | `0x17A` | `0x17C` | `0x17D` |
| --- | --- | --- | --- | --- | --- | --- |
| `Backup.bin` (and its derivatives) | `0x14D1A4` | **`0x14D21C`** | `0x14FBF8` | `0x14FC00` | `0x14FC0C` | `0x14FC14` |
| `nflasha2.bin` @`0x878A00` / @`0xAB8A00` | `0x8E1BA4` / `0xB21BA4` | `0x8E1C1C` / `0xB21C1C` | `0x8E45F8` / `0xB245F8` | `0x8E4600` / `0xB24600` | `0x8E460C` / `0xB2460C` | `0x8E4614` / `0xB24614` |
| `emmc-full*.img` @`0x2078A00` / @`0x22B8A00` | `0x20E1BA4` / `0x2321BA4` | `0x20E1C1C` / `0x2321C1C` | `0x20E45F8` / `0x23245F8` | `0x20E4600` / `0x2324600` | `0x20E460C` / `0x232460C` | `0x20E4614` / `0x2324614` |

So the answer to M1 is: **the map-A retail value is the all-ones sentinel, and the same volume's map
B carries a real pointer `0x0000000809139000` (P `0x09139000`)** — both [O], and neither is a
fabricated value.

## 4. Cross-copy comparison [O]

### 4.1 Map-A copies: five distinct contents, no item difference

| Block-0 SHA-256 (span `0xE4000`) | Copies |
| --- | --- |
| `c827d40fa93a877d5570e0bdee494f152f588c3ddbd2bcb67918234e16d73f88` | `Backup.bin`, `nflasha2@0x9D4A00`, `emmc-full@0x21D4A00` |
| `d33a0a69aa37b1bfa731127967075808317a01f4215f8723a83c021657da6990` | `Backup.bak`, `nflasha2@0x794A00`, `emmc-full@0x1F94A00` |
| `4da9ab1b482f55d07d0331bcada6dc68249bf7d1faa78ec286af91f06812257a` | `Backup-cho.bin` |
| `df2aa6fdce5c0b858ae7ba085f29556127fe129264df20114863bd6a978632b5` | `emmc-full-live2@0x1F94A00` |
| `23d8799c000833cebb5bdfb6b97f63a4f044b43506b792cb116d42ccf9b9d161` | `emmc-full-live2@0x21D4A00` |

Diffs (whole block, byte level) [O]:

- `Backup.bin` vs `Backup.bak`: 4 bytes — `+0x20` checksum, `+0x2C` counter `0x10F4` vs `0x10F3`,
  and 2 bytes at `0xA7C3C`. No item payload differs.
- `Backup.bin` vs `Backup-cho.bin`: 2 bytes — `+0x20` checksum and `0x4CE13`. No item payload differs.
- `Backup.bin` vs `emmc-full-live2` copy 2: 222 bytes — checksum, counter `0x111C`, and a statistics
  area at `0x66240..0x66xxx` zeroed/rewritten. No item payload differs; the sentinel is unchanged.
- `Backup.bak` vs `emmc-full-live2` copy 1: the same pattern with counter `0x111B`.
- `Backup.bin` vs `emmc-full@0x21D4A00` and vs `nflasha2@0x9D4A00`: **0 bytes**.
- `Backup.bak` vs `emmc-full@0x1F94A00` and vs `nflasha2@0x794A00`: **0 bytes**.

So the sentinel is stable across captures, generations and image assemblies, not a stale artefact of
one file.

### 4.2 Map-B copies: two distinct contents, no item difference

`c9887f456c511b9a3ed3e2008316aff091d7106250f479dba7471739d140d14a` (full 0x15A000 block) in
`nflasha2` (both copies) and `emmc-full.img` (both copies); `fc9b2df7…905909` in
`emmc-full-live2.img` (both copies). The FAT files' truncated block 1 is `7937b677…39f9fb`.
`emmc-full-live2` block 1 differs from `c9887f45` in 71 bytes (checksum at `+0x20` and counters at
`0x32D50..0x404E3`); the six item payloads are byte-identical [O].

## 5. What the two blocks are: the evidence inside the values [O data, I reading]

- **Map B is a fully populated CP-address map.** Its six-item family forms address/size pairs that
  agree with the volume's own placement manifest and with `tomco.txt`:
  - `0x17C`/`0x17D` = `0x8_09479000` / `0x500000` = the `\defdet.bin` placement start and span
    (`0x8_09479000..0x8_09978FFF`). `0x17C` is the item whose consumer sets the ZIT bin address
    (E9301 section 7) and the volume places `\defdet.bin` exactly there [O]; the name suggests the
    detection data [I]. Its first halfword is `0x0019`, not `0x003D` [O, extracted from the same
    partition], so `0x17C`'s consumer does not need a `0x3D` header (E9301 class A').
  - `0x6C` = `0x09000000` = the `tomco.txt` `memcfg=0x7000000@0x09000000:uc` window base.
  - `0x179`/`0x17A` = `0x8_08D80000` / `0x200000`: the page after `\lensfile.bin`
    (`0x8_08D00000..0x8_08D7FFFF`) and exactly the gap up to `\OldAmtCL.bin` (`0x8_08F80000`).
  - **`0x7B` = `0x8_09139000`**: the page after `\bonobo.bin` (`0x8_09108000..0x8_09138FFF`) and
    `0x40000` below `\cpImg.dat` (`0x8_09179000`) — a 256 KiB address area between two placed
    files.
  - The same pattern continues elsewhere in map B (`0x1C4`/`0x1C5` = `0x09A21E00`/`0x3000000` =
    `snapshotdbg_addr`/`snapshotdbg_size` from `tomco.txt`; `0x218`/`0x219` = `\lensfile.bin`
    address/span; `0x215`/`0x216` = `\psd.bin` address/span; `0x1A0`/`0x1A1` = `\SysSound.bin`).
- **Neither block is a space-translation of the other.** Across module `0xFA` (596 items): 148 are
  real in both, 160 sentinel in both, **42 are sentinel in map A and real in map B**, 44 are real in
  map A and sentinel in map B; of the 82 map-A space-4 values, 60 become space-8 in map B and 27 of
  those keep the same low word [O, per-item scan]. Map A also holds 202 sentinels in module `0xFA`,
  map B 208 [O]. So they are two **different generations** with different populated sets, not two
  encodings of one map [I].
- **The generation counter does not select the block.** `+0x2C` on map A (`0x10F3` → `0x10F4` →
  `0x111B` → `0x111C`) advances across captures, while map B stays `0`; the mount reads none of
  `+0x08`, `+0x28`, `+0x2C` (E9233 sections 4.1/4.2, unchanged) [O].

## 6. Window mapping, gate, and what an overlay would have to supply [O arithmetic, I reading]

The consumer's window table `0xCD0960` row 1 is `{src 0x8_00000000, dst 0, len 0x80000000}`
(E9301 section 4). For each measured map-B value:

1. `V - src` has high word 0, so the resolver takes the match branch (`0x002F95BE`);
2. `P = V - src + dst = V - 0x8_00000000`, which fits in 32 bits;
3. `P` must pass `FUN_005F278C` (walk returns 0 and output bit 2 clear) and `u16[P]` must be
   `0x003D`; a 32-bit copy of `[P]` is cached at `0x17AF0E0` and `IdtTopBuildStatus` reads bits
   24..31 of it as the "SA version word" (E9309) [O, E9309 pins].

| Item | V (map B) | P | Class (E9301 section 7) | Requirement at P |
| --- | --- | --- | --- | --- |
| `0x6C` | `0x8_09000000` | `0x09000000` | A: pointer store (`FUN_0044C4D0` writes `0x400`) | readable and writable RAM |
| **`0x7B`** | **`0x8_09139000`** | **`0x09139000`** | B: pointer + `u16` compare | readable, gate passes, `u16 == 0x003D` |
| `0x179` | `0x8_08D80000` | `0x08D80000` | C: second table `0xCD0EE0` (dst all 0) | same identity result for this row |
| `0x17A` | `0x200000` | (raw) | D: raw value, no window | none (size) |
| `0x17C` | `0x8_09479000` | `0x09479000` | A': soft fail, later assert | points at `defdet.bin` start |
| `0x17D` | `0x500000` | (raw) | D: raw value, no window | none (size) |

`0x09139000` is inside CP DRAM `[0, 0x10000000)` of the model (`cp.dram` in
`emulators/qemu-a6700/hw/arm/sony-a6700-cp.c`) and inside the `memcfg1` window
`[0x09000000, 0x10000000)`. It is **not** in the CP image (`0x00108000..0x012182B8`) [O: Ghidra
`read_memory` at `0x09139000` fails with `Unable to read bytes at ram:09139000`], so no static
structure exists at `P`; the `0x003D` must be produced at runtime.

## 7. Ghidra verification of the record format (which query answered which question)

Direct per-port HTTP, `program=/cp/cpapp-b.bin`, read-only. Full outputs:
`artifacts/a6700-boot/analysis/cp-backup/ghidra-receipts-9311.txt`
(SHA-256 `79ae222929ebd7f655a6c3c0c5717ff0a7b3ba1730efe8ad7f1999e388869cfb`).

| Question | Query | Answer [O] |
| --- | --- | --- |
| Is the helper's record arithmetic the firmware's? | `get_functions?address=0x00bcd466` (decompile) | `uVar1 = param_1 >> 16`; `if (uVar1 < *(u32*)(_DAT_019ca35c + 0x10))`; directory `_DAT_019ca360 + uVar1*6`; item count `CONCAT11(b[+1],b[0])`; record `_DAT_019ca364 + (item + s32[dir+2])*6`; `if (s32[rec+2] == -1) return 0`. All three pointers are the mount's map-A registrations (E9218): base, `base+0x100`, `base+0x100+6*count` |
| Which map does the reader use? | same decompile + `get_xrefs_to 0x019ca35c` | the base global is read at `0x00BCD46E` (`ldr r1,[r1]` after `movw/movt`); no read of `0x019CA368` (map B) in `FUN_00bcd466` or `FUN_00bcceda` |
| Is the item id masked the way the helper assumes? | `get_functions?address=0x00bcceda` | `ubfx r6,r4,#0x10,#8` (module = `(id>>16)&0xFF`), then `FUN_00bcd466(id)`; a miss (or a record word `-1`) returns `V = 0`; a type-8 payload is returned as the 64-bit value |
| Is `type` the byte at record+5 and `off24` the low 24 bits at record+2? | `get_functions?address=0x00bcd4fc`, `0x00bcd530` | `uVar1 = *(u32*)(rec+2)`; type = `uVar1>>24` (0/0xFF = indirect, real type = `u16` at base+off24); payload = `base + (uVar1 & 0xFFFFFF) + (4 if type 0 else 2 if type 0xFF else 0)` |
| Is `BK4\0` the magic the mount checks? | `read_memory 0x551f38` len 24 | `... BK2\0 BK3\0 BK4\0` then `FUN_00551F48` entry (`80 b5`); `FUN_00551F48` compares the block's `+0x0C` bytes against `BK4\0` (E9233 section 4) |
| What reads the 80-record array at `0x022B3AC0`? | `get_xrefs_to 0x019d7bac`; `get_functions 0x00bffa2e`, `0x00c00f5a` | two references, both in `FUN_00bffa2e`: a WRITE at `0x00BFFA74` and a READ at `0x00BFFB30`. `FUN_00bffa2e` sets `_DAT_019d7bac = align8(param_2)` and fills records in a loop (`puVar11 += 0x28` u16 = `0x50` bytes, `*puVar11 = (short)i`). The per-record consumer `FUN_00c00f5a` does `ldrh r2,[r0]; subs r2,#1; ldr [ip,r2,lsl#2]` — it reads the record's first halfword as a 1-based **index**. No other function reads the array. This confirms and explains E9308 section 12.5: `0x022B4D80` holds ordinal 61 and is an index, not a version |
| Does a static block exist at `P` or at the config array? | `read_memory 0x09139000`, `0x09000000`, `0x022b4d80` | all fail (`Unable to read bytes at ram:...`): runtime memory, outside the one memory block (`base 0x00108000`, size 17,892,024) |

`get_functions` at `0x00551F48`: no function is defined (E9233 section 4, unchanged); its bytes are
pinned instead. Ghidra here is the `ARM:LE:32:v7` variant-ambiguous program; every claim above is
either a decompile of an ARM-mode function or a raw byte read, and the Thumb listings used for
`0x002F946C`/`0x002F9550` remain E9301's capstone listings.

## 8. Verdict [O] and what it settles

1. **The map-A (active) retail value of item `0x00FA007B` is the all-ones sentinel** in every copy of
   the camera's own store: the FAT capture, both files of the SYSTEM (Setting) partition, and both
   eMMC images [O]. It is not a capture artefact: the same sentinel appears in four generations
   (`+0x2C` `0x10F3`, `0x10F4`, `0x111B`, `0x111C`).
2. **A real retail pointer for `0x7B` exists on the same store**: `0x0000000809139000` in the chained
   (map-B) block, identical in all six full copies and in the truncated block 1 of the FAT captures
   [O].
3. **The CP's resource read uses map A only** [O, section 7], so with the captured store order the
   retail consumer also resolves `0x7B` to `-1` and takes the same NULL path the model reproduces.
   The E9300 run is an empirical confirmation: map B held `0x8_09000000` for `0x6C` and the CP still
   used map A (the overlay of map A changed the behaviour; map B's value had no effect) [O for the
   content, I for the mount in those runs].
4. **Therefore the emulator is not inventing the sentinel**; it faithfully mounts the camera's map A.
   Whether the camera's AP hands the CP the *chained* block at `0x04000000` (making block 1 map A) is
   the one unmeasured step (E9233 section 8, probe 1) [U]. Nothing in `cpapp` chooses it.

Implication, stated honestly: either (a) the retail unit's boot places the fully populated block at
`0x04000000` (input-side, invisible offline), or (b) the retail unit really does fail this check on
this generation and the block is produced later. The measurement cannot decide between them, and it
does not need to for the emulator: both routes now have a measured value to work with.

## 9. Fix-class consequence [I, derived from O]

- **Overlay (derived, not invented).** The map-B payload of the same volume is
  `00 90 13 09 08 00 00 00`. Writing those 8 bytes over map A item `0x7B` at file `0x6D94C`
  (and over `0x6C` at `0x6D8D4` with its map-B payload `00 00 00 09 08 00 00 00` if the same run
  needs both) makes the resolver take window row 1 to `P = 0x09139000` instead of the NULL path.
  The value is copied from the same measured store, so it is a measured alternative, not a chosen
  address.
- **What that overlay cannot fix.** `u16[0x09139000]` must be `0x003D`. In the model that page is
  zero-filled and `FUN_005F278C` is unmeasured for it; the failure would become the logged
  `[IDT] : Init NG : address = ...` tail (fail-closed, no abort) rather than a data abort. The
  `0x3D` block is a **runtime producer**; its address is now known (`0x09139000`), which is what
  E9301 section 12 and E9309 lacked.
- **Producer search is now address-directed.** The E9301 section 12 / E9308 candidate stores were at
  `0x022B…`, `0x022C…`, `0x0361…` — none is `0x09139000`, so none is this block. The next bounded
  observation is a store watch for *any* writer of `0x09139000..+8` (CP code or a PCIe DMA from the
  AP; the AP writes CP DRAM through `pciedma`, E9239 C10/E9226). This is a bounded, observer-free
  run (E9211), separate go-ahead, and it does not choose an overlay value.
- **`0x003D` is not a BK4 constant.** It is the content of the block, so no BK4 edit can supply it
  (a BK4 payload is a pointer). This is why the fix class moves from "BK4 value" to
  "producer + placement".

## 10. Checks [O]

- `artifacts/a6700-boot/analysis/caminit-overlay/bk4_retail_values_check.py`
  (SHA-256 `a08a63fd5b807ac09685d8ed64f1b05bae2a9179528b97d9e5c2f8447bf2491b`; own pins, new file;
  `item7b_consumer_check.py` untouched): **429 `[PASS]`, `static checks: ALL PASS`, exit 0**
  (output kept at `artifacts/a6700-boot/analysis/caminit-overlay/bk4-retail-values-check.txt`).
  It pins the 14 file hashes/sizes, all 16 block copies (offset, span, header words, block hash), the
  six item records and payloads in map A and map B, the five/six distinct block contents, the
  non-volume magic census and its two identifications, the window-row arithmetic, the placement and
  `tomco` relations, and the Ghidra-verified instruction bytes.
- Scratch parsers (git-ignored): `artifacts/a6700-boot/analysis/cp-backup/bk4_scan_9311.py`,
  `bk4_items_9311.py`, `bk4_diff_9311.py`, `bk4_struct_9311.py`, with outputs
  `bk4-items-9311.{json,txt}`, `bk4-diff-9311.txt`, `bk4-struct-9311.txt` and the Ghidra receipt
  file above.

## 11. Commands

```sh
P=$HOME/qemu-a6700-build/venv/bin/python
$P -I artifacts/a6700-boot/analysis/caminit-overlay/bk4_retail_values_check.py
$P -I artifacts/a6700-boot/analysis/cp-backup/bk4_items_9311.py artifacts/a6700-boot/analysis/cp-backup/bk4-items-9311.json
$P -I artifacts/a6700-boot/analysis/cp-backup/bk4_diff_9311.py
$P -I artifacts/a6700-boot/analysis/cp-backup/bk4_struct_9311.py
mdir -i artifacts/a6700-boot/images/nflasha2.bin ::/        # Backup.bin / Backup.bak present
curl -s 'http://127.0.0.1:8089/get_functions?program=/cp/cpapp-b.bin&address=0x00bcd466'
curl -s 'http://127.0.0.1:8089/get_xrefs_to?program=/cp/cpapp-b.bin&address=0x019d7bac'
curl -s 'http://127.0.0.1:8089/read_memory?program=/cp/cpapp-b.bin&address=0x09139000&length=16'
```

Not run: no QEMU, no camera/USB/SD/`/dev/mem`, no Ghidra write or save, no `knowledge_map build`.

## 12. Limits and open questions

- **Q1 [U]:** which block the AP/loader places at `0x04000000` on a real boot (E9233 section 8,
  probe 1). This record measures the stored files, not the AP's placement.
- **Q2 [U]:** the producer of the `0x003D`-headed block at `0x09139000` (or wherever the retail boot
  points). Not a CP init store measured so far (addresses differ); a PCIe-DMA/AP-side write is a
  candidate [I].
- **Q3 [U]:** the gate `FUN_005F278C` for `0x09139000` (walk and bit 2) is unmeasured.
- **Q4 [U]:** `Backup-cho.bin`'s provenance is not documented (it differs from `Backup.bin` by a
  checksum byte and one data byte at `0x4CE13`); the two page captures are the first page of the
  same block-0 header. None of the three changes any measured item.
- Provenance note: the two eMMC images are assembled from the camera's captured partitions
  (E9209/E9210); `emmc-full-live2.img` is the later image, and its map-A blocks carry the higher
  `+0x2C` counters (`0x111B`/`0x111C`).
- No claim is made that `0x09139000` still holds `0x003D` at check time on hardware; only the
  address and the block's role are measured.

## 13. Next boundary

One bounded, observer-free store watch for `0x09139000..+0x10` across the CP init sequence (all
vCPUs, no gdbstub), plus the `FUN_005F278C` gate for a value that reaches that page. That names the
producer (or shows the AP/DMA is the only writer), which is the remaining unknown. Any overlay for
`0x7B` must use the measured `0x0000000809139000`, name the producer, and pin the input SHA.
