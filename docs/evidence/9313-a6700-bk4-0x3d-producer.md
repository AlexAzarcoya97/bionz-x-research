# E9313 - A6700 BK4 item `0x00FA007B`: the `0x003D`-headed block is the firmware file `sabin/idt_cam.bin`, placed at `0x8_09139000` by the volume's own placement manifest (found)

Date: 2026-11-30. Static local analysis only: the BK4 volume on disk
(`artifacts/a6700-boot/run/fat/Backup.bin`), the `/system` and `/cp` FAT partition images
(`images/nflasha3.bin`, `images/nflasha8.bin`) mounted read-only with `mtools`, the candidate
files extracted by the previous agent under
`artifacts/a6700-boot/analysis/cp-sa-block-9313/extract/`, and read-only Ghidra per-port HTTP on
`127.0.0.1:8089` (`program=/cp/cpapp-b.bin`: `get_metadata`, `get_change_token`, `read_memory`).
No QEMU run, no camera, USB, SD, `/dev/mem`, service mode, firmware write, or Ghidra write. No
`git add`, commit or push. The record is left untracked for the owner.

Labels: **[O]** observed (a file byte, an `mtools` listing, a byte scan, a Ghidra read);
**[O-neg]** negative observation; **[I]** inference from [O]; **[A]** assumption or chosen
value; **[U]** unknown.

Builds on [E9233](9233-a6700-cp-backup-generation.md) (the volume's `0x90`-byte placement
manifest, whose start this record corrects), [E9311](9311-a6700-bk4-retail-7b-values.md) (the
map-B value `0x7B = 0x8_09139000` and the file-first route of its sections 9/13),
[E9301](9301-a6700-bk4-item-7b-consumer.md) (the `u16 0x003D` consumer contract) and
[E9306](9306-a6700-bk4-idt-block-discriminate.md)/[E9308](9308-a6700-bk4-idt-sa-init.md)/[E9309](9309-a6700-bk4-idt-top-statemachine.md)
(the negative producer searches over the CP image and the small preloads).

## Summary

- **Found.** The BK4 volume's own file-placement manifest carries an entry for
  `\sabin\idt_cam.bin` with load address `0x8_09139000` and limit `0x8_09178FFF` (file offset
  `0x14D248`, block 1 = map B) [O].
- The `/system` partition file `sabin/idt_cam.bin` is **167,312 B**, SHA-256
  `a418791bdaabde26582ff1ce3e3d2c68beb9282ba7da91d1ec14be73cd3d485b`, and its **first halfword
  is `0x003D`** (`3d 00 3b b0 42 34 1f 00 ...`) [O]. That is exactly the `u16 0x003D` the `0x7B`
  consumer requires at `P` (E9301 section 2, E9309 section 3.2).
- The map-B resource item `0x7B` payload (file `0x14D21C`) is `00 90 13 09 08 00 00 00` =
  `0x0000000809139000`, the same address the manifest assigns to `idt_cam.bin` [O].
- **Correction to E9233 section 2.3:** the manifest does **not** start at `0x14D2D8` (bonobo);
  it starts one record earlier at `0x14D248` (`\sabin\idt_cam.bin`) and has **11** records, not
  10. E9233's "the `\DmmCfg.bin` record is the third one" is off by one.
- Consequence [I]: the `0x003D` block is not a CP runtime store and not a CP-image section; it
  is a **loader/AP preload file** the model never supplies. The E9301/E9306/E9308/E9309 store
  searches could not have found it because it is a static file on `/system`, not a write.

## 0. Scope and tool attribution

| Question | Answered by | Result |
| --- | --- | --- |
| Which records does the volume's placement manifest hold? | Python parse of `Backup.bin` at `0x14D248` [O] | 11 records, record 0 = `\sabin\idt_cam.bin` |
| Is `0x09139000` assigned by the manifest? | same [O] | yes, load `0x8_09139000`, limit `0x8_09178FFF` |
| Which `/system` file is it? | `mdir`/`mcopy` on `nflasha3.bin` [O] | `sabin/idt_cam.bin`, 167,312 B |
| Does the file start with `0x003D`? | byte read and scan [O] | yes, first halfword `0x003D` |
| Is it in the CP image? | Ghidra `read_memory 0x09139000` [O-neg] | no; `P` is runtime/preload DRAM |

Not run: no QEMU, no store watch, no new overlay, no `knowledge_map build`, no Ghidra write.
`/cp/cpapp-b.bin` is at the E9309 saved state (function count 48724, change token
`1796058712823:83c207be:577`, `unsaved_changes: false`); only reads were made.

## 1. Inputs and identities (SHA-256)

| Input | Size | SHA-256 | Role |
| --- | ---: | --- | --- |
| `artifacts/a6700-boot/run/fat/Backup.bin` | 2,351,065 | `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` | BK4 volume with both blocks |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | 2,351,065 | `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` | E9218 patch of the stock file |
| `artifacts/a6700-boot/images/nflasha3.bin` | 32,762,880 | (E9209 pin) | `/system` FAT; source of `sabin/idt_cam.bin` |
| `artifacts/a6700-boot/images/nflasha8.bin` | 25,008,128 | (E9209 pin) | `/cp` FAT |
| `sabin/idt_cam.bin` (extracted from `nflasha3.bin`) | 167,312 | `a418791bdaabde26582ff1ce3e3d2c68beb9282ba7da91d1ec14be73cd3d485b` | the `0x003D` block |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` | CP image |

Extracted candidate files left by the previous agent
(`artifacts/a6700-boot/analysis/cp-sa-block-9313/extract/`) [O, SHA-256 computed here]:

| File | Size | SHA-256 | First `u16` | Even-offset `0x003D` hits |
| --- | ---: | --- | ---: | ---: |
| `bonobo.bin` | 172,144 | `7d4e82856c57fef760e2254b194d0330a38180bdd397b4d3a19442243623d9e9` | `0x84F9` | 0 |
| `defdet.bin` | 5,242,880 | `fbd8f83be45ad25e38f435e1c4387612d673d7cc39b79cd1db6a0695312ab5ad` | `0x0019` | 25 |
| `psd.bin` | 2,895,872 | `b11a9b22ca7844a7adeb066745aa888aab2968d390bd128faa9fe4a82413edc5` | `0x4650` | 0 |
| `lensfile.bin` | 262,592 | `49a08398bd47b917bc54497f247ef19fcb77df593610aea15e4ae0c466e24824` | `0x0039` | 13 |
| `facedmy.bin` | 51,200 | `e1db981a5261c8eb234071bbfbd15116d3bfbb651e91dfc1175578adbf7ec1ba` | `0x2180` | 0 |
| `facerec0.bin` | 57,888 | `9a6e6f347b2446e1863a314ab5505949b9c7ef772b37ea9a5dcf20840f1aeefa` | `0x04FF` | 0 |
| `DmmCfg.bin` | 66,772 | `c71128d9d2737d8428c791700fa8c5808474d15a5895aa95195abf7bb3cb4982` | `0x0000` | 2 |

The extracted `bonobo.bin` is byte-identical to `nflasha3.bin ::/bonobo.bin` (same SHA-256)
[O]. The extracted `DmmCfg.bin` (66,772 B) is **not** the `/cp/DmmCfg.bin` (43,972 B,
`c1d7f0aa...`); its provenance is not established here and it does not affect the verdict [U].
`facedmy.bin` and `facerec0.bin` are not named by the manifest (section 2) [O].

## 2. The volume's placement manifest, decoded in full

The manifest is a run of `0x90`-byte records at file `0x14D248` inside block 1 (map B; block 0
spans `0..0xE3FFF`). The record layout is E9233 section 2.3: `+0x00 u32 addr_lo`, `+0x04 u32
space`, `+0x08 u32 limit_lo`, `+0x0C u32 space`, `+0x10 u32 field`, `+0x14..+0x16` zero,
`+0x17 u8 tail`, `+0x18` NUL-terminated name in a `0x78`-byte slot [O]. The bytes, the field
values and the `0x90` spacing are [O]; identifying this record run with E9233's manifest is [I],
from the identical record format and the exactly-one-record (`0x90`) contiguity between this
record and E9233's first record. Exact bytes of record 0 [O]:

```text
0x14d248: 00 90 13 09 08 00 00 00 ff 8f 17 09 08 00 00 00 03 00 00 00 00 00 00 05
0x14d260: 5c 73 61 62 69 6e 5c 69 64 74 5f 63 61 6d 2e 62 69 6e 00 ...
```

| # | file offset | name | load | limit | field | tail |
| ---: | --- | --- | --- | --- | ---: | ---: |
| 0 | `0x14D248` | `\sabin\idt_cam.bin` | `0x8_09139000` | `0x8_09178FFF` | 3 | `05` |
| 1 | `0x14D2D8` | `\bonobo.bin` | `0x8_09108000` | `0x8_09138FFF` | 3 | `05` |
| 2 | `0x14D368` | `\tomco.txt` | `0x8_00100000` | `0x8_00107FFF` | 8 | `07` |
| 3 | `0x14D3F8` | `\DmmCfg.bin` | `0x8_09A08E00` | `0x8_09A21DFF` | 8 | `05` |
| 4 | `0x14D488` | `\OldAmtCL.bin` | `0x8_08F80000` | `0x8_08FEDDCF` | 8 | `05` |
| 5 | `0x14D518` | `\SysSound.bin` | `0x8_099E8E00` | `0x8_09A08DFF` | 8 | `05` |
| 6 | `0x14D5A8` | `\cpapp-b.bin` | `0x8_00108000` | `0x8_00107FFF` | 8 | `81` |
| 7 | `0x14D638` | `\defdet.bin` | `0x8_09479000` | `0x8_09978FFF` | 2 | `05` |
| 8 | `0x14D6C8` | `\cpImg.dat` | `0x8_09179000` | `0x8_09478FFF` | 8 | `05` |
| 9 | `0x14D758` | `\psd.bin` | `0x8_08800000` | `0x8_08CFFFFF` | 2 | `05` |
| 10 | `0x14D7E8` | `\lensfile.bin` | `0x8_08D00000` | `0x8_08D7FFFF` | `0x12` | `05` |
| - | `0x14D878` | (zeroed terminator) | `0` | `0` | 0 | `00` |

Facts [O]:

1. The table has exactly 11 records; the next `0x90` slot at `0x14D878` is all zero. A candidate
   start one record earlier (`0x14D1B8`) does not parse (its "name" is the byte `0x08`), so
   `0x14D248` is the first record.
2. Record 0 assigns `\sabin\idt_cam.bin` to `[0x09139000, 0x09178FFF)`; record 1's `\bonobo.bin`
   ends at `0x09138FFF`, so the two reservations are exactly contiguous, and record 8's
   `\cpImg.dat` starts at `0x09179000`, exactly where record 0 ends. `0x09139000` is therefore a
   named file reservation, not a gap.
3. The address `0x09139000` is `0x40000` below `\cpImg.dat` and immediately above
   `\bonobo.bin`; the earlier reading of E9311 section 5 ("a 256 KiB address area between two
   placed files") is refined: there **is** a placed file there (`idt_cam.bin`).
4. No record is at `0x09139000` in block 0: the string `idt_cam` does not occur before `0xE4000`
   [O-neg]. The manifest is a block-1 (map-B) structure.

**Correction to E9233 section 2.3.** E9233 read ten records starting at `0x14D2D8`, because it
anchored on the `\DmmCfg.bin` record and assumed two predecessors. The actual first record is at
`0x14D248`; `\DmmCfg.bin` is the fourth (index 3), not the third. The ten records E9233 lists are
still correct as facts, only the table start and the count change.

## 3. The `0x003D` block is `sabin/idt_cam.bin`

`mdir -i artifacts/a6700-boot/images/nflasha3.bin ::/sabin` lists `IDT_CAM BIN 167312
2025-05-23 21:09 idt_cam.bin` [O]. `mcopy` of that file has SHA-256
`a418791bdaabde26582ff1ce3e3d2c68beb9282ba7da91d1ec14be73cd3d485b` and its first bytes are [O]:

```text
3d 00 3b b0 42 34 1f 00 06 00 10 40 50 09 00 00
c0 02 00 00 50 09 00 00 90 8d 02 00 80 8c 02 00
```

- First halfword `0x003D`; first word `0xB03B003D` = `{version 0x003D, 0xB03B}` [O].
- Words 6 and 7 are `0x00028D90` and `0x00028C80`; `0x28D90 = 167,312` is the file size [O].
  The header is therefore structured (size fields), not a bare version word [I].
- The verbatim head `3d 00 ...` is the exact bytes the resolver reads at `P` when
  `ldrh [P] == 0x003D` (E9301 section 2: `ldr r1,[P]`, then `ldrh r1,[P]`, `cmp r1,#0x3D`) [O
  for the bytes; I for the mapping to the resolver].

The `/system` scan (all files of `nflasha3.bin` copied with `mcopy -s`; first halfword and even
`0x003D` count) [O]:

| File | Size | First `u16` |
| --- | ---: | ---: |
| `sabin/idt_cam.bin` | 167,312 | **`0x003D`** |
| `bonobo.bin` | 172,144 | `0x84F9` |
| `av-cam.bin` | 13,805,416 | `0x0058` |
| `vmlinux.bin` | 6,610,952 | `0xC000` |
| `adam_app.bin` | 474,076 | `0xFF00` |
| `wole_app.bin` | 38,784 | `0x7BE0` |
| `initrd.img` | 5,218,304 | `0x0000` |
| `bt_firm.hcd` | 60,143 | `0xFC4C` |

`sabin/idt_cam.bin` is the **only** `/system` file whose first halfword is `0x003D`. The `/cp`
scan shows no file whose first halfword is `0x003D` (`cpapp-b.bin` `0x1004`, `DmmCfg.bin`
`0x0000`, `cpImg.dat` `0x5043`, `loader_spi.bin` `0x2FC1`, `MIS.bin` `0x494D`, `DGU.bin`
`0x0001`, `OldAmtCL.bin` `0x4949`, `SysSound.bin` `0x0217`, `mini_ldr.bin` `0x3081`,
`pcie_phy_fw.bin` `0x080E`, `tomco.txt` `0x545B`) [O].

## 4. The same address in the map-B resource item `0x7B`

The map-B resource block (file `0xE4000`+) carries item `0x00FA007B` at record
`00 00 1c 92 06 08`, `off24 0x6921C`, type 8, payload
`00 90 13 09 08 00 00 00` = `0x0000000809139000` at file `0x14D21C` [O, E9311 sections 3.2/8;
re-checked here]. That is the same address as manifest record 0 (`0x14D248 = 0x14D21C + 0x2C`).
Both structures are in block 1 (map B), and both name `0x09139000` [O]. The map-A block carries
the all-ones sentinel for this item (E9311 section 3.1) [O].

## 5. Verdict: found

**The `0x003D`-headed block is literally present in a firmware file the volume assigns to
`P = 0x09139000`.** [O] `sabin/idt_cam.bin` (167,312 B, `a418791b...`) has first halfword
`0x003D`, and the volume's own placement manifest (map-B record at file `0x14D248`) assigns it
to `0x8_09139000`; the map-B resource item `0x7B` points at the same address. The file is on the
`/system` partition (`nflasha3.bin ::/sabin/idt_cam.bin`), not in the CP image - which is why
the Ghidra `read_memory` of `0x09139000` fails and why the E9301/E9306/E9308/E9309 store
searches found nothing [I].

This refines, without contradicting, E9311 section 9 ("the `0x3D` block is a runtime
producer"): the block is a **preload the loader places in CP DRAM**, so in the emulator it must
be supplied as a preload at `0x09139000`, not waited for as a CP store and not carried by a BK4
payload. The overlay of E9312 (`V = 0x8_09139000`) plus a preload of `idt_cam.bin` at
`0x09139000` is the complete input pair for the `0x7B` consumer.

What this does **not** settle [U]:

1. Whether the shipped AArch64 loader actually consumes this manifest. E9233 records that the
   captured loaders never read `Backup.bin`; the manifest is a loader-side table in the volume,
   and its consumption is not measured here.
2. The `FUN_005F278C` gate for `0x09139000` (walk returns 0, output bit 2 clear) is still
   unmeasured, as in E9311 Q3.
3. The `0x003D` field's meaning. The header shape (`0x003D` + size words) is consistent with an
   IDT SA-version block (E9309 section 8), but no second measured block confirms the field.
4. Why the extracted candidate set did not include `idt_cam.bin`: the previous agent derived it
   from E9233's manifest, which starts one record late (section 2).

## 6. Checks and file scan notes

- The manifest parse is a plain Python `struct.unpack_from` walk (`<II` at `+0x00`/`+0x08`,
  `<I` at `+0x10`, name at `+0x18`), not a fixture: every record is read from the pinned
  `Backup.bin` [O].
- The `u16 0x003D` scan is even-offset only (the resolver reads a halfword at a 2-aligned `P`)
  [O].
- The `mtools` `mdir`/`mcopy` calls never write the partition images (`-o` overwrites only the
  destination temp file) [O].
- Ghidra `read_memory 0x09139000` returns
  `{"error":"read memory failed: Unable to read bytes at ram:09139000"}`; `get_metadata` =
  `cpapp-b.bin`, `ARM:LE:32:v7`; `get_change_token` =
  `1796058712823:83c207be:577`, `unsaved_changes: false` [O].

## 7. Commands

```sh
cd "$(git rev-parse --show-toplevel)"
A=artifacts/a6700-boot

# volume manifest
python3 - <<'PY'
import struct
b=open('artifacts/a6700-boot/run/fat/Backup.bin','rb').read()
for off in range(0x14d248, 0x14d878, 0x90):
    a,s=struct.unpack_from('<II',b,off); l,s2=struct.unpack_from('<II',b,off+8)
    f=struct.unpack_from('<I',b,off+0x10)[0]
    name=b[off+0x18:off+0x18+0x78].split(b'\x00')[0].decode()
    print(f'0x{off:x} load=0x{s:x}_{a:08x} lim=0x{s2:x}_{l:08x} field={f} name={name!r}')
PY

# /system and /cp files
mdir -i $A/images/nflasha3.bin ::/sabin
mdir -i $A/images/nflasha8.bin ::/
T=$(mktemp -d)
mcopy -o -i $A/images/nflasha3.bin ::/sabin/idt_cam.bin "$T/idt_cam.bin"
shasum -a 256 "$T/idt_cam.bin"; xxd -l 32 "$T/idt_cam.bin"
rm -rf "$T"

# read-only Ghidra
curl -s "http://127.0.0.1:8089/get_metadata?program=/cp/cpapp-b.bin"
curl -s "http://127.0.0.1:8089/get_change_token?program=/cp/cpapp-b.bin"
curl -s "http://127.0.0.1:8089/read_memory?program=/cp/cpapp-b.bin&address=0x09139000&length=16"
```

Not run: no QEMU, no store watch for `0x09139000..+0x10` (E9311 section 13 - superseded by this
record's finding), no camera/USB/SD/`/dev/mem`, no Ghidra write, no `knowledge_map build`.

## 8. Limits

- `Backup.bin` is the captured stock volume, not the retail unit's live state. The retail
  placement could differ; only the captured volume is measured (E9311 Q1 stays [U]).
- The manifest's field/tail bytes are not decoded; the `load`/`limit` pair is the only structure
  used. The `\cpapp-b.bin` record's limit (`0x00107FFF`, below its load) is the same anomaly as
  in E9233's table and is not resolved here.
- `sabin/idt_cam.bin` is read from the FAT image, which can be re-damaged by a raw boot
  (E9209 section 1); the `nflasha3.bin` file checked here is the pinned capture. Its SHA-256 is
  recorded so a later re-read can be compared.
- The extracted `DmmCfg.bin` (66,772 B) does not match `/cp/DmmCfg.bin` (43,972 B); its source
  is [U] and it is not used for any claim.
- Whether the real loader consumes the manifest is [U] (section 5); the record therefore states
  a volume fact and a file fact, not a hardware placement.

## 9. Next boundary

The file-first route is answered: the block is `sabin/idt_cam.bin` at `0x8_09139000`. The next
step is a **preload experiment** (separate go-ahead): supply `idt_cam.bin` at `0x09139000` in CP
DRAM together with the E9312 6C+7B overlay, and observe (a) whether `FUN_005F278C` accepts
`0x09139000`, (b) that the resolver reads `0x003D` and returns 1, and (c) that the IDT TOP gate
`0x17AF0D8` becomes 1 and `CAM_INIT` proceeds past `Init_Biz`. That run is not made here. The
store watch for `0x09139000..+0x10` proposed by E9311 section 13 is **not needed** and was not
run: the block is a preload, not a store.
