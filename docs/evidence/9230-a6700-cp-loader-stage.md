# E9230 - A6700 CP loader stage: containers, load addresses and the unit-config payload

Date: 2026-11-30. Static analysis; the runtime numbers cited in §5, §7 and §9 are
read from E9218's observer-free QEMU receipts (`cp-run-036..044`, `cp-run-046`)
and were not re-run for this report. No camera, USB, SD, `/dev/mem` or QEMU
process was started here. Continues E9217 / map frontier F13, and supersedes the
E9217 statements corrected in §9. Labels: **[O]** observed in the bytes or in a
decompiled/disassembled instruction; **[I]** inference from observed bytes;
**[A]** assumption (a chosen value, not derived); **[U]** unknown.

Inputs (all under `artifacts/a6700-boot/`, git-ignored):

| input | size | SHA-256 |
| --- | --- | --- |
| `cp-fw/loader_spi.bin` | 39,184 (`0x9910`) | `314d372d0d2b9883c3b9dc04b40389edb3100e6d5ef529633cc427c3d0cab72e` |
| `cp-fw/mini_ldr.bin` | 40,752 (`0x9f30`) | `3e774b77605b2ca392e30b5b2d103700426f8e72df54bece2162e629cc8dd05c` |
| `cp-fw/DGU.bin_` | 24,336 (`0x5f10`) | `39eeb6d572a060149194463507800ed66b866a20dceb8ed49b01a04eb6fb2ba7` |
| `cp-fw/MIS.bin` | 119,296 (`0x1d200`) | `4cd3e9bc3a0a4aec4793bff77e7ca4dccdba8637212cd632cdc5ecbe550daf98` |
| `cp-fw/DmmCfg.bin` | 43,972 (`0xabc4`) | `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `cp-fw/cpImg.dat` | 1,885,696 (`0x1cc600`) | `2f4dec597fed9efaf577302bccb53f2ed9bd0bd591948ab8750f71afc44b50e6` |
| `cp-fw/OldAmtCL.bin` | 161,766 (`0x277e6`) | `40d17dbba34f0a31d281db4b487ece12b9d518838faa26afca5f7fdb83d3062e` |
| `cp-fw/SysSound.bin` | 41,792 (`0xa340`) | `b60c99ceffe4ec1f0b6eee90b4449eecbcc7a7fc3603b046ce26162ad7a53cad` |
| `cp-fw/pcie_phy_fw.bin` | 16,384 (`0x4000`) | `963669fdc92d57141fa41095ecd7c5a1b972162d2e699a702ebfc8b6c1ef64dc` |
| `cp-fw/cpapp-b.bin` | 17,892,024 (`0x11102b8`) | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `cp-fw/tomco.txt` | 741 | `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| `images/nflasha8.bin` | 25,008,128 (`0x17d8000`) | `f12fa3699da841786b9d55314c7e05c8fa27c2d1b60a0274e40026b4399a91ed` |

Tooling: `python -m tools.research.cp_loader` (new, read-only, header/record
extraction), capstone 5.0.7 from `~/qemu-a6700-build/venv/bin/python` for
`CS_ARCH_ARM64` on the AArch64 images and `CS_ARCH_ARM`/`CS_MODE_THUMB` for
`cpapp-b.bin`, and the shared Ghidra program `/cp/cpapp-b.bin` over
`http://127.0.0.1:8089` (read-only `get_functions`/`get_xrefs_*`). The Ghidra
program was not modified. Receipts: `artifacts/a6700-boot/analysis/cp-loader/`
(`measure.txt` plus extracted slices, §8).

## 1. The volume that holds the CP firmware [O]

`artifacts/a6700-boot/images/nflasha8.bin` is a FAT12 volume (boot sector
`EB 3C 90 6D 6B 66 73`/`mkfs.fat`, `NO NAME`, 512-byte sectors, 32
sectors/cluster, 32 reserved sectors, 2 FATs × 32 sectors, 512 root entries,
48,844 total sectors). Its root directory at file offset `0xc000` lists exactly
the eleven `cp-fw/` files, so every payload below is a file of this volume and
its partition offset is reproducible:

| directory entry | cluster | size | partition offset | `cp-fw/` file |
| --- | --- | --- | --- | --- |
| `DGU.BIN` | 3 | 24,336 | `0x014000` | `DGU.bin_` |
| `DMMCFG.BIN` | 5 | 43,972 | `0x01c000` | `DmmCfg.bin` |
| `MIS.BIN` | 8 | 119,296 | `0x028000` | `MIS.bin` |
| `OLDAMTCL.BIN` | 16 | 161,766 | `0x048000` | `OldAmtCL.bin` |
| `SYSSOUND.BIN` | 26 | 41,792 | `0x070000` | `SysSound.bin` |
| `CPIMG.DAT` | 29 | 1,885,696 | `0x07c000` | `cpImg.dat` |
| `CPAPP-B.BIN` | 145 | 17,892,024 | `0x24c000` | `cpapp-b.bin` |
| `LOADER~1.BIN` | 1238 | 39,184 | `0x1360000` | `loader_spi.bin` |
| `MINI_LDR.BIN` | 1241 | 40,752 | `0x136c000` | `mini_ldr.bin` |
| `PCIE_P~1.BIN` | 1244 | 16,384 | `0x1378000` | `pcie_phy_fw.bin` |
| `TOMCO.TXT` | 1245 | 741 | `0x137c000` | `tomco.txt` |

There is no `nor_ldr.img` or `EXBL` file in this volume [O]: the only `EXBL`
magic in the repository belongs to the A6400 `nflashaB0` dump
(`docs/evidence/0415-nflasha-boot-decode-and-full-emulation-roadmap.md` §2), and
none of the eleven files contains it. The CP boot set instead describes itself
with the per-file headers in §3 and the RAM record table in §4. The phrase
"`nor_ldr.img`/EXBL" in E9217 §1.6 is [I] (an analogy with the A6400), not a
container found on the CP volume.

## 2. Image bases: three independent measurements [O]

Every absolute pointer in the two AArch64 loaders lands inside the file only for
one base, and the end-of-image literal equals `base + file_size` exactly:

| image | base | proof |
| --- | --- | --- |
| `loader_spi.bin` | `0xFE049000` | (a) the pointer table at file `0x9318` holds `0xFE051E6D…0xFE051E92`, which are file `0x8E6D…0x8E92` = the strings `MEM32 `, ` MEM64 `, ` I/O `, ` MEM32P`, `PCIe_I`, ` MEM64P`; (b) literal `0xFE052910` (file `0x1570`) = base + `0x9910` = end of image = start of BSS; (c) VBAR literal `0xFE04F800` (file `0x5f8`) = base + `0x6800`, where a 16-entry `b <imm26>` table sits (only exact 16/16 match in the file) |
| `mini_ldr.bin` | `0xFE0A4000` | (a) the pointer table at file `0x5dd0` holds `0xFE0A9915…0xFE0A993A` = file `0x5915…0x593A` = the same six BAR-type strings; (b) literal `0xFE0ADF30` (file `0x5e38`) = base + `0x9f30` = end of image; (c) VBAR literal `0xFE0A4800` (file `0x610`) = base + `0x800` = the 16-entry vector table |
| `DGU.bin_` | `0xFE040800` [I] | the 52 distinct `0xFE04xxxx` literals in the table at file `0x5200..0x55F0` are function pointers only under this base: 23/52 land on a stack-frame prologue (`stp`/`str … [sp,#-N]!` or `sub sp,sp`) versus **0/52** under `0xFE040000`. Independently, A6400 `EXBL` record 1 (`start`=4, `size`=`0x14`) has `load`=`entry`=`0xFE040800` (E0415 §2.2) |

The two loaders share one skeleton: identical EL3/EL2 setup, `scr_el3 = 0x481`,
`cntfrq_el0 = 0x1E8480` (2 MHz), stack top `0xFE160000 - core*0x10000`,
identity page tables built at `0xFE200000` for `0xFE000000`/`0xFE180000`/
`0xFE200000`/`0xFE400000`/`0xFE600000`, core-release mailbox at `0xFE005000`
(entry `0x4f8` written to `+0/+4/+8`, bytes `+0xd..+0xf` cleared, `dsb sy`,
`sev`), and a first sequence entry literally named `CM:ldr_common_` [O].

## 3. Per-file structure

### 3.1 `loader_spi.bin` — the stage that loads DGU/MIS and enters cpapp

| property | value |
| --- | --- |
| magic / form | none; raw AArch64 EL3 image, first word `ldr x1,#0x5f8` (`c12f0058`) [O] |
| size | 39,184 (`0x9910`) [O] |
| SHA-256 | `314d372d…cab72e` [O] |
| load base | `0xFE049000` (link base; §2) [O] |
| entry | `0xFE049000` (file 0); it falls through the EL3 prologue into `bl 0x97c` (core id) at file `0x9c` [O] |
| vector table | `0xFE04F800` = file `0x6800`, 16 × `0x80` [O] |
| page tables | `ttbr0_el3 = 0xFE049230` (file `0x618`), `0xFE049470` (file `0x620`), `tcr_el3 = 0x122520` [O] |
| boot sequence table | file `0x9748`, 13 × `0x20` = `{u64 func; u64 arg; char name[16]}`, ends with `func = 0` / `"end on seq tbl"`; run by `FUN_00621C` from `FUN_005A28` with context `0x9ab0` [O] |
| strings | `"SPI Loader Ver.00.16 (May 21 2020 21:28:44)"` at file `0x9341`; `"LDR:ldr_jump_to_kernel addr=0x%lX"` at `0x8318`; `"LD3:%s done:%lu us"` at `0x84e6`; `"LDR:COPY MIS TRNG DATA @0x%p -> @0x%p"` at `0x84b4` [O] |
| reads | 6 × `0x40` record table at `0xFE040050`, LBK table via `[0xFE040110]`, MIS buffer via `[0xFE0400D0]`, load callback via `[0xFE040090]` (§4) [O] |
| loads / jumps | the MIS sub-images through the callback; finally `eret` to AArch32 SVC at `0x00108000` (§4.3) [O] |

Boot sequence (file offset → function → log name) [O], from
`python -m tools.research.cp_loader seq`:

| # | entry | function | arg | name |
| --- | --- | --- | --- | --- |
| 0 | `0x9748` | `0xFE04CE08` | 0 | `CM:ldr_common_` |
| 1 | `0x9768` | `0xFE04D0B0` | 0 | `Load LBkup` |
| 2 | `0x9788` | `0xFE04CCDC` | `0x8000` | `Init DbgLv` |
| 3 | `0x97a8` | `0xFE04CEAC` | 0 | `Disp Ldr ver` |
| 4 | `0x97c8` | `0xFE04CFCC` | 0 | `CM:PCIe Setup` |
| 5 | `0x97e8` | `0xFE04CE44` | 0 | `CM:ddr_wake` |
| 6 | `0x9808` | `0xFE04CEDC` | 0 | `CM:NOR Init` |
| 7 | `0x9828` | `0xFE04CF0C` | 0 | `PCIe Clear Sig` |
| 8 | `0x9848` | `0xFE04CF28` | 1 | `PCIE sns state` |
| 9 | `0x9868` | `0xFE04CFEC` | 0 | `CM:EP Set STBY` |
| 10 | `0x9888` | `0xFE04E7F0` | `0x8000` | `Cpy TRNG data` |
| 11 | `0x98a8` | `0xFE04D034` | 1 | `CM:wait com fin` |
| 12 | `0x98c8` | 0 | `0x8000` | `end on seq tbl` |

The table's `arg` is tested by `FUN_00621C` together with flag bit 0 and bit 15
of the entry's `+0x08` word (`tbnz w8,#1` skips, `tbz w8,#0xf` runs), and each
step is logged as `LD3:<name> done|cont|skip:<us>` [O].

### 3.2 `mini_ldr.bin` — the PCIe-PHY/ADC build of the same skeleton

| property | value |
| --- | --- |
| magic / form | none; raw AArch64 EL3 image, first word `ldr x1,#0x610` (`81300058`) [O] |
| size | 40,752 (`0x9f30`) [O] |
| SHA-256 | `3e774b77…8dd05c` [O] |
| load base | `0xFE0A4000` (§2) [O] |
| entry | `0xFE0A4000` (file 0) [O] |
| vector table | `0xFE0A4800` = file `0x800` [O] |
| page tables | `0xFE0A4230`, `0xFE0A4488` [O] |
| embedded payload | file `0x5f00..0x9f00` = 16,384 bytes, **byte-identical to `pcie_phy_fw.bin`**; a `0x30`-byte descriptor sits at file `0x9f00` (VA `0xFE0ADF00`): `{u32 size = 0x4000; u32 0; char* "PCIe_I" = 0xFE0A9933; u32 0; u32 4; u32 0xF6400000; u32 0xF11C0000}` [O for bytes, I for field meanings] |
| descriptor builder | file `0x36f0`: `adrp x8,#0x9000; ldr w8,[x8,#0xf00]` (the size at image end), `adrp x9,#0x5000; add x9,x9,#0xf00` (the blob), `stp x9,x8,[x19,#0xd0]` [O] |
| strings | `"MINI Loader Ver.00.02 (Feb 10 2022 22:54:31)"` at file `0x5df9`; `"[PCIe] [INFO] Start to load FW, data count = %d DWORD"` at `0x5752`; ADC conversion strings at `0x5515..0x5666` [O] |
| reads / loads | no `MIS_HEAD` handling and no `0x00108000` jump [O]; it streams the embedded `{reg,value}` list at `0xF11C0000` (PHY) / `0xF6400000` (controller) per the descriptor [I] |

`pcie_phy_fw.bin` is therefore a **duplicate** of bytes already inside
`mini_ldr.bin` [O]. E9217's "PCIe PHY to `0xFE0A0000`" is [I]: `0xFE0A0000` is
exactly `mini_ldr` base − `0x4000`, i.e. the 16 KiB immediately below the mini
loader, and no instruction in either loader materialises the literal
`0xFE0A0000` [O: absence]. A staging copy of the embedded blob to
`0xFE0A0000..0xFE0A3FFF` is plausible but unproven.

### 3.3 `DGU.bin_` — AArch64 DDR initialiser

| property | value |
| --- | --- |
| magic / form | none; first word `0x14000001` = `b #4` (branches over itself to the prologue at file `4`, `stp x30,x23,[sp,#-0x10]!`) [O] |
| size | 24,336 (`0x5f10`) [O] |
| SHA-256 | `39eeb6d5…6fb2ba7` [O] |
| load base / entry | `0xFE040800` [I] (§2), entry = base (the `b #4` lands at base+4) [O] |
| identity | strings `"DGU A-35 for "`, `"(C)2019 Sony Corp. DIG/PD1/SD1"`, `"V81.00.17"`, `">DGU_PASS<"`, `"ipsx_ddrPhy_wkarnd"`, `"fail_stop_mode"` at file `0x5aa1..0x5ded` [O] |
| dispatch table | file `0x5200..0x55f0`: 75 words, 52 distinct `0xFE040cbc..0xFE044324` function pointers [O] |
| what it does | LPDDR4/5 PHY training, register write/verify/poll primitives (`writeL`, `verifyL`, `poll time[uS]`, `ExpData`/`ErrData`, `call exec`) [O]; consumes the `MIS.bin` parameter blobs [I] |

`DGU.bin_` ends at `0xFE046710`, so the 2 KiB at `0xFE048800` (E9217's
"`LdrBkup`") and the loader at `0xFE049000` do not overlap it [I].

### 3.4 `MIS.bin` — `MIS_HEAD` multi-image parameters

| property | value |
| --- | --- |
| magic | `4d 49 53 5f 48 45 41 44` = `"MIS_HEAD"` (8 bytes at +0x00) [O] |
| size | 119,296 (`0x1d200`), equal to header `+0x08` [O] |
| SHA-256 | `4cd3e9bc…550daf98` [O] |
| header layout | `+0x00` magic[8]; `+0x08 u32 total_size` = `0x1d200`; `+0x0c u32 base` = `0xFE080000`; `+0x10 u16 0`; `+0x12 s16 count` = 3; `+0x14 u32 offset[count]` [O] |
| record table | `offset[3]` = `0x00000a00`, `0x0000c200`, `0x00013200`; the loader adds each to `base` [O] |
| load address(es) | `0xFE080A00` (0xB800 B → `0xFE08C200`), `0xFE08C200` (0x7000 B → `0xFE093200`), `0xFE093200` (0xA000 B → `0xFE09D200`) [O for the arithmetic, I for the last end] |
| entry | none — all three blobs are data, not code (`0x00010001`-heavy parameter tables); `MIS.bin` contains no instruction stream at its offset array [O] |
| header field `+0x08` | the *source* of E9217's `0xFE080000` MIS address [O] |

The dispatcher that consumes this header is at `loader_spi.bin` file `0x4280`
[O]:

```
FUN_004280(mode=w0, cb=x1, buf=x2)
  memcmp(buf, "MIS_HEAD", 8)                    ; file 0x42a0/0x42ac
  if equal: ldrh w8,[buf,#0x12]                 ; count
            if w8 != 0:
              name = mode==0 ? "COLD" : (mode==0xf ? "HOT " : "TRNG")
              for i in 0..count-1:
                 dst = [buf,#0xc] + [buf, (i<<2), #0x14]   ; base + offset[i]
                 "DGU:Jump DGU[%s]" name
                 w0 = mode, w1 = dst;  blr cb
                 on error: "DGU_E:Jump DGU[%lX(%d/%lX)]:%X"
              "DGU:Done DGU, MIS %dfiles." i
  else: "DGU_E:MIS Ver check error."            ; file 0x4260
```

It also recognises the markers `"HOT "`, `"600002"`, `"600003"`, `"600004"` at
`buf+0x123` (file `0x4330..0x4400`), i.e. a boot-mode record inside the same
buffer [O].

### 3.5 `DmmCfg.bin` — the `0x50` block / `0x14` record config stream

| property | value |
| --- | --- |
| magic / form | none; `0x50`-byte block header, then `0x14`-byte records, `0xFFFFFFFF` record terminator, `0xFFFFFFFF` block terminator (§ below) [O] |
| size | 43,972 (`0xabc4`) [O] |
| SHA-256 | `c1d7f0aa…4fba65cd` [O] |
| blocks | 177 (index `0` then `1..176`, strictly monotonic), 1027 records, all record ids `< 0x900` [O] |
| section terminators | `+0x140` and `+0x95b0` [O] |
| parsed extent | `0x000..0x9600`; the walk stops because the word at `0x9600+0xc` is `0xffffffff`, i.e. the next `0x50` window is not a block [O] |
| tail | `0x9600..0xab90`: 345 rows of `0x10`, each `{u32,u32,u32,0xFFFFFFFF}` [O shape, U meaning] |
| trailer | `0xab98`: `"for ilc8g8g26m-ipsxcp    2025/01/16 15:20:57"` (44 bytes) [O] |
| block header fields | `+0x00 u32`, `+0x04 u16`, `+0x06 u16`, `+0x08 u32 id` (`0xFFFFFFFF` = section end), `+0x0c u32 index` (`< 0x401`), `+0x10..0x4f` copied to RAM [O] |
| record fields | `+0x00 u32`, `+0x04 u32`, `+0x08 u32 id` (`< 0x900`, `0xFFFFFFFF` = terminator), `+0x0c u32`, `+0x10 u32 flags` (bit 30 set ⇒ id appended to a 32-entry list at `0x0257B704`) [O] |

This is the exact grammar of `FUN_00C00FA8` (E9217 §1.5) — the parser reads a
`0x50` block, then `0x14` records until `id == 0xffffffff`, then the next block,
and switches to its second table (`0x023A3D00`) when it meets a *block* whose id
is `0xffffffff`. `DmmCfg.bin` has that shape twice: block 0 (11 records) →
terminator at `0x140` → blocks 1..176 → terminator at `0x95B0` [O].

Sample records [O]:

```
block @0x000000 id 0x0000 index 0   f10 0x00000100   11 records
  rec 0x000050: 10000000 00080014 0000001f 04200000 00000001   (id 0x01f)
  rec 0x000064: 14200000 00080014 0000000f 04b00000 00000001   (id 0x00f)
  rec 0x000078: 18d00000 00080014 00000020 02b00000 00000001   (id 0x020)
block @0x000190 id 0x001f index 1   f10 0x01010101  112 records
block @0x009538 id 0x0671 index 176 f10 0x01010101    1 record
terminator @0x00012c: 00000000 00000000 ffffffff ffffffff 00000001
```

### 3.6 `cpImg.dat` — the `CPIR` bitmap database

| property | value |
| --- | --- |
| magic | `43 50 49 52` = `"CPIR"` [O] |
| size | 1,885,696 (`0x1cc600`), equal to header `+0x08` [O] |
| SHA-256 | `2f4dec59…44b50e6` [O] |
| header | `+0x00` magic; `+0x04 u16 major=1, u16 minor=0`; `+0x08 u32 total_size`; `+0x0c u32 table_offset = 0x1c`; `+0x10 u32 record_size = 0x14`; `+0x14 u16 count = 552`; `+0x16 u16 0`; `+0x18 u32 gap = 4` [O, fields confirmed by `FUN_00563B9C`] |
| record table | `0x1c .. 0x2b40`, 552 × `0x14`: `{u32 size; u16 w; u16 h; u32 f8; u32 f12; u32 f16}` [O for size/w/h, U for the last three] |
| payload | `0x2b40 .. 0x1cc600`; Σ sizes = `0x1c9ac0` = file size − `0x2b40` exactly (self-check) [O] |
| load address | [U] — carried as a 64-bit "image address" that cpapp fetches from resource id `0xFA0191` (§5) |
| entry | none; 552 bitmap descriptors (`32×20` up to `302×212`) created by `FUN_00562D10` into `0x01FE1098` [O] |

The reader is `FUN_00563B9C` = `CpIrmInitialize` [O]:

```
memcmp(base, "CPIR", 4)                       ; magic at 0x00563D64
version  = u16[+4], u16[+6]                   ; "[%s]database file version %d.%d"
size     = u32[+8]                            ; "[%s]database file size overflow"
table    = map(base + u32[+0xc])              ; _DAT_019ca5d8
count    = u16[+0x14]                         ; _DAT_019ca5e0
cursor   = base + u32[+0xc] + u32[+0x10]*count + u32[+0x18]
for i: create_bitmap(cursor, rec.size, rec.w, rec.h, 0, dst + i*0x28)
       cursor += rec[0]                       ; rec[0] is the payload length
```

and it is called from `FUN_0062E816` = `__AppConfig__initializeAppConfig__` as
`CpIrmInitialize(base64, size64, 0x01FE1098, 0x228)` — `0x228` = 552 = this
container's record count [O].

### 3.7 `OldAmtCL.bin`, `SysSound.bin`, `pcie_phy_fw.bin`, `cpapp-b.bin`

| file | structure |
| --- | --- |
| `OldAmtCL.bin` | magic `49 49 00 01`, then `{u16 0x20, u16 0x80}`, then 8-byte records from `0x08` (`20,219` of them): `{u16 id; u16 kind; u32 value}`, values `0x108, 0x208, 0x308…` stepping by `0x100`; ASCII fragments `"\"%(+.147"`, `"!&*-0358:"`. Semantics [U] (looks like a per-index calibration/level table) [O for layout] |
| `SysSound.bin` | no magic; 41,792 bytes with 255 distinct byte values, entropy-like head `17 02 f4 0a 00 f3 0e 04`; encoded audio [U] |
| `pcie_phy_fw.bin` | 16,384 bytes of `{u32 reg, u32 value}` pairs (`{0x80e,0xffff}, {0x80f,0xffff}, {0x1ae,0}, {0x33c,1}, …`); byte-identical to `mini_ldr.bin[0x5f00:0x9f00]` [O] |
| `cpapp-b.bin` | flat ARM32/Thumb-2 image, base `0x108000`, 17,892,024 bytes = VA `0x108000..0x12182B8`; entry `0x108000` (`ldr r1,[pc,#4]; add r1,r1,#4; mov pc,r1` mode switch) [O] |

## 4. The record copy path and where every address comes from

### 4.1 The RAM record table at `0xFE040000` [O]

`loader_spi.bin` never writes this area; it only reads it. Two accessors:

```
FUN_005470(i)        ; file 0x5470
  if i-1 > 5 -> error "LDR_E:..." (0x8548)
  return u32[0xFE040050 + (i-1)*0x40]

FUN_0054B4()         ; file 0x54b4
  return u32[0xFE040110]          ; = FUN_005470(4)
```

so the table is six `0x40`-byte records at `0xFE040050 .. 0xFE0401CF`, and
`0xFE040000..0xFE04004F` is never read by this image [O: absence].
Accessor index 2 yields a **copy routine**, index 3 a buffer that holds a
`MIS_HEAD`, index 4 the LBK table:

```
FUN_004588:                          ; file 0x4588
  x19 = FUN_005470(2)                ; u32 at 0xFE040090  -> callback
  x2  = FUN_005470(3)                ; u32 at 0xFE0400D0  -> MIS header buffer
  FUN_004280(mode=0x10, cb=x19, buf=x2)
```

The LBK table (`FUN_0056D8`, file `0x56d8`) is `{u32 ?; u32 count; {u32 id;
u32 offset; u32 length} × count}` starting at `*0xFE040110 + 8`, guarded by a
mode word at `0xFE26C300` (`0` → `"LBK_E:No Bkup"`, `4` → table path, otherwise
`FUN_002474`), and copies `length` bytes from `table + offset` to the caller's
destination [O]. The loader calls it with ids `0x510003`, `0x510006`,
`0x510001`, `0x51002f`, `0x51002d`, `0x510000` … — the same id namespace as the
`LBK_LIST` string at file `0x94b0` (66 ids: `0x510015`, `0x92003f`, `0xf900d4`,
`0xfa0033`, `0xfa016d`, `0xfa016e`, `0x5d000b`, …) [O].

**Consequence for F13:** the *contents* of `0xFE040000..0xFE0401CF` and of the
tables they point to are produced by a stage that is not on this volume. What
`loader_spi` proves is only their shape: six `0x40` records of `u32` pointers, an
LBK table of `{id,offset,length}` with a `u32` count at `+4`, and a `MIS_HEAD`
buffer. Their values are [U].

### 4.2 The MIS path and the TRNG copy [O]

* `FUN_004588` → `FUN_004280(0x10, cb, mis_buf)`; the dispatcher iterates
  `count = s16[mis_buf+0x12]`, computes `dst = u32[mis_buf+0xc] +
  u32[mis_buf+0x14+4i]` and calls `cb(0x10, dst)`. With `MIS.bin` that is
  `0xFE080A00`, `0xFE08C200`, `0xFE093200`.
* `FUN_0057F0` ("`Cpy TRNG data`", seq entry 10): `rec = FUN_005470(3)`
  (`0xFE0400D0`); `src = [rec+0xc] + [rec+0x140]`, `len = [rec+0x144]`,
  `dst = 0x8_03E210FC` (built at file `0x580c`: `mov x0,#0x10fc; movk
  x0,#0x3e2,lsl16; movk x0,#8,lsl32`), then `memcpy`. The `0x8_…` destination is
  a segmented 64-bit image address; through the cpapp window table
  (`0x8_00000000 → 0`, length `0x80000000`) it is PA `0x03E210FC` [O for the
  instructions, I for the mapping].

### 4.3 The hand-off to cpapp [O]

```
FUN_005A28:  build context 0x9ab0, run seq table 0x9748 (FUN_00621C)
             if ok:  log(2, "LDR:ldr_jump_to_kernel addr=0x%lX", 0x00108000)
                     w9 = 0xFE005000; w8 = 0x4f8
                     [w9]=[w9+4]=[w9+8]=w8; [w9+0xd..0xf]=0; dsb sy; sev
                     FUN_003CA8(x0=0x00108000, x1=bit3(context+0x238))

FUN_003CA8:  if x1: mdcr_el3 |= 0xc000
             scr_el3 = 0x30          ; RW=0 -> lower EL is AArch32
             daif = 0x300; daifclr #3
             spsr_el3 = 0x13         ; AArch32 SVC mode
             elr_el3  = x0           ; 0x00108000
             eret
```

`0x00108000` is a hard-coded immediate (`mov w2,#0x8000; movk w2,#0x10,lsl16`
at file `0x5a60/0x5a6c`), i.e. the loader — not the machine scaffold — is the
component that decides the cpapp entry [O].

## 5. The unit-config boundary, restated with the container and runtime evidence

E9217 §1.5's parser description stands. Its claim that the resource map is
unfilled `.bss`/loader data does **not**: the maps are written by `cpapp-b.bin`
itself during `BACKUP_INIT`, and both are present in the stock run. Details:

1. **`0xFA0182` is a 32-bit resource id, not an address** [O]. It is built as
   `movw r0,#0x182` (`0x00591F0E`) + `movt r0,#0xFA` (`0x00591F14`) and passed
   to `FUN_00BCCEDA`. Ghidra renders it as `s_…_00fa0164 + 0x1e` only because a
   string symbol happens to cover `0xFA0164`; the id appears as a literal
   `u32 0x00FA0182` in **none** of the eleven files [O].
2. **The registry is two three-word maps of pointer variables** [O].
   `FUN_00BCD466` reads `[0x019CA35C]` (map A) and `[0x019CA360]`/`[0x019CA364]`;
   `FUN_00BCD6F6`/`0x726`/`0x74E` read the same three. Layout, read from the
   code (`0x00BCD466..0x00BCD4A4`): the table base's four bytes at `+0x10` are
   the entry count; `+0x100` starts the per-page descriptors
   `{u16 count; s32 delta}` (6 bytes each); `base + 6*count` starts the flat
   entries `{u16 idx; s32 value}` (6 bytes each).
   The writer is `FUN_00551F48` (Thumb, entry `0x551F48`; `push {r7,lr}`), which
   first validates a 3-byte tag at `r0+0x0c` against the inline `"BK2"`/`"BK3"`/
   `"BK4"` strings, then stores [O]:

   ```
   0x551f60: str r0,[0x019CA35C]        ; map A base
   0x551f86: str r0+0x100,[0x019CA360]  ; page descriptors
   0x551fae: str r0+6*count,[0x019CA364] ; entries, count = u32[base+0x10]
   ```

   It is called at `0x551C72` with `r0 = 0x04000000` (the BK4 file loaded at
   PA `0x04000000`); `FUN_00551FBC`, called at `0x551CA0` with the next BK4
   block, writes the second map at `0x019CA368/0x019CA36C/0x019CA370` [O; caller
   addresses and file base from E9218 §2, `cp-run-036`]. Measured at runtime
   (`cp-run-036`, `cp-run-037`): map A =
   `0x04000000 / 0x04000100 / 0x04001432` (`0x04000100 + 6*0x333`), map B =
   `0x040E4000 / 0x040E4100 / 0x040E5432` [O].

   **Tooling note:** the shared Ghidra program records only the seven READ
   references to `0x019CA35C` and `get_functions?address=0x00551F4C` answers
   "Function not found" — the writer sits in a region the shared program has
   not turned into a function, which is why E9217 concluded "nothing in
   `cpapp-b.bin` fills them". Check such claims with a raw `movw/movt` scan or
   `disassemble` on the bytes, not only with the xref table.
3. **`dmm_module_GetConfigData` is a sequential stream reader** [O]: the 4-entry
   window table at `0x00CD0960` (bytes at `cpapp-b.bin` file `0xBC8960`,
   unchanged at runtime per `cp-run-036`):

   ```
   0xCD0960: start 0x00000005_00000000  dst 0x00000000_80000000  +0x10 0x80000000  len 0x00000000_7E000000
   0xCD0980: start 0x00000008_00000000  dst 0x00000000_00000000  +0x10 0x00000000  len 0x00000000_80000000
   0xCD09A0: start 0x00000000_FE000000  dst 0x00000000_FE000000  +0x10 0xFE000000  len 0x00000000_00500000
   0xCD09C0: start 0x00000000_FE800000  dst 0x00000000_FE800000  +0x10 0xFE800000  len 0x00000000_00500000
   ```

   (translated through the window, then `FUN_005F278C` maps the result and
   `FUN_00612240` copies `size` bytes, advancing a cursor at `_DAT_019D8078`;
   passing the mapped base as destination rewinds the cursor to 0) [O].
4. **What actually blocks `0xFA0182` in the stock run is the map value, not a
   missing map or blob** [O]. `FUN_00BCCEDA` uses map A only, whose record for
   `0xFA0182` is `0x08070364` (type 8) at PA `0x04070364` and holds
   `{0x110C4000, 4}` → the 64-bit value `0x00000004_110C4000`. No window covers
   the `0x4_…` segment, so `FUN_00591F04` returns `-1` and `FUN_00C00FA8` bails
   (`cp-run-036`, `cp-run-038`). Map B's record `0x0806BC34` (PA `0x0414FC34`)
   holds `{0x09A08E00, 8}` → `0x00000008_09A08E00`, which the existing
   segment-8 window maps to PA `0x09A08E00` [O].

   The missing software object is therefore a `0x4_…` window (or a map-A entry
   of the B type), **not** a missing map, a missing AP message, or a missing
   loader copy of the blob [O for the values, I for the attribution to the
   loader's BK4 selection rule].

The two `0xFE0…` windows still matter for attribution: they cover exactly the
region the loader stage populates (`0xFE040800` DGU, `0xFE048800` LdrBkup,
`0xFE049000` loader_spi, `0xFE080000` MIS, `0xFE0A0000`/`0xFE0A4000`
PHY/mini) [O for the loader addresses, I for the link], and `DmmCfg.bin` is the
only file on the volume that parses as the parser's `0x50`/`0x14` grammar. That
is what makes a loader-side copy of `DmmCfg.bin` into a segment-8 address the
likely origin of map B's `{0x09A08E00, 8}` value [I]; which BK4 block becomes
map A and whether a `0x4_…` window exists on the real CP are [U].

Constructed input and measured result (E9218 §3, receipts `cp-run-041..044`,
`cp-run-046`): with `Backup.bin` file `0x70364` changed from `{0x110C4000,4}` to
the map-B value `{0x09A08E00,8}` and `DmmCfg.bin` preloaded at PA
`0x09A08E00`, `FUN_00591F04` consumed the **whole `0xABC4` stream**
(`_DAT_019D8078 = 0xABC4`), the parser wrote
`[0x023A3C60] = 0x0257B7A4` and `[0x023A3D00] = {0x0257BCA4, 0x1F, 1}`, and
`FUN_00C02BEE` installed `[0x019D8070] = 0x025B6A68` with no `UNMAPPED` access
(`cp-run-042`, `cp-run-043`). The controls separate the causes: stock map with
the same preload leaves the registry `0` (`cp-run-041`); the patched map without
the preload reads zeros, `cursor 0x550`, registry `0` (`cp-run-044`); and a stock
`Backup.bin` on the machine with the five new device windows still records the
`0xC0135E` abort with `[0x019D8070]=0` (`cp-run-046`) [O]. The `DmmCfg.bin`
placement at `0x09A08E00` is a constructed stand-in for the loader's own copy
[A], not a measured loader decision [U].

## 6. Candidate payloads for `0xFA0182` and the `0xCD0960` windows

All slices below are extracted to `artifacts/a6700-boot/analysis/cp-loader/`
(git-ignored) with the given SHA-256; the offsets are file offsets of the named
input and every one is reproducible with `dd` or the `cp_loader` tool.

| # | candidate | file | offset..end | bytes | SHA-256 | verdict |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | unit-config block stream | `DmmCfg.bin` (0 → end) | `0x000000..0x009600` | 38,400 | `f53c04338b0ed1cc5df2c14a477b32aebc3ccc178376208f3fdeb55b1a82d1fc` | **confirmed** [O]: the `FUN_00C00FA8` grammar (177 blocks / 1027 records, ids `< 0x900`, block index `< 0x401`, two `0xFFFFFFFF` section terminators) and, preloaded whole at `0x09A08E00`, the parser consumes all `0xABC4` bytes (`cp-run-042/043`) |
| 2 | block 0 (first stream) | `DmmCfg.bin` | `0x000000..0x000190` | 400 | `dce5d3d59f4c0d94d8596387dec9ce53461bba77c3127f41f5f56898fef26aa1` | [O] block id 0, 11 records (ids `0x1f,0x0f,0x20,0x21,0x2ce,0x31,…`) + terminator + terminator block |
| 3 | tail table | `DmmCfg.bin` | `0x009600..0x00ab90` | 5,520 | `56860e13c4975a1e27e848947ac66a1c9cc4f6b82ae04a63c5a9673f3667e786` | [U] 345 × `0x10` rows ending `0xFFFFFFFF`; not part of the parser stream |
| 4 | trailer | `DmmCfg.bin` | `0x00ab98..0x00abc4` | 44 | `96346cc49fd48e6982f99a5ef87ed1a08d259889322433641414b6fcca938a1f` | [O] `for ilc8g8g26m-ipsxcp    2025/01/16 15:20:57` |
| 5 | CPIR record table | `cpImg.dat` | `0x00001c..0x002b40` | 11,040 | `c4bc9c0737dcd7b96a4f89d6149f30c9e09d4a74671a53ae6b9c92f9760eccde` | [O] 552 descriptors; **not** the `0xFA0182` blob (its ids are 0..551) |
| 6 | CPIR payload head (records 0-3) | `cpImg.dat` | `0x002b40..0x004140` | 5,632 | `1cd9ce2e863c465a8164fa349fcc3ef6dcbe2307343b12b9319d8431506ff4f4` | [O] bitmap data |
| 7 | MIS image 0 | `MIS.bin` | `0x000a00..0x00c200` | 47,104 | `807d982538d267ec97935c4588b12d34689861e6e084be474ebbc2be73f48f99` | [O] data (DDR parameters), load `0xFE080A00` |
| 8 | MIS image 1 | `MIS.bin` | `0x00c200..0x013200` | 28,672 | `9b82279b98c753634abffda3d778628c7dc5c01437021c7967bd25fdc27942a9` | [O] data, load `0xFE08C200` |
| 9 | MIS image 2 | `MIS.bin` | `0x013200..0x01d200` | 40,960 | `d68f34176581aebad18836b35264015fd9a139ddd7ad0ca7e38ff6df0f42e809` | [O] data, load `0xFE093200` |
| 10 | embedded PCIe PHY image | `mini_ldr.bin` | `0x005f00..0x009f00` | 16,384 | `963669fd…c1ef64dc` (= `pcie_phy_fw.bin`) | [O] identical to the standalone file |
| 11 | PHY descriptor | `mini_ldr.bin` | `0x009f00..0x009f30` | 48 | `87885f6e5ae97553ccc61ff81549acf54ff3600dbbbf238850f62728edca2ad2` | [O] `{0x4000, 0, "PCIe_I", 0, 4, 0xF6400000, 0xF11C0000}` |
| 12 | boot sequence table | `loader_spi.bin` | `0x009748..0x0098e8` | 416 | `b4b5fd2cefa231d4a5870f9dc27850f98168672d6efe15a0901aa722e673d75d` | [O] 13 entries, §3.1 |
| 13 | LBK id list (string) | `loader_spi.bin` | `0x0094b0..0x009758` | 680 | `3aaf2eb834a4c3cb9d6bbff50964d017a4d599b2e66d4c4565e10fac456cc6ad` | [O] 66 ids `0x510015…0xf90ad2`; **`0xFA0182` is absent** (highest `0xFA` id is `0xFA016E`) |
| 14 | window table (cpapp side) | `cpapp-b.bin` | `0x00bc8960..0x00bc89e0` | 128 | `07bcbcb8c6f77de1ebdf3bc0cc7f6b26f191cfb5de5cf3337af2844e952e6ab9` | [O] the four `0xCD0960` records |

Hexdumps of the heads of candidates 2, 3, 5, 11, 13 and of the three headers are
in `analysis/cp-loader/*.hex` (`dmmcfg-block0.hex`, `dmmcfg-tail-head.hex`,
`cpir-head.hex`, `mis-head.hex`, `mini-ldr-tail.hex`, `loader-spi-entry.hex`,
`dgu-head.hex`).

## 7. What the simulator must preload, and where

Two steps, one verified and one declared.

### 7.1 Verified part [O]

| address | bytes | source | size |
| --- | --- | --- | --- |
| `0xFE049000` | `loader_spi.bin` whole file | FAT `LOADER~1.BIN` | `0x9910` |
| `0xFE0A4000` | `mini_ldr.bin` whole file | FAT `MINI_LDR.BIN` | `0x9f30` |
| `0xFE0A9F00` | embedded PHY `{reg,value}` list | `mini_ldr.bin[0x5f00]` | `0x4000` |
| `0xFE040800` | `DGU.bin_` whole file | FAT `DGU.BIN` | `0x5f10` |
| `0xFE080A00` | `MIS.bin[0x000a00..0x00c200]` | `MIS_HEAD` offset 0 | `0xb800` |
| `0xFE08C200` | `MIS.bin[0x00c200..0x013200]` | `MIS_HEAD` offset 1 | `0x7000` |
| `0xFE093200` | `MIS.bin[0x013200..0x01d200]` | `MIS_HEAD` offset 2 | `0xa000` |
| `0x00108000` | `cpapp-b.bin` whole file | FAT `CPAPP-B.BIN` | `0x11102b8` |

Every address above is either a header field in the file (`MIS_HEAD +0x0c`) or a
link base proved in §2. `DmmCfg.bin` and `cpImg.dat` are not in this table:
cpapp obtains both through the resource maps (`0xFA0182`, `0xFA0191`/`0xFA0192`),
which are runtime state, not image bytes (§7.2) [O].

### 7.2 Measured resource-map contract, and the constructed inputs

The maps are **not** missing and no longer need to be invented (§5.2). The
measured chain (E9218 §2-§3, receipts `cp-run-036..038`, `cp-run-041..044`,
`cp-run-046`) [O]:

1. `BACKUP_INIT` loads the BK4 file at PA `0x04000000`; `FUN_00551F48` installs
   map A (`0x019CA35C/360/364` = `0x04000000 / 0x04000100 / 0x04001432`) and
   `FUN_00551FBC` installs map B (`0x019CA368/36C/370` =
   `0x040E4000 / 0x040E4100 / 0x040E5432`).
2. `FUN_00BCCEDA` resolves `0xFA0182` through **map A only**. Map A's record is
   `{0x110C4000, 4}` → `0x00000004_110C4000`, which no shipped window covers, so
   the parser returns `-1` — that, and not a missing blob, is the stock
   boundary.
3. Map B's record for the same id is `{0x09A08E00, 8}` →
   `0x00000008_09A08E00`, which the shipped segment-8 window
   (`0x8_00000000 → 0`, length `0x80000000`) maps to PA `0x09A08E00`.

A run that reaches the parser needs **two** constructed inputs, and neither is
sufficient alone:

1. `DmmCfg.bin` placed at PA `0x09A08E00`, `0xABC4` bytes (the whole file; the
   parser's cursor ends at `0xABC4`);
2. `Backup.bin` file `0x70364` changed from the map-A payload `{0x110C4000,4}` to
   the map-B payload `{0x09A08E00,8}` (E9218, SHA-256 `dd907143…de123e`) — i.e.
   the map-A record must become the B-type value, because `FUN_00BCCEDA` reads
   map A only.

With the stock `Backup.bin` the record still resolves to `0x4_110C4000` and the
parser fails regardless of the preload (`cp-run-041`, and `cp-run-046` on the
machine with the five new windows); with the patched map but no preload the copy
reads zeros (`cursor 0x550`, `cp-run-044`). Only both together consume the stream
and install `[0x019D8070]` (`cp-run-042`, `cp-run-043`).

The `cp-preload` form of input 1 is (cf. `cp-run-042/summary.json` for the exact
flag set of the recorded run):

```sh
python3 -m tools.research.a6700_cp_run <rundir> \
    --preload 0x09A08E00=artifacts/a6700-boot/cp-fw/DmmCfg.bin ...
```

Both inputs are **stand-ins for the loader's own work** [A]: the preload address
is the one a map-B entry points at, not an address read from any captured
container, and the patched payload stands in for whatever the real BK4 selection
rule would install. That rule — which BK4 block becomes map A, and whether a
`0x4_…` window exists on a real camera — is [U]. Any receipt built this way must
say so and must keep both controls (`cp-run-041`/`cp-run-046` stock map,
`cp-run-044` patched map without the preload).

## 8. Files and receipts

New in this change:

* `docs/evidence/9230-a6700-cp-loader-stage.md` — this report.
* `tools/research/cp_loader.py` — read-only `CPIR`, `MIS_HEAD`, DMM config
  stream and sequence-table extraction; fail-closed, no disassembler, no QEMU.
* `tests/test_cp_loader.py` — 16 tests: constructed fixtures for the grammar and
  the reject paths, plus real-file pins (552 records / `0x2b40` / 177 blocks /
  `0xfe080000` / 13 sequence entries) that skip when the artifacts are absent.

Git-ignored receipts under `artifacts/a6700-boot/analysis/cp-loader/`:
`measure.txt` (tool output, base proofs, disassembly of the boot path, hashes,
FAT directory), the extracted slices of §6 (`dmmcfg-*.bin`, `cpir-*.bin`,
`mis-img*.bin`, `mini-ldr-phy-*.bin`, `loader-spi-seq-table.bin`,
`loader-spi-lbk-list.txt`, `loader-spi-vector-table.bin`) and the hexdumps.

Exact commands (repository root, `python3` for the tool, the QEMU build venv for
capstone):

```sh
python3 -m tools.research.cp_loader summary artifacts/a6700-boot/cp-fw
python3 -m tools.research.cp_loader cpir    artifacts/a6700-boot/cp-fw/cpImg.dat
python3 -m tools.research.cp_loader mis     artifacts/a6700-boot/cp-fw/MIS.bin
python3 -m tools.research.cp_loader dmm     artifacts/a6700-boot/cp-fw/DmmCfg.bin
python3 -m tools.research.cp_loader seq     artifacts/a6700-boot/cp-fw/loader_spi.bin
python3 -m unittest tests.test_cp_loader -v
# base proof without a disassembler (struct only):
python3 - <<'EOF'
import struct
d = open("artifacts/a6700-boot/cp-fw/loader_spi.bin","rb").read()
print(hex(struct.unpack_from("<Q", d, 0x5f8)[0]),  # 0xFE04F800 -> base 0xFE049000
      hex(struct.unpack_from("<Q", d, 0x1570)[0])) # 0xFE052910 = base + len(d)
EOF
# vector-table check: 16 branches at 0x80 stride
python3 - <<'EOF'
import struct
d = open("artifacts/a6700-boot/cp-fw/loader_spi.bin","rb").read()
print(all((struct.unpack_from("<I", d, 0x6800 + k*0x80)[0] & 0xFC000000) == 0x14000000
          for k in range(16)))
EOF
```

## 9. Limits, corrections and next receipts

* **Corrections to E9217** (all [O] here unless marked):
  - *§1.5 "the map and the blob are `.bss`/loader data; nothing in
    `cpapp-b.bin` fills them"* is **refuted**: `FUN_00551F48` (`0x551F48`,
    called at `0x551C72` with `r0=0x04000000`) writes map A
    (`0x019CA35C/360/364`) and `FUN_00551FBC` (called at `0x551CA0` with the
    next BK4 block) writes map B (`0x019CA368/36C/370`); runtime values are
    `0x04000000/0x04000100/0x04001432` and
    `0x040E4000/0x040E4100/0x040E5432` (`cp-run-036`, `cp-run-037`).
  - *The `0xFA0182` lookup failure is a map-value failure, not a missing map*:
    map A's type-8 payload `{0x110C4000, 4}` yields `0x4_110C4000`, which no
    shipped window covers (`cp-run-038`), while map B's `{0x09A08E00, 8}`
    resolves through the segment-8 window.
  - *The blob is not "skipped by the scaffold"*: with the map-B value and
    `DmmCfg.bin` at PA `0x09A08E00`, the parser consumes the whole `0xABC4`
    stream and `[0x019D8070] = 0x025B6A68` (`cp-run-042`, `cp-run-043`). The
    preload address and the patched `Backup.bin` are constructed [A]; the stock
    selection rule remains [U].
  - There is no `EXBL`/`nor_ldr.img` container on the CP volume (§1); the CP
    loader is AArch64 and enters cpapp by `eret` with `SPSR_EL3 = 0x13`, not by
    an AArch32 branch (§4.3); `0xFA0182` is a 32-bit resource id built from
    immediates, not an image address (§5.1); the `0xFE080000` MIS address is the
    container's own `+0x0c` field (§3.4); the `0xFE040800` DGU address is [I]
    (pointer-table consistency + the A6400 `EXBL` record precedent), not read
    from a CP container; `0xFE0A0000` is [I] and the PHY payload is a duplicate
    of `mini_ldr.bin[0x5f00]` (§3.2).
* **Open [U]:** which BK4 block becomes map A and whether a `0x4_…` window (or a
  B-type map-A entry) exists on the real CP; where the loader copies
  `DmmCfg.bin` and `cpImg.dat` from the FAT volume; the six `0x40`-byte records
  at `0xFE040050` and the tables they point to; the meaning of `DmmCfg.bin`'s
  `0x9600` tail rows; whether `mini_ldr` stages its PHY blob at `0xFE0A0000`
  before streaming it to `0xF11C0000`; the DSP UART `BACKUP READ ERROR` behind
  the `0xF1040000` accesses (E9218 §6).
* **Next receipts.** (1) The loader/BACKUP selection rule: which BK4 block is
  map A, and where the `DmmCfg.bin` bytes are copied — the loader images are
  AArch64 and §4.1 fixes the record/LBK shapes they must fill. (2) Contracts for
  the five now-plain device windows `0xF1040000`, `0xF4830000`, `0xF4840000`,
  `0xF4850000`, `0xF4930000` [A]: they are reached only after the unit-config
  parse, so the stock run never exercises them.
* The knowledge map (`docs/map/sources/qemu-a6700.toml`, F13) is **not**
  updated by this change: this task owns only the report, the tool, the test and
  the analysis directory. F13 should gain the container facts of §1-§4, the map
  writers of §5.2 and this correction list.
