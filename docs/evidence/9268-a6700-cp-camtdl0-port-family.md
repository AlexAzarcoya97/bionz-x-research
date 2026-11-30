# E9268 - ILCE-6700 CP: the CAMTDL0 AIC port page family - the four remaining pages, the family-level contract and the `0xF3A2Exxx`/`0xF382Exxx` aliasing bound

Date: 2026-11-30. Offline static analysis of `cpapp-b.bin` plus a re-read of the recorded
receipts of [E9261](9261-a6700-cp-zpd-window.md), [E9264](9264-a6700-cp-f3a2e800-block.md),
[E9265](9265-a6700-cp-tdlaif-window.md) (`cp-run-210/211/212`) and
[E9266](9266-a6700-cp-f382e000-block.md) (the `0xF382E000` page), and the port-API contracts
of [E9228](9228-a6700-cp-f3411008-family.md) §2 and
[E9237](9237-a6700-cp-display-audio.md) §2-§5. **No QEMU run, no camera, USB, SD or host
`/dev/mem` access.** The read-only Ghidra 12.1.4 CP program (`http://127.0.0.1:8089`,
`program=cpapp-b.bin`) was used for decompilation checks only - no rename, retype, save or
re-analyze - and capstone 5.0.7 over the raw image bytes for all instruction addresses.
Labels: **[O]** observed in bytes, disassembly, decompilation, machine source or a recorded
guest measurement; **[I]** inference from [O] facts; **[A]** assumption (a chosen value, not
derived); **[U]** unknown.

**Scope.** E9265 §7 and E9264 §8/§11 require the **AIC port page family as one decision**:
`0xF382E000` (E9266's page), `0xF382F000`, `0xF3858000`, `0xF40A0000` and `0xF3C80000`, with
the `0xB4486E` 4-bit-field word map, the `+0x200 + 0x80*field` descriptor addresses, and the
two dual-role pages (`0xF40A0000`/`0xF3C80000` are both an AIF group page and a port base).
This record is the family census for the **four pages X did not cover** (plus a row-level
confirmation of the fifth), the family-level
contract proposal, the measured next stop, and the aliasing question. It is analysis plus a
**proposal**: nothing was mapped, no run was executed for it, and no stop below is claimed as
measured except the ones E9261/E9265/E9266 already recorded.

**Result.**

* The family is **five 4 KiB pages, eleven port rows**: `0xF382E000` (E9266: ports
  10/11/24/25), `0xF382F000` (ports 12/13/26/27), `0xF3858000` (ports 14/15/28/29),
  `0xF40A0000` (ports 67..72) and `0xF3C80000` (ports 81/82/83), all from the port table
  `0x010E391C` / name table `0x010E50D4` [O raw bytes]. The first three pages are the
  `G0/G1_CAMTDL0/1/2` unit pages; the last two are the `G3_TDL` and `G4_TDLLV` pages and
  are the same addresses the `TDL::TdlAif` open uses for AIF groups 3/4 [O E9264 §2-§3].
* The **measured** access set of each of the four pages is exactly the **read of `base+0x08`
  (value 0, PC `0x00B44894`)** - the 4-bit-field RMW of the port registration - plus, on the
  two dual-role pages, the four AIF-open words of the same `FUN_00540130` call:
  `+0x804` write (`0x660` for `0xF40A0000`, `0x19E` for `0xF3C80000`, PC `0x0054017C`),
  `+0x808` read (PC `0x0054019E`), `+0x818 = 1` and `+0x828 = 1` (PCs `0x005401C0`/
  `0x005401C4`) [O `cp-run-212` distinct-address list]. Everything else on the four pages is
  static-only.
* The **static** access set per page is the AIC port API: primary words `+0x00`, `+0x04`
  (debug only), `+0x08`, `+0x10`, `+0x14` (debug only), `+0x18`, and 25 words in each
  secondary group (`sec +0x00/+0x04/+0x08/+0x0C/+0x14/+0x18/+0x1C/+0x20/+0x24/
  +0x28..+0x44/+0x50..+0x6C`), where `sec = base + 0x200/0x280/0x300/0x380[/0x400/0x480]`.
  The largest page-relative offset is `+0x3EC` on the three CAMTDL pages, `+0x4EC` on
  `0xF40A0000`; the dual-role pages add the AIF control words `+0x800..+0x874`. Every
  access is 4-byte; nothing crosses a 4 KiB boundary [O disassembly of all 13 API
  functions].
* **Only `base+0x08` is reached in the measured window, and no read of it is branched on.**
  The primary `+0x00` field and the secondary `+0x00` bit 0, `+0x00` bits 5/11/12, `+0x04`
  bit 31 and `+0x1C` bits 18..19 *are* branched on (single tests, no poll loops), but only
  inside the `TDL::TdlAif` start/stop/set-func method family, which the boot window does not
  reach [O code, U reach].
* **Aliasing bound.** The three CAMTDL AIF group bases are each exactly `0x200000` above the
  matching AIC port page (`0xF3A2E000`↔`0xF382E000`, `0xF3A2F000`↔`0xF382F000`,
  `0xF3A58000`↔`0xF3858000`), and the descriptor offsets coincide. For CAM0/CAM1/CLV and G3
  the AIF descriptor dump reads the **same address** as the AIC `sec`, but the G4 dump reads
  `+0x200/+0x280/+0x300` while the G4 `sec` values are `+0x200/+0x300/+0x380` - one clear
  counterexample to a uniform alias (§5.1 point 4). So one descriptor register file per group
  is *a* reading, not the only one [I]. No CP code ever reads one view and branches on it,
  so independent storage is **observationally equivalent** for every
  recorded/static CP decision; the hardware decode remains **[U]**.
* Proposed contract **[A]**: one counted property `cp-camtdl-ports=N` (0..5, default 0)
  mapping exactly the first N pages of the measured order, one 4 KiB plain-storage region
  each, reset 0, writes read back, no exception word. N=1 is E9266's single page; the
  dual-role pages are mapped **once**, not twice and not through an alias. No `0x10000` or
  32 KiB window.
* Expected next fail-closed stop after the family is on **[A]**: **`0xF3A2F804`, write
  `0x00000440`, PC `0x0054017C`** - the AIF group-1 page, which is *not* in this family. The
  family's own effect is therefore measured in the `--mmio-stop off` diagnostic (list and
  page dumps), not by a fail-closed stop move.

## 1. Inputs and tools

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` (re-verified) |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (read only) | SHA-256 `be8c73e3c126f3078b7193d42f4a0b15bcc8f669c9bb49e5e5affe344fea1a2d` (the E9265 state; unmodified by this record) |
| `tools/research/a6700_cp_run.py` (read only) | SHA-256 `16b2e3d14c5937efa2af6a49455acfa00f2bc7eea9a4403c47518af1a3633e71` (E9265) |
| QEMU snapshot of the measured receipts | `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-88f875eb` (E9265) |
| Measured receipts re-read | `cp-run-210-tdlaif-window/stderr.log` (1 line), `cp-run-212-tdlaif-diag/stderr.log` (64-entry distinct list, SHA-256 `e9a6d14d6d7e665b4221998934913b01132678d21b09f0af17720c7d0fd7a51a`), `cp-run-192-zpd-diag/stderr.log` |
| Port table / name table | `0x010E391C` (0xFD x 12 B), `0x010E50D4` (0xFD x `char *`); working copy `artifacts/a6700-boot/analysis/cp-aif-port/port-table.txt` |
| Disassembler | capstone 5.0.7 (`$HOME/qemu-a6700-build/venv`) via `artifacts/a6700-boot/analysis/cp-stream-link/dump.py` |
| Decompiler (read-only) | Ghidra 12.1.4 headless `http://127.0.0.1:8089`, `program=cpapp-b.bin`: `force_decompile` of `FUN_00540130`, `FUN_00b44680`, `FUN_00b45370`, `FUN_00b456ac`, `FUN_00540528`, `FUN_0049706e`, `FUN_0025ea60`; `get_xrefs_to` of the API entries |
| Static scans (new, git-ignored) | `artifacts/a6700-boot/analysis/cp-aic-port-family/scan.py` (`table` raw rows, `offsets` base/sec classifier, `consts` constant-port call sweep, `verify` per-page union/max/predicted end state); `cp-f3a2/scan.py` (`movt`, `abs`); E9266's `cp-f382/scan.py` |

Address convention: flat ARM32 image, **file offset = VA - 0x108000**; every address below
is a runtime VA usable unchanged against the guest.

**Concurrent-session note.** E9266 landed while this analysis was running and decodes
`0xF382E000`; this record confirms that page's four rows from the raw table but does not
repeat its page census. The machine source and runner SHAs above are unchanged from E9265,
so no family page is mapped today.

## 2. The family: pages, rows, fields and secondaries

Raw table dump (`scan.py table`, independent of the saved text copy) [O]:

| Page | Port | Entry VA | Field | Shift | Secondary | Name |
| --- | ---: | --- | ---: | ---: | --- | --- |
| `0xF382E000` | 24 (`0x18`) | `0x010E3A3C` | 0 | 0 | `0xF382E200` | `PBL_AIC_PORT_G1_CAMTDL0_R0` |
| | 25 (`0x19`) | `0x010E3A48` | 1 | 4 | `0xF382E280` | `PBL_AIC_PORT_G1_CAMTDL0_R1` |
| | 10 (`0x0A`) | `0x010E3994` | 2 | 8 | `0xF382E300` | `PBL_AIC_PORT_G0_CAMTDL0_W0` |
| | 11 (`0x0B`) | `0x010E39A0` | 3 | 12 | `0xF382E380` | `PBL_AIC_PORT_G0_CAMTDL0_W1` |
| `0xF382F000` | 26 (`0x1A`) | `0x010E3A54` | 0 | 0 | `0xF382F200` | `PBL_AIC_PORT_G1_CAMTDL1_R0` |
| | 27 (`0x1B`) | `0x010E3A60` | 1 | 4 | `0xF382F280` | `PBL_AIC_PORT_G1_CAMTDL1_R1` |
| | 12 (`0x0C`) | `0x010E39AC` | 2 | 8 | `0xF382F300` | `PBL_AIC_PORT_G0_CAMTDL1_W0` |
| | 13 (`0x0D`) | `0x010E39B8` | 3 | 12 | `0xF382F380` | `PBL_AIC_PORT_G0_CAMTDL1_W1` |
| `0xF3858000` | 28 (`0x1C`) | `0x010E3A6C` | 0 | 0 | `0xF3858200` | `PBL_AIC_PORT_G1_CAMTDL2_R0` |
| | 29 (`0x1D`) | `0x010E3A78` | 1 | 4 | `0xF3858280` | `PBL_AIC_PORT_G1_CAMTDL2_R1` |
| | 14 (`0x0E`) | `0x010E39C4` | 2 | 8 | `0xF3858300` | `PBL_AIC_PORT_G0_CAMTDL2_W0` |
| | 15 (`0x0F`) | `0x010E39D0` | 3 | 12 | `0xF3858380` | `PBL_AIC_PORT_G0_CAMTDL2_W1` |
| `0xF40A0000` | 67 (`0x43`) | `0x010E3C40` | 0 | 0 | `0xF40A0200` | `PBL_AIC_PORT_G3_TDL_R0` |
| | 68 (`0x44`) | `0x010E3C4C` | 1 | 4 | `0xF40A0280` | `PBL_AIC_PORT_G3_TDL_R1` |
| | 69 (`0x45`) | `0x010E3C58` | 2 | 8 | `0xF40A0300` | `PBL_AIC_PORT_G3_TDL_W0` |
| | 70 (`0x46`) | `0x010E3C64` | 3 | 12 | `0xF40A0380` | `PBL_AIC_PORT_G3_TDL_W1` |
| | 71 (`0x47`) | `0x010E3C70` | 4 | 16 | `0xF40A0400` | `PBL_AIC_PORT_G3_TDL_W2` |
| | 72 (`0x48`) | `0x010E3C7C` | 5 | 20 | `0xF40A0480` | `PBL_AIC_PORT_G3_TDL_W3` |
| `0xF3C80000` | 81 (`0x51`) | `0x010E3CE8` | 0 | 0 | `0xF3C80200` | `PBL_AIC_PORT_G4_TDLLV_R0` |
| | 82 (`0x52`) | `0x010E3CF4` | 2 | 8 | `0xF3C80300` | `PBL_AIC_PORT_G4_TDLLV_W0` |
| | 83 (`0x53`) | `0x010E3D00` | 3 | 12 | `0xF3C80380` | `PBL_AIC_PORT_G4_TDLLV_W1` |

The cfg word's low byte (entry `+0x08`) is 1 on the `G0_..._W0/W1` rows (write ports) and 0
on the `G1_..._R0/R1` and `G3/G4` rows, and `0xB44686` branches on it (`cbz 0xB446C6`) to
pick the write/read configuration path [O]. That is the port direction, not the group index.

**Registration order** (Ghidra decompile of `FUN_00540130` = `0x540130`, the same open as
E9264 §4.2) [O]:

| idx | AIF base | Ports registered (constant, flag) |
| ---: | --- | --- |
| 0 | `0xF3A2E000` | `0x18,0x19,0x0A,0x0B` (1) |
| 1 | `0xF3A2F000` | `0x1A,0x1B,0x0C,0x0D` (1) |
| 2 | `0xF3A58000` | `0x1C,0x1D,0x0E,0x0F` (1) |
| 3 | `0xF40A0000` | `0x43,0x44,0x45,0x46,0x47,0x48` (0) |
| 4 | `0xF3C80000` | `0x51,0x52,0x53` (0) |

Each `0xB930A4(client, id, flag)` stores `{vptr, id, 1, flag}` in the group object and
tail-calls `0xB45542` → `0xB4486E` with value 1, so every registration sets its 4-bit field
of `base+0x08` to 1 [O]. Because the fields are disjoint, the composed words after the open
are the OR of the fields [I from the code]:

| Page word | Ports (field) | Predicted end state |
| --- | --- | --- |
| `0xF382E008` | 24(0) 25(1) 10(2) 11(3) | `0x00001111` |
| `0xF382F008` | 26(0) 27(1) 12(2) 13(3) | `0x00001111` |
| `0xF3858008` | 28(0) 29(1) 14(2) 15(3) | `0x00001111` |
| `0xF40A0008` | 67(0) 68(1) 69(2) 70(3) 71(4) 72(5) | `0x00111111` |
| `0xF3C80008` | 81(0) 82(2) 83(3) | `0x00001101` |

`scan.py verify` prints exactly these values [O computed from the table].

## 3. The access paths

### 3.1 Measured (E9265 `cp-run-212` distinct-address list)

All 4-byte, in measured order [O]:

| Address | Off | Dir | Value | PC | Path |
| --- | ---: | --- | --- | --- | --- |
| `0xF382E008` | `+0x08` | read | `0x0` | `0x00B44894` | E9266 §4.1 |
| `0xF3A2F804` | - | write | `0x440` | `0x0054017C` | **next stop, not this family** |
| `0xF382F008` | `+0x08` | read | `0x0` | `0x00B44894` | ports 26/27/12/13 |
| `0xF3858008` | `+0x08` | read | `0x0` | `0x00B44894` | ports 28/29/14/15 |
| `0xF40A0804` | `+0x804` | write | `0x660` | `0x0054017C` | AIF group 3 open |
| `0xF40A0808` | `+0x808` | read | `0x0` | `0x0054019E` | AIF group 3 open (RMW half) |
| `0xF40A0818` | `+0x818` | write | `0x1` | `0x005401C0` | AIF group 3 open |
| `0xF40A0828` | `+0x828` | write | `0x1` | `0x005401C4` | AIF group 3 open |
| `0xF40A0008` | `+0x08` | read | `0x0` | `0x00B44894` | ports 67..72 |
| `0xF3C80804` | `+0x804` | write | `0x19E` | `0x0054017C` | AIF group 4 open |
| `0xF3C80808` | `+0x808` | read | `0x0` | `0x0054019E` | AIF group 4 open (RMW half) |
| `0xF3C80818` | `+0x818` | write | `0x1` | `0x005401C0` | AIF group 4 open |
| `0xF3C80828` | `+0x828` | write | `0x1` | `0x005401C4` | AIF group 4 open |
| `0xF3C80008` | `+0x08` | read | `0x0` | `0x00B44894` | ports 81/82/83 |

The list is distinct-address (machine header), so each `+0x08` word's four/six
read-write-read-back triples and each `+0x808`'s two RMW halves appear once [O source,
I reading]. The eight sibling AIF words (`0xF3A2F804/808/818/828` and
`0xF3A58804/808/818/828`) sit between the family lines and are *not* part of this family
[O list].

### 3.2 The AIC port API word map (shared by all five pages)

`entry = 0x010E391C + 12*port`, `base = entry[0]`, `sec = entry[1]`,
`shift = 4 * entry[+9]`. Every access below is a 4-byte `ldr`/`str`; there is no 1/2-byte
MMIO in the API [O all 13 functions disassembled]:

| Word | Access | PCs | Function |
| --- | --- | --- | --- |
| `base+0x00` | read 4-bit field `(w >> shift) & 0xF` | `0xB448C4` | `0xB448AC` (getter) |
| `base+0x00` | write `value << shift` (full word, no field preservation) | `0xB448F4`, read-back `0xB448FA` | `0xB448D4` (setter) |
| `base+0x08` | RMW 4-bit field | `0xB44894` / `0xB4489C` / read-back `0xB448A2` | `0xB4486E` (**measured**) |
| `base+0x10` | read 4-bit field | `0xB4495A` | `0xB44942` (getter) |
| `base+0x10` | write `value << shift` | `0xB4498A`, read-back `0xB44990` | `0xB4496A` (setter) |
| `base+0x18` | RMW 4-bit field | `0xB4492A` / `0xB44932` / `0xB44938` | `0xB44904` |
| `base+0x04`, `base+0x14` | read only (debug dump) | `0x50B800`, `0x50B830` | `0x50B79E` |
| `sec+0x00` | read bits 5/0, full write, RMW bit 0 set/clear | read `0xB446DC`, `0xB447F8`, `0xB44AC0`; write `0xB447A8`; set bit 0 `0xB44A4A`/`0xB44A50`/`0xB44A56`; clear bit 0 `0xB44AEA`/`0xB44AF8`/`0xB44AFE` | `0xB44680`, `0xB447E2`, `0xB44A36`, `0xB44AAA`, `0xB44AD4` |
| `sec+0x04` | read bits 31/30, RMW bit 30 set, RMW bit 0 clear | `0xB44B1E`, `0xB44A9E`, `0xB44A74`, `0xB44B3C` | `0xB44B0A`, `0xB44A8A`, `0xB44A60`, `0xB44B28` |
| `sec+0x08` | RMW bit 31 set | `0xB44B66` / `0xB44B6C` | `0xB44B52` |
| `sec+0x0C` | write, conditional read | `0xB446F4`, `0xB44830` | `0xB44680`, `0xB447E2` |
| `sec+0x10` | not accessed by the API (only `base+0x10` is, via `0xB44942`/`0xB4496A`) | - | - |
| `sec+0x14` | RMW bits 0..3, bit 8, bits 12..15 + bit 9 | `0xB44B90`, `0xB44BBA`, `0xB44E12` | `0xB44B7C`, `0xB44BA6`, `0xB44DFC` |
| `sec+0x18` | write, read | `0xB4479A`, `0xB447DE`, `0xB44862` | `0xB44680`, `0xB447B6`, `0xB447E2` |
| `sec+0x1C` | read bits 18..19 (AIF mask) | `0x50A9EC` | `0x50A9D8` |
| `sec+0x20` | write 0/data, read | `0xB4478C`, `0xB44794`, `0xB447D4`, `0xB447DA`, `0xB4485E` | `0xB44680`, `0xB447B6`, `0xB447E2` |
| `sec+0x24` | write, read | `0xB4477E`, `0xB447CC`, `0xB44866` | `0xB44680`, `0xB447B6`, `0xB447E2` |
| `sec+0x28..+0x44` | 8 writes (start/length pairs) | `0xB449B0..0xB449CC` | `0xB4499A` |
| `sec+0x50..+0x5C`, `+0x64`, `+0x68`, `+0x6C` | 7 writes | `0xB44A0C..0xB44A24` | `0xB449DC` |
| `sec+0x60` | RMW bits 16..27 + bits 0..11 | `0xB44E5C` / `0xB44E7A` | `0xB44E46` |

So the static set is the primary words `{0x00, 0x04, 0x08, 0x10, 0x14, 0x18}` and 25 words
per secondary group. The dual-role pages additionally use the AIF control words
`+0x800..+0x874` (E9264 §4.3/§4.4, unchanged: `+0x800`, `+0x804`, `+0x808`, `+0x810`,
`+0x814`, `+0x818`, `+0x820`, `+0x824`, `+0x828`, `+0x830..+0x83C`, `+0x844..+0x84C`,
`+0x854..+0x870`, `+0x874`) [O].

### 3.3 Per-page reachable call sites

Every **port-API** access to a page comes from a **table read**, never from an absolute
address: the only literal words equal to any of the five bases are the port-table entries of
§2 (`scan.py abs`, §4). The only absolute accesses are the debug dumps of §4. Which rows a
page sees therefore follows from the table alone.

| Page | Reached in the window | Static-only paths carrying these ids |
| --- | --- | --- |
| `0xF382E000` | `+0x08` ×4 (open) | E9266 §4.3-§4.6: `base+0x00` getter/setter and `sec+*` via the `TdlAif` client slots |
| `0xF382F000` | `+0x08` ×4 (open) | same API; client ids `0x1A/0x1B/0x0C/0x0D` |
| `0xF3858000` | `+0x08` ×4 (open) | same API; client ids `0x1C/0x1D/0x0E/0x0F` |
| `0xF40A0000` | `+0x804/+0x808/+0x818/+0x828` (AIF open) and `+0x08` ×6 (open) | same API; client ids `0x43..0x48`; AIF start/stop/SetParam (`+0x800..+0x874`) |
| `0xF3C80000` | `+0x804/+0x808/+0x818/+0x828` (AIF open) and `+0x08` ×3 (open) | same API; client ids `0x51/0x52/0x53`; AIF start/stop/SetParam (`+0x800..+0x874`); debug dump `0x25EC36` reads `+0x200/+0x204/+0x210/+0x224/+0x22C`, `+0x280..+0x2AC`, `+0x300..+0x32C` (see §5.2) |

The only call sites that pass these ids are the group open's registrations (`0x5401EC`,
`0x5401F6`, `0x540200`, `0x5402A6`, `0x540210`, `0x54021A`, `0x540224`, `0x540234`,
`0x54023E`, `0x540248`, `0x54025A`, `0x540264`, `0x54026E`, `0x540278`, `0x540282`,
`0x540292`, `0x54029C`) [O `scan.py`/Ghidra]. The `TdlAif` slots take the id from
`client+4` (`0xB930C8`, `0xB930D6`, `0xB930E8`, `0xB93104`, and `0x5404C6`, `0x5404CE`,
`0x540532`, `0x540682`), which holds our ids after the open [O code, U reach]. The constant
ids at every other API call site are `0xDB/0xDC` (G14), `0x54/0x55/0x56`, `0x05/0x06/0x07`,
`0x03`, `0x01`, `0x8E`, `0x60`, `0x00` - **none is a CAMTDL/TDL/TDLLV port** [O
`scan.py consts` plus the reset/FOPD walk tables `0x00D345D8`/`0x00D346B4`].

### 3.4 Reads that are branched on / polled

| Word | Read by | Branch | Reached in the window |
| --- | --- | --- | --- |
| `base+0x08` | `0xB4486E` | none (RMW only) | **yes**, all pages |
| `base+0x00` field bit 0 | `0xB448AC` via `0xB4554E` | `tst r0,#1` at `0xB930EE` (client slot `0xB930E0`) | no (`client+9 == 0`) |
| `sec+0x00` bit 0 | `0xB44AAA` | `cmp #1` at `0x5404D4`/`0xB456C4`; `cbz` at `0xB453BE`, `0xB45696` | no |
| `sec+0x00` bits 5/11/12 | `0xB44680`, `0xB447E2` | `tst #0x20` at `0xB446E0`; `tst #0x800/#0x1000` at `0xB44844`/`0xB4484C` | no |
| `sec+0x04` bit 31 | `0xB44B0A` | `cbnz` at `0x5404CC`, `0xB456BC`, `0xB45416` | no |
| `sec+0x04` signed | `0xB44680` | `cmp #-1` / `bgt` at `0xB446D6` | no |
| `sec+0x1C` bits 18..19 | `0x50A9D8` (mask), used by `0xB4557A`/`0xB455C6` | `tst` at `0xB45598..`, `0xB455E2..` | no |
| `sec+0x1C` bits 18..19 | `0x50ADB0`, `0x50CBE6` (debug/test) | debug only | no |

**No read is polled**: every branch is a single test (no branch back to the load), so a
zero read selects the "not started / not busy / no error" path rather than spinning [O
control flow]. That matters for the model: plain storage cannot hang the boot on one of
these words, but it can make a later start/stop take the "already idle" branch - a decision
difference, not a liveness bug [I].

None of these reads runs before the measured stop: the open only writes `+0x08`, and the
gating byte `client+9` stays 0 until the `TdlAif` enable slot `0xB930B4` is called [O code,
U reach]. E9266 §6 reaches the same conclusion for `0xF382E000`.

## 4. Closure sweeps

* `scan.py abs 0xF382E000` -> 4 words, all the port-table rows of §2; `abs 0xF382F000` -> 4;
  `abs 0xF3858000` -> 4; `abs 0xF40A0000` -> 6; `abs 0xF3C80000` -> 3. **Every hit is
  `entry[0]` of a row** (`0x010E391C + 12*port`); no literal pool, `.bss` pointer or second
  table holds a base [O].
* The five secondary ranges appear only at `entry+4` of those rows; the derived descriptor
  addresses in the dumps (`0xF3C80000 + 0x420000` and the literal `0xF3C80200`) are debug
  readers, not a second port table [O].
* `movt 0xf382` -> 7 sites, all in other pages (`0xF382041C`, `0xF3820900`, `0xF3822200`,
  `0xF3822C10`, `0xF3820000`); `movt 0xf385` -> 17 sites, all in `0xF3850xxx` /
  `0xF3850Axx` / `0xF3850Bxx` / `0xF3850700` (E9264 §4.7's `0x7948C8` helper), **none in
  `0xF3858xxx`**; `movt 0xf40a` -> 3 sites (`0x25EAB0` -> `0xF40A0204`, `0x4969E8` ->
  `0xF40A0280`, `0x497086` -> `0xF40A0804`); `movt 0xf3c8` -> 1 site (`0x25EAB4` ->
  `0xF3C80200`) [O].
* Therefore no `movw/movt` pair builds any of the five page **bases**: the one `0xF3C8` pair
  builds `0xF3C80200`, which is used both as `+0x420000` to reach `0xF40A0000` and as the
  base of the group-4 descriptor dump (`0x25EC36`), i.e. it is a descriptor address, not the
  page base [O]. Ghidra `get_xrefs_to` confirms **0** code references to each of the five
  bases [O Ghidra].
* The only absolute readers of the family are the `0xF40A0000` dumps (`0x25EAB0`,
  `0x4969E8`, `0x49706E`) and the `0xF3C80000` group-4 descriptor dump (`0x25EC36`, via the
  `0xF3C80200` literal) [O].

## 5. The aliasing question: `0xF3A2Exxx` vs `0xF382Exxx`

### 5.1 What the image proves [O]

1. **Same offsets, three distinct pages.** The AIF open writes `+0x804/+0x808/+0x818/+0x828`
   to `0xF3A2E000`/`0xF3A2F000`/`0xF3A58000`; the port API writes `+0x08` to
   `0xF382E000`/`0xF382F000`/`0xF3858000`. The three AIF bases are each exactly **`0x200000`
   above** the matching port base:
   `0xF3A2E000 - 0xF382E000 = 0xF3A2F000 - 0xF382F000 = 0xF3A58000 - 0xF3858000 = 0x200000`
   [O arithmetic; the constructor builds the AIF bases independently at `0xB92884..0xB928D2`
   and never adds `0x200000` to a port base].
2. **The descriptor column matches.** The AIF debug dump reads the CAMTDL0 blocks at
   `0xF3A2E200/280/300/380 + {0x00,0x04,0x10,0x24,0x2C}` (PCs `0x25E596..0x25E662`), and the
   port table's secondaries for the same four ports are `0xF382E200/280/300/380` - the same
   `+0x200 + 0x80p` layout [O both sides].
3. **For CAM0/CAM1/CLV and G3 the dump reads the AIC `sec` address itself.** The same dump
   function reads `0xF3411300/1380/1400/1480` (the `sec` of ports 16/30/32/6),
   `0xF3822200/2280/2300/2400/2380` (the `sec` of ports 0/18/2/8/34) and
   `0xF40A0200/0280/0300/0380/0400/0480` (the `sec` of ports 67..72, blocked at a `0x80`
   stride) with the identical `+0x00/+0x04/+0x10/+0x24/+0x2C` reads [O decompile of the dump
   and the port table]. In those groups, every fixed `sec` slot exists, so the AIF descriptor
   view *is* the port secondary group.
4. **Counterexample on `0xF3C80000`.** The group-4 dump uses `r8 = 0xF3C80200` and reads
   three `0x80`-strided blocks `+0x200`, `+0x280`, `+0x300` with the labels
   `TDL_DST_LV AifR0/W0/W1` (`0x00F36CC0/0xF36CD1/0xF36CE2`, PCs `0x25EC36/0x25EC76/
   0x25ECB6`) [O]. The G4 port table's `sec` values are `+0x200` (R0), `+0x300` (W0) and
   `+0x380` (W1) - the *fixed* 6-slot positions with the R1 slot (`+0x280`) empty [O]. So
   the dump's W0/W1 blocks are at `sec-0x80`; the AIF descriptor addresses and the AIC `sec`
   addresses **do not coincide for G4**. Either the AIF descriptor file is packed while the
   port table keeps the fixed slots, or the G4 dump is wrong about W0/W1; the image does not
   say [U]. This is the one place in the family where "the dump reads the `sec` words" is
   demonstrably false.
5. **On `0xF40A0000` the two views are literally one address.** The AIF dump reads
   `0xF40A0204/+0x210/+0x224/+0x22C` (block base `0xF40A0200` = port 67 `sec`) and the
   port API writes `sec+0x00/+0x18/+0x20/+0x24/+0x28..+0x44`. The dump therefore displays
   words the port API programs: `+0x00` = en/dst config, `+0x24` = size, `+0x2C` = loop [O
   both sides; field names are E9264 §4.5's reading]. This is coherence at one address, not
   an alias.
6. **No cross-view decision.** No CP code reads one view and compares it against the other;
   the only cross-view consumers are `printf` dumps (`0x25E58E`, `0x25EAB0`, `0x4969E8`,
   `0x49706E`, `0x25EC36`) whose output no branch consumes [O].

### 5.2 What remains [U] / [I]

* **Hardware decode is [U].** The image never proves that `0xF3A2E2xx` and `0xF382E2xx`
  decode to the same flip-flops. It proves only that the firmware uses two addresses with
  the same `0x80`-slot descriptor layout and that every *decision* is taken on one address
  at a time.
* **The G4 counterexample weakens the alias reading.** Point 4 shows the firmware's AIF
  descriptor dump and the port table's `sec` values diverge for the one group with an empty
  slot. That is inconsistent with a uniform "the dump prints the `sec` group" rule and is
  equally consistent with (a) one packed AIF descriptor file plus a fixed-slot `sec` command
  map, or (b) a dump bug. So "one register file per group" is **[I] but not the only
  reading**; the alternative - a command file at `0xF382E2xx` and a live/descriptor file at
  `0xF3A2E2xx` - is at least as consistent with G4.
* **Model consequence.** Mapping `0xF3A2E000` (E9265) and `0xF382E000` (E9266/this family) as
  **two independent** 4 KiB storages is observationally equivalent for every recorded and
  static CP access, because the only consumer that would notice is a debug dump, and no dump
  runs in the measured window. Under aliasing the model's CAMTDL0 dump would print zeros
  instead of the programmed descriptor words; under a command/live split it would print
  zeros because the hardware copy did not happen. Either way it is a fidelity gap to record,
  not a decision change [I/A].
* The **dual-role pages need no alias at all**: `0xF40A0000`/`0xF3C80000` are one address
  serving both roles, with disjoint columns (`+0x000..0x01C` port fields, `+0x200..0x4EC`
  secondary descriptors, `+0x800..0x874` AIF control). Mapping each once as one plain page
  is exact at the storage level [O offsets].

## 6. Sub-page structure and extent

| Page | Primary | Secondary blocks | AIF control | Static max |
| --- | --- | --- | --- | ---: |
| `0xF382E000` | `+0x00..+0x18` | `+0x200/+0x280/+0x300/+0x380` | - | `+0x3EC` (E9266: 104 words) |
| `0xF382F000` | `+0x00..+0x18` | `+0x200/+0x280/+0x300/+0x380` | - | `+0x3EC` (106 words) |
| `0xF3858000` | `+0x00..+0x18` | `+0x200/+0x280/+0x300/+0x380` | - | `+0x3EC` (106 words) |
| `0xF40A0000` | `+0x00..+0x18` | `+0x200/0x280/0x300/0x380/0x400/0x480` | `+0x800..+0x874` | `+0x874` (156 AIC + 25 AIF words) |
| `0xF3C80000` | `+0x00..+0x18` | `+0x200/0x300/0x380` (sec) + dump `+0x200/+0x280/+0x300` | `+0x800..+0x874` | `+0x874` (81 AIC + 25 AIF + the G4 dump words) |

* Every page is one 4 KiB register file; the secondary blocks are at a `0x80` stride and all
  fit inside the page [O].
* No access exists in `+0x01C..+0x1FF`, `+0x4F0..+0x7FF` or `+0x878..+0xFFF` on any page
  [O offset union].
* The measured extent is one word (`+0x08`) on the three pure pages and five words on each
  dual-role page [O `cp-run-212`].

## 7. Proposed contract `[A]` - `cp-camtdl-ports=N` (counted, default 0)

Naming: the page owners are the image's own rows (`PBL_AIC_PORT_G0/G1_CAMTDL0/1/2_*`,
`G3_TDL_*`, `G4_TDLLV_*`), so `cp-camtdl-ports` names the AIC **port** pages and stays
distinct from `cp-camtdl-window` (the `Camera::CamCore::CamTdl` control page `0xF3400000`)
and `cp-tdlaif-window` (`TDL::TdlAif` group page `0xF3A2E000`). The counted form follows the
existing `cp-aif-family=N` style, but it is independent of that property: the nine pages of
`cp-aif-family` (`0xF3C11000`, `0xF3822000`, `0xF3922000`, `0xF3C22000`, `0xF3832000`,
`0xF3932000`, `0xF3C32000`, `0xF3580000`, `0xF3582000`) contain none of these five.

* One `uint32` machine property `cp-camtdl-ports`, default `0`, valid `0..5`; one runner
  flag `--cp-camtdl-ports N`, appended after `--cp-tdlaif-window` (and before
  `--cp-dmac-model`), recorded as `cp_camtdl_ports` in `summary.json`; the default command
  stays byte-identical. Invalid N (`> 5`) is a machine error, exactly like
  `cp-aif-family`.
* When on it creates **exactly the first N** of this measured order, one 4 KiB
  `cp_create_regs(..., false)` plain-storage region each, reset 0, writes read back, no side
  effects:

  | N | Page | Role |
  | ---: | --- | --- |
  | 1 | `0xF382E000` | CAMTDL0 port page (E9266's page; the `cp-run-210` stop) |
  | 2 | `0xF382F000` | CAMTDL1 port page |
  | 3 | `0xF3858000` | CAMTDL2 port page |
  | 4 | `0xF40A0000` | G3_TDL port page **and** AIF group-3 page |
  | 5 | `0xF3C80000` | G4_TDLLV port page **and** AIF group-4 page |

* **N=1 is E9266's `cp-camtdl0-port-window`.** If E9266's single-page property lands first,
  `cp-camtdl-ports` subsumes it (`N=1` maps the same page); the two must not create two
  regions at the same base. The family record proposes the counted form so the staging is
  one property, not five.
* **The dual-role pages are mapped once.** `0xF40A0000` and `0xF3C80000` are not split into
  a "port page" and an "AIF page", and no alias region is created. Their column sets are
  disjoint (`+0x000..0x01C`, `+0x200..0x4EC`, `+0x800..0x874`), so one plain page is the
  storage-exact model; this also answers E9264 §8's "map them once" requirement.
* **No exception word.** The reached word (`+0x08`) is never branched on; the status bits
  that the later `TdlAif` methods read are guest-composed only, and no read is polled (§3.4).
* **Explicitly not modelled**:
  * no hardware status: `base+0x00` field bits, `sec+0x00` bits 0/5/11/12, `sec+0x04`
    bits 30/31, `sec+0x08` bit 31 and `sec+0x1C` bits 18..19 stay 0 until the guest writes
    them; no busy/run/error flag;
  * no transfer: `sec+0x18/+0x20/+0x24/+0x28..+0x44/+0x50..+0x6C` and the AIF
    `+0x830..+0x874` window words are programming words; no DMA/AIF engine starts or
    completes;
  * no clock, no interrupt: the port reset's OS ids `0x30/0xBC/0x31..0x34` and their GIC
    INTIDs stay out of scope (E9237 §7);
  * **no sibling AIF group page**: `0xF3A2F000` and `0xF3A58000` stay unmapped; they are
    the measured successor and go in their own change;
  * **no aliasing claim**: `0xF3A2Exxx` and `0xF382Exxx` are modelled as independent
    storages; §5 states the observational bound;
  * **no wide window**: no `0x10000`, no 32 KiB span, no "CAMTDL group family" shortcut.
* The contract comment cites this record's §2 rows, §3.2 word map, §3.1 measured set, §5
  aliasing bound, §7 not-modelled list, and E9266 for the `0xF382E000` page census.

### 7.1 Acceptance checks `[A]` (each needs its own run; none is claimed here)

1. **Control, N=0**, under the E9265 flag set: the single `UNMAPPED` line is the read of
   `0xF382E008` (val `0`, PC `0x00B44894`) - `cp-run-210` reproduced.
2. **N=1**: the single `UNMAPPED` line becomes the write of `0xF3A2F804` (val `0x440`, PC
   `0x0054017C`) - E9266 §8. N=2..5 give the **same** stop, because `0xF3A2F804` is the next
   address and is not in the family; so the stop move proves only N=1.
3. **Diagnostic (`--mmio-stop off`, 20 s)** is the acceptance for N=2..5: the first-64
   distinct list loses `0xF382E008`, `0xF382F008`, `0xF3858008`,
   `0xF40A0804/0808/0818/0828`, `0xF40A0008`, `0xF3C80804/0808/0818/0828` and
   `0xF3C80008`; it still starts with `0xF3A2F804` and keeps the remaining sibling AIF words
   `0xF3A2F808/818/828` and `0xF3A58804/808/818/828` (those pages are still unmapped).
4. **Page dumps** (`--dump-mem <page>:0x1000:<name>` for each mapped page), predicted exact
   end state:
   * `0xF382E000`: `+0x08 = 0x00001111`, all other words 0;
   * `0xF382F000`: `+0x08 = 0x00001111`, all other words 0;
   * `0xF3858000`: `+0x08 = 0x00001111`, all other words 0;
   * `0xF40A0000`: `+0x08 = 0x00111111`, `+0x804 = 0x660`, `+0x808 = 0`, `+0x818 = 1`,
     `+0x828 = 1`, all other words 0;
   * `0xF3C80000`: `+0x08 = 0x00001101`, `+0x804 = 0x19E`, `+0x808 = 0`, `+0x818 = 1`,
     `+0x828 = 1`, all other words 0.
   Any other non-zero word must be explained by a logged PC (the static set of §3.2 is the
   only other reachable set).
5. **Boottime** strings stay byte-identical to `cp-run-192`/`cp-run-212`
   (`feb7a12bc66b64412bdba43a1b3721d15e2cca9191dbe9f41844553a04e5c7dc`), and the klog
   differs only in the known `[ADC_DEBUG]` timeout values / stack word [O baselines].

## 8. Expected next stop

With `cp-tdlaif-window` on (N at any value 1..5, plus the E9228/E9245/E9257/E9258/E9261/
E9263 flags), the fail-closed stop is expected to be **[A, derived from the measured order]**:

> **`0xF3A2F804`, write `0x00000440`, PC `0x0054017C`**

Reasoning: the open's first access after the answered `0xF382E008` is the next group's AIF
page write (`0xB9289A` builds `0xF3A2F000`, `0x54014E` selects `0x440`, `0x54017C`
stores). `cp-run-212`'s measured list is exactly `0xF382E008 -> 0xF3A2F804`, so this is a
prediction with a measured predecessor [O order].

Consequences for staging:

* The sibling AIF pages `0xF3A2F000` and `0xF3A58000` must be decided before the family's
  N=2..5 increments can be seen in fail-closed mode; in particular `0xF382F008` only becomes
  the stop after `0xF3A2F000` is mapped.
* Once the two sibling AIF pages are mapped too, the next family access in the measured
  order is `0xF382F008` (answered at N>=2), then `0xF3858008` (N>=3), then
  `0xF40A0008` (N>=4) and `0xF3C80008` (N=5), and only then `0xF3410158` (write 1, PC
  `0x0076CA86`, E9237 §6's `0xF3410000` constructor) [O order].
* Not next: the `0xF3480000` sub-block and the `0xF3410000`/`0xF3820000` control pages, which
  follow the family in the measured order and need their own censuses.

## 9. Open questions

1. **Do `0xF3A2Exxx` and `0xF382Exxx` alias?** §5: the image is consistent with one
   descriptor register file per group, but the G4 counterexample (§5.1 point 4) also fits a
   packed AIF file plus a fixed-slot `sec` map, so the hardware decode is **[U]**; the
   model's independence is observationally equivalent for every recorded/static CP decision.
2. **Do the `TdlAif` start/stop/set-func methods run in a longer window?** They are the only
   paths that branch on page words (§3.4), and they are gated by `client+9`, 0 after the
   open; the measured window does not reach them [U reach].
3. **Hardware meaning of the 4-bit fields and the secondary words** remains **[U]**; only
   the guest's own writes are answered (E9228 §2, E9237 §3).
4. **Why the group-4 descriptor dump uses `+0x200/+0x280/+0x300`.** `0x25EC36` reads the
   `0xF3C80000` page with the labels `TDL_DST_LV AifR0/W0/W1` at a `0x80` packed stride,
   while the G4 port table's `sec` values are the fixed slots `+0x200/+0x300/+0x380`; whether
   the AIF descriptor file is packed, the port table keeps fixed slots, or the dump is
   wrong is **[U]** (§5.1 point 4). It does not affect the model (the page's AIC `+0x08` and
   AIF `+0x800` words are measured; the dump words are plain storage either way), but it is
   the reason the aliasing reading stays weak.
5. **Whether a later AIF start requires non-zero descriptor words.** Plain storage leaves the
   secondary blocks 0 until the guest writes them; if a later start polls a hardware-set
   descriptor bit it would read 0 and take the idle path (no spin, §3.4) [A].
6. **The `0x5401DC` TBB scaling** of `FUN_00540130` is the E9264 §9.5 quirk; the five case
   bodies are identified by the port ids they register, which match the table row for row
   [O].

## 10. Receipts and commands

```sh
# image and read-only sources
shasum -a 256 artifacts/a6700-boot/cp-fw/cpapp-b.bin
# 61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559
shasum -a 256 emulators/qemu-a6700/hw/arm/sony-a6700-cp.c tools/research/a6700_cp_run.py
# be8c73e3... / 16b2e3d1...

# the measured family lines (distinct-address list)
grep -a UNMAPPED artifacts/a6700-boot/cp-run-212-tdlaif-diag/stderr.log \
  | grep -Ei 'addr=0x(f382e|f382f|f3858|f40a|f3c8)'

# the family census (new git-ignored scanner)
S=artifacts/a6700-boot/analysis/cp-aic-port-family/scan.py
$HOME/qemu-a6700-build/venv/bin/python $S table       # 21 rows over the five pages
$HOME/qemu-a6700-build/venv/bin/python $S verify      # rows, secondary map, max, end state
$HOME/qemu-a6700-build/venv/bin/python $S offsets     # base/sec classifier over 0xB44680..0xB44F00
$HOME/qemu-a6700-build/venv/bin/python $S consts      # constant-port call sites (none ours)

# literal / movt closure (E9266's scanner)
P=$HOME/qemu-a6700-build/venv/bin/python
$P artifacts/a6700-boot/analysis/cp-f3a2/scan.py abs 0xF382E000   # 4 words, table rows
$P artifacts/a6700-boot/analysis/cp-f3a2/scan.py abs 0xF382F000   # 4
$P artifacts/a6700-boot/analysis/cp-f3a2/scan.py abs 0xF3858000   # 4
$P artifacts/a6700-boot/analysis/cp-f3a2/scan.py abs 0xF40A0000   # 6
$P artifacts/a6700-boot/analysis/cp-f3a2/scan.py abs 0xF3C80000   # 3
$P artifacts/a6700-boot/analysis/cp-f3a2/scan.py movt 0xf382      # 7 sites, other pages
$P artifacts/a6700-boot/analysis/cp-f3a2/scan.py movt 0xf385      # 17 sites, 0xF3850xxx
$P artifacts/a6700-boot/analysis/cp-f3a2/scan.py movt 0xf40a      # 3 dump sites
$P artifacts/a6700-boot/analysis/cp-f3a2/scan.py movt 0xf3c8      # 1 site, +0x420000 base

# the open and the API (Thumb)
D=artifacts/a6700-boot/analysis/cp-stream-link/dump.py
$P $D dis 0x5401E6 0x50 thumb    # ports 0x18/0x19/0x0A then 0x0B via 0x540250
$P $D dis 0x540234 0x90 thumb    # ports 0x1D/0x0E/0x0F, 0x43..0x48, 0x51..0x53
$P $D dis 0xB44680 0x130 thumb   # secondary config writer (branches on sec+0x00/0x04)
$P $D dis 0xB4486E 0x40 thumb    # base+0x08 RMW
$P $D dis 0xB448AC 0x2C thumb    # base+0x00 getter
$P $D dis 0xB44904 0x40 thumb    # base+0x18 RMW
$P $D dis 0xB44AAA 0x30 thumb    # sec+0x00 bit 0
$P $D dis 0xB44B0A 0x20 thumb    # sec+0x04 bit 31
$P $D dis 0xB45370 0xF0 thumb    # set_func (branches, writes sec+0x28..)
$P $D dis 0xB4557A 0xC0 thumb    # start helper (sec+0x1C mask)
$P $D dis 0x50A9D8 0x28 thumb    # sec+0x1C mask helper
$P $D dis 0x50B79E 0x50 thumb    # debug dump base+0x00/+0x04/+0x08/+0x10/+0x14/+0x18
$P $D dis 0x25EA90 0xA0 thumb    # group-3/group-4 descriptor dump
$P $D dis 0x25EC36 0xC0 thumb    # group-4 blocks +0x200/+0x280/+0x300 (labels R0/W0/W1)
$P $D dis 0x4969C0 0x120 thumb   # "FW: TDL_* AIF DMAC" dump
$P $D dis 0x497060 0x90 thumb    # AIF control dump +0x800..+0x874

# read-only Ghidra cross-checks
curl -s "http://127.0.0.1:8089/get_xrefs_to?address=0xF382E000&program=cpapp-b.bin"   # count 0
curl -s "http://127.0.0.1:8089/get_xrefs_to?address=0xF40A0000&program=cpapp-b.bin"   # count 0
curl -s "http://127.0.0.1:8089/force_decompile?address=0x00540130&program=cpapp-b.bin"
curl -s "http://127.0.0.1:8089/force_decompile?address=0x00b44680&program=cpapp-b.bin"
curl -s "http://127.0.0.1:8089/force_decompile?address=0x00b45370&program=cpapp-b.bin"
```

Static closure check: the only literal words equal to any family base are its 21 port-table
entries; every secondary pointer is `entry+4` of a row; no `movw/movt` pair builds a base; no
absolute reader exists outside the `0xF40A0000` debug dumps and the `0xF3C80000` group-4
dump; every API access is a table read of `entry[0]`/`entry[1]`. No other code path into the
five pages was found [O sweeps, I for "no other path": a base could in principle be
synthesised by arithmetic from a non-literal register, which the table-only construction
makes implausible but not impossible].

## 11. Next boundary

1. Implement `cp-camtdl-ports` per §7 (counted, default 0, one page per increment), then
   record the N=1 fail-closed move to `0xF3A2F804` and the N=5 diagnostic list/dumps; the
   control at N=0 must still stop at `0xF382E008`.
2. Then the two sibling AIF group pages `0xF3A2F000` and `0xF3A58000` (their `+0x804..+0x828`
   open words are the same shape as E9264's page 0), which is what makes the family's N=2..5
   increments observable in fail-closed mode.
3. Not for this change: the `0xF3480000` sub-block, the `0xF3410000`/`0xF3820000` control
   pages, and any aliasing claim between `0xF3A2Exxx` and `0xF382Exxx` (§5).
