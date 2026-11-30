# ILCE-6700 CP AIF/AIC image-data port network (`0xF34x`/`0xF35x`/`0xF38x`/`0xF3Cx`) and the `0xF3480000` sub-block

Date: 2026-11-30. Offline static analysis of `cpapp-b.bin` plus the `sony-a6700-cp` runs of
[E9228](../evidence/9228-a6700-cp-f3411008-family.md) and [E9227](../evidence/9227-a6700-cp-pl330-boundary.md).
No camera, USB, SD or `/dev/mem` access. Labels: **[O]** observed in bytes, disassembly,
decompilation or a recorded guest measurement; **[I]** inference; **[A]** assumption (a
chosen value, not derived); **[U]** unknown.

**Name correction.** E9224/E9227 listed the family `0xF3411008`/`0xF3511008`/`0xF3C11008`/
`0xF3822008`/`0xF3580000`/`0xF3480000` as "AudioIp/HDMI/CEC/SYSV candidates". The image's
own strings settle it: the pages are the **AIF/AIC image-data port network** — a per-port
data-mover fabric that connects the camera lines (CAM0/CAM1 L0/L1/L2), CLV, TDL, DST, PRC,
SRCD, FOPD, the ISP groups `G5..G8`, JPEG, GPE and the DMAC/PCIe/CPU ports. Audio exists
only as one row pair (`PBL_AIC_PORT_G12_AUD_R0/W0`), and HDMI/CEC are separate drivers
(`hdmitx`, `CECDEVTHREAD`) that do not touch these pages [O]. The filename of this note
keeps the session's working title; the content is the AIF/AIC contract.

## 1. Where the names come from

| Item | Address | Content |
| --- | --- | --- |
| Port descriptor table | `0x010E391C` | 0xFD × 12 B: `{base u32, secondary u32, cfg u32}` |
| Port name table | `0x010E50D4` | 0xFD × `char *` to `PBL_AIC_PORT_…` |
| Port count name | `0x00FA55BF` | string `"PBL_AIC_PORT_NUM"` (an enum label, not a limit) |
| Logger prefix | `0x00FA5917`, `0x00FA5DCD` | `"[AIF_INFO] : …"` |
| Reset walk | `0x0076F654` | called from `0x00760C98` in `FUN_00760B70` |
| Reset group table | `0x00D345D8` | 14 × 4 words `{port, port, port, clock/id}` |

The descriptor table is read only by the port API of §3 (`0xB447B6..0xB44A60`): the field
byte at `+0x09` of each 12-byte entry is a 3-bit *field index* inside the `+0x8`/`+0x18`
words, and `+0x04` points at a second register group inside the same 4 KiB page
(`base+0x300` and `base+0x480` are the two common ones) [O].

## 2. The pages

`artifacts/a6700-boot/analysis/cp-aif-port/port-table.txt` is the full 0xFD-row dump. The
physical pages and the first rows on each are [O]:

| Page | Rows (port → name, field) |
| --- | --- |
| `0xF3411000` | 6 `G0_CAM0_L0_W2` (5) · 16 `G1_CAM0_L0_R2` (2) · 30 `G1_CAM0_L0_W0` (3) · 32 `G1_CAM0_L0_W1` (4) |
| `0xF3511000` | 7 `G0_CAM1_L0_W2` (5) · 17 `G1_CAM1_L0_R2` (2) · 31 (3) · 33 (4) |
| `0xF3822000` | 0 `G0_CAM0_L1_R0` (0) · 2 `G0_CAM0_L1_R2` (2) · 8 `G0_CAM0_L1_W1` (4) · 18 `G1_CAM0_L1_R1` (1) · 34 `G1_CAM0_L1_W0` (3) |
| `0xF3922000` | 1, 3, 9, 19, 35 (the CAM1 copies of the same five) |
| `0xF3832000` | 4 `G0_CAM0_L2_R0` (0) · 22 `G1_CAM0_L2_R2` (2) · 36 `G1_CAM0_L2_W0` (3) · 38 `G1_CAM0_L2_W2` (5) |
| `0xF3932000` | 5, 23, 37, 39 (CAM1 copies) |
| `0xF3C11000` | 40 `G2_CLV_L0_R2` (2) · 45 `G2_CLV_L0_W0` (3) · 46 `G2_CLV_L0_W1` (4) · 47 `G2_CLV_L0_W2` (5) |
| `0xF3C22000` | 41 `G2_CLV_L1_R0` (0) · 48 `G2_CLV_L1_W1` (4) |
| `0xF3C32000` | 42 `G2_CLV_L2_R0` (0) · 43 `G2_CLV_L2_R1` (1) · 44 `G2_CLV_L2_R2` (2) · 49 `G2_CLV_L2_W0` (3) · 50 `G2_CLV_L2_W2` (5) |
| `0xF3580000` | 164..167 `G9_FOPD_R0..R3` (fields 0..3) |
| `0xF3582000` | 168..172 `G9_FOPD_W0..W4` (fields 0..4) |
| `0xF382E000` / `0xF382F000` / `0xF3858000` | `G0/G1_CAMTDL0/1/2` read and write ports |
| `0xF35A1000` / `0xF35B1000` / `0xF35E1000` | `G9_PRC`, `G9_SRCD_DSP`, `G12_SRCD_EXT` |
| `0xF3C80000` / `0xF3C91000` / `0xF3D91000` | `G4_TDLLV`, `G4_DSTLV0`, `G4_DSTLV1` |
| `0xF4000000`…`0xF4300000` (+`…1000`) | `G5..G8` `SPC/VFX4B/MBL/SRC` per ISP0..3 |
| `0xF42A1000` / `0xF42A4000` / `0xF4C06000` / `0xF4C46000` / `0xF54C1000` / `0xF5540000`… | `G10..G14` `GPE/VFXMIX/SA1/JPG/DCVP/VPH/CPU/DMAC/PCIE/ZDMA/AUD` |

Rows between 175 and 252 with base `0` are absent slots (39 of the 0xFD rows) [O].

There is no `movw/movt` reference to any of these bases in the image: every access goes
through the table, so the static reference set is exactly the API of §3 [O]. (The
`0xF3C11000` literal occurrences at `0xABD988..` are a different driver's private
constants, not this table.)

## 3. The port register API (`0x00B447B6`..`0x00B44A60`) and its wrappers

`r0` = port index, `r1` = value / output struct. `entry = 0x010E391C + 12*port`;
`base = entry[0]`, `sec = entry[1]`, `field = entry[+9]`, `shift = 4*field` [O].

| VA | Operation | Offsets |
| --- | --- | --- |
| `0xB447B6` | write a start/length structure to `sec` | `+0x24`, `+0x20`, `+0x18` |
| `0xB447E2` | read `sec` into an 0x18-byte struct | `+0x00`, `+0x0C`, `+0x18`, `+0x20`, `+0x24` |
| `0xB4486E` | RMW 4-bit field of `base+0x08` | value<<shift, mask `0xF<<shift` |
| `0xB448AC` | read 4-bit field of `base+0x00` | `(word >> shift) & 0xF` |
| `0xB448D4` | write `base+0x00 = value<<shift` | full word |
| `0xB44904` | RMW 4-bit field of `base+0x18` | same pattern as `0xB4486E` |
| `0xB44942` | read 4-bit field of `base+0x10` | `(word >> shift) & 0xF` |
| `0xB4496A` | write `base+0x10 = value<<shift` | full word |
| `0xB4499A` | write `sec+0x28..+0x44` | 0x18-byte struct (u32/u16 pairs) |
| `0xB449DC` | write `sec+0x50..+0x6C` | 0x20-byte struct |
| `0xB44A36` | `sec+0x00 |= 1` | full word RMW |
| `0xB44A60` | `sec+0x04 |= 0x40000000` | full word RMW |
| `0xB44A8A`..`0xB44E46` | extended getters/RMWs on `sec` | `+0x00`, `+0x04`, `+0x08`, `+0x14`, `+0x18`, … |

Every mutating helper finishes by re-reading the register and storing it to the shadow
`0x019BFD8C` (`movw r1,#0xfd8c ; movt r1,#0x19b`), i.e. the firmware itself mirrors the
read-back value [O]. The wrappers are one-word shims: `0xB45512`/`0xB45520` →
`0xB447E2`, `0xB45542` → `0xB4486E`, `0xB4554E` → `0xB448AC`, `0xB45552` → `0xB448D4`,
`0xB4555E` → `0xB44904`, `0xB4556A` → `0xB44942`, `0xB4556E` → `0xB4496A`. The
`0xB44A8A..0xB44E46` helpers repeat the same scheme on the secondary group `sec`
(`0xB44B52` is a read/write-back of `sec+0x8`, `0xB44B7C` an RMW of `sec+0x14`) [O].
The table has 31 `movw/movt` reference sites in total. The 25 call sites of
`0xB45542` are listed by Ghidra and
include `0x0076F690` (the reset walk), `0x0050CC94`/`0x0050D266` (AIF debug tests),
`0x00AA86xx`/`0x00AC8Dxx`/`0x00AC97xx` (the per-group programming helpers) and the
AIF `set_func` test at `0x00B45108` [O].

## 4. The reset walk `0x0076F654` (called from `0x00760B70`)

`FUN_0076F654` first clears 0x240 bytes at `0x01705384` (24 records of 0x18), then walks the
group table [O]:

```
0x76F654  movw r1,#0x5384 ; movt r1,#0x170 ; mov r2,#-1
0x76F662  str r2,[r1,r0] ; r0 += 0x18 ; cmp r0,#0x240 ; bne
0x76F676  movw r0,#0x45d4 ; movt r0,#0xd3 ; add r8,r0,#4   ; 0x00D345D8
0x76F684  movs r6,#3
0x76F688  ldr r0,[r4] ; cmp r0,#0xfd ; beq 0x76F694
0x76F68E  movs r1,#1 ; bl 0xB45542
0x76F694  r4 += 4 ; r6 -= 1 ; bne 0x76F688
0x76F69A  r5 += 1 ; r8 += 0x10 ; cmp r5,#0xe ; bne 0x76F684
```

`0x00D345D8` in groups of four words [O]:

| group | ports | 4th word |
| ---: | --- | --- |
| 0 | 16, 17, 40 | `0x1000` |
| 1 | 30, 31, 45 | `0x2000` |
| 2 | 32, 33, 46 | `0x4000` |
| 3 | 6, 7, 47 | `0x100` |
| 4 | 0, 1, 41 | `0x200` |
| 5 | 18, 19, — | `0x400` |
| 6 | 2, 3, — | `0x1000` |
| 7 | 34, 35, — | `0x2000` |
| 8 | 8, 9, 48 | `0x100` |
| 9 | 4, 5, 42 | `0x200` |
| 10 | 20, 21, 43 | `0x400` |
| 11 | 22, 23, 44 | `0x1000` |
| 12 | 36, 37, 49 | `0x4000` |
| 13 | 38, 39, 50 | `0x1000` |

The fourth word is not read by this loop; it matches the clock-mask values the same
function uses later [I]. After the walk `FUN_0076F654` enables OS interrupt ids `0x30`,
`0xBC`, `0x31`, `0x32`, `0x33`, `0x34` (`0x603184` + `0x5D8C0C`, twelve calls at
`0x76F6A4..0x76F716`) and writes three clock-config blocks through `0xB585D4`
(`{1,1,1,0}`), `0xB58620` (`{1,1,1,0}`) and `0xB5866C` (`{1,1,1,0}`) [O]. The firmware's
own `test_aif_enable_clock_cp` (`0x50AD38`) and `pbl_clkctl_on` strings show the same
pattern in the debug path [O].

The next function `FUN_00770B46` (called from `0x760C9C`) clears 0x268 bytes at
`0x01705610` and walks a 9-entry `{mask, port}` table at `0x00D346B4`
(`{0x1000,0xA4}` … `{0x100000,0xAC}` = ports 164..172) with the same `0xB45542(port,1)`
setter at `0x770B74`, then enables OS interrupt ids `0x68..0x6B` and tail-calls
`0x5223A0` [O]. That is where the FOPD pages `0xF3580000`/`0xF3582000` are first touched
(`0xF3580008`, `0xF3582008`). Its sibling `FUN_00770B9A` (not reached in the window) walks
the same table with a mask test and calls `0xB45552(port,1)` (write `base+0x0`) instead
[O].

`FUN_00760B70` (the caller) enables a long list of clock modules through `0x51EF4C`
(0x13, 0x5D, 0x15..0x1D, 0x7D..0x83, 0x50, 0x75, 0x84, 0x85, 0x01) and calls
`0xB57E94/0xB57EDC/0xB57F3C/0xB57F54(1)`, then `FUN_0076F654`, `FUN_00770B46` and
`FUN_0077311A` [O, decompile].

## 5. Measured

`cp-run-119` (`--mmio-stop off`, 20 s) gives the first-touch order of the whole init: the
11 port pages of §2 followed by `0xF3480000` (see §6), `0xF5800818`, `0xF34000A0/AC` and
`0xF3A2E804` [O]. The AIF page after the pass is `0xF3411008 = 0x00111100` and every other
word zero; the shadow is zero at the 20 s dump (later writes of value 0 overwrite it, so it
is not evidence of the first RMW) [O]. `cp-trace-011` puts the whole chain on cpu 2 and
shows `0x76F68E → 0xB45542 → 0xB4486E → 0xB44880 → 0xB44894` [O].

## 6. The `0xF3480000` sub-block (`0x7743D0`, `0x7744BC`)

`FUN_0077311A` (from `FUN_00760B70`, after `FUN_0076F654` and `FUN_00770B46`) constructs the AIF sub-blocks. For `0xF3480000` it
calls `FUN_0076FD5C`, `FUN_0076FEB8`, `FUN_007743D0`, `FUN_0076F40C` (twice) and
`FUN_0026568C` (four times) [O, decompile]. `FUN_007743D0(obj, base, cfg, param4, param5)`
writes the control group and a second group 0x1000 higher [O]:

| Offset | Write (from the decompile) | First access PC (measured) |
| --- | --- | --- |
| `+0x00` | RMW `\|= 1` | `0x7744C6` (read) |
| `+0x10` | RMW `\|= 1` | `0x7744BC` (read; the E9227/E9225 "0x7744BC" stop) |
| `+0x38` | `= 0x10` | `0x7744D8` (write) |
| `+0x70` | `= 0` | `0x7744D6` (write) |
| `+0x1004` | `= 1` | `0x7744DE` (write) |
| `+0x1038` | `&= 0xFFFEFFFF` | `0x7745B0` (read) |
| `+0x103C` | `&= 0xFFFCFFFF` | `0x7745A2` (read) |
| `+0x1040` | low 3 bits = 3 or 7, then bits 8..10 = 4 | `0x774528` (read) |
| `+0x1044` | `(param[3]<<16) \| 0x20000` (masked) | `0x774536` (read) |
| `+0x1048` | two H/V line-count fields from `param[4]`/`param[5]` | `0x774560` (read) |
| `+0x1050` | `0x3FFE3FFE` | `0x77459C` (write) |
| `+0x1054` | `0x3FFE3FFE` | `0x774596` (write) |
| `+0x1060` | `0x80000` | `0x7744E6` (write) |
| `+0x108C` | bit 24 set, bit 20 cleared | `0x7745BE` (read) |

The `0x3FFE` (16382) full-scale and the H/V start/size pairs make this a line/timing
generator-like block [I]; the firmware gives it no reached-path string, so its identity is
**[U]**. It is **not** in the port table. Its extent is at least 64 KiB: the sub-block
writers use `+0x1104`, `+0x1448`, `+0x1548`, `+0x3228..0x3338`, `+0x3E28..0x3E38`,
`+0x5228..0x5338` and `+0x5E28..0x5E38` [O, `cp-run-119` first-touch PCs
`0x76F452/0x76F478/0x76D97A..0x76D9D0`].

`FUN_0077311A` also constructs `0xF5800000` (`FUN_007722F4`, `FUN_00774F78`,
`FUN_00774DB4` ×3), `0xF3400000` (`FUN_0076DBFA` ×3), `0xF3410000` (`FUN_0076CA60`,
`FUN_0076C290`, `FUN_0076D154` ×3, `FUN_0076DE6E` ×2, `FUN_00262A44` ×4), `0xF3820000`,
`0xF3830000`, `0xF3510000` and further groups [O, decompile]. Those are the AIF control
blocks (not port rows); their register meanings are not decoded here.

## 7. Interrupts, clock, DMA

| Question | Answer | Grade |
| --- | --- | --- |
| Interrupts used by the port reset | OS ids `0x30`, `0xBC`, `0x31..0x34` enabled through `0x603184`/`0x5D8C0C` after the walk; their GIC INTIDs are not decoded | [O] for the calls, [U] for the INTIDs |
| Clock | `FUN_00760B70` enables the module list through `0x51EF4C` plus `0xB57E94..`; `FUN_0076F654` programs `0xB585D4/0xB58620/0xB5866C` | [O] calls, [U] rate/gate semantics |
| DMA/descriptors | The reset pass writes only 4-bit fields; the primary/secondary register groups hold start/length words (`0xB447B6`, `0xB4499A`, `0xB449DC`), but no transfer is started in the recorded window | [O] for the access set, [I] for "no ring" |
| Status/run bit | No reader of `+0x8`/`+0x18` other than the RMW; the getters read `+0x0`/`+0x10`, and nothing polls them before the stop | [O] |
| AP link | None in this path: no `0x61xxxx` queue id or UIPC message id appears in `0x760B70`/`0x76F654` | [O] for these functions, [U] outside |

## 8. Model contract

Only the first page is modelled today, on purpose.

### 8.1 `0xF3411000`, 4 KiB, plain storage (`[A]`, opt-in `cp-aif-window`)

* Word-addressable at every offset; reset 0; writes read back; no side effects.
* Acceptance: after the port pass, `[0xF3411008] = 0x00111100` and all other words 0
  (measured, §5); with the page mapped the fail-closed stop moves from `0xF3411008` to
  `0xF3511008` at PC `0x00B44894` (E9228 `cp-run-116`).
* The same page also holds the secondary groups `0xF3411300` (port 16) and `0xF3411480`
  (port 6); they are untouched in the window but are plain storage too.

### 8.2 The next pages (each needs its own measurement)

`0xF3511000`, `0xF3C11000`, `0xF3822000`, `0xF3922000`, `0xF3C22000`, `0xF3832000`,
`0xF3932000`, `0xF3C32000`, `0xF3580000`, `0xF3582000` — same API, same `+0x8` first
access, so the same plain-storage contract is *expected* but not yet measured on those
pages. Map them one at a time and record the stop move each time; do not create one
0x1000000-wide AIF window.

### 8.3 What must not be done

* Do not raise the clock/port interrupt ids or fabricate a port "run" bit: the reset pass
  never waits for one.
* Do not treat the `0x019BFD8C` shadow as a hardware register; it is `.bss`.
* Do not model `0xF3480000` as 4 KiB: the measured access set reaches `+0x5E38`, and the
  block has per-channel 0x1000-stride groups; a 4 KiB window would fail closed at
  `0xF3481004` on the first write and hide the real structure.
* Do not name the block Audio/HDMI/CEC: the image's own names are the AIF/AIC port rows.

## 9. Receipts and commands

```sh
# static: the port table and names (working copy under artifacts/a6700-boot/analysis)
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/dump.py \
    dis 0xB4486E 0x40 thumb
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/dump.py \
    dis 0x76F684 0x1A thumb
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/dump.py \
    dis 0x760C90 0x10 thumb
# Ghidra (read-only) decompiles used: 0x00760B70, 0x0076F654, 0x0077311A, 0x007743D0,
#   0x00B450C0, 0x00B451A4, 0x00603184, 0x005D8C0C
# measured (E9228): cp-run-115..124 and cp-trace-011 under artifacts/a6700-boot/
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-6193ca73 \
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-116-aif-window \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20
```

Inputs: `cpapp-b.bin` `61b7fe5c…3559`; QEMU `6193ca73…7db5`; the model source
`f789aac2…7c17` (E9228 §1).

## 10. Open issues

1. The hardware meaning of the four fields at `+0x8` (per port) and the `+0x0`/`+0x10`/
   `+0x18` words is **[U]**; only the guest's writes are answered.
2. `0xF3480000` is decoded only at the register-write level; its field meanings, clock and
   status behaviour are **[U]**, and its full extent is not proven beyond `+0x5E38`.
3. The GIC INTIDs behind OS ids `0x30`, `0xBC`, `0x31..0x34` are **[U]**; no interrupt is
   modelled or claimed.
4. The task name of cpu 2 is **[U]** (no klog record at the fail-closed stop).
5. The remaining port pages (`0xF3511000` first) are outside the current model; each needs
   its own receipt before it is mapped.
