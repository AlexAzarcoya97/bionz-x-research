# E9289 - `rm2` name lookup (M1a) and eMMC refresh-context CID decode (M1b)

Date: 2026-11-30.

Status: **static analysis only.** No QEMU run, no camera, USB, SD hardware, `/dev/mem`, or firmware
write. Scripts live under the git-ignored `artifacts/a6700-boot/analysis/rm_cid_decode/`. Follow-up to
E9284 (`docs/evidence/9284-a6700-removable-sd-assessment.md`), milestones M1a and M1b.

Labels: **[O]** observed in a local artifact or source, **[I]** inferred from [O], **[A]** stand-in or
assumption, **[U]** unknown.

## 1. Inputs (SHA-256 measured for this record)

| Input | SHA-256 | Note |
| --- | --- | --- |
| `artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaCommon.so` | `dafaaf1680bd066b083b6b14ef0d650bc99721b1664a20578df97e74346dd1eb` | AArch64 ELF, stripped, dynsym present; not imported into Ghidra |
| `artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaDetect.so` | `cbdbb67a9c8b34e27fd5af2e52906ef13d9977c615a8365610ba132a31794b54` | Media detect library; `GetLogDeviceID`, `GetDevicePath` |
| `artifacts/a6700-boot/analysis/initrd_x/kmod/emmc.ko` | `14d17ea8065e3bc751a699dc644f00d247225640175d2957fb2a44bea39e5e4d` | AArch64 relocatable module with `.symtab` |
| `artifacts/a6700-boot/vmlinux.bin` | `bf878384f09ac2fc7ca5cd673e7ededb803a214f3fb410e19102ce575d6b16da` | cross-check only (udif table, E9284 §2.2) |
| `artifacts/a6700-boot/analysis/run-applog-13/uart0.log` | `258fff02099c2f2edb29915da584c584230a83b29fc00ef139c553ac5e15b357` | lines 173, 216, 217 (CID error), 561 (`rm2`) |
| QEMU 10.0.0 `hw/sd/sdhci.c` (354-371), `hw/sd/sd.c` (430-476) | not hashed | `~/qemu-a6700-build/qemu-10.0.0`; static read only |

Scripts (all read-only, Python from `$HOME/qemu-a6700-build/venv/bin/python -I`; hashes for the record):

| Script (under `artifacts/a6700-boot/analysis/rm_cid_decode/`) | SHA-256 |
| --- | --- |
| `rm_static_check.py` | `32c98c2d02564aea8434efdf1be4347107f77363642922b34462363d8958cb49` |
| `cid_layout_check.py` | `5f838c589ab4f53ed89ecf7164a2157bd08ec508e5b6870a9122d2c2eb8706dc` |
| `callers.py`, `disasm.py`, `ko_disasm.py`, `range.py`, `lib_nondev.py`, `lib_tables.py`, `lib_scan.py` | see the directory; exploration helpers |

`libInfraMediaCommon.so` and `emmc.ko` are not in the Ghidra project (`list_open_programs` shows
`icdt.ko`, `dmm.ko`, `vmlinux.bin`, `vmlinux-kallsyms.elf`, `appFw.so`, the `av-cam` ELFs and
`cpapp-b.bin`). The decodes below use capstone over the file bytes with the ELF tables. No Ghidra
import or re-analysis was done. `tools.research.a6700_address_map` was not needed: the libraries are
analysed by their own VAs (PT_LOAD mapping), not by the boot-image slides.

## 2. M1a - `rm1..rm3` lookup in `libInfraMediaCommon.so`

### 2.1 The two tables [O]

| Table | VA (file offset) | Layout | Rows |
| --- | --- | --- | --- |
| `g_mcmn_log_nondevname2id` | `0x8D0A8` (`0x7D0A8`) | `{char *name; u64 id}`, 16 B | 3: `/nondev/rm1`->1 (`0x8D0A8`), `/nondev/rm2`->2 (`0x8D0B8`), `/nondev/rm3`->3 (`0x8D0C8`) |
| `g_mcmn_log_devicename2id` | `0x8CB18` (`0x7CB18`) | `{char *name; u16 id @+8}`, 16 B | 89: `/dev/nflashaN`->`0x101..0x11F`, `/dev/mmca`->`0x200`, `/dev/mmcb`->`0x210`, `/dev/mmcc`->`0x220`, `/dev/mmcd`->`0x230`, `/dev/mmce`->`0x240`, `/dev/ms`->`0x300`, `/dev/sda..d`->`0x401..`, `/dev/sata*`, `/dev/sr0/1`, `/dev/all`->`0x8000`, `/dev/nvme*`->`0xA01..` |

The pointers are `R_AARCH64_RELATIVE` relocations. The GOT slots that the code loads (`0x92F68`,
`0x92FA8`) are `GLOB_DAT` to dynsym 256 and 172, which are these two tables. The prefix literals are
`"/dev/"` (VA `0x6DDC7`) and `"/nondev/"` (VA `0x73682`).

ID space: `rm*` uses the small IDs 1..3, which are **not** rows of the device table. No device row
has ID 1, 2 or 3 (checked by `rm_static_check.py`).

### 2.2 The lookup functions [O]

- `mcmn_log_getdeviceid(name)` (`0x3EC50`, 188 B): if the name starts with `"/dev/"`, it compares
  the rest with the device table and returns the row's u16 ID (or `0xFFFF`). Else, if it starts with
  `"/nondev/"` (`0x3ECF8`), it compares the rest with the nondev table and returns its ID. Otherwise
  `0xFFFF`. So `getdeviceid("/nondev/rm2") = 2`.
- `mcmn_log_getdevicepathfromid(id)` (`0x3ED0C`, 136 B): scans the 89 device rows for `u16 == id`
  (`0x3ED20..0x3ED7C`). If found, it returns the row name. If not, it returns the nondev name at index
  `id-1` (`0x3ED3C..0x3ED90`, `ids 1..3 -> rm1..rm3`). So **`getdevicepathfromid(2)` returns the
  literal `"/nondev/rm2"`**: this is a fallback name, not a device.

So the rule is **`rm2 -> ID 2 -> no device row -> the name itself`**. The static name tables do
**not** map `rm2` to `ms` (`0x300`), `mmc0`, `mmc2`, or any `mmc*` row. The udif kernel table
(E9284 §2.2) uses different names (`mmc0`, `mmc2`) and is not consulted by these functions.

### 2.3 Callers and the IPC path [O]/[I]

- `libInfraMediaDetect.so` (imports `mcmn_log_getdeviceid`, `mcmn_drv_registcallback`, `open64`,
  `read`, `close`, MWF/osal; no SDHCI, GPIO or sysfs symbol):
  - `InfraMediaDetectLog::GetLogDeviceID(const char*)` (`0xABA0`) is a tail `b` to the import stub.
  - `InfraMediaDetectLog::RecordRm` (`0xABC0`) calls `Record` with type 3 (`0xABA4..0xABC0`).
  - `InfraMediaDetectThreadBase::GetDevicePath(id, buf, len, flag)` (`0xD7E4`) builds an MWF
    `ObjMsg` with command `0x80CF016D`, a u16 `id` at message offset `+0x6C`, sends it with a
    send-and-receive call (`bl 0xD864`; target not decoded), and copies the reply to `buf` after
    `bl 0xD8E0`. The path therefore comes from the server that handles this message. **That handler
    is not in this library** [U].
- `libInfraMediaMount.so` (`0x7830` -> `0x6500`), `libInfraMediaDetect.so` (`0xABA0` -> `0x9240`),
  `libObj.so` (2 calls), `libInfraFsys.so` (11 calls) and `libInfraMediaCommon.so` itself (about 40
  internal calls) are the other `getdeviceid` users. None of them calls `getdevicepathfromid` except
  `libInfraMediaCommon.so` (`0x206B4`, `0x27504`).
- The log line `[UDTR_MEDIA] Media DevicePath=[%s]` (uart0.log:561) is in `libupdatermedia.so`. That
  library does not import any `mcmn_*` function, so the path reaches it through an osal message from
  the server side [I]. Its sender is [U].

### 2.4 Presence probing [I]/[U]

No userland code in the libraries above reads SDHCI registers or GPIO by name. The detect library
receives presence as `Rm In/Out` events and queries `GetRmDataInfo` / `GetDevicePath` over IPC. Which
side generates the in/out events (kernel `mmc_drv`, `ms_drv`, or the server) is **[U]**. The
`open64`/`read` imports are not yet traced to a path.

### 2.5 M1a answer

- `rm2` -> **ID 2, which has no device row.** It is `unresolved` in the name tables, which is the
  acceptable form of the E9284 M1a row, with the blocking call named: the server that answers
  `GetDevicePath` (command `0x80CF016D`) and any `getdeviceid`-based binding (both outside this
  library).
- Not `ms`, `mmc0` or `mmc2` by these tables [O]. Any binding of ID 2 to `mmc0` (`0xF10D2000`, SPI
  180) must come from the server or the kernel and is **[U]**.

## 3. M1b - the 16 CID bytes in the refresh error

### 3.1 Where the printed value comes from [O]

`emmc.ko` `emmc_seq_refresh_set_ctx` (`.text` offset `0x14140`, 728 B):
- `0x14190..0x14198`: `memcmp(ctx+8, state+0x118, 16)`. The context blob's CID is at `ctx+8`
  (`0x14060 emmc_seq_refresh_get_ctx` copies `state+0x118` to `ctx+8`).
- On mismatch (`0x14374`): `printk` line **8489** (`0x2129`) prints **`ctx+8`**, the blob from the
  context buffer, not the live device. It is followed by line **8491** (`0x212B`,
  "different devices"), and the function returns `-EINVAL` (`0x143B0`).

So the logged 16 bytes are **the CID stored in the refresh context, not the card's CID**. The live
card's CID is `state+0x118`. [O]

### 3.2 How the live CID is stored [O]

- `emmc_seq_set_cid` (`0x17980`) copies the 16 bytes into a struct `{u32 count=4; u8 data[16]}` and
  calls `resp_shift` (`0x6AC8`, 40 B, global in `emmc.ko`):
  `resp_shift` shifts the 128-bit value left by 8 (`lsl w1,#8`, `extr` across words), then
  `orr w1,#1`. So `stored[0] = 0x01` and `stored[k] = data_in[k-1]`.
- `0xDB90` copies `stored[0..15]` to `state+0x118` (`0xDBA0..0xDBAC`), checks `count == 4` and decodes:
  `state+0xF0 = data[15]` (MID), `+0xF1 = data[14]&3` (CBX), `+0xF2 = data[13]` (OID),
  `+0x100 = data[6]` (PRV), `+0x108 = data[1]` (MDT low), `+0x109 = data[0]>>1` (CRC),
  `+0x10A = data[0]&1` (end bit).

### 3.3 The layout and the CRC [O]/[I]

QEMU 10.0.0:
- `hw/sd/sd.c:459-476` `emmc_set_cid`: `cid[0]` MID, `[1]` CBX (`0b01`), `[2]` OID, `[3..8]` PNM,
  `[9]` PRV, `[10..13]` PSN (`0xdeadbeef` default), `[14]` MDT, `[15]` `(sd_crc7(cid,15)<<1)|1`.
- `hw/sd/sdhci.c:364-368`, R2 (`rlen == 16`): `RESP` words come from `response[0..14]`.
  **`response[15]` (CRC and end bit) is dropped.** The driver therefore sees only the 120 bits of the
  CID, and `resp_shift` puts `0x01` back in the low byte.

Applied to the logged string (uart0.log:216), register order MSB first:

| Field (QEMU `cid[]` offset) | Logged bytes | Decoded |
| --- | --- | --- |
| MID `[0]` | `15` | `0x15` |
| CBX `[1]` | `01` | `1` (BGA) |
| OID `[2]` | `00` | `0x00` |
| PNM `[3..8]` | `34 46 54 45 34 52` | `"4FTE4R"` |
| PRV `[9]` | `01` | `0x01` |
| PSN `[10..13]` | `46 53 c0 25` | `0x4653C025` |
| MDT `[14]` | `4c` | `0x4C` |
| CRC `[15]` | `01` | CRC field `0`, end bit `1` |

- The field offsets are **exactly** QEMU's `emmc_set_cid` offsets and the JEDEC eMMC CID layout. The
  layout is correct.
- CRC-7 (poly `0x09`, init 0) over `cid[0..14]` is **`0x64`**, so the full last byte would be
  `(0x64<<1)|1 = 0xC9`. The logged last byte is `0x01` because `sdhci.c` drops byte 15 and
  `resp_shift` only sets the end bit. The CRC is therefore absent **by design in the driver's stored
  form**, not a layout error. (E9284 wrote `0xC9` as the CRC byte; it is the expected full byte,
  and the CRC field value is `0x64`.)
- `cid_layout_check.py` rebuilds the 16-byte context blob from the printed string by this path
  (`stored == ctx+8 blob`): **match**.
- MID `0x15` is the JEDEC manufacturer ID for Samsung in the public JEDEC table [I, not verified
  locally]. So the context holds the identity of a real eMMC device that is **not** the QEMU card
  (`MID 0xaa`, `"QEMU!"`, PSN `0xdeadbeef`).

### 3.4 M1b answer

- **Source:** the 16 bytes are the CID saved in the refresh context (`ctx+8`), which the driver compares
  with the live card (`state+0x118`, from `CMD`→SDHCI RESP→`resp_shift`→`0xDB90`). [O]
- **Layout:** standard eMMC CID register order (MSB first in the log), CRC field absent by the
  SDHCI R2 path and `resp_shift`. [O]
- **Why "CRC fails":** the stored form has CRC `0` and end bit `1`; the expected full byte for these 15
  bytes is `0xC9`. It is not a layout or byte-order defect. [O]
- **Why the check fails:** the live QEMU card's CID (`MID 0xaa`, `"QEMU!"`) differs from the saved
  identity, so `memcmp` fails at line 8489. The identity is the root cause. [I]
- **Simulator value (C5, [A]):** QEMU `cid[0..14]` = `15 01 00 34 46 54 45 34 52 01 46 53 c0 25 4c`, with
  `cid[15] = 0xC9` for consistency (QEMU's R2 path drops it). This reproduces the context blob
  exactly. Use it only as a stand-in: it presents another device's identity to the camera's software.
- **Not closed:** which file holds the context on the real device, and whether another context blob
  exists with a different identity. [U]

Note for M2 (not changed here): QEMU `emmc_set_cid` writes `cid[8] = PNM[4]` (`sd.c:469`), a
duplicate of the fifth character, so the sixth PNM byte is a fake (`"QEMU!"` is five characters). It
is a fake-name artefact, not a layout error.

## 4. Impact on E9284's plan

| Milestone | Status after E9289 |
| --- | --- |
| **M1a** (static `rm2` mapping) | **Partially closed.** `rm2 -> ID 2 -> no device row`; the name tables do not reach `ms`/`mmc0`/`mmc2`. Blocking call: the `GetDevicePath` server (`0x80CF016D`), outside this library. Not a device mapping yet. |
| **M1b** (CID source and layout) | **Closed.** Source = refresh-context blob; layout = QEMU/JEDEC; CRC absent by design; the failure is a different saved identity. The check moves from `OPEN` to `PASS` (exact layout), with the CRC rule above. |
| **M2** (`cid` property, default off) | **Unblocked.** The value is determined (section 3.4). Acceptance still needs a QEMU run (not done here). |
| **M3** (second SDHCI, `0xF10D2000`, SPI 180, slot on, no card) | Not unblocked by M1a. Base and IRQ come from the udif table [O]; the `rm2` binding and the presence mechanism stay [U]. |
| **M4** (card fixture, C7 items 1-3) | Not unblocked by M1a/M1b. Needs M3. |
| **M5** (`rm2` resolves to the card, C7-4) | Blocked on the `rm2` binding ([U]). |

E9284 open questions: 1 (`rm2` mapping) partially answered; 2 (presence mechanism) still [U]; 3 (CID
layout) answered; 5 (registration) unchanged.

## 5. Remaining unknowns [U]

1. The server that answers `GetDevicePath` (`0x80CF016D`) and the table it reads, which decides the device for ID 2.
2. Who generates the `Rm In/Out` events (kernel `mmc_drv`/`ms_drv`, or the mcmn server) and whether any `open64` path in the detect library is a presence probe.
3. The sender of the `libupdatermedia` device-path message.
4. Where the refresh-context file lives on the real device (`/setting`, `/log`, `/usr`) and whether it holds the Samsung identity in every copy.
5. The QEMU SDHCI R2 path as the simulator will run it: this record reads `sdhci.c:364-368` only. Confirm with the M2 run (no run here).

## 6. Exact commands (read-only)

```sh
shasum -a 256 artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaCommon.so \
  artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaDetect.so \
  artifacts/a6700-boot/analysis/initrd_x/kmod/emmc.ko artifacts/a6700-boot/vmlinux.bin \
  artifacts/a6700-boot/analysis/run-applog-13/uart0.log
P=$HOME/qemu-a6700-build/venv/bin/python
$P -I artifacts/a6700-boot/analysis/rm_cid_decode/rm_static_check.py \
  artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaCommon.so
$P -I artifacts/a6700-boot/analysis/rm_cid_decode/disasm.py \
  artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaCommon.so \
  mcmn_log_getdevicepathfromid mcmn_log_getdeviceid
$P -I artifacts/a6700-boot/analysis/rm_cid_decode/callers.py \
  artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaCommon.so \
  mcmn_log_getdevicepathfromid mcmn_log_getdeviceid
$P -I artifacts/a6700-boot/analysis/rm_cid_decode/ko_disasm.py \
  artifacts/a6700-boot/analysis/initrd_x/kmod/emmc.ko \
  emmc_seq_refresh_set_ctx emmc_seq_refresh_get_ctx emmc_seq_set_cid
$P -I artifacts/a6700-boot/analysis/rm_cid_decode/cid_layout_check.py
sed -n '216,217p' artifacts/a6700-boot/analysis/run-applog-13/uart0.log
sed -n '364,368p' ~/qemu-a6700-build/qemu-10.0.0/hw/sd/sdhci.c
sed -n '459,476p' ~/qemu-a6700-build/qemu-10.0.0/hw/sd/sd.c
```

Results at the time of writing:
- `rm_static_check.py`: nondev `rm1..3 -> 1..3`; device rows 89; ids 1..3 in device rows `[]`;
  prefixes `/dev/` and `/nondev/`; `RESULT` line as in section 2.2.
- `cid_layout_check.py`: `stored after resp_shift ... match ctx blob: True`; CRC-7 `0x64`; expected full
  byte `0xc9`; `RESULT PASS`.

## 7. Fail-closed notes

- Nothing was written under `artifacts/` except the git-ignored `rm_cid_decode/` helpers. No firmware,
  capture, or emmc image was modified or re-hashed.
- The `cid` value in section 3.4 is a simulator stand-in [A]. It must not be presented as the real
  camera's SD or eMMC behaviour.
- A pass of M2 with this CID shows only that the simulator reproduces the saved context. It says nothing
  about the real device's hardware.
