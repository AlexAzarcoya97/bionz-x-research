# E9294 - `GetDevicePath` (0x80CF016D) server chain and the `rm2` binding (M1a, follow-up to E9289)

Status: **static analysis only.** No QEMU run, no camera, USB, SD hardware, `/dev/mem`, or firmware write. No
Ghidra import or re-analysis was done (the libraries are not in the Ghidra project; the decodes use capstone and
pyelftools over the file bytes). Follows E9289 (`docs/evidence/9289-a6700-rm2-and-cid-decode.md`, section 2) and
E9284 (`docs/evidence/9284-a6700-removable-sd-assessment.md`, milestones M1a and M5).

Labels: **[O]** observed in an artifact, **[I]** inferred from [O], **[A]** stand-in or assumption, **[U]** unknown.

## 1. Inputs (SHA-256 measured for this record)

| Input (under `artifacts/a6700-boot/analysis/`) | SHA-256 | Role here |
| --- | --- | --- |
| `usr_full/lib/libInfraMediaDetect.so` | `cbdbb67a9c8b34e27fd5af2e52906ef13d9977c615a8365610ba132a31794b54` | client of `0x80CF016D`; `GetDevicePath` at `0xD7E4` |
| `usr_full/lib/libObj.so` | `a8103e850d638df2939536fb1a2fcc041320920aa3c024f7db48bc4b5b07b8a9` | server registration for `0x80CF016D` (`0x10B5C0`) |
| `usr_full/lib/libInfraMediaCommon.so` | `dafaaf1680bd066b083b6b14ef0d650bc99721b1664a20578df97e74346dd1eb` | rm driver (`mcmn_drv_rm_*`), root-id switch (`0x352B4`), `/nondev` names |
| `usr_full/lib/libInfraMediaMount.so` | `49c40d24fff2fca3e909b06988aa254f5250cf91855df0293f232ba386378be1` | client of `0x80CF016D` (mount side) |
| `usr_full/kmod/mcmn_drv.ko` | `d6e240bdd9b0fff9b9b74a79f194751bb11099b746bac3f38373d1098fce64e9` | kernel mcmn server: queue `0x80D9016E`, rmcfg tables, backup keys |
| `initrd_x/kmod/devno.ko` | `cca1d9acd87a718c7742d168ea0de402b01a7c04cd40433ff2ca4071150dbc23` | creates the `mmca`/`mmcb`/`mmcc` device names |
| `run-applog-13/uart0.log` | `258fff02099c2f2edb29915da584c584230a83b29fc00ef139c553ac5e15b357` | lines 557-562: `mediaID=[0x00001000]`, `DevicePath=[/nondev/rm2]` |

Committed static check (git-ignored under `artifacts/`): `artifacts/a6700-boot/analysis/rm_cid_decode/getdevicepath_chain_check.py`
(SHA-256 recorded at commit time in the run log, not here). Exploration helpers (`dis_named.py`, `site_consumer.py`,
`regq.py`, `rmcfg_dump.py`, ...) live in the session scratchpad, outside the repository.

## 2. Corrections to E9289

- **The id is a `u32` at message offset `+0x18`, not a `u16` at `+0x6C`.** `GetDevicePath` stores the id with
  `str w23,[x29,#0x80]` (`0xD824`); with the message base `M = x29+0x68` that is `M+0x18`. The value `0x6C` is the
  `strh` of the constant `3` (`0xD83C`, `M+0x04`). [O]
- **The fallback `getdevicepathfromid` is not the reply producer.** Its only callers in the image are debug
  printers: `mcmn_drv_dbgerr_reset` (`0x206B4`) and `mcmn_drv_log_printaccesslog` (`0x27504`). [O]
  The literal `/nondev/rm2` therefore comes from the **nondev name table** (section 4.3), not from the device-row
  fallback. Treat E9289's "fallback" wording as [I] at best.

## 3. The handler chain (`0x80CF016D`)

### 3.1 Client: `InfraMediaDetectThreadBase::GetDevicePath(id, buf, len)` (`libInfraMediaDetect.so` `0xD7E4`, 280 B) [O]

Message `M = x29+0x68`, size `0xE4` (`memset` at `0xD814..0xD820`):

| Offset | Store (site) | Value | Meaning (inferred) |
| --- | --- | --- | --- |
| `M+0x00` | `str w0` (`0xD834`) | `0x1000` | header word: media class (the `mediaID=[0x00001000]` in uart0.log:559) [I] |
| `M+0x04` | `strh` (`0xD83C`) | `3` | sub-type [I] |
| `M+0x06` | `strh` (`0xD844`) | `0xCC` | payload length [I] |
| `M+0x18` | `str w23` (`0xD824`) | `id` argument | device id (2 for `rm2`) [O] |
| `M+0x1C` | read `ldrb` (`0xD888`) | nonzero = valid | reply ok flag [O] |
| `M+0x20..` | copy `len` bytes (`0xD8D0..0xD8E0`) | path text | reply payload [O] |

Transport: `EventWrapper::SetSendId(0x80CF016D)` at `0xD830`/`0xD84C` (`movk #0x80CF`) and
`EventWrapper::SendAndRecv` at `0xD864` (`_ZN3MWF12EventWrapper11SendAndRecvEPviS1_i`). On failure the code logs
code `0x462` (`0xD87C`) or `0x467` (`0xD8A4`, error 5). [O]

Other detect senders of the same id (same template): `0x9E44` (`ThreadRM` init), `0xE310` (`0x1004`),
`0xE498` (id from `w21` at `M+0x18`), `0x100E8` (ids `0x101..0x103`). [O]

### 3.2 Client: mount side (`libInfraMediaMount.so`) [O]

`0x6DD8` (`media 0x1004`), `0x9C88` and `0xA578` (`media 0x1000`, id `[x19+8]` at `M+0x18`). The mount library is a
**client** of `0x80CF016D`; it registers no handler for it. [O]

### 3.3 Server registration: `libObj.so` [O]

- Constructor `0x10B5C0`: `new EventWrapper`, mutex at obj `+0x38`, condition at `+0x68`, flag at `+0x98`,
  then `RegisterCallBack(0x80CF016D, cb, ud=obj)` at `0x10B608..0x10B614`.
- `cb` is the R_AARCH64_RELATIVE addend `0x10B1B0` (GOT slot `0x2BFBD0`, loaded at `0x10B60C`).
- It is the only registrar of `0x80CF016D` among the `movk #0x80CF` + `mov #0x16D` sites in every
  `usr_full/lib/*.so` (scan in the scratchpad `site_consumer.py`); the kernel `mcmn_drv.ko` has no `0x80CF016D`
  immediate. [O]

### 3.4 The callback `0x10B1B0` (libObj) [O]

1. Takes `obj+0x38`, checks flag `obj+0x98`, `pthread_cond_wait` on `obj+0x68` until ready.
2. Builds a name with `pthread_getname_np` and `osal_subsystem_id`, then `osal_snd_sync_direct(0x00910042, cmd 0x20)`
   at `0x10B258` and `0x10B2A8`. These are timestamp/log requests (`mcmnd_util_getcurrenttime` and
   `mcmnd_util_getelapsedtime_ms` in the kernel use the same id, `mcmn_drv.ko` `0x21B4`, `0x2250`). [O]/[I]
3. Requires the message size `w1 >= 0x17` (`cmp w20,#0x17` at `0x10B2EC`) and runs a chain of local helpers
   (`0x109920`, `0x10952C`, `0x109484`, `0x109C9C`, `0x109E14`, `0x109EF0`, `0x109F8C`, `0x10A054`, `0x109844`,
   `0x10B0C4`). None of them imports an mcmn name lookup (`mcmn_drv_getrealname`, `mcmn_drv_getrootdevname`,
   `mcmn_log_getdeviceid`). [O]
4. **Forwards** the request at `0x10B4F8` to helper `0x109354`, which does `osal_valloc_msg_wait` and
   `osal_snd_msg` to queue **`0x008F013A`** (msg `0x13A`, type `2`, cmd `0xC5`, `mov w0,#0x13A` at `0x10938C`,
   `movk #0x8F` at `0x109394`), and a second request to `0x008F0313` (`0x109400`). [O]
5. The reply status is stored at `x21+0x14` (`0x10B41C`), not at `M+0x1C`. Which structure `x21` is relative to the
   detect message is [U] (the detect side reads `M+0x1C`). [U]

**Open:** the owner of queue `0x008F013A` is not located. A static search for `movk #0x8F` next to
`#0x13A` and an `osal_reg_msg_queue_cb` consumer finds no registrar in the libraries scanned. [U]

## 4. The `rm` slots: names, targets, and binding (`libInfraMediaCommon`, kernel `mcmn_drv.ko`)

### 4.1 Root device ids -> mcmn device names [O]

`libInfraMediaCommon.so` `0x352B4` is a switch on a `u32` root id and returns a static string:

| Root id | Name (VA) |
| --- | --- |
| `0x10` | `/dev/ms` (`0x6E7BF`) |
| `0x20` | `/dev/mmca` (`0x6E62A`) |
| `0x21` | `/dev/mmcb` (`0x6E634`) |
| `0x22` | `/dev/mmcc` (`0x6E63E`) |
| `0xB0` / `0xB1` | `/dev/sxs_blk0` / `/dev/sxs_blk1` (`0x70444`, `0x70452`) |
| other | `NULL` |

Callers: `mcmn_drv_rm_setupsubmoduleinfo` (`0x358C4`) passes the name to `mcmn_drv_mod_getrootdevinfo`
(`0x2D53C`, `strcmp` over a 32-byte device table at `0x94510`).

### 4.2 `rm_init` (`mcmn_drv_rm_init`, `0x38744`) [O]

- Loops over `rm` index `0..2`: `mcmn_drv_rm_getname(i)` (`0x35960`, table at `0x93D08`, returns `"/nondev/rmN"`),
  then `mcmn_log_getdeviceid(name)` (`0x387CC`), which stores a `u16` (rm2 -> `2`).
- Reads the per-slot root ids from a `0x70`-byte config record (fields `+0x40` flags, `+0x44` bit0, `+0x48` bit1,
  `+0x4C` bit2) and binds each through `0x352B4` and `mcmn_drv_mod_getrootdevinfo`. [O]
- The config record is requested from queue `0x80D9016E` by `0x354D4` (`osal_stat_msgq`, `osal_valloc_msg_wait`,
  `osal_snd_msg`, `osal_rcv_msg_tmo`). The same request pattern appears in detect's `GetRMConfigInfo` (`0xFD50`,
  `0x70` reply via helper `0xF1E8`) and in `CallbackPointFromMcmn` (`0xF208`). [O]

### 4.3 The `/nondev` name table [O]

`mcmn_drv_rm_getname(i)` (`0x35960`) returns entry `i` of a 3-pointer table at `0x93D08` (`rm1`, `rm2`, `rm3`).
`mcmn_drv_rm_getrmindex` (`0x35904`) parses `"/nondev/rm<digit>"` into index `0..2` (clamped to 3). The
literal `/nondev/rm2` in uart0.log:561 is this table entry. Callers of `rm_getname`: `rm_init` (`0x387C8`) and
`rm_mount` (`0x37C30`, `0x37CBC`, `0x37D2C`, `0x37D54`, ...). [O]

**Reading [I]:** the reply path is produced from the index-to-name table, not from the hardware state. If so, the
string `/nondev/rm2` says nothing about whether a card is present.

### 4.4 Kernel side: `mcmn_drv.ko` [O]

- `mcmnd_uipc_init` (`0x1CB0`) registers queue `0x80D9016E` with `osal_reg_msg_queue_cb` (reloc at `0x1D10`,
  `movk` at `0x1D0C`). The kernel owns the rm config and the rm events. [O]
- `.rodata` `0x4B0` holds 8 descriptors of `0x18` bytes. Field `+0x10` is a root id and `+0x14` is an MCMND target
  id in subsystem `0xD9`:

  | Descriptor | Root (`+0x10`) | Target (`+0x14`) |
  | --- | --- | --- |
  | `0x4B0` | `0x10` (ms) | `0x00D90141` |
  | `0x4C8` | `0x20` (mmca) | `0x00D9013E` |
  | `0x4E0` | `0x21` (mmcb) | `0x00D9013F` |
  | `0x4F8` | `0x22` (mmcc) | `0x00D90140` |
  | `0x510` | `0xB0` | `0x00D90142` |
  | `0x528` | `0xB1` | `0x00D90143` |
  | `0x540` | `0xA0` | `0x00D90144` |
  | `0x558` | `0xA1` | `0x00D90145` |

- The kernel string table names `MCMND_TARGET_MMC0..2`, `MCMND_TARGET_RM1..3`, `MCMND_TARGET_MS0`, `SATA0`,
  `BRIDGE0/1`, `ALL`, `UNKNOWN` (`.rodata.str1.8`). The numeric values of those names are not in the table above. [O]
- `mcmnd_rmcfg_getinfoptr` (`0xFA48`) returns `base + 0x20 + idx*0x70` (3 records in `.bss`); `mcmnd_rmcfg_init`
  (`0xFC60`, 680 B) clears them and fills them from the descriptors, then reads three per-slot words at `+0x10..+0x18`.
  The `.bss` table is run-time state, not a static initializer. [O]
- **The per-slot words come from the Backup store.** Helper `0xF828` calls `Backup_get_datasize_multi` (`0xF898`)
  and `Backup_read_multi` (`0xF8C4`) with keys `0xD9013E..0xD90145` (`w3` built from `0xD90141`) and
  `0xD90182..0xD90184` (`0xF8D4..0xF8F8`). The default path (`0xF968`) loads a pointer from literal `0xF998`
  into `x20` and stores the constant `3` at `[x20,#0x18]`; it also sets `2` and `1` in registers. [O] The key
  encoding and the default meaning are [U].
- `mcmnd_rmcfg_gettargetfrompcibusnr` (`0xFBD8`) scans 3 entries of stride `0x24` by PCI bus number. [O]

### 4.5 Presence events [I]

Kernel `mcmnd_rm_getportstate`, `mcmnd_rm_getholdstatus`, and `mcmnd_rm_setosalidformedianotify` drive the rm state.
Detect's `CallbackPointFromMcmn` (`0xF208`) forwards to `0x80D9016E`. So the `Rm In/Out` events come from the kernel
mcmnd rm layer, which reads `mmc_drv`/`ms_drv` port state. The exact hardware source (SDHCI `PRESENT_STATE`, a GPIO, or a
`udif` event) is still [U].

### 4.6 `open64` target in detect [O]

`libInfraMediaDetect.so` `0xE258` opens `/setting/mode/cmode` (VA `0x125C2`), reads 1024 bytes, and compares the first
two bytes with `"CC"` (VA `0x125D6`). It is a mode-file check, **not** a presence probe. This closes E9284 open
question 2 for `open64`. [O]

## 5. Answer to the M1a question

**Which physical device backs `rm2` on this firmware?**

- **Static: not determined.** `rm2` is rm index 1. Its root device is chosen at boot by kernel `mcmnd_rmcfg_init`
  from Backup-store state (keys `0xD9013E..0xD90145`, `0xD90182..84`) with a default path [U]. The candidates are the
  root ids `ms (0x10)`, `mmca (0x20)`, `mmcb (0x21)`, `mmcc (0x22)`, `sxs (0xB0/0xB1)`, `0xA0/0xA1`. None is hard-wired
  to `rm2` in any table. [O]
- **`mmc0` as the kernel `MMC0` target is [I].** The kernel names `MMC0..2` and the device-node names
  `mmca`/`mmcb`/`mmcc` (devno.ko) are both present, and the root ids `0x20`/`0x21`/`0x22` are `mmca`/`mmcb`/`mmcc`.
  The link to the `udif` names `mmc0`/`mmc1`/`mmc2` (E9284 section 2.2) is not in any string: `devno.ko` has no `mmc0`,
  and `mmc_drv.ko` has `mmc1`/`mmc2` but not `mmc0` (grep). So `MMC0 = mmca = udif mmc0` is [I], not [O].
- **`ms` and `mmc2` are not excluded.** Their root ids are in the same switch; nothing static selects them for index 1.
- **`rm2` is never a device name by itself.** The name `/nondev/rm2` is index-table output (section 4.3). [I]

## 6. Contract adjustment for E9284

1. **M1a: status "mechanism closed, binding open".** Replace "`rm2` -> unresolved" with: `rm2` (index 1) takes its root
   from kernel Backup state through `mcmnd_rmcfg_init`; the static tables expose 8 candidate roots and no default
   binding. [O]/[U]
2. **Presence condition for `sd-slot=on`.** `mmc0` can surface as `rm2` only if (a) the kernel's rm index 1 record
   selects root `0x20` (mmca, `MCMND_TARGET_MMC0` [I]), and (b) the `mmc0` SDHCI is probed by `mmc_drv`. (a) needs a
   Backup record whose format and default are not yet decoded [U]. Until then, the simulator must use a **documented
   stand-in** for the Backup record for keys `0xD9013E..0xD90145` that selects root `0x20` for index 1. Label it [A].
   Do not claim the binding as hardware evidence.
3. **C7-4 is not a valid discriminator as written.** The app path `[UDTR_MEDIA] Media DevicePath=[/nondev/<rm>]` appears
   to come from the static index table (section 4.3 [I]), so it would read `/nondev/rm2` with or without a card. Replace
   C7-4 with a check that needs the card: the card's `DCIM` listed under the mount point of the `rm2` node, plus C7-1
   (interrupt row `212 ... mmc0` with nonzero count) and C7-3 (no `nobody cared`). Confirm with an M4 run; [U] until then.
4. **New milestone M1c (static, no QEMU):** decode `Backup_read_multi` (`backup.ko`) to find the key record format
   and the `0xF968` default, to state exactly what a Backup stand-in must contain. Acceptance: the Backup record
   layout and default are written down with addresses and the stand-in content is a documented [A] record.
5. **M2 to M5 unchanged** except that M3 needs the root-binding stand-in in addition to base `0xF10D2000` and SPI 180.

## 7. Open questions

1. Owner of queue `0x008F013A` (the forward target of `libObj` `0x109354`). Its reply path to `GetDevicePath` is the
   last unresolved hop. [U]
2. Backup key record format and the default branch (`0xF968`, global `0xF998`). [U]
3. Identity of `MCMND_TARGET_MMC0` with `mmca` (`0x20`) and with udif `mmc0`. [U] (naming only)
4. Whether the `GetDevicePath` reply string depends on presence (index table versus a live query). [U]
5. The `Rm In/Out` source: kernel `mcmnd_rm` from `mmc_drv` port state (which register or event). [U]
6. The `libObj` reply field: `x21+0x14` versus the detect `M+0x1C` ok flag. [U]

## 8. Exact commands (read-only)

```sh
shasum -a 256 artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaDetect.so \
  artifacts/a6700-boot/analysis/usr_full/lib/libObj.so \
  artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaCommon.so \
  artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaMount.so \
  artifacts/a6700-boot/analysis/usr_full/kmod/mcmn_drv.ko \
  artifacts/a6700-boot/analysis/initrd_x/kmod/devno.ko
$HOME/qemu-a6700-build/venv/bin/python -I \
  artifacts/a6700-boot/analysis/rm_cid_decode/getdevicepath_chain_check.py
```

Expected output: 16 lines `PASS ...`, then `summary: 16/16 checks passed` and `RESULT PASS` (exit 0).
The check decodes `0xD830`/`0xD864`/`0xD834` (detect), `0x10B608`/`0x10B614`/`GOT 0x2BFBD0` (libObj),
`0x10B4F8` and `0x10938C`/`0x109394` (libObj), the `0x352B4` name strings (common), `0x125C2`/`0xE290` (detect),
`0x1D0C`/`0x1D10` (mcmn_drv.ko), the descriptor pairs at `.rodata 0x4B0` (mcmn_drv.ko), and the `Backup_*` relocations
at `0xF898`/`0xF8C4` (mcmn_drv.ko).

## 9. Fail-closed notes

- Nothing was written under `artifacts/` except the new git-ignored check script. No firmware, capture, image, or hash
  file was modified. Scratchpad helpers are not part of the repository.
- The `Backup` stand-in and the `MMC0 = mmca` identity are [A]/[I]. Neither is hardware evidence.
- No `rm2` binding is claimed as physical. The simulator result of any M3-M5 run says nothing about the camera's SD behaviour.
