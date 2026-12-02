# E9217 - ILCE-6700 CP standalone boot runs all 14 user init routines; the device-registry stop is a missing unit-config blob, not an AP message

Date: 2026-11-29. Static analysis and QEMU emulation only (QEMU 10.0.0
`sony-a6700-cp`, observer-free: no gdbstub, no monitor stop, no stepping; one
HMP `pmemsave` sequence reads memory only). No camera, USB, SD or host
`/dev/mem` access. Follows E9216. Labels: **[O]** observed in bytes,
disassembly, guest memory or logs; **[I]** inference; **[A]** assumption (a
chosen value, not derived); **[U]** unknown.

Inputs: `artifacts/a6700-boot/cp-fw/cpapp-b.bin` (SHA-256 `61b7fe5c…3559`, flat
ARM32, VA = file offset + `0x108000`, image ends at VA `0x12182B8`);
`cp-fw/tomco.txt` (`02b202a9…50d3`); `run/fat/Backup.bin` (`63a1f044…5823`);
QEMU binary `9a208e4e…aa74` built from the committed `sony-a6700-cp.c` plus the
three stubs below. Receipts: `cp-run-021` … `cp-run-027` under
`artifacts/a6700-boot/` (git-ignored).

## 1. Scope and result

1. [O] Three opt-in-free scaffold contracts were added to `sony-a6700-cp` after
   the previous run stopped at `0xB58944`:
   - the SCU PLL request/lock pair: a read of `0xF1388100..0xF138811F` that has
     bit 27 set also reports bit 24 (the same readiness contract the main
     machine uses at `0xF1388100`); these words are plain storage, not the
     SET/CLR aliases of the clock groups, because the guest read-modify-writes
     them (`0xB589B2..0xB589E0`, `0xB58A38..0xB58A46`);
   - a plain `0xF5400000..0xF540FFFF` clock/reset window (the `0xB554xx`
     accessors read-modify-write it; `0x51EC50`/`0x51F2B0` use one enable word
     per module and `0xB58572` the control words at `+0x8000..+0x8048`);
   - a plain `0xF5410000..0xF5411FFF` pipeline window (1228 static references
     over 678 functions; e.g. `0x52C310`/`0x52C450` config words, `0xB7F32A`
     selector at `+0x1000`).
2. [O] With `tomco.txt` and `Backup.bin` loaded, the boot now runs all 14 user
   init routines: the boottime log (`cp-run-027/boottime.strings.txt`) records
   `UIN B/E` for `TOPPERS_KERNEL`, `USER_TSK_INIT1`, `PCIDMA_INIT`,
   `OSAL_UIPC_INIT`, `SNDCMD_INIT`, `PCIEIF_INIT`, `OSAL_UTIMER_INIT`,
   `BACKUP_INIT`, `OSAL_ULOGIO_INIT`, `SENSER_SLAVE_INIT`, `KBD_INIT`,
   `UDATE_INIT`, `USER_TSK_DRV_INIT` and `USER_TSK_INIT2`, plus
   `FirmVer: 32001_06.2025052401`.
3. [O] `INIT1` (tid `0x10D`) then takes a data abort: `DFSR 0x7, DFAR 0x0`,
   `PC 0xC0135E`, `LR 0xC0135D`, `r0 = 0`, and parks in the exception monitor at
   `0x001521FC` (`cp-run-025`). The snapshot in `klog.bin` names
   `cause: 4(data abort) / translation fault, page`.
4. [O] The fault is a null dereference of the device-registry pointer. Measured
   with HMP `pmemsave` on the crashed guest: `[0x019D8070] = 0`,
   `[0x019D7E04] = 0`, `[0x019D7E08] = 0x023A3D00`; the record area at
   `0x023A3D00` is all zero. The only writer of `0x019D8070` is
   `0xC02C64` inside `FUN_00C02BEE`, whose only caller is `0xC01BB0`, reached
   only when `FUN_00BFFA2E` returns 0 (`C01BA0: cbz r0`). It did not.
5. [O] `FUN_00BFFA2E(mode=0, base=0x022A32E0)` (called from `FUN_00BFF0DC` at
   `0xBFF1AC`) calls `FUN_00C00FA8`, the unit-config parser. That parser fills
   the node table from a module config blob resolved by
   `FUN_00591F04 = dmm_module_GetConfigData` (error string at `0x591FC0`) for
   **image address `0xFA0182`, record type 8**, through the runtime address map
   at `0x019CA35C..0x019CA364` and the window table at `0xCD0960`
   (`{0x5:0x00000000→0x80000000, len 0x7E000000}`, `{0x8:0x00000000→0,
   len 0x80000000}`, `0xFE000000` identity `0x500000`, `0xFE800000` identity
   `0x500000`). The map and the blob are `.bss`/loader data; nothing in
   `cpapp-b.bin` fills them, so the first `GetConfigData(&rec, 0x50)` returns
   −1, the parser bails, `FUN_00BFFA2E` returns −1 and the registry is skipped.
6. [I] The unit-config blob belongs to the CP boot stage that the scaffold
   skips: the `nor_ldr.img`/EXBL container loads `DGU.bin` to `0xFE040800`,
   `MIS.bin` to `0xFE080000`, `LdrBkup` to `0xFE048800` and the PCIe PHY to
   `0xFE0A0000`, i.e. exactly the `0xFE000000`/`0xFE800000` windows the
   resolver can translate. The scaffold jumps straight to `0x00108000` and
   does not map those windows.
7. [O] The `0x8F013A`/`0x8F0139` traffic in `FUN_00C01540` (the OSAL queue
   request in the same init path) succeeds; the missing input is the module
   data region, **not** an AP message.
8. Dead ends recorded for the map: `FUN_00BFF948` is inert (`FUN_00C0134E` is
   `movs r0,#0; bx lr`); `FUN_00C0283C` (descriptor create) is only reached
   after the faulting call; the crash is not on the `FUN_00BFF948` scan path.

## 2. Machine changes and receipts

| Run | Change | Observation |
|---|---|---|
|`cp-run-021`|SCU PLL bit-27→bit-24 contract|[O] next stop moves to `0xB58A40` (the `+0x4` word was still SET/CLR-aliased)|
|`cp-run-022`|PLL words plain (no SET/CLR alias in `0xF1388100..0x811F`)|[O] stops at unmapped write `0xF54005D4` (`PC 0xB55490`)|
|`cp-run-023`|plain clock window `0xF5400000` size `0x1000`|[O] stops at unmapped read `0xF5408038` (`PC 0xB55452`)|
|`cp-run-024`|clock window enlarged to `0x10000`|[O] stops at unmapped read `0xF5411000` (`PC 0xB7F34C`)|
|`cp-run-025`|plain pipeline window `0xF5410000` size `0x2000`|[O] all 14 routines run; `INIT1` abort; monitor `0x001521FC`|
|`cp-run-027`|klog/boottime dump at 15 s|[O] boottime routine list; snapshot registers and stack; no UNMAPPED|

The three windows are [A] as *blocks*: no clock, reset, PLL or pipeline
behaviour is modelled, and the WDT (`wdt_on=1`, `wdt_tmo=7`) has no expiry
model. The run is a research scaffold, not a verified CP SoC model.

## 3. Limits and next boundary

- The CP has no AP link in this machine: the PCIe DMAC/PHY and doorbell INTIDs
  290/289 and 403 are plain registers (or absent), and no request is exchanged
  with the `sony-a6700` AP machine.
- The registry boundary is [I] a missing loader/config-blob input. The next
  receipt that would close it: model the CP loader stage (EXBL record copy,
  SPI-NOR source and the `0xFE000000`/`0xFE800000` windows) or supply the
  module config blob at its resolved address, then show `INIT1` running past
  `0xC0135E` with `0x019D8070 != 0`.
- Preserved failures: `cp-run-016..018` (null BK4 table without `Backup.bin`)
  and `cp-run-021..024` (each new unmapped access) stay as superseded
  boundaries.
- The Ghidra import of `/cp/cpapp-b.bin` was damaged by one `disassemble_bytes`
  call at `0xC01B80..0xC01BE3` (ARM instructions in Thumb code); the region was
  cleared again and the Thumb bytes are read with capstone. This is a tooling
  note, not a guest observation.
