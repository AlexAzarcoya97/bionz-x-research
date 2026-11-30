# E9218 - ILCE-6700 CP unit-config stream resolves from `DmmCfg.bin`; INIT1 passes the 0xC0135E abort under a constructed loader input

Date: 2026-11-30. Static analysis and QEMU emulation only (QEMU 10.0.0
`sony-a6700-cp`, observer-free runs plus one read-only HMP `pmemsave` dump per run;
no gdbstub, no stepping). No camera, USB, SD or host `/dev/mem` access. Follows
[E9217](9217-a6700-cp-standalone-boot-and-unit-config-boundary.md). Labels:
**[O]** observed in bytes, disassembly, guest memory or logs; **[I]** inference;
**[A]** assumption (a chosen value, not derived); **[U]** unknown.

## 1. Inputs and receipts

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/run/fat/Backup.bin` (stock) | 2,351,065 B, SHA-256 `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | 2,351,065 B, SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e`; stock file with the 8 bytes at file `0x70364` changed from `{0x110C4000, 4}` to `{0x09A08E00, 8}` |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` | 43,972 B (`0xABC4`), SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `artifacts/a6700-boot/cp-fw/tomco.txt` | 741 B, SHA-256 `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| QEMU before the new windows (`cp-run-039`..`041`) | `bd233d842a6524ebc1d214d3f723907f9bbc110644cf1a09514cee41b946b542` |
| QEMU after the new windows (`cp-run-042`..`044`) | `ec7977829c5000a873b090851dc4b99af907320945c12b164f25b2e1f77dfeb8` |
| QEMU after the `cp-adc0` rename (`cp-run-047`/`048`, E9219) | `3f2c1b14d3ce60d69c28a8fe83ca4ef0ea32d4eb93a8d71a4f53affa7701b0fd` |

Receipts (`artifacts/a6700-boot/`, git-ignored): `cp-run-036` (map A/window table),
`cp-run-037` (map B), `cp-run-038` (both payloads), `cp-run-039` (first constructed
success, stops at a new unmapped write), `cp-run-040` (same, `mmio-stop=off`
diagnostic), `cp-run-041` (stock-Backup control), `cp-run-042` (observer-free, no
UNMAPPED, unit-config outputs), `cp-run-043` (PC samples), `cp-run-044` (patched
Backup without the payload control). Each directory has `summary.json` with the exact
command, input SHAs and QEMU SHA.

## 2. Measured runtime state (before any patch)

The `BACKUP_INIT` path in cpapp-b.bin writes both resource maps from the BK4 file
loaded at PA `0x04000000`; the E9217 statement that the map is unfilled is refuted.

| Address | Value (runtime) | Writer |
| --- | --- | --- |
| `0x019CA35C` | `0x04000000` | `FUN_00551F48`, called at `0x551C72` with `r0=0x04000000` |
| `0x019CA360` | `0x04000100` | same, `r0+0x100` |
| `0x019CA364` | `0x04001432` | same, table + `6*count`, `count=0x333` |
| `0x019CA368` | `0x040E4000` | `FUN_00551FBC`, called at `0x551CA0` with the next BK4 block |
| `0x019CA36C` | `0x040E4100` | same, `+0x100` |
| `0x019CA370` | `0x040E5432` | same |
| `0xCD0960..0xCD09DF` | four 8-word windows: `{0x5_00000000, base 0x80000000, len 0x7E000000}`, `{0x8_00000000, base 0, len 0x80000000}`, `0xFE000000` identity `0x500000`, `0xFE800000` identity `0x500000` | image bytes, file `0xBC8960`; unchanged at runtime |

The two maps differ at the `0xFA0182` lookup:

| Map | Record value | Type | Payload (runtime PA) | 64-bit value |
| --- | --- | --- | --- | --- |
| A (`0x019CA35C`) | `0x08070364` | 8 | `0x04070364` | `0x00000004_110C4000` |
| B (`0x019CA368`) | `0x0806BC34` | 8 | `0x0414FC34` | `0x00000008_09A08E00` |

`FUN_00BCCEDA` uses map A (`FUN_00BCD466` reads `0x019CA35C`). Its value
`0x4_110C4000` matches none of the four shipped windows, so `FUN_00591F04` returns
`-1` and `FUN_00C00FA8` bails. The missing software object is therefore a window for
the `0x4_...` segment (or a map entry of the B type), not a missing map or a missing
AP message [O for the values; I for the loader attribution].

## 3. Constructed input and observed result

To isolate the data dependency, the stock `Backup.bin` copy was changed at file
`0x70364` to the **B-type value** `{0x09A08E00, 8}`, and `DmmCfg.bin` was preloaded at
PA `0x09A08E00` (`cp-preload=0x09A08E00=.../DmmCfg.bin`). This is a constructed
stand-in for the skipped loader stage [A], not a claim about the loader's own choice.

| Run | Input | Stop | `[0x019D8070]` | `[0x019D8074]` / `[0x019D8078]` |
| --- | --- | --- | --- | --- |
| `cp-run-041` | stock Backup + DmmCfg preload | no unmapped (parser fails) | `0` | unresolved |
| `cp-run-044` | patched Backup, no DmmCfg | no unmapped | `0` | `0x09A08E00` / `0x550` |
| `cp-run-042` | patched Backup + DmmCfg | **no UNMAPPED** | **`0x025B6A68`** | `0x09A08E00` / **`0xABC4`** |
| `cp-run-043` | same, PC samples | **no UNMAPPED** | **`0x025B6A68`** | `0x09A08E00` / **`0xABC4`** |

In `cp-run-042/043`, the unit-config chain (`FUN_00C00FA8`, `FUN_00C02BEE` and the
`0x2C` trailer, all through `FUN_00591F04`) consumed the whole `DmmCfg.bin` stream: the
cursor `_DAT_019D8078` is `0xABC4`, exactly the file size. The parser wrote
`[0x023A3C60] = 0x0257B7A4` and `[0x023A3D00] = {0x0257BCA4, 0x1F, 1}`, and
`FUN_00C02BEE` installed `0x019D8070 = 0x025B6A68`; `0x025B6A68` holds
`{0x00173762, 0x025B8A68, 0x00170D0B, 0x025B8A70}`. `cp-run-043` sampled core 0 at
`0x005E94F8`, `0x00602360`, `0x00602F68` (three different PCs), not the exception
monitor `0x001521FC`. Cores 1-3 stayed at `0x005E94F8`.

The two controls separate the causes: the stock map cannot resolve the value, and the
patched map without the `DmmCfg` bytes reads only zeros (`cursor 0x550`) and leaves the
registry `0`. A stock-Backup run on the machine with the new device windows
(`cp-run-046`) still records the `PC 0xC0135E` exception with `[0x019D8070]=0`; the new
windows do not mask the stock boundary.

`cp-run-039` used the same patched Backup and preload but the old machine without the
new device windows; it stopped at the first new unmapped write
`0xF49300EC` (`PC 0x007955DA`). `cp-run-040` (`mmio-stop=off`) logged further writes at
`0xF49300E4/E8`, `0xF48300F8/0100`, `0xF48400F8/0100`, `0xF48500F8/0100` and 2-byte
accesses at `0xF1040000..0xF1040050`. The klog from that run contains
`[UART_DEBUG]: boot_init_dsp_drv_uart : BACKUP READ ERROR`.

## 4. Machine changes in this record

`emulators/qemu-a6700/hw/arm/sony-a6700-cp.c`:

1. `cp-loader` (bool): maps `0xFE000000` and `0xFE800000`, 5 MiB each, as RAM. Off by
   default; the default catch-all stays fail-closed.
2. `cp-preload` (`ADDR=PATH;...`): reset-time blobs. A target inside the cp image is
   patched into the image buffer before the image ROM blob is registered (QEMU rejects
   overlapping ROM regions); every other target must lie in `cp_ram` or in a
   `cp-loader` window. Invalid targets exit before QEMU starts.
3. Five plain 4 KiB register windows reached only after the unit-config parse:
   `0xF1040000` (`cp-adc0`; renamed from the initial `cp-dsp-uart` after E9219
   identified it as `pbl_adc` channel 0), `0xF4830000`, `0xF4840000`, `0xF4850000`,
   `0xF4930000`. They store reads and writes; no ADC conversion, stream-link transfer,
   clock or reset behaviour is modelled [A].
4. The image-patch path was verified separately in `cp-run-045`: a 4-byte preload
   `0xAABBCCDD` at image VA `0x011A6CF0` survived the boot and produced no ROM-overlap
   error (the value is dumped back from guest RAM).

`tools/research/a6700_cp_run.py` gained `--loader`, `--preload ADDR=PATH` and
`--dump-mem ADDR:SIZE:NAME`; `dump_klog` sends HMP `quit`, so an `exit_status 0` in a
run with `--dump-klog` is the harness ending the run, not a guest success.

## 5. Limits

- The success uses a **modified Backup.bin** and a preload; the stock loader path that
  selects the B-type record (or installs a `0x4_...` window) is not modelled. This is
  the remaining `[U]` in the causal chain.
- `DmmCfg.bin` is the stream shape: a `0x50` block, eleven `0x14` records, a `-1`
  terminator at file `0x12C`, a sentinel `0x50` block at `0x140`, then the second
  table. The loader's placement of the file at `0x09A08E00` is a constructed mapping,
  not a measured loader copy.
- The five new windows are plain storage. E9219 identifies `0xF1040000` as `pbl_adc`
  and shows that the `boot_init_dsp_drv_uart : BACKUP READ ERROR` line is a BK4
  group-`0x76` lookup (empty in the captured backup), independent of the patch and of
  this block; the device behaviour behind `0xF483..0xF485`/`0xF493` is still open.
- `cp-run-042` is observer-free for execution (no gdb, no stepping); its only probe is
  the final HMP `pmemsave`. The absence of an exception through the 10 s dump and the
  nonzero parser outputs are the evidence that INIT1 passed `0xC0135E`. Runs 047/048
  reproduce the same result after the cosmetic `cp-adc0` rename (E9219 §6).

## 6. Next boundary

1. Identify the loader/BACKUP selection rule: which BK4 block becomes map A, whether a
   segment-4 window is installed, and where the `DmmCfg.bin` bytes are copied. The
   loader images are AArch64; a `cp-loader` contract or a `cp-preload` set derived from
   them is the next receipt.
2. Explain `boot_init_dsp_drv_uart : BACKUP READ ERROR` (the `0xF1040000` accesses and
   the BK4 lookup) without weakening the fail-closed default.
3. Give the `0xF4830000`/`0xF4840000`/`0xF4850000`/`0xF4930000` blocks a measured
   contract (which access is a write-only config, which poll needs a status bit).
