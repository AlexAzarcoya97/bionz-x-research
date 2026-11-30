# E9219 - ILCE-6700 CP device decode and Backup volume placement: `pbl_adc`, the stream-link block and the volume's `DmmCfg` destination

Date: 2026-11-30. Offline static analysis of `cpapp-b.bin` and `Backup.bin`; no QEMU
run was started for the static part. The renamed-window confirmation reuses the E9218
constructed input in two new observer-free QEMU runs. No camera, USB, SD or host
`/dev/mem` access. Follows E9218. Labels: **[O]** observed in bytes, disassembly,
decompilation or a recorded guest measurement; **[I]** inference; **[A]** assumption;
**[U]** unknown.

## 1. Inputs

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/run/fat/Backup.bin` | 2,351,065 B, SHA-256 `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` | 43,972 B, SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | constructed, SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| QEMU after the `cp-adc0` rename | `3f2c1b14d3ce60d69c28a8fe83ca4ef0ea32d4eb93a8d71a4f53affa7701b0fd` |
| Receipts | `cp-run-047-success-cp-adc0`, `cp-run-048-pcs-cp-adc0` |

Tools: Ghidra on the shared CP program (`/cp/cpapp-b.bin`, `ARM:LE:32:v7`, base
`0x00108000`) and capstone 5.0.7 from `~/qemu-a6700-build/venv`; raw 4/8-byte scans of
all seven CP inputs; the key bytes below were re-read by the session that wrote this
record.

## 2. `0xF1040000` is `pbl_adc`, not a DSP UART

The block reached at `0xF1040000` is the CP `pbl_adc` channel-0 page [O]:

| Register | Meaning in the decoded helpers |
| --- | --- |
| `+0x00` | value / trigger (16-bit write) |
| `+0x04` | bit 0 = start/busy; **0 = ready** |
| `+0x08` | bits[1:0] |
| `+0x0C` | bit 0/4/8 |
| `+0x10` | bit 0/8 |
| `+0x14` | halfword array indexed by channel |
| `+0x44` | bit 0 |
| `+0x48` | bits[2:0] |
| `+0x4C` | bits[3:0] |
| `+0x50` | bits[2:0] |

The helpers are `FUN_00BD8A76`/`8AAE`/`8AD6`/`8AFE`/`8B4C`/`8B7E`/`8BC0`/`8C02`, called
from `FUN_00571AEC`; the strings `pbl_adc_set_func`, `pbl_adc_set_ch`,
`[ADC_DEBUG]: ena_int INT_NO_ADC` and `[ADC_DEBUG]: warning` identify the driver [O].
`FUN_0057255C` rejects a channel `>= 2`, so only `0xF1040000` (ch0) and `0xF1050000`
(ch1) exist; the machine maps only ch0. The busy test reads `0` as ready, so the plain
storage is sufficient for the observed init path; a conversion completion is not
modelled and the 999-tick timeout is a known non-fatal boundary [O for the path, A for
the storage].

**Correction:** E9218 §4 named the region `cp-dsp-uart`. The region is renamed
`cp-adc0` in `sony-a6700-cp.c`; no other behaviour changed.

## 3. `0xF4830000`/`0xF4840000`/`0xF4850000` and `0xF4930000`

The three pages are one 3-instance, 8-channel stream/link block [O/I]:

- instance base table at `0x00D4E3EC` = `{0xF4830000, 0xF4840000, 0xF4850000}`;
- 24 channel slots (`FUN_00795736` rejects `>= 0x18`; group `slot>>3`, mask
  `1 << (slot & 7)`);
- per channel: source at `base+0x40+4*ch`, second word at `base+0x60+4*ch`;
- `+0x04` pending bitmap, `+0x0C` clear mask, `+0x10` set mask, `+0xE0`/`+0xF4`
  active bitmaps, `+0xF8`/`+0xFC`/`+0x100` start/config;
- `0xF49300E4/E8/EC` are write-only global cells (`0xE8 = 0x17` = highest channel);
  the full image has no read of `0xF49300xx` [O];
- the consumer names `HS0_Drv_S`..`HS3_Drv_S` and the accessor library continues at
  `0xF4804200/4300/4400/4500`; `0xF4800000` is **not** mapped in the current machine
  and is the next likely UNMAPPED [O/I].

No loop in this block depends on a hardware-set bit: the bitmap walks read `+0x04`/
`+0xF4` and treat zero as no pending work; the only timed busy test is the ADC
`+0x10` bit 0, where 0 is ready [O].

## 4. The `boot_init_dsp_drv_uart` error is a BK4 lookup, not `0xF104`

`boot_init_dsp_drv_uart` at `0x00580EA4` calls `FUN_00BCCC92(0x00760000,
0x001A68F13)` and logs `[UART_DEBUG]: %s : BACKUP READ ERROR` when the return is not 1
[O]. `FUN_00BCCC92` resolves **group `0x76`, index 0** of the BK4 map at
`0x019CA35C`/`360`/`364` (PA `0x04000000`, group table `+0x100`, record table
`+0x1432`) and copies one byte to `0x001A68F13` [O]. In the captured `Backup.bin`
group `0x76` has `used_len = 0` (verified: `u16 @ 0x100 + 6*0x76 = 0`), so the read
fails and `pbl_uart_open(0)` sees flag 0 and returns `-9` (`0xFFFFFFF7`) [O].

Consequences:

- The log line is **not** caused by the E9218 map-A patch and **not** caused by
  `0xF1040000`; it is present with the stock `Backup.bin` too.
- It is log-only on the observed path: both branches converge on the DSP UART log dump;
  it does not gate the init list. The flag state is still a behavioural divergence for
  the three `pbl_uart_open` callers (`0x0057FACC`, `0x0057FB2E`, `0x0064A222`) [O].
- A fix must be a declared BK4 group-`0x76` stand-in [A], never a code NOP.

## 5. `0x09A08E00` is declared by the volume, not by a loader

`Backup.bin` carries its own file-placement table. At file `0x14D3F8` the
`\DmmCfg.bin` record is `{0x09A08E00, 8, 0x09A21DFF, 8, 8, 0x05}` with the name at
`0x14D410` [O]. The placement table starts at `0x14D2D8` (ten `0x90`-byte records);
the sibling `\cpapp-b.bin` and `\cpImg.dat` records start at `0x14D5A8`/`0x14D6C8`.
The first draft's `0x14D630`/`0x14D6F0` addresses are inside those records, not record
starts (correction from [A6700_CP_BACKUP_GENERATION.md](../a6700-cp/A6700_CP_BACKUP_GENERATION.md)).
The trailing mixed-endian byte (`0x05`/`0x07`) is [U].

The AArch64 loader images do **not** touch the Backup image or the CP map/window
tables [O]: a full immediate/literal scan of `loader_spi.bin`, `mini_ldr.bin` and
`DGU.bin_` finds none of `0x04000000` as an aligned word, `0x040E4000`, `0x09A08E00`,
`0x110C4000`, `0x00070364`, `0x00CD0960`, `0x019CA35C` or `0x019CA368`; the loaders
hand off to `0x00108000` with `LDR:ldr_jump_to_kernel addr=0x108000` and the BACKUP
work is entirely in cpapp [O].

In cpapp, `0x551C50` installs map A from PA `0x04000000` and map B from the next BK4
block unconditionally; there is no A/B selection [O]:

```
0x551C6E mov.w r0,#0x04000000 ; 0x551C72 bl 0x551F48  -> map A
0x551C90 bl 0xBCD774          ; 0x551C9C bl 0xBCD804  -> next block
0x551CA0 bl 0x551FC0          -> map B
```

`FUN_00BCCEDA` reads map A only, whose record is `{0x110C4000,4}` =
`0x4_110C4000`; map B's record is `{0x09A08E00,8}` = `0x8_09A08E00`. The volume's
own placement table declares `0x09A08E00`, so the captured block-0 record is
**inconsistent with the volume's placement table** [O/I]. Block 0 is a real live write
cycle (the three `run/fat` captures differ only in the write counter, checksum and two
payload bytes), not a stale capture; block 1 is the self-consistent generation (group
`0x76` populated, `0xFA0191` and `0xFA0183` match the manifest)
([A6700_CP_BACKUP_GENERATION.md](../a6700-cp/A6700_CP_BACKUP_GENERATION.md)). The stock failure
is therefore a volume-generation mismatch, not a loader step that was skipped in the
E9217 scaffold.

The `0xBCD2C0` mount/attach check and the header words `+0x08` (`0x101` in block 0,
`0x100` in block 1), `+0x28` (`1`/`0`) and `+0x2C` (`0x10F4`/`0`) are the next place
to look for a generation choice [I].

## 6. Renamed-window confirmation

After the `cp-dsp-uart` → `cp-adc0` rename (cosmetic region name only), the E9218
constructed input was re-run with QEMU `3f2c1b14…`:

| Run | Result |
| --- | --- |
| `cp-run-047-success-cp-adc0` | no UNMAPPED; `[0x019D8070]=0x025B6A68`; `[0x019D8074]=0x09A08E00`; `[0x019D8078]=0x0000ABC4` |
| `cp-run-048-pcs-cp-adc0` | core 0 at `0x005E94F8`, `0x00602F8C`, `0x006252D8`; cores 1-3 at `0x005E94F8`; registry `0x025B6A68` |

This reproduces E9218 §3 with the corrected region name. The `0x001A68F13` flag is 0
in these runs; the DSP UART log line is expected and does not gate the observed path.

## 7. Limits and next boundary

- The device register maps are static [O] but their runtime behaviour is not modelled;
  ADC conversion completion, stream-link transfers, the `0xF4800000` page and the
  `0xF493` read-back are [U].
- The captured `Backup.bin` block 0 is a live write cycle but its record disagrees with
  the volume's placement table; block 1 is the self-consistent generation. Which block
  the real loader places at `0x04000000` is still [U]. No camera access was made.
- Next probes: (1) decompile `0xBCD2C0`/`0x5524B4`/`0x5524F8` and check the header
  words for a generation choice; (2) add `0xF1050000` and `0xF4800000` and re-run
  observer-free to see whether ch1 or the second page is touched; (3) if the camera
  backup is read later, compare block 0 `+0x08`/`+0x28`/`+0x2C` and file `0x70364`.
