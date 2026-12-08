# E0883: DMM/IDT Deep Consumer, Backup Table & Multi-Body Cross-Verification Census (`D2B`: `320/592 SPEC_READY`, `67.07%`)

**Date:** 2026-12-07
**Area:** `dmm-idt` (`DMM41`, `F03`)
**Inputs / Receipts:**
- `ILCE-6400` 2.00 `av-cam.bin` (`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, `ORIL` base `0x635c6000`)
- `ILCE-6400` 2.00 `setting/DmmConfig.bin` (`3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd`, 592 unit rows)
- `ILCE-6400` 2.00 `0110_backup/SYSASTRA-DSLR/DX2/CX62600_ALLLANG.bin` (`1,148,036` B)
- `ILCE-6400` 2.00 `nflasha15_unpacked/{lib/*.so, bin/*, sbin/*, kmod/*.ko}` (281 files; `lib/libObj.so` 64 aligned `0x0061003c` sites across 55 functions)
- `ILCE-6400` 2.00 `sabin/{idt_cam.bin, sa_dfdet.bin, ssboot.bin, ssboot_any.bin}`
- `ILCE-7M3` 4.04 `av-cam.bin` (`artifacts/a7m3-404-inputs/av-cam.bin`, `18,449,784` B, cross-body)
- Upstream `E0870` `dmm_bodies_out.json` (Unicorn `dmm.ko` config/extent closure for `ILCE-6400` 2.00 and `ILCE-7M3` 4.04)
- Receipt: `artifacts/tests/tier1-dmm-e0883/receipt.json` (`sha256: 61268746f03e1ceeb44becd3de5170f22d7b0e796daa03e5ec026b70db48bec8`)

---

## 1. Exhaustive `>= 0x1000` `LOCATED` `D2B` Mining (`56/60` raw hits, collision-filtered)

Scanning all `60` remaining `>= 0x1000` `LOCATED` `D2B` units across `av-cam.bin`, `CX62600_ALLLANG.bin`, and `nflasha15_unpacked` yields `56/60` units with raw 4-byte little-endian hits (`0x55416` and `0x1a3917` rejected as unaligned/non-DMM collisions; `bin/wl`, `sbin/tcpdump`, `lib/viewUnified4.so`, and `libmprctrl.so` `0x0005xxxx` `BKID_IMAGING_DATSZ_*` Backup IDs excluded after semantic inspection; `0x6360f17c` / `0x63630064` excluded because they send to queue `0x58003f`, not `QUEUE_DMM 0x0061003c`).

Verified `>= 0x1000` `D2B` promotions:
- **`av-cam.bin` `0x636c9004` (`tbh [pc, r1, lsl #1]`) 59-case DMM unit selector** (callers `0x636a7f06`, `0x636a7f12`, etc.): resolves `17` `>= 0x1000` units (`0x152a02`, `0x152a48`, `0x152a49`, `0x152b02`, `0x152b48`, `0x153152..0x153157`, `0x153216`, `0x155316`, `0x155502`, `0x160b48`, `0x161148`, `0x80153316`).
- **`av-cam.bin` 1-hop `0x0061003c` callers & `.data`/`.rodata` descriptor tables:**
  - `0x50d16` (`0x638af67e` in `0x638af674` -> `0x638af716` -> `0x63d3681a`)
  - `0x50e16` (`0x639f91c2` -> `0x639f8708` on `0x0061003c`)
  - `0x60b0d` (`0x63731ff2`/`0x6373200c` -> `0x63733ac8`, `0x6373f984` -> `0x6373380c`)
  - `0xe2c51` (`0x63702c50`/`0x63702dd4` -> `0x637038a0`)
  - `0x141716` (`0x6372b6d6` -> `0x637038a0`, also `libObj.so@0x30599e -> 0x30cd5c`)
  - `0x235983`, `0x235984` (`0x6361a090`, `0x63618ee6` -> `0x6361726c` on `0x0061003c`)
  - `0x240b2e` (`0x6372f46c` -> `0x637034dc` and `0x63ddf410..0x63ddf608` 24-byte table)
  - `0x13250d`, `0x13253c`, `0x13260d`, `0x13290e` (`0x64525f80..0x64527260` `0x38`-byte DMM descriptor table; `0x13260d` also at `0x6373e766 -> 0x63733a54`)
- **`CX62600_ALLLANG.bin` Backup DMM `(unit_type, byte_size)` table (`0xadbc0..0xadc70`):**
  - Alongside `SPEC_READY` `0x1c3b00` (`0xadbb8`), resolves `0x1c3c00..0x1c4500` (10 units paired with sizes `0x10000..0x100000`) and `0x801c4300` (`0xadc68`, `0x80000`).

---

## 2. Deep `< 0x1000` Consumer & Cross-Body Census

1. **`av-cam.bin` `0x636c9004` (`tbh`) + verified 1-hop/2-hop `0x0061003c` wrappers:**
   - The `0x636c9004` switch emits `30` `< 0x1000` `LOCATED` units (`0xf1`, `0x14f`, `0x15a`, `0x17c`, `0x1a5`, `0x1b3`, `0x1b4`, `0x221`, `0x222`, `0x235`, `0x257`, `0x25c..0x261`, `0x287`, `0x28e..0x291`, `0x294`, `0x2ba`, `0x2bb`, `0x2f1`, `0x2f2`, `0x33b`, `0x33c`, `0x3a5`).
   - Verified 1-hop/2-hop `0x0061003c` callers (`0x637038a0`, `0x63703714`, `0x63733a54`, `0x63a7d834`, `0x63a7d558`, `0x63a197cc`, `0x63ac570c`, `0x63b20030`, `0x63d368e8`, `0x638b6b28`) add `23` more `< 0x1000` units (`0x149`, `0x184`, `0x186`, `0x1b9`, `0x1c0`, `0x1c1`, `0x207`, `0x220`, `0x272`, `0x295`, `0x299`, `0x2ac`, `0x2c9..0x2cd`, `0x2d5`, `0x2d6`, `0x2de`, `0x2e2`, `0x2f8`, `0x319`, `0x320`, `0x325`, `0x35c`, `0x397` — with `0x1a5` and `0x299` overlapping).
2. **`nflasha15_unpacked` `lib/libObj.so` (64 `0x0061003c` sites, 55 functions, 423 1-hop callers) & PLT scan:**
   - Exact `.plt` GOT-matching across all `nflasha15_unpacked` ELFs confirms `110` `DmmAccess`/`DmmCh` PLT calls in `libObj.so` (all already covered or dynamic).
   - Direct `0x0061003c` callers in `libObj.so` resolve `5` `< 0x1000` units (`0x164` at `0x83e744 -> 0x83f4c0` `r0`; `0x1ba`, `0x1bb`, `0x23a`, `0x2f9` at `0x9643e0`/`0x9643cc`/`0x964f76`/`0x964faa -> 0x9640c8` `r1`, excluding `r2` non-unit calls) plus `0x141716` (`0x30599e -> 0x30cd5c` `r2`).
3. **`CX62600_ALLLANG.bin` Backup DMM table:** adds `0x39c` (`0xadc60`).
4. **`ILCE-7M3` 4.04 `av-cam.bin` cross-body `AllocNew` callers (`ILCE-7M3` cross-body evidence):**
   - `0x2c7` (`0x6380d72a -> 0x6396ae2c`, `r0`; shared extent `0x3dc`, `R0=1`, `R5=1`), `0x339` (`0x63b31eb2 -> 0x6396ae2c`, `r0`; shared extent `0x477`, `R0=1`, `R5=1`), and `0x344` (`0x6394ac92 -> 0x6396b78c`, `r1`; shared extent `0x486`), with `33` additional units corroborating `ILCE-6400`.

---

## 3. `D1A` (`idt-header-words` & `idt-section-directory`) Check

- `CX62600_ALLLANG.bin` references `0x20152000` at `0xb4dc0`/`0xb4ddc`/`0xb4df8` and `'idt_cam'` at `0xb4e0b` (corroborating `idt-load-pa`), with **0 hits** for `0x2b080`, `0x2b190`, or `0xB03B003D`.
- `sabin/sa_dfdet.bin`, `sabin/ssboot.bin`, and `sabin/ssboot_any.bin` contain **0 hits** for `0x20152000`, `0x2b080`, `0x2b190`, `0xB03B003D`, `idt_cam`, or `IDT_CAM`.
- `idt-header-words` and `idt-section-directory` remain honestly `LOCATED` (`D1A` `1/3 SPEC_READY`, `50.00%`).

---

## 4. Shard Maturity Summary (Before -> After)

| Shard | Items | Before (`LOC`/`DEC`/`SPEC`, Maturity) | After (`LOC`/`DEC`/`SPEC`, Maturity) |
| --- | ---: | --- | --- |
| `D1A` | 3 | `2 / 0 / 1` (`50.00%`) | `2 / 0 / 1` (`50.00%`) |
| `D1B` | 3 | `0 / 0 / 3` (`100.00%`) | `0 / 0 / 3` (`100.00%`) |
| `D1C` | 1 | `0 / 0 / 1` (`100.00%`) | `0 / 0 / 1` (`100.00%`) |
| `D2A` | 20 | `0 / 0 / 20` (`100.00%`) | `0 / 0 / 20` (`100.00%`) |
| `D2B` | 592 | `370 / 0 / 222` (`53.12%`) | `272 / 0 / 320` (`65.54%`) |
| `D2C` | 4 | `0 / 0 / 4` (`100.00%`) | `0 / 0 / 4` (`100.00%`) |
| `D9R` | 1 | `0 / 0 / 1` (`100.00%`) | `0 / 0 / 1` (`100.00%`) |
| **ALL** | **624** | **`372 / 0 / 252` (`55.29%`)** | **`274 / 0 / 350` (`67.07%`)** |

**Static-consumer ceiling (`67.07%` vs `85.00%` target):** The remaining `272` `LOCATED` `D2B` units have no static immediate/literal/table `unit_type` reference in `ILCE-6400` `av-cam.bin`, `CX62600_ALLLANG.bin`, `nflasha15_unpacked`, or `ILCE-7M3` `av-cam.bin` `AllocNew` callers (they are dynamically computed with mode/share bits, Sabin/sub-micro consumers, or unreferenced `DmmConfig.bin` entries).
