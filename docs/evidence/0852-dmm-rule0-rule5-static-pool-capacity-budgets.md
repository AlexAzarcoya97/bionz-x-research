# E0852 - Offline DmmConfig.bin Rule-0 and Rule-5 static pool capacity budgets (ILCE-6400, ILCE-7M3 4.04, ZV-1 2.01)

2026-12-07. Offline package-configuration audit of `DmmConfig.bin` across `ILCE-6400` 2.00, `ILCE-7M3` 4.04, and `ZV-1` 2.01 using original `dmm.ko` parsers (`dmm_ext_tbl_Init`, `dmm_unit_tbl_Init` via `tools.research.dmm_config_trace.DmmConfigProbe`). No camera, `/dev/mem`, QEMU guest, or IPC path touched.

## Inputs

| Body | `dmm.ko` SHA-256 | `DmmConfig.bin` SHA-256 |
| --- | --- | --- |
| `ILCE-6400` 2.00 | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` |
| `ILCE-7M3` 4.04 | `f0df6a0e335e8a1bf71c01b9a7d1caeefdb8c7353f96ec8c699a0b3c8d6e1ae6` | `3de50aead57d7ceb4d39e0ba75073d0c8c316707d65cbeb42c46faa326685262` |
| `ZV-1` 2.01 | `845bad66157b4c3792b0f1d0445a871fd8bff7dc29ad2c8e8e3c8d6c17802d0c` | `9e9e53a789b20bdb7a648e10d99e11a299643811f181aa463f6a6f8aed74e3c7` |

Receipt: `artifacts/tests/dmm-pool-budgets-2026-12-07/receipt.json`.

## Results

### 1. Root physical regions and Rule-0 / Rule-5 unit counts

- `ILCE-6400` 2.00 (`367` extents, `592` units, `1,810` resolved chains): **563** Rule-0 eligible units, **399** Rule-5 eligible units.
- `ILCE-7M3` 4.04 (`363` extents, `588` units, `1,806` resolved chains): **554** Rule-0 eligible units, **395** Rule-5 eligible units.
- `ZV-1` 2.01 (`362` extents, `605` units, `1,251` resolved chains): **455** Rule-0 eligible units, **311** Rule-5 eligible units.
- Root physical DRAM windows in `ILCE-6400` `root_extents[0]` include `0x14000000` (`100,663,296 B` = 96 MiB, child `1260`), `0x10000000` (`67,108,864 B` = 64 MiB), `0x1A000000` (`100,663,296 B` = 96 MiB), `0x20000000` (`62,914,560 B` = 60 MiB), and `0x24000000` (`402,653,184 B` = 384 MiB).

### 2. Top configured leaf units vs target buffer footprints (`U-08`, `U-09`, `U-12`)

- On `ILCE-6400` 2.00 and `ILCE-7M3` 4.04, units `0x2bc` (`ext 0x3d1`), `0x321` (`ext 0x45c`), and `0x336` (`ext 0x474`) carry configured leaf sizes of **`251,658,240 B` (240 MiB)** active under both Rule 0 and Rule 5 (note: `0x3d1` climbs to root child `1260` at `0x14000000`, whose physical root window is 96 MiB, so the 240 MiB leaf entry is bounded at runtime by its physical root window). Unit `0x344` (`ext 0x486`) has `0` child rows on `ILCE-6400` 2.00.
- On `ZV-1` 2.01, unit `0x344` (`ext 0x486`) carries a **`536,870,912 B` (512 MiB)** configured leaf under Rule 0 and Rule 5, followed by `0x2bc`, `0x321`, `0x336` (`240 MiB`).
- Compared against target buffer footprints (binary `1 MiB = 1,048,576 B`):
  - **RAM-app (`U-08` / `mods:F03`):** 2–16 MiB fits well inside the 96 MiB `0x14000000` root window and the 399/563 Rule-5/Rule-0 configured units.
  - **Native UVC 1080p YUY2 (`U-09`):** `4,147,200 B` (`3.96 MiB`) single / `8,294,400 B` (`7.91 MiB`) double-buffered fits inside the 96 MiB root window under Rule 0.
  - **3:2 Open Gate (`U-12`):** `3840x2560` YUV420 (`14,745,600 B` = `14.06 MiB`), `3840x2560` YUV422 (`19,660,800 B` = `18.75 MiB`), and `6000x4000` 12-bit RAW (`36,000,000 B` = `34.33 MiB`) fit within the static 96 MiB `0x14000000` root window under Rule 5.

## Limits and Next Boundary

- Static `DmmConfig.bin` configuration ceilings only; live free/used occupancy and fragmentation require `/proc/udm/dmm_extents` reads and live `AllocUnitNew` verification (`F03`).

## Files

- `artifacts/tests/dmm-pool-budgets-2026-12-07/receipt.json`
- `docs/map/sources/dmm-idt.toml` (`E0852`, `DMM23`)
- `docs/idtdmm-map/shards/D2B_dmm_opengate_budgets.json` (`dmm-unit-0x2bc`, `0x321`, `0x336`, `0x344` -> `LOCATED`)
- `docs/map/coverage.toml` (`U-07`, `U-08`, `U-09`, `U-12`)
