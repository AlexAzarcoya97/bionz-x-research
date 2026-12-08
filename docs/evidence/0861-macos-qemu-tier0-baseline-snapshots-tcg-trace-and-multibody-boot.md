# E0861 — macOS QEMU Tier-0 Baseline: Native TCG Plugin, 3-Body Symbol Index, `ILCE-7M3` Inputs & 4 Warm Snapshots

2026-12-07. **Offline QEMU emulation only** (`macos/arm64`, zero physical camera, USB, or network access). Receipt: `artifacts/tests/tier0-qemu-baseline-2026-12-07/receipt.json`.

## 1. Tooling Fixes & Native Test Results

1. **macOS QEMU v7 TCG plugin linking (`tools/research/qemu_tcg_trace.py`):**
   - Updated `build_plugin()` on `sys.platform == "darwin"` to link `glib-2.0` (`pkg-config --libs glib-2.0`) and pass `-Wl,-undefined,dynamic_lookup` for host `_qemu_plugin_*` symbols, compiling `/tmp/a6400-tcg-plugins/libtcg_trace.so` (`54,656 B`, SHA-256 `dc6845f053988eaec6247867b4ba18f0ea20ca4018371f76dc13992fda8032c3`).
2. **macOS default symbol-index directory (`tools/research/symbol_index.py`):**
   - Scoped `/home/administrator/a6400-ghidra-index` in `default_index_dir()` to `sys.platform.startswith("linux")` so macOS defaults to `artifacts/cache/symbol-index` (respecting `A6400_SYMBOL_INDEX_DIR`).
3. **Snapshot `--env`, `--wait-for-log`, and packaged-boot readiness (`tools/research/qemu_snapshot.py`):**
   - Added `--env KEY=VAL` (`parse_env_overrides`, fail-closed on missing `=` or empty `KEY`) persisted in `snapshot-manifest.json["machine_env"]`, `--wait-for-log <marker>` for packaged boots whose `/sbin/init` runs `im.elf`/`av-cam.bin` without spawning an interactive `ash` prompt on `ttyAM0`, and `need_shell=bool(args.guest_command)` in `create_snapshot_bundle()`.
4. **Native unit + QEMU test suites:**
   - `./venv/bin/python -m unittest tests.test_qemu_tcg_trace tests.test_qemu_snapshot -v` -> **11 tests passed** (`0` skipped, including `test_compile_and_trace_probe_mmio_and_ring_on_sony_a6400` and all 3 native `savevm`/`loadvm` roundtrip tests against `/Users/taylptrsn/sony-a6400-qemu-11.1.3/build/qemu-system-arm` SHA-256 `de7fa3d3e8781269230c437bbb19023ff8d4172bf6750bd89b7326264dffe7e4`).

## 2. Persistent 3-Body SQLite Symbol Index & `ILCE-7M3` 4.04 Packaged Inputs

- **`artifacts/cache/symbol-index/symbol_index.sqlite3`:** Indexed `12` ELF binaries (`im.elf`, `libObj.so`, `libtestcmd.so`, `viewUnified2.so`) across `ILCE-6400` 2.00, `ILCE-7M3` 4.04, and `DSC-ZV1` 2.01: **`12,452`** symbols, **`2,440,442`** callgraph edges, **`1,203`** IPC call sites, and **`246,847`** `.rodata` strings. Verified `lookup osal_snd_msg --body ILCE-6400` (`im.elf` `0x00008fe4` + 20 string hits) and `symbolize --binary viewUnified2.so --va 0x5ab658` (`viewUnified2.so!sub_005AB658`).
- **`artifacts/a7m3-404-inputs/` (`qemu_packaged_inputs --body ilce_7m3`):** Built from `firmware/extracted_a7m3_404/firmware.tar_unpacked`: `emmc.img` (`c387e5ac...`), `av-cam.bin` (`e1b0f84e...`), `idt_cam.bin` (`d21e2c0b...`), `nflasha3-Image` (`175df4fc...`), `nflasha3-initrd` (`36f85f9e...`), `setting.tar` (`1cee77f3...`), and `submicro-frames-powered.bin` (`86ced27a...`).

## 3. Warm Snapshot Bundles & Live `qemu_tcg_trace` Verification

| Bundle | Machine / Recipe | Boot Marker | Boot (s) | Save (s) | Resume (s) | QCOW2 Size / SHA-256 |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| `artifacts/qemu-a6400/snap-ready` (`/tmp/a6400-snap-ready`) | `sony-a6400` (`REAR_CONTROLS=1`, `LIVEVIEW_SOURCE=bars`, `EVSEL_LATE_US=500`, `ulogio`) | `en144=0x1000233` | `22.470` | `0.416` | `0.538` | `182,714,368 B` / `4469ee07...` |
| `artifacts/qemu-a6400/snap-media-ready` | `sony-a6400` + `MOVIE_CODEC_HLE=1`, `CODEC_LIMITS=1`, `STILL_CAPTURE=1`, `ZMA1_STARTUP=1`, `ZMA1_JPEG_FILL=1`, `SD_SLOT=empty` | `en144=0x1000233` | `21.110` | `0.411` | `1.523` | `183,042,048 B` / `40a8d1c5...` |
| `artifacts/qemu-a6400/snap-a7c-ready` | `RECIPE=ilce_7c` (`sony-a7c`, `artifacts/a7c-203-inputs`) | `en144=0x3000232` | `19.685` | `0.347` | `1.063` | `169,672,704 B` / `722e6c8f...` |
| `artifacts/qemu-a6400/snap-a7m3-ready` | `RECIPE=ilce_7m3` (`sony-a7m3`, `artifacts/a7m3-404-inputs`) | `lb=0x500` | `15.259` | `0.412` | `1.444` | `160,104,448 B` / `79c60e74...` |

- **End-to-end `qemu_tcg_trace` smoke run (`artifacts/tests/tier0-qemu-baseline-2026-12-07/tcg-trace-smoke`):** Resumed `artifacts/qemu-a6400/snap-ready` with `mem=0xf3402000:0xf3403000`, `--max-events 32`, `--observe-seconds 2.0`, `--body ILCE-6400` in **`2.741 s`**, capturing **32/32** SYSV frame-timer MMIO events from `av-cam.bin` (e.g., `pc=0x63d66a38` reading `0xf3402098`/`0xf3402094`/`0xf3402028`, `dev="sysv"`).

## 4. Boundaries

- This establishes the reproducible macOS Tier-0 host/snapshot/TCG-trace/symbol-index baseline only; HLE device limits (`cxd90045_imola.c`, `cxd90045_cam.c`, `sony-a7c` `F1`/`F2`, `sony-a6700` co-sim `emmc-full.img` on Windows/WSL) remain unchanged.
