# E8149. Repeating the stock ILCE-6400 mode trace from the packaged updater

This recipe records original camera controls, sensor-mode selections, acquisition, frame setup, start and DFE register stores from an offline ILCE-6400 2.00 WBI session. [E8143](8143-dfeout-mode-timing-and-preview-callers.md) gives the observed 59.94p and still results. A fresh recording's event log, menu screens and native trace determine which path it actually executed.

## Prepare a fresh workspace

Use a POSIX host with the project's Python environment, QEMU build dependencies, Ninja, a C compiler, pkg-config, GLib, dosfstools (mkfs.fat with --invariant) and mtools. Set `UPDATER` to the unpacked Sony 00016147 `firmware.tar_unpacked` directory, including `0700_part_image/dev/nflasha3_unpacked/sabin` as produced by recursive firmware extraction. Set `RUNROOT` to a new absolute directory. Use paths without whitespace or commas for the plugin and its arguments, since the QEMU launcher splits that command-line fragment. Run the following from the repository root.

```sh
export RUNROOT=/tmp/dfeout-replay
mkdir "$RUNROOT"
export A6400_QEMU_DIR="$RUNROOT/qemu"
bash emulators/qemu-a6400/setup-qemu.sh
(
  cd "$A6400_QEMU_DIR/build"
  ../configure --target-list=arm-softmmu --enable-plugins --disable-werror --disable-docs --disable-sdl
  ninja qemu-system-arm qemu-img
)
python -m tools.research.qemu_packaged_inputs "$UPDATER" "$RUNROOT/data"
cc -O2 -Wall -fPIC -shared -I"$A6400_QEMU_DIR/include/plugins" \
  $(pkg-config --cflags glib-2.0) emulators/qemu-a6400/tools/inject_trace.c \
  -o "$RUNROOT/observer.so" $(pkg-config --libs glib-2.0)
```

On macOS add `-undefined dynamic_lookup` to the observer compiler command to resolve the plugin API in the emulator. The source QEMU revision is v11.1.3, `005c61c0ef6f6ae615283440b4bb7be51b2c6ddd` before applying the repository's Sony patches. The software restores the packaged WBI, provides generated powered sub-micro frames, the original IDT and Backup, a generated virtual SD card, and the media-flow peripheral models. The source of the sensor image is the existing bars model.

Extract the original same-model logger configuration from the matching WBI. The 3,772 bytes at physical 0x0898b000 begin 0x14000 bytes into the decoded section with base 0x08977000.

```sh
python - <<'PY'
import hashlib, os
from pathlib import Path
from tools.research.wbi_memory import parse_sections, decode_section
raw = (Path(os.environ["UPDATER"]) / "0700_part_image/dev/nflasha5").read_bytes()
assert hashlib.sha256(raw).hexdigest() == "19a702b030306a32f4287131da314e5c89d66163997f0f9a23b0967981b0001b"
_, sections = parse_sections(raw)
section, = (s for s in sections if s["physical"] == 0x08977000)
logger = decode_section(raw, section)[0][0x14000:0x14000 + 3772]
assert hashlib.sha256(logger).hexdigest() == "a7b1aa1919c3f3273baa1e4a9ece71c620e0d755b9d9c197e49be74c4a790a44"
with (Path(os.environ["RUNROOT"]) / "ulogio.bin").open("xb") as file:
    file.write(logger)
PY
```

## Observe a stock mode

Select `MODE=movie60`, `MODE=movie120`, or `MODE=still` and use a fresh output directory for each run. The rear-panel inputs below operate the firmware's own menu. The 120p sequence follows the clean packaged settings through Camera Settings 2, Movie1, Record Setting. Confirm the selected on-screen value in `selected_setting.ppm`. Settlement times are host time, and the timestamps in `events.jsonl` and the TCG observer log use a common monotonic clock.

```sh
export MODE=movie60
python - <<'PY'
import json, os, time
from pathlib import Path
from unittest.mock import patch
from tools.research import qemu_wbi_media_flows as flow

base = Path(os.environ["RUNROOT"]).resolve()
mode = os.environ["MODE"]
assert mode in ("movie60", "movie120", "still")
out = base / mode
out.mkdir(exist_ok=False)
watch = Path("emulators/qemu-a6400/tools/dfeout-mode-watch.txt").resolve()
assert flow.digest(watch) == "195c4472face3fea8241a4600d22ac7e20efb64f5e742ef7fba954d82b2401e3"
assert flow.digest(base / "data/av-cam.bin") == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
sd = out / "card.img"
flow.create_sdhc_fat32_image(sd, size_gib=4)
build_env = flow.build_wbi_env

def observe(**kwargs):
    env = build_env(**kwargs)
    env["NFC_RFDET_IDLE"] = "1"
    plugin = f'{base}/observer.so,watch={watch},log={out}/trace.txt'
    env["QEMU_EXTRA"] += f" -plugin {plugin} -global cxd90045-campig.iif1-model=on"
    return env

def record(event):
    with (out / "events.jsonl").open("a") as file:
        print(json.dumps({"event": event, "monotonic": time.monotonic(),
                          "trace_bytes": (out / "trace.txt").stat().st_size}), file=file)

with patch.object(flow, "build_wbi_env", observe), flow.WbiQemuSession(
        out, sd, flow.digest(sd), base / "ulogio.bin", data_dir=base / "data") as guest:
    guest.wait_liveview(max_steps=38, step_sec=5)
    assert guest.insert_sd(settle_s=0)
    guest.wait_model_repair(timeout_s=75)
    time.sleep(8)
    guest.screendump("ready")

    def press(key):
        record(key)
        guest.press(key, settle_s=1.5)

    if mode.startswith("movie"):
        for key in ["menu", "disp", "iso"] + ["exposure"] * 4:
            press(key)
        guest.screendump("initial_setting")
        if mode == "movie120":
            press("center")
            guest.screendump("setting_list")
            for _ in range(5):
                press("exposure")
            guest.screendump("highlight")
            press("center")
        guest.screendump("selected_setting")
        press("menu")
        time.sleep(3)
    guest.screendump("before")
    if mode == "still":
        record("S1 down; S2 down after 1.5 s; release after another 1.5 s")
        guest.hold_shutter(half_s=1.5, full_s=1.5, settle_s=0)
    else:
        press("movie")
    time.sleep(10)
    guest.screendump("after")
    record("end")
PY
```

The [watch file](../../emulators/qemu-a6400/tools/dfeout-mode-watch.txt) records 32-bit pointer contents at the specified sites and all stores to virtual addresses in `[0xfc021000,0xfc0e2000)` from original PCs in `[0x635c6000,0x63dd0000)`. It contains no register, memory or return-value injection. The optional IIF1 model and idle no-field NFC input are QEMU device settings. Multiple guest CPUs can interleave stores during one call.

Match the event timestamp to the requested mode, public request, selected resource, acquired channel, setup and start. For the 60p REC transition, look for a public request with key 5 at 0x63d1fd50, resource 0x39 in r0 at 0x63cd64b6, a channel written through r4 at 0x63cd64dc, setup at 0x63d1fff2 (r1 channel, r2 descriptor, r3 sync), and start at 0x63d20078 (r1 channel, r2 start argument). Timing flag updates also happen during live view. A later fault, duplicate acquisition, selection-only event or missing stage must be recorded with its own boundary. Follow the actual screens and trace for still or 120p. Actual sensor frames, measured physical frame rates and media persistence are outside this observation.


To repeat the still descriptor audit, add a second read-only watcher to a separate copy of the validated watch file, using line `6377d57c native_descriptor r1 81`. Point the plugin at that copy and record its hash. This retains the original frame-level sync watcher and adds a dump of 81 little-endian words from the descriptor pointer at native entry. With `MODE=still`, filter for a frame setup from return address 0x638de785 and its following native entry, distinguishing channels 3 and 4 by r0 at 0x6377d57c. Decode the displayed words in little-endian order before hashing the 324 bytes. Both observed channels produced `45d853616818fc05156aa6a18332408e6309fb2f53e86501821782030f40eb6b`.

## Independent 60p recipe run

The two Python blocks above completed with a freshly compiled observer, a fresh virtual SD and the prepared matching QEMU build. The original menu showed XAVC S HD 60p 50M on Movie1. REC was dispatched at monotonic 936659.747568. The complete trace contains 46 contiguous acquisition triples at 936663.769329..936663.769699, 345 contiguous setup triples at 936663.771325..936663.773146 and four contiguous starts at 936663.836624..936663.836746. Every triple in each interval equals its E8143 native golden. The encoder message followed at 936667.091493. The run closed normally at the end of the recipe observation window.

The local directory is `artifacts/analysis/dfeout-recipe-verification/movie60/`. SHA-256 for the completed `trace.txt` is `354a4d83f9a94e4b6589a71cf84190f2a7fc8fb412558f6c62e3d16a38a1e94b`, for `events.jsonl` it is `2bf6de46b5a6911e2521be1677f1f1a172bef3867a59fe6a54e68f7511f430d4` and for `selected_setting.ppm` it is `f1837c85802f7bf4b31432561793a22c9c37984cad3fc53df0c0588ee869fd9e`.
