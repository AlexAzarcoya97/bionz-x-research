# ILCE-7RM3A QEMU boot profile

Date: 2026-11-30

## Scope and inputs

This note records an offline emulator run for a privately held Sony ILCE-7RM3A
firmware capture (`37161_01.2021032401`) provided as individual `nflashaN.bin`
partitions and two 4 MiB eMMC boot areas. The dump also contains a warm-boot
snapshot in `nflasha5.bin`. The original SDM partition table was not supplied.
No firmware, backup, snapshot, extracted frame bytes, disk image, or full log is
included here.

The profile uses the repository's `sony-a7c` QEMU machine. The local QEMU
binary reports version 10.1.0 (`v10.1.0-dirty`). The machine source
`qemu-overlay/hw/arm/sony_a7c.c` and its QEMU 10.1.0 patch were byte-identical
to the versions on the repository's `main` branch used to prepare this note.

## Preparation and boot commands

The actual local dump path is omitted. Set `DUMP_DIR` to the authorized dump
directory mounted in WSL:

```sh
DUMP_DIR=/path/to/authorized/dump
python3 tools/a7rm3a_extract.py "$DUMP_DIR"
A7C_DISPLAY=none A7C_FRESH=1 ./run.sh
```

The extractor reads the dump only. It extracts the kernel, initrd, and the
power-micro frame pair, then builds an eMMC image from the captured partition
sizes with 64 KiB alignment and an 8 MiB boot-area prefix. The resulting eMMC
image was byte-identical to the image used in the earlier local boot run. The
extracted kernel, initrd, and 256-byte frame pair also matched the earlier
prepared inputs. Generated files are ignored by Git.

The 45-second fresh-overlay smoke run used the local QEMU 10.1.0 build and the
profile's runner. It logged an ext2 root mount, a 2040 MiB eMMC, and enumeration
of the captured `nflasha` partitions. The host timeout ended this smoke run;
that is not evidence of a guest fault.

An earlier 180-second host run, using the same image and machine source, logged
AV-CAM frame activity and `[AIF-LV]` live-view DMA transfers after receiving
the power-micro frame pair. Without that pair, a control run faulted in
`liro-kliro_66` at 2.44 seconds of guest time. The long run ended at its host
timeout while QEMU remained active. Full logs are kept with the private dump
workspace and are not published because firmware-derived output may expose
camera data.

## Limits and next boundary

Partition starts are reconstructed from captured sizes rather than read from
Sony's original SDM table. The reconstructed starts of partitions 7 and 15
match the related Sony layout, but the other entries are not confirmed. The
guest first reports errors while trying compressed `/dev/dnflasha*` devices,
then mounts raw `/dev/nflasha*` fallbacks. The A7C peripheral profile is only a
related hardware model; this result does not prove A7R IIIA peripheral fidelity,
full application initialization, a visible camera UI, or still/video capture.
The next boundary is model-specific peripheral validation and visual inspection
of the camera UI.
