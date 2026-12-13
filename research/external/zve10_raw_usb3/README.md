# ZV-E10 USB 3 RAW capture research code

Contributor: `qn06142`. Target: ZV-E10 firmware 2.03. This directory
preserves source files from the contributor's separate `zv-e10-re` workspace
for review alongside the [research receipt](../../../docs/evidence/external-zve10-raw-usb3/README.md).

## Contents

- `dwc3/` contains the out-of-tree DWC3 USB 3 module source, USB and UVC
  throughput clients, the framed ARW receiver, replay helper, and receiver
  tests.
- `mod/` contains ModLoaderV2 recorder-hook experiments, the RAW USB
  transport, and offline verification scripts. The DCF routing candidate
  remains unverified on the camera.

Generated `.ko`, `.mod`, `.elf`, object files, firmware images, camera
dumps, ARW captures, and local runtime logs are intentionally excluded.

## Reproduction boundary

These files are a source snapshot, not a standalone build package. The module
build requires the matching Linux 3.0.27 Sony kernel symbol map and ARM
cross-toolchain. Mod packaging requires the contributor's ModLoaderV2 source,
reference layout, and locally extracted firmware libraries. Those proprietary
or private inputs are not included. Offline scripts that depend on Unicorn,
PyUSB/WinUSB, rawpy, or saved captures require those dependencies and fixtures
separately.

The source includes experimental code that can replace the camera's USB gadget
driver or redirect still-image writes. Do not infer physical readiness from
the included offline tests. The captured test history and limitations are
summarized in the linked receipt.

## Snapshot

Files were copied from contributor-local worktree state on 2026-12-13. Their
presence here does not mean they were merged into `qn06142/zv-e10-re` or
tested against a clean checkout. The workspace contained unrelated edits;
only the USB 3 transport, receiver, and RAW recorder research directories were
copied.
