"""Data provider for project status visualizations.

Two independent outputs share this module:

* ``get_a6400_project_status_data()`` feeds the treemap PNG
  (``tools/research/generate_status_image.py`` -> ``docs/images/status_a6400.png``).
  Its integer "done/total" counters deliberately keep their original scope.
* ``STATUS_SNAPSHOT`` feeds the narrative status card
  (``tools/research/render_research_status.py`` -> ``docs/images/research-status.svg``)
  and is the single source of truth that ``tests/test_research_status_sync.py``
  checks against ``README.md``.

``STATUS_SNAPSHOT`` carries plain claims, evidence references and the recorded
suite count; it never converts them into a compatibility percentage.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from src.a6400.visualization.status_renderer import Category, Panel

ROOT = Path(__file__).resolve().parents[2]


def get_anyps5_reference_data() -> list[Panel]:
    """Reconstructs the reference AnyPS5 status dataset matching the user's reference image."""
    sys_cats = [
        Category("libc", 1480, 1620),
        Category("libkernel", 680, 740),
        Category("Agc", 290, 290),
        Category("Json2", 180, 180),
        Category("Net", 140, 155),
        Category("Http", 125, 135),
        Category("Font", 110, 120),
        Category("Pad", 85, 95),
        Category("Audi", 80, 90),
        Category("Vid", 60, 60),
        Category("Lib", 55, 60),
        Category("Usbd", 50, 58),
        Category("Ngs", 48, 55),
        Category("NpM", 42, 48),
        Category("Ajm", 38, 44),
        Category("Rtc", 35, 35),
        Category("Hmd", 30, 36),
        Category("Ssl", 25, 30),
        Category("Ampr", 40, 52),
        Category("NpUn", 35, 45),
    ]

    gpu_cats = [
        Category("VOPC", 160, 160),
        Category("DS", 145, 145),
        Category("VOP1", 135, 135),
        Category("MUBUF", 125, 125),
        Category("SOP1", 115, 115),
        Category("MIMG", 110, 110),
        Category("VOP3", 100, 100),
        Category("GLOBAL", 90, 90),
        Category("SOP2", 80, 80),
        Category("SOPP", 55, 55),
        Category("VOP3P", 50, 50),
        Category("FLAT", 45, 45),
        Category("VOP2", 40, 40),
        Category("SOPK", 30, 30),
        Category("SMEM", 25, 25),
        Category("SOPC", 20, 20),
        Category("SCRATC", 16, 16),
        Category("MTBUF", 10, 10),
    ]

    # Force exact 3480/3853 for system libraries matching the reference
    cur_done = sum(c.done for c in sys_cats)
    cur_total = sum(c.total for c in sys_cats)
    sys_cats[0].done += (3480 - cur_done)
    sys_cats[0].total += (3853 - cur_total)

    # Force exact 1166/1166 for GPU shaders matching the reference
    cur_gpu = sum(c.total for c in gpu_cats)
    gpu_cats[0].done += (1166 - cur_gpu)
    gpu_cats[0].total += (1166 - cur_gpu)

    return [
        Panel(title="System libraries*", badge_label="libraries*", categories=sys_cats),
        Panel(title="GPU shader instructions", badge_label="shaders", categories=gpu_cats),
    ]


def get_a6400_project_status_data() -> list[Panel]:
    """Compiles real evidence-backed status metrics for the Sony a6400 execution project."""
    boot_trace_path = ROOT / "artifacts/inventory/boot-mount-trace.json"
    boot_mounts_count = 22
    devnodes_count = 88
    if boot_trace_path.exists():
        try:
            with open(boot_trace_path, encoding="utf-8") as f:
                data = json.load(f)
                boot_mounts_count = len(data.get("init_mounts_table", [])) or 22
                devnodes_count = data.get("devnodes_summary", {}).get("total_entries", 88)
        except Exception:
            pass

    guest_os_cats = [
        Category("preset_backup", 4, 4, weight=18.0),        # BK4PresetState, PresetBackedBackupService, write/read dispatch, authentic adr=0x35c6000
        Category("backup_boot", 3, 3, weight=18.0),         # Backup_load=0, arch_phys_to_cache RAM map, and Backup_write_core pipeline
        Category("backup_guard", 1, 1, weight=16.0),        # Stops before unsupplied backup replies; no service or persistent-state compatibility claim
        Category("inode_meta", 2, 2, weight=16.0),          # Opt-in regular rdev and selected read-only ext2 image timestamps; no physical mount claim
        Category("clone_return", 1, 1, weight=16.0),         # Child resumes original syscall-return code; guest libc owns dispatch/exit
        Category("tls_switch", 2, 2, weight=16.0),           # Hardware TPIDRURO and software TLS agree across thread switches
        Category("anon_discard", 1, 1, weight=16.0),        # Opt-in MADV_DONTNEED on owned private anonymous pages only
        Category("boot_commands", 7, 7, weight=18.0),       # Seven original bootin phase-command dispatch windows; no process launch or full boot claimed
        Category("arm_syscalls", 36, 36, weight=35.0),       # brk, uname, open, read, close, stat64, mmap2, mprotect, munmap, set_tls, set_tid_address, set_robust_list, rt_sigaction, rt_sigprocmask, ugetrlimit, ioctl, fcntl64, fstat64, write, writev, clone, gettid, prctl, sched_setscheduler, sched_setaffinity, futex, exit, nanosleep
        Category("ext2_guest_fs", 20, 20, weight=35.0),      # image lookup, inodes, stat64, verified st_dev, preflight, devnode boundary, cdev recognition
        Category("guest_mmap", 14, 14, weight=30.0),         # page alignment, MAP_FIXED, file-backed loading, protection, initial mapping registration, uipc shared pool
        Category("uipc_ipc_cdev", 13, 13, weight=28.0),      # connect, valloc, snd_sync_msg, free_msg, reg_msg_queue_cb, snd_sync_direct, wai_sem_tmo, sig_sem, stat_sem, snd_msg, rcv_msg_tmo, stat_msgq, dynamic_id
        Category("threads_nptl", 5, 5, weight=28.0),         # main thread + 4 Sony infrastructure threads (THREAD_INFRA0..3)
        Category("guest_stdio", 3, 3, weight=25.0),          # /dev/console metadata, TCGETS isatty, stdout/stderr vector logging
        Category("task94_phases", 1, 8, weight=28.0),        # Phase 1 event dispatch observed; remaining subsystem initialization is unverified
        Category("app_milestone", 1, 1, weight=25.0),        # im.elf entry point reached at 0x9140 (Thumb 0x9141) at instr 2,073,233
        Category("kuser_helpers", 5, 5, weight=25.0),        # 0xffff0000 high vectors, __kuser_cmpxchg64, memory_barrier, get_tls, version 5
        Category("kernel_identity", 6, 6, weight=18.0),       # UTS uname strings, arch, image verification
        Category("probe_policies", 9, 9, weight=20.0),       # stop, brk, brk-uname, files, metadata, mmap, kuser, uipc, threads
        Category("linker_contracts", 12, 12, weight=30.0),    # ld-linux.so: all 12 shared libraries loaded, relocated, RELRO protected, call_init completed
        Category("event_dispatch", 8, 8, weight=30.0),       # 0x9a5c callback: phase 1..8 event IDs, authentic event injection, 094_0 state transitions
        Category("imdb_plugins", 0, 198, weight=35.0),      # 198 static definitions; dependency opens and component log markers do not establish plugin initialization
        Category("bounded_run", 1, 1, weight=40.0), # One bounded original-code execution milestone; instruction counts are not completion units
    ]

    hardware_cats = [
        Category("entropy_device", 2, 4, weight=16.0),      # Image 1:9 identity and original dispatch; runtime pool/output unverified
        Category("emmc_driver", 18, 22, weight=32.0),        # RingBuffer, Dec_Scramble, worker kthread, major 252
        Category("boot_mounts", 15, boot_mounts_count, weight=30.0), # dnflasha7, nflasha7 fallback, usr, etc
        Category("devno_nodes", 28, devnodes_count, weight=38.0),    # flash block nodes, sio, dmac, ldec
        Category("kernel_drivers", 10, 37, weight=26.0),     # drivers1 (devno, dmac, ldec, emmc) + drivers2
        Category("flash_parts", 7, 30, weight=25.0),         # nflasha1-30: verified partitions
        Category("display_subsys", 2, 4, weight=30.0),       # Read-only OSD A/B capture (E0298) then GPES BAR/IRQ contracts + opt-in engine model (E0313/E0314); live guest rendering, GPU execution and camera comparison unverified
        Category("sdhci_dma", 10, 10, weight=20.0),         # CMD17/18/24/25, SDHCI_PRESENT_STATE (0x2c), ADMA2 8-byte descriptors (0x58), scatterlist pipeline
        Category("etc_overlay", 4, 5, weight=16.0),          # vfat rw detection, empty rootfs, preload boundary
    ]

    return [
        Panel(title="Guest OS & Linux ARM Contracts", badge_label="contracts", categories=guest_os_cats),
        Panel(title="Hardware & Storage Subsystems", badge_label="hardware", categories=hardware_cats),
    ]



# ---------------------------------------------------------------------------
# Documentation synchronization data (README <-> docs/images/research-status.svg)
# ---------------------------------------------------------------------------
#
# Each field is a claim that is also stated in README.md. tests/test_research_status_sync.py
# fails when the README, this snapshot and the generated SVG disagree on the latest
# evidence ID, the recorded suite count or the latest evidence record on disk.
#
# Update procedure for a new milestone:
#   1. write the evidence record under docs/evidence/,
#   2. add/refresh a card here and bump ``latest`` and ``as_of``,
#   3. run the full suite; update ``suite`` and daily history only on a passing run,
#   4. regenerate the card:  python -m tools.research.render_research_status --write
#   5. the suite must stay green (tests/test_research_status_sync.py enforces the rest).


@dataclass(frozen=True)
class EvidenceRef:
    """One dated, bounded result shown on the status card.

    ``tier`` states what kind of evidence the claim rests on; the renderer prints it
    verbatim so an offline contract can never look like a physical observation.
    """

    evidence_id: str
    path: str
    date: str
    title: str
    demonstrated: str
    boundary: str
    tier: str


@dataclass(frozen=True)
class SuiteRecord:
    """A dated passing full-suite record, which may precede the latest milestone."""

    test_count: int
    recorded_at: str
    evidence_id: str
    command: str


@dataclass(frozen=True)
class StatusSnapshot:
    """Single source of truth for the narrative status card and its README sync."""

    schema_version: int
    as_of: str
    latest: EvidenceRef
    headline: str
    cards: tuple[EvidenceRef, ...]
    suite: SuiteRecord
    footer: str

    @property
    def title(self) -> str:
        return f"Sony a6400 research status through {self.latest.evidence_id}"

    @property
    def description(self) -> str:
        return (
            f"{self.suite.test_count} tests in the recorded offline suite on {self.suite.recorded_at}. "
            "Offline original-code execution, "
            "read-only physical observation and authored demonstrations are reported separately. "
            "QEMU test-chart scanout is separate from the unverified Unicorn L3 GUI; no UVC frame is claimed."
        )


STATUS_SNAPSHOT = StatusSnapshot(
    schema_version=1,
    as_of="2026-11-29",
    latest=EvidenceRef(
        evidence_id="E9258",
        path="docs/evidence/9258-qm4-filmpost-2c-negative-loader-enable-and-capture-exception.md",
        date="2026-11-29",
        title="QM-4 negative: the stock 2c capture passes and MLV2 installs and loads its core, but FilmPost never enables and the loader-resident capture ends in a guest exception",
        demonstrated=(
            "The first FilmPost QEMU runs are attempted. The stock 2c capture passes in the same environment without the "
            "loader (DCIM/100MSDCF/DSC00001.JPG, 6000x4000, 819,200 B, SHA-256 695506d6...dbc1, libmpr r-xp at "
            "0x071B1000 under ASLR), and in both FilmPost runs the MLV2 guard check/install succeeds (hooks=stock, "
            "changed=1) with core_load 7f740492 in the loader log. Neither log contains auto_on or mod_on and no fp_on "
            "record exists, so the mod never enabled and its hooks were never applied; run 2's exported JPEG is 819,200 B "
            "- exactly the stock size - while the guest enters Sony's exception monitor (vector exception (0x000) at "
            "0x00000000, task nfc_rsrc_event_, current->mm->mmap is NULL) after the SD mount, and the no-loader stock run "
            "is clean. With norandmaps the packaged boot maps libmpr at 0x06D00000, not the reference 0x07144000."
        ),
        boundary=(
            "BM-4.2 is not satisfied and the QM-4 receipt remains open. Why the core's rescan never enabled the mod is "
            "undetermined (no scan_bad/reloc_nolib in the loader log); the declared WriteStill/EncodeStill VAs address a "
            "different image under the live libmpr base; and the loader-resident capture exception is an MLV2-in-QEMU "
            "defect to isolate first. No camera, USB or SD hardware was involved and nothing was written inside "
            "emulators/qemu-a6400/data/."
        ),
        tier="OFFLINE EMULATION (QEMU, packaged 8.2.5.7 av-cam.bin + MLV2 loader)",
    ),
    headline="ILCE-6700 kernel boot & partitions | ILCE-6400A SD boot & 10 mods | ILCE-6100 MLCR & Film Sims",
    cards=(
        EvidenceRef(
            evidence_id="E9257",
            path="docs/evidence/9257-bm74-live-picker-power-off-disarm-and-stock-restore.md",
            date="2026-11-29",
            title="BM-7.4 power-off half: the Live Picker disarms on the lever id 0x15010012 and restores Stock",
            demonstrated=(
                "live_event_push treats the lever-only EventManager::push id 0x15010012 (measured in E9256) as "
                "KEY_POWER_OFF: while armed it clears the OSD banner, runs apply_preset(0) with the stock EC/FC/A0/A1/B2 "
                "tables, the RefAdr[0] clear and the BM-7.3-captured CC word, clears armed, logs power_off_disarm, then "
                "tail-calls live_original_event_push. The thumbv7 Unicorn suite passes 16/16 with two new cases and the "
                "mod stays a 48-byte .bss with no new payload field."
            ),
            boundary=(
                "Offline ARM emulation of the template only: it does not show the guest accepting the restored tables "
                "before power-down, and the forwarding is read from the source (code inspection; the harness stub cannot "
                "distinguish forwarding from swallowing). Playback and Mode-Dial ids stay unmapped, and E9256 recorded no "
                "Unit 0x30001 flush, so BM-2.2's ordering question is untouched."
            ),
            tier="OFFLINE EMULATION (Unicorn, thumbv7 template suite)",
        ),
        EvidenceRef(
            evidence_id="E9256",
            path="docs/evidence/9256-cp13-hub-live-power-off-ids-and-cc-out-pointers.md",
            date="2026-11-29",
            title="CP-13: the media boot's push VA is verified in-boot, the power lever pushes 0x15010012, and cc_out is a runtime double buffer",
            demonstrated=(
                "In the E0785 media boot libObj's r-xp segment starts at 0x057DC000, so EventManager::push sits at "
                "0x0601E598; the 12-byte prologue 2de9f041...0846 was read back in-boot and matches the host libObj.so at "
                "file offset 0x842598. With the native ulogio live view up the probe recorded 2,525 pushes, including "
                "repeatable rear-panel press/release pairs (menu 0x15010102/0x15010101, enter 52/51, up 62/61, down "
                "72/71, right 82/81, left 92/91) and the lever-only 0x15010012; the Unit 0x30001 flush writers recorded "
                "0 hits and cc_out alternates 0x643AFB84/0x643AE994 (ConvSD 0x00, LutMode 0x02)."
            ),
            boundary=(
                "The key ids are raw observations, not published symbols, and 0x15010012 is the strongest OFF_BY_KEY "
                "candidate rather than a named one. Because nothing flushes, the strict-before-flush ordering is neither "
                "confirmed nor violated. cc_out is a per-call double buffer, so cc_out_pa stays 0 and consumers must "
                "dereference r1+12 at runtime instead of reading a profile constant."
            ),
            tier="OFFLINE EMULATION (QEMU, packaged 8.2.5.7 av-cam.bin + TCG observer)",
        ),
        EvidenceRef(
            evidence_id="E9255",
            path="docs/evidence/9255-cp12-resumed-ui-gate-native-ulogio-and-macos-filmpost-build.md",
            date="2026-11-29",
            title="CP-12 resumed: the native a6400 ulogio.bin is the right input and the macOS toolchain builds the 8.2.5.7 FilmPost mod",
            demonstrated=(
                "The in-repo artifacts/tests/ulogio-a6400-wbi.bin (3,772 B, a7b1aa19...0a44) staged as /setting/ulogio.bin "
                "loads osal_ulogio.ko and boots the live-view path ([AIF-LV], VPH ch51 en144=0x1000233) on the packaged "
                "8.2.5.7 machine, so no ZV-E10 file is needed; the clang@22/lld@22 route builds "
                "FilmPost_ilce6400_8257.mod (37,268 B) and the Unicorn suite passes for ilce_6400_8257."
            ),
            boundary=(
                "The hub capture stays open: six MENU keys and the power lever gave 0 push and 0 flush hits at an address "
                "derived for the minimal configuration, while the media configuration places libObj at 0x057DC000, so no "
                "event id or ordering follows. E9254's external-input conclusion is superseded."
            ),
            tier="OFFLINE EMULATION + HOST TOOLCHAIN (QEMU, macOS clang/lld)",
        ),
        EvidenceRef(
            evidence_id="E9254",
            path="docs/evidence/9254-cp12-ulogio-input-absent-from-repo.md",
            date="2026-11-29",
            title="CP-12: the Appframework ulogio.bin gate was concluded external; superseded by the in-repo native a6400 file",
            demonstrated=(
                "A repo-wide name search found only ulogio.elf / osal_ulogio.ko / libosal_ulogio.so, and a digest scan of "
                "every file under firmware/ and artifacts/ (16,659 small files plus all 4-40 MiB files) found no match "
                "for the ZV-E10 v2.03 ulogio.bin (5def1fa8...), so the gate file was concluded an external input "
                "decision rather than emulator work."
            ),
            boundary=(
                "The conclusion is superseded by E9255, which found the native a6400 file already in the checkout; the "
                "record is kept for its search method and digest evidence. No file was synthesized or partly "
                "reproduced, since a substitute would invalidate the gate."
            ),
            tier="STATIC ANALYSIS (repository and updater inventory)",
        ),
        EvidenceRef(
            evidence_id="E9253",
            path="docs/evidence/9253-cp11-app-ui-gated-on-ulogio-input.md",
            date="2026-11-29",
            title="CP-11: the packaged QEMU boot cannot start the app UI because /setting/ulogio.bin is missing",
            demonstrated=(
                "The packaged boot never runs the app UI: osal_ulogio.ko fails (ulogiod init failed), im.elf sits in "
                "4u/OSAL waits, and the powered sub-micro extract plus EVSEL_LATE_US=500 / CAMPIG_ENABLE_READBACK / "
                "SGC1_EVENT_A changes nothing (same VPH milestones, YUV layer off, 0 push/flush hits with 1739-1825 "
                "live hot hits)."
            ),
            boundary=(
                "Negative, scoped to a named missing input: the checkout carries ulogio.elf, osal_ulogio.ko and "
                "libosal_ulogio.so only. Because the hub never ran, no event id or flush ordering was observed; E9255 "
                "later supplies the native a6400 file."
            ),
            tier="OFFLINE EMULATION (QEMU, packaged 8.2.5.7 inputs)",
        ),
        EvidenceRef(
            evidence_id="E9252",
            path="docs/evidence/9252-bm3-8257-cc-lutmode-gate-and-movie-pack-gate.md",
            date="2026-11-29",
            title="BM-3 offline: the 8.2.5.7 CC LutMode gate and builder call graph, and a fail-closed pack --mode movie",
            demonstrated=(
                "FUN_63AD0FC8 reads the CC record's LutMode byte at [cc_out+4] (0xFF short-circuits to bypass, otherwise "
                "(LutMode>>5)&3 dispatches) and runs a ctx+0x27 state machine 0 -> FUN_63AD0520 (compare/update) -> 1 -> "
                "FUN_63AD0930 (Create3DLUT) -> 2 -> 0x63D91F12 (publish check), with the builder packing the 5x9x9 planes "
                "through 0x63AD04DC into the pointer loaded from [cc_out+0x64]. bionz-cli pack --mode movie now exists, "
                "refuses unset movie addresses or a missing Movie variant, and bakes the verified camera B8."
            ),
            boundary=(
                "SPEC_READY only: the tie between the movie CC_TUNING word and the cc_out LutMode byte is dynamic and left "
                "to BM-3.2, no 8.2.6.0 image is available for a cross-build comparison, and the bundled targets still "
                "refuse to pack because cc_out_pa is unset."
            ),
            tier="STATIC ANALYSIS (8.2.5.7 disassembly) + HOST TOOLING",
        ),
        EvidenceRef(
            evidence_id="E9251",
            path="docs/evidence/9251-cp9-norandmaps-fixed-base-and-push-never-runs.md",
            date="2026-11-29",
            title="CP-9 round 2: the hub never runs during the stills boot and the shared Rsp client could not resume while lldb could",
            demonstrated=(
                "In a boot whose libObj base was read in the same boot (norandmaps, 0x055D4000) and whose hot probe fired "
                "703 times, the push probe at 0x05E16598 recorded 0 hits. A second fixed-base boot sent six MENU keys with "
                "push and flush at 0 while hot advanced 0 -> 2,887, but no observable showed the keys reached the app. An "
                "independent lldb client resumed the guest (VPH 2 -> 8, about 60 guest seconds) and detached cleanly, while "
                "the shared gdb_rsp.py client never did."
            ),
            boundary=(
                "The key-window zero is uninterpretable (no display device, PP/color-mode words unchanged), the boot-window "
                "zero is boot-scoped, and norandmaps fixes the base at 0x055D4000 rather than the camera's 0x5D18000. No "
                "event id or ordering claim is made."
            ),
            tier="OFFLINE EMULATION (QEMU + TCG observer + gdbstub)",
        ),
        EvidenceRef(
            evidence_id="E9250",
            path="docs/evidence/9250-cp9-gdbstub-breakpoints-and-bm22-retry-negative.md",
            date="2026-11-29",
            title="CP-9 negative: the QEMU gdbstub accepts breakpoints but never resumes the guest from the shared client",
            demonstrated=(
                "The stub answers qSupported, ? and register reads and accepts runtime Z0 breakpoints at the per-boot "
                "libObj push VA and the fixed av-cam flush sites, but c/vCont;c followed by a 2 s interrupt produces no "
                "stop packet and the boot log freezes, with and without -icount; the TCG-plugin retry fallback is ruled "
                "out by six distinct libObj bases in six boots."
            ),
            boundary=(
                "Negative for the instrument, not the mechanism: BM-2.2 stays open with no event ids and no flush "
                "observation, and no power-off run was performed with an unproven instrument. E9251 later shows lldb "
                "resumes the same stub."
            ),
            tier="OFFLINE EMULATION (QEMU gdbstub + TCG observer)",
        ),
        EvidenceRef(
            evidence_id="E9249",
            path="docs/evidence/9249-cp7-8257-cc-dispatcher-never-runs-in-stills-boot.md",
            date="2026-11-29",
            title="CP-7 negative: the 8.2.5.7 stills boot never enters the CC dispatcher, so cc_out_pa stays 0",
            demonstrated=(
                "A TCG probe on av-cam VA 0x63D8FEC6 records 0 hits across the whole packaged boot, a "
                "MENU/RIGHT/LEFT/MENU key sequence and a 60 s hold, while the liveness probe at 0x635DEB36 records 4,963 "
                "hits, so the cc_out deref (r1+12:4) cannot be captured in this boot."
            ),
            boundary=(
                "Negative for this boot only: a6400_8257.toml keeps cc_out_pa unset, and the next step is a Live-View or "
                "still-capture boot with the same probe."
            ),
            tier="OFFLINE EMULATION (QEMU + TCG observer)",
        ),
        EvidenceRef(
            evidence_id="E9248",
            path="docs/evidence/9248-cp8-8257-libobj-mapping-and-aslr-anchor.md",
            date="2026-11-29",
            title="CP-8: libObj.so is mapped at a per-boot ASLR base in the packaged 8.2.5.7 boot, so 0x0655A598 is not the push VA",
            demonstrated=(
                "Three receipt-backed boots place libObj's r-xp segment at 0x0596F000, 0x05A4D000 and 0x05947000, so the "
                "push prologue 2de9f041... sits at base+0x842598 and was read back there; the guest file is 20,860,436 B, "
                "the same size as the retail 60ffd2b0... file."
            ),
            boundary=(
                "The PA is unresolved (pagemap yields no PFN) and, under ASLR, is not a stable anchor; the fixed profile "
                "anchor 0x0655A598 is a camera-side no-ASLR value (base 0x5D18000) that is unusable in this emulator boot."
            ),
            tier="OFFLINE EMULATION (QEMU, guest /proc maps and memory reads)",
        ),
        EvidenceRef(
            evidence_id="E9247",
            path="docs/evidence/9247-cp6-8257-power-off-event-and-backup-ordering-dead-end.md",
            date="2026-11-29",
            title="CP-6 dead end: the packaged stills boot shows no EventManager::push activity at the profile VA and the power lever changes nothing",
            demonstrated=(
                "With a liveness-proven TCG observer (an av-cam probe and a user-band ring), VA 0x0655A598 and the whole "
                "0x0655A000..0x0655B000 page record 0 executions across a 200 s boot that reaches the CP-5 standby marker; "
                "a bounded QMP xp of PA 0x0055A598 returns zeros plus 0x6055A5A0 words instead of the verified prologue, "
                "and holding the sub-micro lever OFF for 241 s gives no push, no flush-site hit and no guest shutdown."
            ),
            boundary=(
                "Negative for BM-2.2 on this boot: the anchor's mapping stays unresolved and nothing shows the ordering is "
                "late. E9248 later explains the miss as ASLR."
            ),
            tier="OFFLINE EMULATION (QEMU + TCG observer)",
        ),
        EvidenceRef(
            evidence_id="E9246",
            path="docs/evidence/9246-cp5-8257-live-cc-tuning-and-color-mode-structure.md",
            date="2026-11-29",
            title="CP-5: the 8.2.5.7 live photo CC tuning is 0xFFFF and the color-mode structure is VA 0x6442D768",
            demonstrated=(
                "Two pmemsave dumps 3 s apart of the packaged boot read the photo CC_TUNING word 0xFFFF (PA 0x0442D8C2) "
                "and the movie word 0x0202 (PA 0x0442D8B8); the color-mode structure is VA 0x6442D768 (PA 0x0442D768), "
                "stored as a pointer at 0x64542364 beside the four RefAdr bank pointers, and it holds A0/A1/B2/B8 at "
                "+0x200/+0x212/+0x1124/+0x1190 and the CC tuning words at +0x150/+0x15A as single stable content hits."
            ),
            boundary=(
                "cc_out_pa stays 0: the 8.2.6.0 lead 0x043CC384 and the corrected delta candidate 0x043AFAA8 are zero, and "
                "cc_out is *(ctx+0x58+0xc), a runtime pointer that no static table reaches and that is absent from this "
                "boot. The reads are the boot's default stills standby, not a user-selected mode."
            ),
            tier="OFFLINE EMULATION (QEMU pmemsave, read-only)",
        ),
        EvidenceRef(
            evidence_id="E9201",
            path="docs/evidence/9201-a6700-camera-partition-capture-via-jiritsu.md",
            date="2026-11-27",
            title="ILCE-6700 partitions absent from the 2.00 update read from the running camera",
            demonstrated=(
                "Ten ILCE-6700 partitions (nflasha1, 2, 4, 6, 10, 11, 12, 13, 18, 22; 547,291,136 bytes) were read through "
                "Jiritsu GET_FILE and an uploaded AArch64 RAM worker with per-chunk SHA-1 agreement; the first 2 MiB of live "
                "nflasha7 equal the update image byte for byte, and no helper file remained on the camera."
            ),
            boundary=(
                "Single pass of live snapshots; nflasha23 was not read; the BIONZ XR (CXD90057) images do not run on the "
                "repository's BIONZ X machines, and the cause of the 4096-multiple GET_FILE failure is not identified."
            ),
            tier="PHYSICAL READ-ONLY CAPTURE (ILCE-6700)",
        ),
        EvidenceRef(
            evidence_id="E9105",
            path="docs/evidence/9105-a6100-rcraw-aif-w2-and-fopd-gates.md",
            date="2026-11-26",
            title="ILCE-6100 RCRAW / AIF0 W2 and S_SetFOPD Gate Chain Mapped for F01",
            demonstrated=(
                "Static disassembly of captured ILCE-6100 av-cam.bin (58b2118d...) proves RCRAW_EN (0x643EE0F4) / "
                "RDRAW_EN (0x643EE4B0) only drive FOPD (0x63777380) and AIF W0/W1, while AIF0 W2 (0xF3002480) is gated by "
                "0x643EDF60 <- S_SetFOPD (0x63B483C0) <- SyncGetPrcFlow (0x63B2E80C) and DFS clock state (0x6455F1B0 in {2,3}), "
                "with CalcSdevOutSize (0x63DBEFBA) hard-capped at <= 640x480; mapped SET_RAW_EXTERNAL_OUTPUT (0x63BEFFA0)."
            ),
            boundary=(
                "Offline static analysis only; qualifying SET_RAW_EXTERNAL_OUTPUT (0x2044/0x2042 IPC, 0x00BF0274 gate) and "
                "IMX284/IDT 0xF3000200..0xF3000422 capture in Unicorn/QEMU and on real hardware remains open (F01)."
            ),
            tier="OFFLINE STATIC ANALYSIS",
        ),
        EvidenceRef(
            evidence_id="E0681",
            path="docs/evidence/0681-ilce-6400a-standalone-sd-boot-and-exfat-reader.md",
            date="2026-11-22",
            title="Standalone Option B SD-card auto-boot (FAT32/exFAT MLV2.TAR) verified for ILCE-6400A 1.01",
            demonstrated=(
                "Universal FAT32/exFAT mlv2_card_read.elf (4,972 B), freestanding mlv2_sd_boot_hook.so, "
                "dynamic-PID mlv2_sd_boot.sh, and MLV2.TAR pass FAT32/exFAT/kill-switch tests and live "
                "QEMU ILCE-6400A 1.01 no-card stock + SD auto-boot + hot-removal runs."
            ),
            boundary=(
                "One-time /setting + /etc/ld.so.preload Jiritsu installation (a6400a_sd_boot_install.py) "
                "remains closed by default and awaits supervised owner execution on physical ILCE-6400A."
            ),
            tier="OFFLINE FAT32/EXFAT + CAPTURED A6400A QEMU",
        ),
        EvidenceRef(
            evidence_id="E0680",
            path="docs/evidence/0680-photonbin-6mp-and-mlv2-nested-submenus.md",
            date="2026-11-22",
            title="PhotonBin 6MP low-light .ARW mod and Mod Loader v2 nested submenus (SMNU)",
            demonstrated=(
                "Mod Loader v2 adds FNV-verified SMNU nested submenus alongside 1-level folders; "
                "PhotonBin6MP.mod combines 4x4->2x2 Bayer/Mono convergence with IMX284 Mconv HCG + 14-bit "
                "1H2H overrides, verified in Unicorn and live QEMU ILCE-6400A 1.01."
            ),
            boundary=(
                "IMX284 has no true charge-domain binning (ECDrvParam[+0x20]=0x1000=0.00 dB); physical "
                "still-capture execution on camera hardware has not yet been run."
            ),
            tier="OFFLINE UNICORN + CAPTURED A6400A QEMU",
        ),
        EvidenceRef(
            evidence_id="E0679",
            path="docs/evidence/0679-ilce-6400a-mod-loader-v2-and-mods-port.md",
            date="2026-11-22",
            title="Mod Loader v2 and all nine SMOD v2 runtime mods ported and verified on ILCE-6400A 1.01",
            demonstrated=(
                "Mod Loader v2 (shim @ 0x05D76800, core.bin, mlv2_guard) and all 9 ILCE-6400 mods "
                "(MenuTouchFull, ModsTabLook, Arrivederci v5, OpenGate32/Sensor/5400_Test, RCRAW_Enable_Test, "
                "RCRAW_W2_Probe, UsbStreamingTest) pass Unicorn + live QEMU ILCE-6400A 1.01 rear_panel e2e."
            ),
            boundary=(
                "Physical ILCE-6400A execution not yet run; USB Senser FileControl remains blocked on 6400A "
                "(msc_blocked without an active debugger), and QEMU lacks a touch controller for MTF2 clicks."
            ),
            tier="OFFLINE UNICORN + CAPTURED A6400A QEMU",
        ),
        EvidenceRef(
            evidence_id="E0678",
            path="docs/evidence/0678-qemu-ilce-6400a-captured-firmware-boot.md",
            date="2026-11-21",
            title="QEMU boots captured ILCE-6400A 1.01 firmware to the stock rear-LCD UI and interactive menu",
            demonstrated=(
                "Captured ILCE-6400A 1.01 (17 partitions, own ulogio.bin, WBI powered sub-micro frames) boots "
                "all 4 CPUs, 9 mounts, 40 .ko modules, LIRO and im.elf SetContentTarget/EEStart with zero "
                "exceptions, rendering the P-mode OSD, S1 wake and interactive Setup/Camera Settings menus."
            ),
            boundary=(
                "Preloaded Backup.bin/av-cam.bin and powered WBI Slot B model bootloader/sub-micro handoff; "
                "enabling SUBMICRO_LENS_POWER=1 + LIVEVIEW_SOURCE=bars without an ILCE-6400A IDT_CAM preload "
                "faults liro-kliro_101 at 0x63909ba8 (~5.77 s guest time)."
            ),
            tier="OFFLINE CAPTURED A6400A + QEMU",
        ),
        EvidenceRef(
            evidence_id="E9006",
            path="docs/evidence/9006-captured-dmm-unit-4092e-authentic-osd-surface.md",
            date="2026-11-21",
            title="Captured DMM unit 0x4092e is OSD A/B; an opt-in mapping opens the authentic 640x480 surface",
            demonstrated=(
                "The preserved nflasha5 DMM table has two 0x4092e records (indices 28 and 32) whose extents are "
                "OSD A/B: 0x23A80000 and 0x23B16000, size 0x96000, extent id 0x62, handles 0x041C/0x0420. "
                "An opt-in policy returns the first record; the app allocates the full extent, "
                "maps /dev/stream to physical 0x23A80000 and writes all 614,400 bytes. viewUnified2.so is loaded."
            ),
            boundary=(
                "The surface is zero at 200M, so the full write is a clear/black frame; UI content and the draw "
                "trigger are not established. The captured table is a preserved image, not live camera state. "
                "No camera access."
            ),
            tier="OFFLINE CAPTURED PARTITION + ORIGINAL BINARY",
        ),
        EvidenceRef(
            evidence_id="E0665",
            path="docs/evidence/0665-qemu-boots-from-the-public-updater.md",
            date="2026-11-21",
            title="QEMU reaches the a6400 shooting screen and the step-32 wait without a camera capture",
            demonstrated=(
                "qemu_packaged_inputs builds a byte-identical emmc.img and powered sub-micro frames from "
                "Sony's public a6400 updater; stock firmware draws its P-mode OSD and stops at the packaged "
                "step-32 wait (module 3 0x0326, request 0x032E, Ydet counter 0), read by QMP xp alone."
            ),
            boundary=(
                "ulogio.bin still comes from the ZV-E10 updater; bars leads to an x02 request set, not E0591's "
                "step 42; no bars picture on console; zero-filled partitions are not camera content."
            ),
            tier="OFFLINE PUBLIC UPDATERS + QEMU",
        ),
        EvidenceRef(
            evidence_id="E0677",
            path="docs/evidence/0677-unicorn-sio-gpio-oracle.md",
            date="2026-11-20",
            title="Unicorn SIO and GPIO from the QEMU oracle",
            demonstrated=(
                "A 64000-record QEMU MMIO capture identifies SIO 0xF2405600 and GPIO 0xF2910110. "
                "Unicorn now returns the oracle status word 0x18000000 and port-1 input 0x32, "
                "channel 3 replays the hash-checked 384-byte sub-micro extract, "
                "and ADC unit 1 completes with status 0x101 and released-key results 0x3FF."
            ),
            boundary=(
                "No Unicorn nflasha3 replay in this record, so ObjMic completion and a rear-LCD frame are not shown. "
                "Rear-control, SD, and lens sub-micro edits stay off."
            ),
            tier="OFFLINE UNICORN PERIPHERAL CONTRACT",
        ),
        EvidenceRef(
            evidence_id="E0676",
            path="docs/evidence/0676-unicorn-sysv-vph-frame-clock.md",
            date="2026-11-20",
            title="Unicorn SYSV/VPH frame clock and evsel ext-vd",
            demonstrated=(
                "With --qemu-peripherals, Unicorn advances the QEMU SYSV engine frame (IRQ 98), "
                "60 Hz VPH vsync (IRQ 101/102), and evsel ext-vd (IRQ 83/84) on the 1 MHz instruction tick."
            ),
            boundary=(
                "No captured nflasha3 replay in this record, so ObjMic completion and a rear-LCD frame are not shown. "
                "CPUs 1-3 stay offline. The evsel late-src phase is not ported."
            ),
            tier="OFFLINE UNICORN PERIPHERAL CONTRACT",
        ),
        EvidenceRef(
            evidence_id="E0664",
            path="docs/evidence/0664-shutter-works-drive-mode-decides.md",
            date="2026-11-21",
            title="Camera Wi-Fi: the shutter works, and the drive mode decides whether it is offered",
            demonstrated=(
                "On the owner's ILCE-6400 2.00 the camera AP serves Sony ScalarWebAPI; the packaged "
                "orb-server carries 221 camera methods and Creative Style is not served (E0658). At "
                "drive mode Continuous the camera advertises 47 methods with startContShooting and "
                "without actTakePicture (E0659); at Single it advertises 50 with the shutter, and one "
                "photograph was taken over Wi-Fi after a half-press (E0664). Sony's Android client "
                "7.6.0, decompiled and not run, guards the shutter on that list (E0660). avContent "
                "answers error 12 in 'Control with Smartphone' mode and no network call switches the "
                "mode (E0662)."
            ),
            boundary=(
                "Only drive mode and lens were shown to change the list; whether the exposure mode "
                "gates setShutterSpeed and setExposureMode is untested, and startContShooting was not "
                "re-called with a transcript. 'Send to Smartphone' mode was not observed. The 221-method "
                "count belongs to the packaged orb-server, a different point release than the unit."
            ),
            tier="PHYSICAL + OFFLINE APK",
        ),
        EvidenceRef(
            evidence_id="E0663",
            path="docs/evidence/0663-callgraph-plt-correction-and-real-ipc-table.md",
            date="2026-11-20",
            title="Correction: the IPC table of E0483 was calls to other imports",
            demonstrated=(
                "objdump shows that none of E0483's 29 'IPC call sites' is an IPC call: a fixed "
                "12-byte PLT stride gave each import its neighbour's name once Thumb-prefixed 16-byte "
                "entries appear. With the PLT decoded from each entry's GOT slot (2,547 of 2,547 "
                "agreeing with objdump), bl targets computed from the unaligned PC, Thumb bits "
                "honoured and the section walked by instruction length, the a6400 libObj.so holds "
                "763 IPC call sites, 544 with a constant; six queue ids match ids observed at runtime "
                "in the emulator. E0484's zero direct ObjDisplay_* callers holds on thirteen bodies."
            ),
            boundary=(
                "Constant tracking is straight-line over 64 bytes and does not see a branch into the "
                "window; each constant is a lead to confirm by disassembly. Wrappers, indirect calls "
                "and other libraries are outside the table, and no queue's runtime consumer is claimed."
            ),
            tier="OFFLINE PACKAGED FIRMWARE",
        ),
        EvidenceRef(
            evidence_id="E0657",
            path="docs/evidence/0657-unicorn-l3-allocator-gles-init-and-sugilite-gpu.md",
            date="2026-11-20",
            title="Unicorn L3 allocator ownership, GLES shared init, Sugilite GPU and viewRootPowerSw OSD",
            demonstrated=(
                "Unmodified im.elf runs to 1.50B insns (120 threads, 0 ownership errors without 0x50 padding); "
                "sugilite_open 4B + rm_rqueue_init 128 KiB init, 24 Sugilite GPU/IRQ 76 jobs and OSD A/B verified."
            ),
            boundary=(
                "viewRootPowerSw.uxc presents transparent 640x480 RGBA4444 OSD A/B frames because DefRootView "
                "CheckerBootState/CheckerBootType await external av-cam.bin/UPM producers; E0530 stop preserved."
            ),
            tier="OFFLINE ORIGINAL L3 PROCESS + SUGILITE GPU",
        ),
        EvidenceRef(
            evidence_id="E0656",
            path="docs/evidence/0656-unicorn-main-firmware-boot.md",
            date="2026-11-20",
            title="Unicorn boots captured nflasha3 main firmware through init, LIRO and im.elf",
            demonstrated=(
                "Captured nflasha3 boots on UnicornMachine (--mmio stop, read-only emmc.img) through stock "
                "/sbin/init, 9 mounts, 39 .ko modules, LIRO entry_main, im.elf DMP_2D_Initialize : 0, and ash."
            ),
            boundary=(
                "Single-core Cortex-A9 execution leaves av-cam CPUs 1-3 offline; preloaded Backup.bin/av-cam.bin "
                "model bootloader handoff. No Unicorn rear-LCD/GUI frame or physical camera result is claimed."
            ),
            tier="OFFLINE ORIGINAL MAIN KERNEL + INIT + LIRO + IM.ELF",
        ),
        EvidenceRef(
            evidence_id="E0649",
            path="docs/evidence/0649-ilce6400-live-lens-info-linux-side-negative.md",
            date="2026-11-20",
            title="/dev/mem abort policy, BL lens focus decode, and live lens check",
            demonstrated=(
                "Persisted /proc/klog traces a single-page /dev/mem camera reboot to PA 0x000F8000 "
                "(FSR 0x008 external abort -> exception monitor warm reboot); tools/devmem_policy.py "
                "defines physical access tiers, QEMU lowmem-abort=on models the abort, and SIGBUS-catching "
                "ro_page v2 survives PA 0x000F8000 on hardware (E0647). Static av-cam.bin decode maps BL "
                "focus commands 0x41-0x4A and 0x1C-0x3C behind the capability bitmap gate (E0648); a live "
                "read-only check with a Sigma 18-50 F2.8 DC DN confirms ORIL lens capability data is not "
                "retained in Linux im.elf memory (E0649)."
            ),
            boundary=(
                "Catching SIGBUS covers precise aborts only, not imprecise aborts or kernel reads; "
                "DRAM /dev/mem remains forbidden. Second-generation BL focus field units and the Sigma "
                "mount-bus capability bitmap require a passive mount-bus capture."
            ),
            tier="READ-ONLY + STATIC",
        ),
        EvidenceRef(
            evidence_id="E0655",
            path="docs/evidence/0655-qemu-first-view-ptp-and-native-dwc3-reset.md",
            date="2026-11-19",
            title="Original FirstView USB checks, bulk OUT and DWC3 reset entry",
            demonstrated=(
                "Early stock cable passes sampled FirstView checks. Play produces native Neutral-Off. "
                "Bulk OUT passes qtest, and original Unicorn DWC3 reset enters the PL310 sync path."
            ),
            boundary=(
                "No stock Sony descriptor or data transfer; no original-process SETCONFIG or teardown. "
                "Fixture inputs do not supply a DWC3 kernel object or a streaming capability."
            ),
            tier="OFFLINE QEMU + ORIGINAL ARM GUARD",
        ),
        EvidenceRef(
            evidence_id="E0654",
            path="docs/evidence/0654-usb-stock-attach-and-fusb-start-guard.md",
            date="2026-11-19",
            title="Original stock USB attach and FUSB startup boundaries",
            demonstrated=(
                "Stock QEMU observes the native ModelCamera NeutrOn store and original jack events. "
                "In Unicorn, opt-in original FUSB SET_MODE advances to the bound DWC3 callback."
            ),
            boundary="No stock Sony descriptor or data transfer; no original-process SETCONFIG or teardown.",
            tier="OFFLINE QEMU + ORIGINAL ARM GUARD",
        ),
        EvidenceRef(
            evidence_id="E0653",
            path="docs/evidence/0653-unicorn-updater-child-cow-and-hwcap.md",
            date="2026-11-19",
            title="Unicorn updater child/COW replay and D16 capability comparison",
            demonstrated=(
                "The original updater returns past uname, runs a BusyBox child and preserves parent "
                "state across a subshell. Separately, opt-in D16 matches QEMU's guest AT_HWCAP."
            ),
            boundary=(
                "Updater only. Unicorn still executes on Cortex-A9; main-firmware application or GUI "
                "boot is unverified on this path."
            ),
            tier="OFFLINE ORIGINAL KERNEL + QEMU CAPABILITY REFERENCE",
        ),
        EvidenceRef(
            evidence_id="E0652",
            path="docs/evidence/0652-qemu-a6400-late-black-screen-scanout-capture.md",
            date="2026-11-19",
            title="QEMU a6400 late black-screen scanout and buffer capture",
            demonstrated=(
                "The captured guest's Auto Power Save zeroes the active ch53 OSD buffer and "
                "deactivates modelCamera while the emulated VPH/SYSV scanout keeps ticking."
            ),
            boundary=(
                "A later offline replay verified stock S1 wake and persistence after an explicit native save. "
                "Automatic shutdown save remains unverified; no physical camera result is claimed."
            ),
            tier="OFFLINE QEMU",
        ),
        EvidenceRef(
            evidence_id="E0644",
            path="docs/evidence/0644-a6400-liro-ram-section-is-avcam-data.md",
            date="2026-11-19",
            title="LIRO ram section is av-cam RW data, not a sub-core image",
            demonstrated=(
                "Static scan of av-cam.bin finds 1,878 references into the LIRO ram run region [0x645ACF00, 0x6467BD64) "
                "pointing to data rather than function prologues, superseding E0642's sub-core inference; "
                "handover_guard exec_range traces 499,175 blocks in 120 s before the current stall."
            ),
            boundary=(
                "Offline av-cam.bin static analysis and bounded QEMU traces only; no camera access. "
                "av-cam never reaches the consumer code inside 120 s."
            ),
            tier="OFFLINE",
        ),
        EvidenceRef(
            evidence_id="E0637",
            path="docs/evidence/0637-camcore-f301-contributor-boot-score.md",
            date="2026-11-19",
            title="Contributor boot score for the CamCore 0xF3010000 register model",
            demonstrated=(
                "The merged CamCore window keeps the posted step-26 state while distinct unmodelled "
                "addresses fall from 2322 to 1310. Twenty-eight observed reads are named: 16 "
                "read-modify-write words and 0x5020 return the guest's last write, and 11 status words stay 0."
            ),
            boundary=(
                "Contributor emulator report only. This workspace did not re-run the scorer. The model is "
                "on by default but does not release captured step 26 on its own. No physical camera result is claimed."
            ),
            tier="EMULATOR REPORT",
        ),
        EvidenceRef(
            evidence_id="E0570",
            path="docs/evidence/0570-ilce-7rm4a-offline-sourced-profile.md",
            date="2026-11-17",
            title="ILCE-7RM4A gains a sourced reference profile",
            demonstrated=(
                "The a7R IVA row of the E0477 platform map is a registered reference profile, "
                "sourced only from that body's packaged 1.13 updater. Seven gadget-core symbols "
                "are decoded from its own vmlinux.bin, with a CXD90045 identity, an 18-pair stock "
                "USB set, and an 88-entry devno table that publishes no usb/video or usb/audio node."
            ),
            boundary=(
                "Offline packaged firmware only. No camera, USB, boot, or live dump is claimed. "
                "The kernel addresses are not the a6400's, and ilce_7rm4a is not an execution target. "
                "The E0554 A6400A dispatch map and the QEMU module 1 latch remain as recorded."
            ),
            tier="OFFLINE",
        ),
        EvidenceRef(
            evidence_id="E0554",
            path="docs/evidence/0554-a6400a-v101-jiritsu-command-dispatch.md",
            date="2026-11-17",
            title="A6400A libJiritsu dispatches GET_FILE on halfword 8",
            demonstrated=(
                "The packaged ILCE-6400A 1.01 libJiritsu.so dispatcher at 0x7015 "
                "selects GET_FILE for halfword 8, SET_FILE_PATH for 15 and SET_FILE2 "
                "for 16. The public ZV-E10 GET_FILE value 0x4008 is not that halfword."
            ),
            boundary=(
                "No Senser packet was sent. The library map stays closed, and the "
                "category store at 0x8A46 was not followed through the Senser parser."
            ),
            tier="OFFLINE FIRMWARE",
        ),
        EvidenceRef(
            evidence_id="E0553",
            path="docs/evidence/0553-qemu-a6400-module1-latch-skips-0x0105.md",
            date="2026-11-17",
            title="The module 1 latch never publishes 0x0105",
            demonstrated=(
                "0x63922304 seeds 0x64351F28 with 0x0100. 0x639267BC stores only the value "
                "returned by 0x63D3BD56, which keeps the old halfword unless the request is "
                "0x0112. At step 12 the request at 0x64350F04 is 0x0105 and the enable byte is 0."
            ),
            boundary=(
                "No device model changed. The index stays 12. A later store is not ruled out. "
                "The next measurement is the writer of the byte at 0x64354174."
            ),
            tier="OFFLINE QEMU",
        ),
        EvidenceRef(
            evidence_id="E0524",
            path="docs/evidence/0524-reproducible-captured-qemu-boot-and-liro-waits.md",
            date="2026-11-16",
            title="Reproducible captured QEMU inputs and qualified LIRO event waits",
            demonstrated=(
                "Two hash-checked preparations from the captured boot areas and user partitions have "
                "identical outputs. Correct native eMMC user-area offsets and CMD1 sector negotiation "
                "restore original mounts, four CPUs, LIRO/stella startup and shell command roundtrips. "
                "Stopped task snapshots and bounded original-code analysis identify Task 43 waiting on "
                "flag 10 (mask 0x3373); its IRQ 101/102 paths are enabled but never asserted."
            ),
            boundary=(
                "Recover the real IRQ producer/register/timing contract; do not inject completion flags. "
                "Task 65 is dormant with a finite entry target, not a proven sub-micro deadlock. Task 1's "
                "lifecycle semaphore wait is not established as the sole blocker. No full camera boot, "
                "verified emulator GUI frame or physical operation is claimed."
            ),
            tier="OFFLINE QEMU + ORIGINAL STATIC",
        ),
        EvidenceRef(
            evidence_id="E0523",
            path="docs/evidence/0523-mod-loader-ok-routing-diagnostics.md",
            date="2026-11-15",
            title="Guarded RAM-only Mod Loader and MTF2 menu touch",
            demonstrated=(
                "The owner-run physical checkpoint verifies Mod Loader OK routing, MTF2 state-init "
                "packaging, SMP cache flushing and touch through the loader in ordinary menu tabs."
            ),
            boundary=(
                "Historical physical checkpoint: RAM-only, no persistence or flash write. Its recorded "
                "My Menu, injected Mods-tab and tab-bar-focus limitations remain; no new camera test "
                "was performed for the offline QEMU work."
            ),
            tier="PHYSICAL RAM-ONLY + OFFLINE STATIC",
        ),
        EvidenceRef(
            evidence_id="E0534",
            path="docs/evidence/0534-original-process-usb-gadget-registration-and-otg-boundary.md",
            date="2026-11-18",
            title="Original-process USB registration reaches the guarded OTG startup boundary",
            demonstrated=(
                "Original im.elf startup supplies its own libc heap, pthread state, queues and threads. "
                "Original configure/start messages drive FSM states 1 -> 5 -> 6 -> 7; original bus-power "
                "gadget registration allocates and links the record/object. Configure ownership balances, "
                "and repeated 125877-observation replays preserve the same trace and pending ioctl."
            ),
            boundary=(
                "Gadget created=0: original createGadget stops at unqualified OTG SET_MODE 0x4001E30C. "
                "No SETCONFIG producer/delivery or complete configuration is claimed. Experimental boot "
                "policies and an explicit memory-only port-0 input remain; no hardware reply is invented. "
                "MSC separately returns -5 without its user initializer. No camera access."
            ),
            tier="OFFLINE ORIGINAL PROCESS + EXPLICIT INPUT FIXTURES",
        ),
        EvidenceRef(
            evidence_id="E0533",
            path="docs/evidence/0533-unicorn-native-thumb-userspace-continuation.md",
            date="2026-11-17",
            title="Native Unicorn userspace continuation reaches BusyBox and ash",
            demonstrated=(
                "Native CP15/TLB APIs remove re-entrant guest helpers and preserve banked registers. "
                "Two original updater replays execute the native linker, enter BusyBox _start in "
                "USR/Thumb and complete ash echo/pwd roundtrips. Each records 9806 identical UART bytes, "
                "zero manual Thumb recoveries and zero unmapped accesses before the 800M idle bound."
            ),
            boundary=(
                "Existing Sony handoff, VFP/fixup RAM patches, timer/GIC/SVC and MMIO aids remain. "
                "Builtin roundtrips do not qualify the separate post-uname child/COW exception or "
                "main-firmware application/GUI boot. This is Unicorn, not QEMU; no physical access."
            ),
            tier="OFFLINE ORIGINAL KERNEL + NATIVE USER INSTRUCTIONS",
        ),
        EvidenceRef(
            evidence_id="E0532",
            path="docs/evidence/0532-a6400a-dmm-metadata-bounds-and-lifetime.md",
            date="2026-11-17",
            title="A6400A DMM metadata, bounds and borrowed raw-reply lifetime",
            demonstrated=(
                "Explicit opt-in original-code replay: 24-byte DMM exchanges, separate share/access "
                "counter controls and eight repeatable packet fixtures. Raw lengths 0, 1 and 4096 "
                "serialize exactly to a memory-only sink. Failed metadata/release completions cannot "
                "authorize sending; the default seven-packet baseline remains byte-identical."
            ),
            boundary=(
                "Constructed single-extent metadata, owner state and OSAL completions; no runtime DMM "
                "allocation, physical mapping, filesystem or USB service. The physical-address fixture "
                "stays unmapped. Final owner teardown stops before extent release; multi-extent and "
                "cross-LSI replies remain unsupported. The profile remains reference."
            ),
            tier="OFFLINE ORIGINAL INSTRUCTIONS + DMM BYTE FIXTURES",
        ),
        EvidenceRef(
            evidence_id="E0526",
            path="docs/evidence/0526-stella-allocator-size-isolation-and-padding-trial.md",
            date="2026-11-17",
            title="Stella allocation-size isolation qualifies the earlier overrun explanation",
            demonstrated=(
                "Original-instruction isolation: stock request/chunk/usable sizes are 0x4C/0x50/0x4C; "
                "explicit opt-in request padding produces 0x50/0x58/0x54. The constructor writes only "
                "through offset 0x48 under both policies. Each replay passes eleven checks, repeated with "
                "identical traces. Helpers 0x79E8C2/0x79E902 dispatch allocations, not size queries; "
                "HeapAllocator delegates unchanged to malloc."
            ),
            boundary=(
                "Isolated fragments and constructed chunk/vtable/buffer fixtures, not a full allocation "
                "lifecycle or reproduction of the historical corruption. The earlier confirmed-overrun "
                "explanation is not established by these sites. Padding is not a verified correction; "
                "subtracting four from returned pointers would be invalid. No full Appframework replay "
                "or GUI claim. Its kernel UC_ERR_NOMEM failures remain historical evidence."
            ),
            tier="OFFLINE ORIGINAL INSTRUCTIONS + ALLOCATOR FIXTURES",
        ),
        EvidenceRef(
            evidence_id="E0525",
            path="docs/evidence/0525-a6400a-jiritsu-senser-offline-packets.md",
            date="2026-11-17",
            title="A6400A Jiritsu commands mapped into the original Senser packet encoder",
            demonstrated=(
                "Hash-pinned A6400A 1.01 package: all 18 Jiritsu commands route through category "
                "0x1001 and queue 0x016F0480. Original request packing, reply builders, inline reply "
                "decoding and Senser serialization reproduce seven offline packet fixtures exactly "
                "across two fresh runs. Phase-4 file-handler entry and privilege-rejection controls "
                "stop at their declared boundaries."
            ),
            boundary=(
                "Constructed buffers, streams, DMM metadata and record-only logging/locks/send sink. "
                "Raw replies stop before DMM metadata handling; no OSAL service, mount, file operation, "
                "authentication or USB command is supplied. The profile remains reference. Its "
                "follow-up full-suite run had eight unchanged kernel-fixture UC_ERR_NOMEM errors; "
                "the fully passing suite record remains the dated E0523 baseline."
            ),
            tier="OFFLINE ORIGINAL INSTRUCTIONS + CONSTRUCTED PACKETS",
        ),
        EvidenceRef(
            evidence_id="E0524",
            path="docs/evidence/0524-original-local-osal-setconfig-route.md",
            date="2026-11-17",
            title="Original process-local OSAL SETCONFIG route reaches the USB FSM",
            demonstrated=(
                "Isolated hash-pinned original ARM/Thumb replay: EventListner -> SendEvt -> local "
                "osal_snd_sync_msg -> preProcess -> PostMsg -> futex wake -> UsbControl::Main -> "
                "FSM event 0x13 and 0x0A4002 notification construction. Original envelopes, message "
                "copy/destructors and checked fixture-heap ownership balance. Removing the sync "
                "registration returns -1020 without waking or dispatching."
            ),
            boundary=(
                "Constructed process/thread, heap and pthread-mutex fixtures; not full im.elf startup, "
                "guest glibc/stella or a state-valid gadget producer. Startup FSM state 0 does not handle "
                "the delivered event and remains unchanged; no USB mode transition or physical access. "
                "Its full-suite run had 17 kernel-fixture UC_ERR_NOMEM errors; the passing-suite "
                "record remains the dated E0523 baseline."
            ),
            tier="OFFLINE ORIGINAL INSTRUCTIONS + CHECKED FIXTURES",
        ),
        EvidenceRef(
            evidence_id="E0675",
            path="docs/evidence/0675-a6400a-expanded-bootstrap-review-and-full-dump-boundary.md",
            date="2026-11-16",
            title="Local a6400A capture integrity and expanded-scope review",
            demonstrated=(
                "The local E0673 60 MiB nflasha5 and E0674 2 MiB MSC LUN 1 captures matched "
                "their recorded host hashes. E0675 reverified native identity and postflight "
                "without acquiring any new bytes."
            ),
            boundary=(
                "LUN backing is unverified. Neither a general partition reader nor a qualified "
                "temporary bootstrap or complete firmware capture exists in this record."
            ),
            tier="LOCAL READ-ONLY PHYSICAL + OFFLINE REVIEW",
        ),
        EvidenceRef(
            evidence_id="E0509",
            path="docs/evidence/0509-a6400a-msc-reply-lifetime-and-verified-native-identity.md",
            date="2026-11-13",
            title="a6400A normal identity query succeeds within its reply window",
            demonstrated=(
                "Original ARM/Thumb controls identify a finite 10,000 ms reply timeout. The client "
                "now keeps one request and bounded polling together and refuses stale continuation. "
                "One owner-run transaction returns ILCE-6400A and opaque product code 0032858730 "
                "in 2.727 ms through unchanged Windows USBSTOR, with three SCSI operations, no "
                "BUSY, no request replay, no driver/mode change and no sector/file operation."
            ),
            boundary=(
                "This verifies normal model information, not a debugger, live kernel identity, "
                "/proc, /setting or physical dumps. The exact first-BUSY cause and cold-session "
                "repeatability remain unproven; the delayed E0508 test could miss a finite reply. "
                "The target remains reference."
            ),
            tier="READ-ONLY PHYSICAL + OFFLINE",
        ),
        EvidenceRef(
            evidence_id="E0505",
            path="docs/evidence/0505-av-cam-cc-3dlut-and-ec-gamma-pipeline.md",
            date="2026-11-14",
            title="av-cam.bin CC: 3D LUT (YCbCr 5x9x9) and EC_Gamma pre-8-bit pipeline analysis + sensor tables",
            demonstrated=(
                "Offline static analysis (Ghidra/REA + Capstone, no camera). Decoded the CC: 3D LUT controller "
                "(FUN_63ad0fc8 / FUN_63ad0930) as a YCbCr-domain 5x9x9 LUT with Q14 BT.601/BT.709 conversion, "
                "the EC_Gamma pre-8-bit gamma/knee pipeline (FUN_63ba8158 / FUN_63b1f614), and added typed sensor/LUT "
                "table models in src/a6400/sensor/ with 7 new tests in tests/test_sensor_tables.py. Full suite: 1748 OK."
            ),
            boundary=(
                "Static firmware/table decoding only; no live ISP register capture or runtime frame rendering claimed."
            ),
            tier="OFFLINE STATIC IMAGE",
        ),
        EvidenceRef(
            evidence_id="E0504",
            path="docs/evidence/0504-cxd90045-0x0402f666-pc-ldr-decode-fast-r0-vfp-and-busybox-entry.md",
            date="2026-11-14",
            title="0x0402F666 Thumb USR (T=1) PC-relative ldr.w decode, fast-syscall r0 preserve, ARM VFP (__sigsetjmp), uaccess/high-vector PT walk, and BusyBox _start (0x0000C439) + libc.so.6 execution (svc_hits = 71)",
            demonstrated=(
                "Offline (no camera). Added cpsr to fault_classification_trace and e0504_trace hook at 0x0402F660..0x0402F670: "
                "every fetch at 0x0402F666 enters in Thumb USR mode (cpsr=0x60000030, T=1, M=0x10, sp=0x5E864B50, lr=0x0403D7D1). "
                "Fixed four root causes: (1) _decode_fault_address now handles base_name=='pc' (Thumb/ARM alignment) and Capstone "
                "register aliases (sb/sl/fp/ip), decoding 0x0402F666 (ldr.w r4,[pc,#0xbec]) as data-decoded on 0x04030254 so "
                "0x0402F666 executes once after demand-paging 0x04030000; (2) _capture_fast_syscall_frame at 0x6010DEC0 preserves "
                "live r0 in frame_words[0] so sys_brk(0) returns 0x00055000 instead of entry 0; (3) enabled UC_ARM_REG_FPEXC=0x40000000 "
                "and preserved ARM mode on T=0 recovery so genuine ARM routines in ld-2.11.2.so (__sigsetjmp vstmia ip!,{d8-d15} at "
                "0x0403F034) execute natively; (4) added __ex_table uaccess helpers (__strncpy_from_user, etc.) to demand_page_helpers "
                "and consulted _walk_kernel_pt for vaddr>=0xFFFF0000 so timer IRQs at 0xFFFF0018 use the real vector page (PA 0x1FFFE000). "
                "Result: ld-2.11.2.so maps /lib/libc.so.6 (0x040FC000..0x041F4000) and jumps to BusyBox _start (0x0000C438/0x0000C439); "
                "BusyBox and libc.so.6 execute in USR mode reaching svc_hits=71, kuser_hits=35, pt_frame_gen=330, user_restores=214, "
                "tlb_fills=530,636. Suite 1741 OK."
            ),
            boundary=(
                "No shell yet (serial_bytes=0): at the end of the 800M run, libc.so.6 (LR_usr=0x0412EB07, SP_usr=0x5E864530) branches "
                "to 0x041F2000 (libc.so.6 RW .got/.data page), triggering a fatal user prefetch abort into em_exception_monitor "
                "(__delay+0x8). Next: inspect libc.so.6 around 0x0412EAE0..0x0412EB20 and the GOT/PLT slot holding 0x041F2000."
            ),
            tier="OFFLINE BOUNDED UNICORN BRING-UP",
        ),
        EvidenceRef(
            evidence_id="E0476",
            path="docs/evidence/0476-status-prearm-fix-build-audit-unicorn.md",
            date="2026-11-13",
            title="Status pre-arm fix implemented in the bridge; build, static audit and Unicorn verification pass",
            demonstrated=(
                "Offline only, no camera action. The E0469 root-cause fix (arm the EP0 OUT status TRB at class "
                "data-stage completion, ep0state=3 written before the native call) was implemented in the UVC "
                "callback bridge, rebuilt (module 83,644 B), static-audited (117/8/0, no failures) and verified in "
                "Unicorn (8/8 pass: single arm, ordering, late NRDY ignored, status completion dispatch, error-status "
                "guard). New tests added; the full suite passes with 1576 tests."
            ),
            boundary=(
                "No hardware run: Run B26 needs an explicit user GO. If the 5-second stall persists after the "
                "pre-arm, the host/controller not re-driving the NAKed status stage (H2) is confirmed."
            ),
            tier="OFFLINE + UNICORN",
        ),
        EvidenceRef(
            evidence_id="E0406",
            path="docs/evidence/0406-bcm4339-wifi-bt-tuning-surface-readonly.md",
            date="2026-11-12",
            title="BCM4339 Wi-Fi/BT static surface",
            demonstrated=(
                "Hash-identified BCM4339 firmware and kernel modules from preserved images; string/symbol/table tuning "
                "surface recorded offline."
            ),
            boundary=(
                "No live runtime defaults, regulatory state or radio behaviour claimed; no camera access."
            ),
            tier="OFFLINE STATIC IMAGE",
        ),
        EvidenceRef(
            evidence_id="E0405",
            path="docs/evidence/0405-option-a-offline-preflight.md",
            date="2026-11-12",
            title="Option A offline pre-flight",
            demonstrated=(
                "Full gadgetcore+0x84 reference audit: only the 0xEE/compat MS OS handlers and the gadgetcore ioctl "
                "start/reconfiguration path touch the byte; no MSC or endpoint path does. Root entry layout confirmed as an "
                "internal per-speed record, so bcdUSB is generated at request time."
            ),
            boundary=(
                "bcdUSB source, tree extension, EP0 vendor queue, /dev/a6400_dbg ABI and MS OS 2.0 configuration subset "
                "remain unimplemented; B2/B3 were not started."
            ),
            tier="OFFLINE PRE-FLIGHT + BLOCKERS",
        ),
        EvidenceRef(
            evidence_id="E0404",
            path="docs/evidence/0404-b1b-mode-gate-and-b2-b3-blockers.md",
            date="2026-11-12",
            title="B1b mode-gate inspection",
            demonstrated=(
                "Read-only probe of the live gadgetcore state: MSC tree topology decoded (one interface, Bulk-Only, two "
                "bulk endpoints, max_speed=1) and the Microsoft OS mode gate gadgetcore+0x84 read as 0."
            ),
            boundary=(
                "The zero mode gate blocks the MS OS string/compat path in Mass Storage, so WinUSB auto-binding cannot "
                "proceed without an additional approved kernel write/hook or a different transport class."
            ),
            tier="READ-ONLY PHYSICAL + BLOCKER",
        ),
        EvidenceRef(
            evidence_id="E0403",
            path="docs/evidence/0403-winusb-control-transport-msc-verification.md",
            date="2026-11-12",
            title="WinUSB control transport (B1c)",
            demonstrated=(
                "Bounded 18-byte MS OS string patch in volatile kernel data, executed by a RAM-only helper module with "
                "save/CRC32/readback/restore; two Mass Storage load-unload cycles verified stock->patched->stock CRCs, with "
                "cycle 2 independently proving restoration."
            ),
            boundary=(
                "No vendor interface or /dev/a6400_dbg node; WinUSB was not bound and the winusb transport is untested. "
                "EP0 chunking and bcdUSB gates remain open; PC Remote untouched."
            ),
            tier="PHYSICAL B1C + STATIC AUDIT",
        ),
        EvidenceRef(
            evidence_id="E0402",
            path="docs/evidence/0402-always-on-winusb-debugger-feasibility-and-phase-a.md",
            date="2026-11-12",
            title="Always-on WinUSB debugger (Phase A)",
            demonstrated=(
                "Decoded gadgetcore driver registration/callback/descriptor-tree ABI; built vendor-interface + MS OS 1.0 "
                "descriptor contracts with 16 offline checks, a fail-closed host WinUSB transport, and daemon v2.1 with ping "
                "and a dual-transport loop; staged upgrade preserved a rollback copy."
            ),
            boundary=(
                "Bulk OUT completion and device-recipient vendor dispatch are still undecoded; no gadget module, no "
                "composite interface, no PC Remote reachability yet."
            ),
            tier="OFFLINE ABI + PHASE A DAEMON",
        ),
        EvidenceRef(
            evidence_id="E0401",
            path="docs/evidence/0401-usb-debugger-v2-ring-recover-and-mode-boundary.md",
            date="2026-11-12",
            title="USB Debugger v2",
            demonstrated=(
                "Warm klog ring readout with magic/write-position/CRC32 verification over USB (two boots captured); "
                "non-destructive dmesg, usb-state and process-context recover; staged v1->v2 upgrade with preserved "
                "rollback; same pid through an MSC->PC Remote->MSC round trip; Unicorn trampoline with byte-identical rollback."
            ),
            boundary=(
                "PC Remote exposes no debugger transport; composite-gadget work is required for always-on access there. "
                "No kernel-text write and no loaded-module teardown on hardware."
            ),
            tier="PHYSICAL + UNICORN",
        ),
        EvidenceRef(
            evidence_id="E0398",
            path="docs/evidence/0398-runb21-status-stage-and-disconnect-verdict.md",
            date="2026-11-12",
            title="Run B21 status/disconnect",
            demonstrated=(
                "GET_CUR data completes at 138.358552 act=26, SET_CUR class starts 5.011194 s later and completes act=0; "
                "GET_DESCRIPTOR/GET_CUR share flg=02, so status OUT remains the divergence. ev/trb fields still zero; no status "
                "records. Disconnect hook fired but synchronous restore hung (battery pull)."
            ),
            boundary=(
                "Open: deferred workqueue restore and status-stage hook."
            ),
            tier="PHYSICAL STATUS/DISCONNECT",
        ),
        EvidenceRef(
            evidence_id="E0395",
            path="docs/evidence/0395-runb19-reqflags-fix-verdict.md",
            date="2026-11-12",
            title="Run B19 reqflags verdict",
            demonstrated=(
                "req+0x1a bit1 is read by DWC3 complete_data, but setting it did not remove the 5 s wait: GET data actual=26, SET "
                "class 5.007 s later actual=0. Flag fix rejected; 0x8ac8 is standard config/interface, clear_halt_ep0 only gc+0x83. "
                "Battery pull at final MSC switch."
            ),
            boundary=(
                "Open: status-stage path with silent ring; no flag fix."
            ),
            tier="PHYSICAL FLAG-FIX TEST",
        ),        EvidenceRef(
            evidence_id="E0332",
            path="docs/evidence/0332-sync-callback-delivery-first-invocation.md",
            date="2026-11-11",
            title="UIPC / USB",
            demonstrated=(
                "Kernel-to-user sync callback delivery runs the original h4109 callback "
                "and completes it without fault."
            ),
            boundary=(
                "Open: ADJ packet format, the 0x0A4000 producer and the USB FSM "
                "transition (sync_callback_packet_format_unmodelled)."
            ),
            tier="OFFLINE ORIGINAL CODE",
        ),
        EvidenceRef(
            evidence_id="E0314",
            path="docs/evidence/0314-gpes-bar-irq-contract-engine-model.md",
            date="2026-11-10",
            title="GPES engine / display",
            demonstrated=(
                "GPES BAR and IRQ contracts decoded from read-only observations; the opt-in "
                "engine model reaches a second original guest signal."
            ),
            boundary=(
                "Open: keyed 0x820E completion, guest condition release, OSD mapping and "
                "the rasterizer."
            ),
            tier="READ-ONLY PHYSICAL + OPT-IN MODEL",
        ),
        EvidenceRef(
            evidence_id="E0349",
            path="docs/evidence/0349-p1-foreign-get-jpeg-succeeds-in-pc-remote.md",
            date="2026-11-11",
            title="PTP / composite USB",
            demonstrated=(
                "Pipelined PTP liveview: a foreign GET_JPEG sees real frames from the DMM "
                "unit at 29.8 FPS while the host stream runs."
            ),
            boundary=(
                "Open: the composite enumerates (E0350) but DirectShow cannot connect the "
                "UVC pins, so no UVC frame is claimed."
            ),
            tier="PHYSICAL OBSERVATION",
        ),
        EvidenceRef(
            evidence_id="E0386",
            path="docs/evidence/0386-runb16-depcmd-cmdstatus-and-ring-verdict.md",
            date="2026-11-12",
            title="Run B16 DEPCMD CmdStatus and ring verdict",
            demonstrated=(
                "Fixed ev double-deref gives valid lpos/cnt (GET complete 0x294/c, SET pre 0x2a0/c, SET complete 0x2a8/8); "
                "DEPCMD0/1 CmdStatus=0, XferRscIdx 0/1 at every sample -> no rejected STARTTRANSFER, missing check unexercised; "
                "CLASS lr=5f5694b4, no shadow in B16; SET actual=0 with bounce HWO=1 reproduced; 5 s host-side. Battery pull was "
                "needed; camera healthy MSC, logs/ETL preserved, receipt not clean."
            ),
            boundary=(
                "No firmware fix supported; host/XHC or word-level event trace remains. Battery pull required."
            ),
            tier="PHYSICAL + DEPCMD",
        ),
    ),
    suite=SuiteRecord(
        test_count=2899,
        recorded_at="2026-11-28",
        evidence_id="E9212",
        command="python -m unittest discover -s tests -q (Python 3.15, macOS; 2899 run, 367 skipped)",
    ),
    footer=(
        "Independent results, not a compatibility percentage. "
        "Evidence and limits are linked from README.md."
    ),
)


def latest_evidence_id() -> str:
    """Latest evidence ID the status documentation is synchronized to."""
    return STATUS_SNAPSHOT.latest.evidence_id


def recorded_test_count() -> int:
    """Full-suite test count recorded for this documentation refresh."""
    return STATUS_SNAPSHOT.suite.test_count


# ===========================================================================
# Coverage cell states (shared with docs/images/research-status.svg)
# ===========================================================================
#
# The dashboard is generated from the knowledge map (tools/research/knowledge_map.py);
# these states grade each inventory item it describes:
#   verified  -> an offline or physical verified claim
#   decoded   -> an inference only
#   boundary  -> an open frontier item and no verified claim
#   unmapped  -> no mapped entity names the item

CELL_VERIFIED = "verified"
CELL_DECODED = "decoded"
CELL_BOUNDARY = "boundary"
CELL_UNMAPPED = "unmapped"
CELL_STATES = (CELL_VERIFIED, CELL_DECODED, CELL_BOUNDARY, CELL_UNMAPPED)

EVIDENCE_RECORD_RE = re.compile(r"^(\d{4})-[^/]+\.md$")


def status_categories() -> dict[str, "Category"]:
    """Treemap category counters keyed by category name (bounded inventories)."""
    categories: dict[str, Category] = {}
    for panel in get_a6400_project_status_data():
        for category in panel.categories:
            categories[category.name] = category
    return categories


def evidence_record_ids(root: Path | None = None) -> tuple[int, ...]:
    """Numeric IDs of the evidence record files that exist on disk (gaps preserved)."""
    base = root if root is not None else ROOT / "docs" / "evidence"
    ids = []
    for entry in sorted(base.iterdir()):
        match = EVIDENCE_RECORD_RE.match(entry.name)
        if match:
            ids.append(int(match.group(1)))
    return tuple(ids)


def evidence_receipt_count(root: Path | None = None) -> int:
    """How many dated evidence records are actually stored (not the highest ID)."""
    return len(evidence_record_ids(root))


def registered_target_label() -> str:
    """Every target with real evidence, short model names, in registry order."""
    from src.a6400.targets import STATUS_REFERENCE, STATUS_VERIFIED, list_profiles

    names = []
    for profile in list_profiles():
        if profile.status in (STATUS_VERIFIED, STATUS_REFERENCE):
            short = profile.model_name.replace("Sony ", "").split(" (")[0]
            names.append(short)
    if not names:
        raise ValueError("the target registry has no verified or reference profile")
    return " + ".join(names)


# ===========================================================================
# Daily test suite history (single source of truth for docs/images/test-growth.svg)
# ===========================================================================


@dataclass(frozen=True)
class DailyTestPoint:
    """One calendar day's recorded cumulative suite count and net additions."""

    date: str
    total: int
    delta: int
    evidence_id: str
    milestone: str = ""


DAILY_TEST_HISTORY: tuple[DailyTestPoint, ...] = (
    DailyTestPoint("2026-10-18", 204, 204, "E0022", "ARM loader, UIPC & task94 boot"),
    DailyTestPoint("2026-10-19", 331, 127, "E0041", "DMM/timer ABI & preset backup"),
    DailyTestPoint("2026-10-20", 362, 31, "E0058", "SD DMA/IOCTL & GRM contracts"),
    DailyTestPoint("2026-10-21", 362, 0, "E0058"),
    DailyTestPoint("2026-10-22", 362, 0, "E0058"),
    DailyTestPoint("2026-10-23", 362, 0, "E0058"),
    DailyTestPoint("2026-10-24", 446, 84, "E0066", "GLES kernel binding & backup decoder"),
    DailyTestPoint("2026-10-25", 446, 0, "E0066"),
    DailyTestPoint("2026-10-26", 446, 0, "E0066"),
    DailyTestPoint("2026-10-27", 468, 22, "E0067", "GPIO contract & GLES ownership"),
    DailyTestPoint("2026-10-28", 476, 8, "E0068", "USB buspower module boundary"),
    DailyTestPoint("2026-10-29", 486, 10, "E0070", "Sugilite render loop & surface"),
    DailyTestPoint("2026-10-30", 486, 0, "E0070"),
    DailyTestPoint("2026-10-31", 486, 0, "E0070"),
    DailyTestPoint("2026-11-01", 486, 0, "E0070"),
    DailyTestPoint("2026-11-02", 498, 12, "E0071", "GuestUsbEvent & MediaCommon"),
    DailyTestPoint("2026-11-03", 506, 8, "E0072", "GuestUsbOtgCore & HDMI boundary"),
    DailyTestPoint("2026-11-04", 546, 40, "E0082", "DMP PICA200 rasterizer & CEC/pipe"),
    DailyTestPoint("2026-11-05", 561, 15, "E0095", "Root USB debugger & menu model"),
    DailyTestPoint("2026-11-06", 566, 5, "E0116", "Native row entry & allocator"),
    DailyTestPoint("2026-11-07", 599, 33, "E0150", "Authentic 720p30 CinemaHUD UVC"),
    DailyTestPoint("2026-11-08", 605, 6, "E0204", "Entry bridge & caller drain"),
    DailyTestPoint("2026-11-09", 778, 173, "E0298", "Safe OSD capture & monitor rings"),
    DailyTestPoint("2026-11-10", 881, 103, "E0314", "GPES BAR/IRQ model & UIPC wire"),
    DailyTestPoint("2026-11-11", 1312, 431, "E0369", "Multi-body targets & sync callbacks"),
    DailyTestPoint("2026-11-12", 1510, 198, "E0440", "WinUSB debugger v2 & nflasha dump"),
    DailyTestPoint("2026-11-13", 1727, 217, "E0500", "UC_TLB_VIRTUAL & 13-body map"),
    DailyTestPoint("2026-11-14", 1895, 168, "E0510", "BusyBox ash shell, A5KU & UI boot"),
    DailyTestPoint("2026-11-15", 1903, 8, "E0523", "MTF2 touch mod, guarded Mod Loader & QEMU a6400 boot/SMP"),
    DailyTestPoint("2026-11-16", 1905, 2, "E0524", "Captured QEMU boot inputs, eMMC addressing & qualified LIRO waits"),
    DailyTestPoint("2026-11-17", 1992, 87, "E0577", "QEMU Ydet boundary, mod reload and QEMU mod hot reload"),
    DailyTestPoint("2026-11-18", 2091, 99, "E0578", "Integrated upstream, native Unicorn and guarded USB/GPU research"),
    DailyTestPoint(
        "2026-11-28",
        2899,
        808,
        "E9212",
        "a6700 S-FIFO SP sync, SYSV line 69, GPIO/FUSB poll and UIPC 0x86F boundary",
    ),
)


def _validate_daily_test_history(
    history: tuple[DailyTestPoint, ...] = DAILY_TEST_HISTORY,
) -> None:
    if not history:
        raise ValueError("DAILY_TEST_HISTORY must not be empty")
    prev_total = 0
    for index, point in enumerate(history):
        if point.total < prev_total:
            raise ValueError(f"DAILY_TEST_HISTORY regressed at {point.date}: {point.total} < {prev_total}")
        expected_delta = point.total - prev_total
        if point.delta != expected_delta:
            raise ValueError(
                f"DAILY_TEST_HISTORY delta mismatch at {point.date}: "
                f"got {point.delta}, expected {expected_delta}"
            )
        if index > 0 and point.date <= history[index - 1].date:
            raise ValueError(f"DAILY_TEST_HISTORY dates not strictly increasing at {point.date}")
        prev_total = point.total
    if history[-1].total != STATUS_SNAPSHOT.suite.test_count:
        raise ValueError(
            f"DAILY_TEST_HISTORY[-1].total ({history[-1].total}) != "
            f"STATUS_SNAPSHOT.suite.test_count ({STATUS_SNAPSHOT.suite.test_count})"
        )
    if history[-1].date != STATUS_SNAPSHOT.suite.recorded_at:
        raise ValueError(
            f"DAILY_TEST_HISTORY[-1].date ({history[-1].date}) != "
            f"STATUS_SNAPSHOT.suite.recorded_at ({STATUS_SNAPSHOT.suite.recorded_at})"
        )


_validate_daily_test_history()
