# E0798 — ILCE-7M3 4.04 warm suspend in QEMU `sony-a7m3`: the `UDIF: suspend start: hdmi` stall is an HDMI TX worker self-deadlock after 21 `oLWAITSTAT` retries; opt-in `hdmi-lwaitstat` lets the suspend pass hdmi, buspwr and usb_darwin up to av-cam's suspend entry

Date: 2026-11-29. Offline only: QEMU on a macOS host, boot inputs built from the public 4.04
updater package. No camera, USB device, SD card or service mode was involved. Follows and
corrects [E0797](0797-ilce-7m3-settings-persistence-backup-bin-bak-and-snapshot-state.md).

Labels: [C] confirmed by a run receipt, disassembly or test, [I] inference, [A] assumption.

## 0. Short answer

- [C] **Correction to E0797.** E0797 attributed the `UDIF: suspend start: hdmi` stall to
  `hdmi_task_suspend` waiting for a reply on queue `0x00910040`. That is wrong:
  - `0x00910040` is a generic osal service queue used by many modules (`upm.ko`, `dmm.ko`,
    `cec.ko`, `utimer.ko`, …);
  - `osal_snd_sync_direct` calls the queue's registered callback directly in the sender's
    context, so it does not wait for another thread;
  - live kernel stacks show the suspending task elsewhere (section 3).
- [C] **Mechanism.** The suspending task sleeps in `hdmi_module_suspend` →
  `hdmi_detect_exec_suspend` → HPD stop (`hdmi.ko .text 0x122B8`) → `hdmi_tx_stop_executor`
  (`schedule_timeout`, no timeout). It waits for the HDMI TX worker thread (`hdmi_workqueue`) to
  run a stop work item. That worker is itself asleep in the same `hdmi_tx_stop_executor`, called
  from `hpd_exec_on_completed`, and waits for a work item that only it can run: a
  self-deadlock.
- [C] **Trigger.** The HPD executor ends because one cell keeps asking for a retry:
  - the cell is a `read_sync_burst` of `0xF292C160` (register object `addr_0xF292_C160_0`,
    mask 1), checked by `hdmi_core_check_oLWAITSTAT` (`.text 0xA534`), which accepts only
    bit 0 = 1;
  - after 21 retries the executor stores −5 and calls its completion callback;
  - in QEMU that word belongs to the `hdmi-cec` device's `cxd90045.hdmi-phy-wait` region
    (priority −400, above the F-0101 rule window `cxd90045.f292-c`), which reads 1 only with
    `hdmi-plugged=on`. The a7 III boots use `HDMI_PLUGGED=0`.
- [C] **Fix (opt-in).** New machine option `hdmi-lwaitstat=on` (`HDMI_LWAITSTAT=1`). It needs
  `hdmi-cec=on` or `peripherals=on`, and sets the device property `lwaitstat-done`, which makes
  the word read 1 with no sink too. [A] The real wait status with no sink is not captured.
- [C] With it, the run71 warm suspend logs `UDIF: suspend end: hdmi` 44 ms after the start, then
  passes `buspwr` and `usb_darwin`. It stops at `UDIF: suspend start: liro` /
  `[LIRO]: entry_suspend:635c6068(1)`, av-cam's suspend entry. `backup_suspend` still has not run,
  so the wizard's settings are still not written (E0797's goal is still open).

## 1. Inputs and tools

| input | SHA-256 |
| --- | --- |
| `kmod/hdmi.ko` (4.04, `0700_part_image/dev/nflasha15`) | `fc83ca46234a1591d93b4451107958ab4fc3cb8b77028a54554bcba550ae5ddf` |
| `kmod/osal_uipc.ko` (4.04) | `a6cca834d1c09601a9cb3ae32300fb0993802b0b96b89d016e265fa3d251cbbf` |
| `kmod/liro.ko` (4.04) | `72b77031f00679877ac04edf452e9f49e5fbca05cb4ee4554ddd2e5243e8e0cc` |
| `qemu-system-arm` before the change (E0797 code + ADC follow-up) | `98d6b8b3c9be36d8c1e5df73a84e527dac2b7e78c238a38b8ea636e3aadfdba3` |
| `qemu-system-arm` of run71 (this change on `origin/main` `edd7be1f`) | `96197dc77dead7f8…` |
| `qemu-system-arm` of this change on `origin/main` `db7386ce` (run72) | `0790a654dc841215b88f7149b4bcaf798e3a32ca709db7f215f971a96a189982` |
| TCG plugin (`emulators/qemu-a6400/tools/tcg_trace.c`, built for 11.1.3) | `722477cd5ccae2ad9b13dc80ce30210dc6ecead912f6e9f5d9d8005cc09626ed` |

- **Boot options:** the E0796 run51 set, with the scripted wizard of E0794 and E0797's declared
  `echo warm > /sys/power/state` stimulus (`feed_warm.sh`, at 430 s).
- **Disassembly:** capstone over the module `.text` with ELF relocations applied as names.
- **Kernel stacks:** read on the host from a `pmemsave` of guest PA `0x0`–`0x10000000`:
  - 8 KiB stacks are scanned for words that point just after an ARM `bl`/`blx` in kernel text
    (kallsyms of the 4.04 kernel) or module text;
  - module addresses come from the guest's `/proc/modules` (`hdmi` at `0x5F501000`);
  - module-area virtual addresses are translated through the guest L1 table found at PA
    `0x104000` (the kernel map uses 16 MiB supersections). The translation was checked on the
    `hdmi_task_suspend` prologue (`0xE1A0C00D` at `0x5F50DC84`).
- **Probes:** the TCG plugin's `probe=`/`deref=` at module PCs. It is passive: no gdbstub, no
  single-stepping.
- Receipts, dumps and screenshots stay outside Git.

## 2. Static contracts in hdmi.ko and osal_uipc.ko [C]

- `osal_snd_sync_direct(id, msg)` (`osal_uipc.ko .text 0x38C8`):
  - looks up queue `id & 0xFFFF`;
  - copies the message;
  - calls the registered callback (`[cb+8]`) synchronously.
  The ID `0x00910040` appears in 13 places in `hdmi.ko` and in many other modules and libraries.
- **HDMI task setup.** `hdmi_task_initialize` sends commands to that service: 0 (create), 1
  (start; the task ID goes to `.bss+0x14C`) and 5 (delete). `hdmi_task_suspend` sends 3. These
  are task-management commands, not an HDMI reply queue.
- **Sub-suspend order.** `hdmi_module_suspend` (`0x8BA4`) calls seven sub-suspends from a
  `.rodata` table (`0xF40`, stride `0x14`) in reverse order: `detect_front`, `detect_exec`,
  `module_dev`, `core`, `tx`, `apb`, `inter`.
- **`hdmi_tx_stop_executor`** (`0xE830`):
  - queues `hdmi_tx_stop_executor_impl` with `hdmi_tx_schedule_work`, which links it into the
    TX worker list (`.bss+0x6D0`) and wakes that thread;
  - sleeps until the work item sets its done flag (`schedule_timeout(MAX_SCHEDULE_TIMEOUT)`).
  The worker thread that runs this list is `hdmi_workqueue` (`0x105C0`); both functions use
  `.bss+0x6D0`. There is no "caller is the worker" shortcut.
- **HPD stop.** `0x122B8` calls `hdmi_tx_stop_executor`, `hdmi_tx_release_connection` and
  `hpd_exec_fin_data`. Two callers:
  - `hdmi_detect_exec_suspend` (via `0x1249C`);
  - `hpd_exec_on_completed` (`0x122EC`), the HPD executor's completion callback (`exec+0x78`).
- **Executor status rule** (`0xF654`):
  - codes 0 and 2 continue;
  - code 1 is pending;
  - code 3 is retry: count at `exec+0x0C`, 20 ms delay through `hdmi_tx_notify_retry_delay`;
    above 20 retries it stores −5 at `exec+0x08` and returns 4 (end);
  - negative codes store the error and end.
  On end (4), `0xFB78` calls `0xE1CC`, which calls the completion callback.
- **Cell handlers.** `0xECB4` dispatches 15 types: write/read sync/async (burst, from shadow),
  timer, sleep, function, replace, set_shadow. A `read_sync_burst` (type 9) calls
  `hdmi_host_read_sync` and then the cell's check function.
- **APB host.**
  - `hdmi_host_apb_read_sync` builds a request (register index, count, buffer) for
    `hdmi_inter_xfer` (`0x11E70`);
  - `hdmi_inter_xfer` checks bounds (`0x11B3C`: `index + 4·count − 1 < size`) and calls
    `hdmi_util_ioread{8,16,32}` at `base + 4·index`.
- **`hdmi_core_check_oLWAITSTAT`** (`0xA534`):
  - reads one word with `hdmi_tx_get_read_buffer`;
  - returns 2 when `(value & mask) == mask`, mask = `[addr_0xF292_C160_0+4]` = 1;
  - otherwise returns 3.
  `addr_0xF292_C160_0` (`.data 0x3ACC`: index `0x18`, mask 1) is used only with this check
  (three cell tables in `.data`), so nothing waits for the bit to be 0.

## 3. Runtime observations

| run | binary | what | result |
| --- | --- | --- | --- |
| run63 | `98d6b8b3` | `loadvm` of the E0797 snapshot, `/proc/modules`, `warm`, `info registers -a` ×3 | 10 of 12 CPU samples in `cpu_v7_do_idle`/`default_idle`; the other two on CPU 0 (IRQ entry `__handle_irq`, liro `os_lock`): the suspending task sleeps, it does not spin |
| run64 | `98d6b8b3` | same, `pmemsave` 256 MiB 37 s after `warm` | stacks below |
| run65 | `8fd3ba79` | first attempt: a `CONST 1` rule for `+0x160` in the `f292-c` rule table, full boot + wizard + `warm` | still stops at `suspend start: hdmi` (that rule is shadowed, see run70) |
| run67 | `8fd3ba79` | snapshot (run66) + `warm` + dump | same two stacks; HPD executor `exec+0x08 = 0xFFFFFFFB` (−5), `exec+0x0C = 0x15` (21 retries), current cell type 9 on `addr_0xF292_C160_0`, check `hdmi_core_check_oLWAITSTAT` |
| run69 | local debug build (not in Git) | cold boot, 300 s, stderr print of every read of the `f292-c` window | 0 reads at `+0x160` |
| run70 | `176981f9` (same debug build) + TCG probes | cold boot, 360 s | 21× `hdmi_inter_xfer` → `hdmi_util_ioread32(0xF292C160)`; the check sees buffer 0 and returns 3, 21 times |
| run70b | `info mtree -f` of `sony-a7m3,peripherals=on` | — | `f292c160-f292c16f (prio -400): cxd90045.hdmi-phy-wait` above `cxd90045.f292-c` |
| run71 | `96197dc7` (this change) | `HDMI_LWAITSTAT=1`, full boot + wizard + `warm`, `no_console_suspend` | `suspend end: hdmi` 44 ms after start; `buspwr`, `usb_darwin` start and end; stops at `[LIRO]: entry_suspend:635c6068(1)` |
| run72 | `0790a654` (this change on `db7386ce`) | same as run71 | same sequence: `suspend end: hdmi` 44.7 ms after start, `buspwr`, `usb_darwin`, stop at `[LIRO]: entry_suspend:635c6068(1)` |

### 3.1 The two blocked stacks (run64; same in run67) [C]

Return addresses, newest first:

- **Suspending task** (`echo warm`, stack VA `0x696E4000`):
  `schedule` ← `schedule_timeout` ← `hdmi_tx_stop_executor+0x94` ← `0x122B8` (HPD stop) ←
  `hdmi_detect_exec_suspend+0x10` ← `hdmi_module_suspend+0x28` ←
  `udif_driver_call_fn_reverse+0x9C` ← `udif_driver_suspend+0xA4` ← `cxd900x0_pm_prepare+0x14` ←
  `suspend_devices_and_enter+0x84` ← `enter_state+0xE4` ← `state_store+0x88` ← … ← `sys_write`.
- **HDMI TX worker** (`hdmi_workqueue`, stack VA `0x68EA4000`):
  `schedule` ← `schedule_timeout` ← `hdmi_tx_stop_executor+0x94` ← `0x122B8` ←
  `hpd_exec_on_completed+0x10` ← `0xE1CC` (completion) ← `0xFB78` (cell loop) ←
  `hdmi_tx_execute_after_retry_delay+0x24` ← `hdmi_workqueue+0x130`.

The other HDMI threads (`hdmi_inter_req_queue`, `hdmi_util_worker_routine`) sleep in their idle
waits.

### 3.2 Why the first attempt did nothing [C]

The guest does read `0xF292C160` (run70, 21 `ioread32` hits). The guest page table maps VA
`0xF29xxxxx` 1:1 to PA, so the read reaches PA `0xF292C160`. There the `hdmi-cec` device's
`cxd90045.hdmi-phy-wait` region answers before the rule window, so the read never reached the
`f292-c` handler (run69). That region returns `hpd_plugged ? 1 : 0`. The working change
therefore lives in that device, and the `f292-c` rule table is unchanged.

### 3.3 Confirmation on the final binary (run72)

[C] run72 repeats run71 on the binary built from this change on `origin/main` `db7386ce`
(`0790a654…`; the only other difference is upstream's opt-in `nfc-rfdet-idle`, left off):
`hdmi-lwaitstat=on` on the machine line, the wizard reaches the shooting screen, and the warm
suspend logs `UDIF: suspend end: hdmi` 44.7 ms after its start, then `buspwr` and `usb_darwin`,
and stops at `[LIRO]: entry_suspend:635c6068(1)` until the run ends 134.7 s of guest time later.
With the option, 2/2 warm suspends pass HDMI (run71, run72). Without a working option every warm
suspend stays in HDMI: by the console in E0797's run56 and in run65 (shadowed rule), and by the
live stacks in run64 and run67 (console suspended there).

## 4. Changes

- **`hw/display/cxd90045_hdmi_cec.c`:**
  - new bool property `lwaitstat-done`, default off;
  - `hdmi-phy-wait` offset 0 reads `(hpd_plugged || lwaitstat_done) ? 1 : 0`; writes are still
    ignored.
- **`hw/arm/sony_a6400.c`:**
  - machine option `hdmi-lwaitstat` (startup only), described as an assumption;
  - with `hdmi-cec`/`peripherals` it sets the device's `lwaitstat-done`;
  - without them QEMU exits with `hdmi-lwaitstat=on needs hdmi-cec=on or peripherals=on`.
- **`run.sh`:** `HDMI_LWAITSTAT=1` → `hdmi-lwaitstat=on`.
- **The a6000 patch is unaffected.** `emulators/a6000/patches/qemu-v11.1.3-sony-a6000.patch` has
  no hunk in these three files; it names `cxd90045_hdmi_cec.c` only in a `meson.build` context
  line.

## 5. Tests and checks

- `tests/test_qemu_a7m3_hdmi_lwaitstat.py` (5 tests, qtest):
  - with `hdmi-cec=on,hdmi-plugged=off` the word reads 0 by default and 1 with
    `hdmi-lwaitstat=on`;
  - plugged it reads 1, as before;
  - guest writes do not change it;
  - without `hdmi-cec` the F-0101 rule still reads 0;
  - the option without the HDMI device fails at startup;
  - `run.sh` maps `HDMI_LWAITSTAT=1`.
- These files pass: `tests.test_qemu_a7m3_hdmi_lwaitstat`,
  `tests.test_qemu_a7m3_liveview_prereqs`, `tests.test_qemu_clkrst_pmic_uhs_hdmi` (34 tests,
  1 skip).
- Full suite on `edd7be1f` + this change: 3,082 tests, 18 failures and 1 error. These are the
  same ones as the local baseline before the change (a6000 machine, sdio, dwc3 composite,
  tcg_trace build).
- Guardrails (`tools.research.ci_check --summary`): 6/6.

## 6. Assumptions and limits

- [A] `oLWAITSTAT` bit 0 reads 1 with no HDMI sink. The firmware waits for 1, and only that
  check uses the word; the real value without a sink is not captured. The default keeps the
  old reply.
- The `warm` request is still E0797's declared stimulus, not im.elf's own path.
- The self-deadlock is a property of hdmi.ko once its HPD executor ends. Whether the camera can
  reach that end (for example on a PHY fault) is not known.
- Counts: one run per row; the stacks and the executor state agree in two independent dumps
  (run64, run67).

## 7. Next boundary

`UDIF: suspend start: liro` → `[LIRO]: entry_suspend:635c6068(1)`: liro.ko calls av-cam's ORIL
suspend entry (`0x635C6068`), which does not return in the remaining 133 s of guest time of run71 (233.9 s to 366.9 s). Related existing
work: [E1907](1907-avcam-work-dma-completion-and-suspend-contract.md) (work DMA completion and
suspend contract) and [E1908](1908-avcam-oril-resume-entry-and-boot-handshake.md) (ORIL resume
entry). After that: `backup_suspend` writing a count-2 `Backup.bin`, then a
`BACKUP_PICK_NEWER=1` reboot that skips the wizard.
