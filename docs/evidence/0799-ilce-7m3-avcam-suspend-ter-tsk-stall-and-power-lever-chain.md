# E0799 — ILCE-7M3 4.04 suspend in QEMU `sony-a7m3`: the `[LIRO]: entry_suspend:635c6068` stall is av-cam's teardown `ter_tsk(1)` on a task parked in an OSAL semaphore (the normal powered-on state, as on a live ILCE-6400); the power-lever path stops earlier, in av-cam `CamMain`, which never completes request `0x300E` from libObj `CameraBackground`

Date: 2026-11-29. Offline only: QEMU on a macOS host, boot inputs built from the public 4.04
updater package. No camera, USB device, SD card or service mode was involved. Follows
[E0798](0798-ilce-7m3-warm-suspend-hdmi-tx-worker-self-deadlock-and-lwaitstat.md) (its next
boundary) and reuses the av-cam suspend contract of
[E1907](1907-avcam-work-dma-completion-and-suspend-contract.md), the liro.ko task-service
contract of [E1916](1916-avcam-task-semaphore-flag-service-contract.md), the osal_uipc queue
semantics of [E1909](1909-avcam-osal-uipc-queue-semantics.md) and the live ILCE-6400 task wait
channels in [docs/avcam-map/service-roots.tsv](../avcam-map/service-roots.tsv).

Labels: [C] confirmed by a run receipt, disassembly or probe, [I] inference, [A] assumption.
No emulator code changes in this record.

## 0. Short answer

- [C] **Where the declared warm suspend stops.** With `HDMI_LWAITSTAT=1` (E0798), the task that
  wrote `warm` to `/sys/power/state` sleeps in `liro_suspend` → av-cam suspend entry
  `0x635C6068` → body `0x635E2EA0` → teardown `0x635E3030` → `ter_tsk` wrapper → `liro.ko`
  `ter_tsk+0x14C` → `schedule`. It is the first teardown iteration: task ID 1.
- [C] **Why `ter_tsk(1)` never returns.**
  - Task 1 (`liro-kliro_1`) has been asleep since boot in `osal_wai_sem_tmo` with `TMO_FEVR`, on
    OSAL semaphore `0x00BF04EE` (the third wait of av-cam's boot sequence `0x6361E478`).
  - liro.ko `ter_tsk` (E1916) installs `ltron_sched_hook` in the target's `task_struct` and wakes
    the target only when it waits in a liro service. The kernel runs that hook at the end of
    `__schedule`, for the task being switched in. An OSAL wait is not a liro wait, so nothing
    wakes task 1 and the hook never runs.
  - Semaphore `0x00BF04EE` is signalled only by the entry of task 8 (`0x635E4150`), which is never
    started.
- [C] **This is the normal powered-on state.** On a live ILCE-6400 (`service-roots.tsv`), task 1's
  wait channel is `osal_wai_sem_tmo` and task 8's is `tsk_thread_helper` (dormant). The declared
  `echo warm` stimulus of E0797/E0798 therefore skips the camera's own power-off sequence, which
  must release av-cam's tasks before the kernel suspends. [I] Forcing the semaphore would be a
  fabricated contract and was not done.
- [C] **The camera's own path.** Power lever → application (`ActionReqPowerOff` …
  `ActionSendPowerOffOk`) → `upm.ko` off-factor state machine → `im.elf` deactivates its
  components → reply to `upm` → `k_upm_off_factor_handler_inactive` sends message `0x0092014F` →
  `im.elf` writes `warm` (or `mem`) to `/sys/power/state`.
- [C] **Where the lever path stops in QEMU.**
  - `upm` waits in state `0x12` (`inacting_im`) for im.elf's reply.
  - im.elf waits for 1 of 74 components: libObj.so `CameraBackground` (component ID `0x102`).
  - `CameraBackground` sent request `0x300E` to av-cam (queue `0x30001`) and waits for the reply
    with no timeout.
  - av-cam's `CamMain` (strings `wrapper/CamMain.cpp`, `CheckTransfer`) queues `0x300E`. Its step
    script enters step `0x60` and never reaches its end marker, so the request is never handed to
    the model task (no internal event `0x308`) and no reply is sent.
  - Task 8 is still not started and the av-cam suspend entry is never reached on this path.
  - What completes step `0x60` is the next boundary (section 7).

## 1. Inputs and tools

| input | SHA-256 |
| --- | --- |
| `bin/im.elf` (4.04, `0700_part_image/dev/nflasha15`) | `de26c4b208d9d4524a0d0e76474b626ddd5902a868c2b271d19ec1c7caffdbe5` |
| `lib/libObj.so` (4.04) | `1117453a969c9dedeb9bf6b006514fd9c2644a79085590a797189df109d64d23` |
| `kmod/upm.ko` (4.04) | `9a10fe5829e84595278bc56f1d4fa3e4208f783f9eba022534f54920f2976df3` |
| `kmod/liro.ko` (4.04) | `72b77031f00679877ac04edf452e9f49e5fbca05cb4ee4554ddd2e5243e8e0cc` |
| `kmod/osal_uipc.ko` (4.04) | `a6cca834d1c09601a9cb3ae32300fb0993802b0b96b89d016e265fa3d251cbbf` |
| `av-cam.bin` (ORIL at VA `0x635C6000`) | `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7` |
| `qemu-system-arm` (E0798 change, run72 binary) | `0790a654dc841215b88f7149b4bcaf798e3a32ca709db7f215f971a96a189982` |
| TCG plugin (`emulators/qemu-a6400/tools/tcg_trace.c`, built for 11.1.3) | `722477cd5ccae2ad9b13dc80ce30210dc6ecead912f6e9f5d9d8005cc09626ed` |

- **Boot options:** the E0796 run51 set with `HDMI_LWAITSTAT=1` and `EXTRA=no_console_suspend`.
- **Snapshot:** run73 is a fresh `savevm` of the shooting screen after the scripted wizard (E0797
  method) on this binary. Every run below resumes a copy of it.
- **Stimuli:**
  - run74: E0797's declared console `echo warm > /sys/power/state`, 25 s after `loadvm`;
  - run76–run84: the power lever, as HMP `sendkey power 150` 20 s after `loadvm`, with no
    console stimulus.
- **Stacks and memory:** host-side reading of a `pmemsave` of guest PA `0x0`–`0x10000000`, as in
  E0798:
  - kernel and module return addresses (only words that follow an ARM `bl`/`blx`);
  - av-cam Thumb/ARM return addresses, read from the image in the dump at PA = VA − `0x60000000`;
  - module-area translation through the kernel L1 at PA `0x104000`;
  - user-space translation through the `im.elf` process L1 found at PA `0x96B4000`. Its `.data`
    page (VA `0x15000`) is at PA `0xE00000`; the resolved GOT and non-zero `.bss` words confirm a
    live process page, not the page cache.
- **Probes:** the TCG plugin's `probe=`/`deref=`, passive (no gdbstub, no single-stepping). The
  plugin stops writing after 10,000 lines (run77 and run82 reached it).
- **Disassembly:** capstone, with relocations, PLT and dynamic symbols applied as names.
- Receipts, dumps and screenshots stay outside Git.

## 2. The declared warm suspend: `ter_tsk(1)` (run74, run75)

### 2.1 The suspending task (run74 dump) [C]

Return addresses, newest first: `schedule` ← `liro.ko:ter_tsk+0x14C` ← av-cam `0x635E31B8`
(`ter_tsk` wrapper, service slot `+0x48`) ← `0x635E3044` (teardown loop) ← `0x635E2EB0`
(suspend body) ← `0x635C6070` (ARM entry) ← `liro.ko:liro_suspend+0x74` ←
`udif_driver_call_fn_reverse+0x40` ← `udif_driver_suspend+0xA4` ← `cxd900x0_pm_prepare+0x14` ←
`suspend_devices_and_enter+0x84` ← `enter_state+0xE4` ← `state_store+0x88` ← … ← `sys_write`.

- The saved teardown registers are `r4 = 0x9C` and `r5 = 0x646C5348`: the first iteration.
- The a7 III task table is at `0x646C52AC`, with 134 records of stride `0x9C` (the ILCE-6400 2.00
  table in E1907 has 137). Record 0 holds ID 1.
- `ter_tsk`'s object pointer (`fp-0x28`) is `0x646C52B0`:
  - liro state `+0x08 = 0`, so the bit-4 "waiting in a liro service" flag is clear;
  - kernel task `+0x14 = 0x60AB4BE0` (`comm` `liro-kliro_1`, state 1);
  - the hook node `+0x3C` and the handshake `+0x8C` point into the suspending task's stack.

### 2.2 The termination hook on this kernel [C]

- liro.ko `os_sched_hook` (`.text 0xF84`) stores the hook at **`task_struct+0x3D0`** (the
  ILCE-6400 2.00 offset in E1916 is `+0x3C8`). In run74 the target's `+0x3D0` holds
  `0x5F4DAFD0` = liro `ltron_sched_hook`.
- The kernel calls it at the end of `__schedule` (`0x603CD3A4`:
  `ldr r3, [current_thread_info->task, #0x3D0]`; `blx r3` if non-zero), that is, only when the
  target itself is switched in.
- `ter_tsk` calls `wake_up_process` only when the target's liro state has bit 4 set (E1916
  section 4.3).

### 2.3 Task 1 and task 8 [C]

- **Task 1's kernel stack** (`thread_info` PA `0x8F6000`): `schedule` ←
  `osal_uipc.ko:osal_wai_sem_tmo+0xE4` (the untimed `schedule` at `.text 0x4BA0`) ← av-cam
  `0x635E37C2` (OSAL semaphore-wait wrapper, slot `+0x1C4`) ← `0x6361E4EC` ← `0x635E400A` ←
  `liro.ko:tsk_thread_helper+0xB8` ← `dfl_tsk_entry+0x6C`.
- **Boot sequence `0x6361E478`:**
  - drains semaphores S1 `0x00BF04EF` and S2 `0x00BF04EE` (`0x63C1B2B2`);
  - waits S1, then S2 twice, with progress records at lines `0x138`, `0x13D`, `0x143` and
    `0x14C`;
  - task 1 sleeps in the third wait (S2).
- **Who signals S2.** Its only signaller is `0x6361E46C`, called only from `0x635E4166`, inside
  task 8's entry `0x635E4150`. That entry address is stored in task record 1 at `0x646C5398`.
  Task 8 (`liro-kliro_8`) has liro state `0x10` (dormant) and kernel state 2.
- **run75** (cold boot with probes, 200 s):
  - task 1 enters the sequence and passes waits 1 and 2;
  - it reaches the third wait with `r0 = 0x00BF04EE` and `r1 = −1`;
  - task 8's entry and the S2 signal never execute, and none of the 69 `act_tsk` calls targets
    task 8.
- **The same state on a live ILCE-6400.** `service-roots.tsv` gives task 1 the wait channel
  `osal_wai_sem_tmo` and task 8 `tsk_thread_helper`. [I] With task 1 parked in an OSAL wait, any
  suspend that reaches the av-cam teardown before task 8 has run cannot complete.

## 3. The camera's own power-off chain (static) [C]

- **im.elf writes `warm`.**
  - The only reference to the string `/sys/power/state` in the root filesystem is in `im.elf`.
  - Function `0x9548` opens it and writes `warm` when its argument is 1, `mem` otherwise.
  - Its caller (`0x9E94`) handles message `0x0092014F` and passes 1 when the mode word `0x15434`
    is `0x27`.
- **upm.ko off-factor state machine.**
  - `k_upm_off_factor_handler` dispatches on the context word `+0x50` (context at `0x5F3DF344` in
    this boot): `0x32` acting_app, `0x11` inacting_app, `0x13` inacting_app2, `0x12` inacting_im,
    `0x14` inacting_im2, `0x21` inactive, `0x22` sus, `0x51` (idle; the value in run74).
  - `inacting_app2` stores `0x12` and sends `0x00920143` (mode and factor words) synchronously
    on queue `0x00920169` (`.text 0xAA08–0xAA68`).
  - `inacting_im` accepts only message `0x00920144` with `+4 = 1` and `+8 = 0x00920169`; it then
    stores `0x14`.
  - `inactive` sends `0x0092014F` to im.elf. `upm.ko` is the only module holding that constant.
- **im.elf deactivation.**
  - A `0x00920169` callback (`0x9869`) forwards to im.elf's own queue `0x0094016A`.
  - The `0x00920143` handler (`0x9D48`) stores the mode (`0x15434`) and factor (`0x15274`), then
    calls `0xB230` (`inact_all`).
  - `inact_all` clears the pending count `0x15520` and walks the component list (head `0x15528`;
    node `+0x08` descriptor, `+0x10` dlopen handle, `+0x14` state). For each descriptor of type
    `0x20000003` it calls `dlsym(handle, desc+0x24)` with argument `*0x15430`. A return of 0 sets
    state 3 and increments the pending count.
  - Each `0x00940122` message ("EV OFF: inact_cmp") sets state 4 and decrements the count. At
    0 the handler replies through `0x939C`: `0x00920144` (1, `0x00920169`) to queue `0x00920021`.
- **libObj.so `CameraBackground`.**
  - `CameraBackground_inact` (`0x1B90E8` → `0x1B9040`) changes inhibit factors
    (`MWF::InhMgr::ChangeInhFactorStatus`, `UpdateInhFactor`).
  - Its request function `0x1B882C(obj, code)` sends `code` to av-cam queue `0x00030001` and
    waits on a dynamic reply queue (`osal_rcv_msg_tmo`, −1).
  - On a reply with code `0x300E` and status other than `0xF001`/`0xF00A`, it sends `0x00940122`
    (component `0x102`) to im.elf (`0x1B8926`). On status `0xF00A` it sends `0x3033` and does
    not report completion.

## 4. The power-lever runs

| run | probes / capture | result |
| --- | --- | --- |
| run76 | task 8 entry and S2 signal, `act_tsk`, `sta_tsk` caller `0x63D467FC`, suspend entry, teardown | no hit in 130 s after the lever |
| run77 | LOGB before/after; control probe on a hot av-cam wrapper | LOGB as E0797's run54: `ActionReqPowerOff`, `OFF_BY_KEY`, …, `ActionSendPowerOffOk`, `sleep`, `UPM [MID_SET_UPM_POWER_SAVE(OK)]`; no `EV OFF` line; the control probe proves the plugin works after `loadvm` (it then fills the 10,000-line cap) |
| run78 | `pmemsave` 80 s after the lever | `upm` state `0x12` (run74: `0x51`); im.elf mode 7, factor `0x1B`, `0x15430 = 4`, **pending count 1**; of 74 component nodes the only one in state 3 is ID `0x102`, `CameraBackground_inact` (libObj base `0x0637A000`, handle `0x23528`); `InfraMediaPwrMgr_inact` and the others are in state 4 |
| run79 | av-cam `0x300E` handler `0x63D3FC64` and its steps | entered once (called from `0x639271E6`), runs to `0x63D3FC8A` with `r0 = 0` |
| run80 | libObj request/reply/completion, `CameraBackground_inact` | before the lever: request `0x3007` → reply code `0x3007`, status `0xF000`. After it: `CameraBackground_inact`, then request `0x300E`; **no reply is received** and `0x940122` is never sent |
| run81 | av-cam request→event mapper `0x63929084` (`tbh` over `code − 0x3000`; `0x300E` → event `0x308`), state-machine case `0x308` (`0x6392878E` → reply `0x63D400AC`) | the mapper sees only `0x3007` (→ event `0x304`); case `0x308` and the `0x300E` reply never run |
| run82 | `twai_flg(0x1A, 0x10)` wait `0x6394DAB4`, pending-request runner `0x63D3E624`, the 20 `set_flg(0x1A, …)` sites | wait and runner execute every frame (786 times); the pending slot `0x64339E2C` stays empty; flag bits set per frame: `0x4`, `0x40`, `0x100`, `0x200`, `0x400`, `0x800`, `0x1000`, `0x2000`, `0x4000`, `0x100000` |
| run83 | CamMain request queue (`0x64339E3C`): enqueue `0x63924A20` → `0x63D3E422`, transfer `0x63924C74` (every frame, from `0x6395220E`), dequeue `0x63D3E4A6` | `0x3007`: enqueued, transferred, dequeued, mapped. `0x300E`: enqueued in state 6, seen once by the transfer (`0x63924C8E`) and **never dequeued**; on every other frame the transfer leaves through `0x63924D0A` |
| run84 | state compare `0x63924B26`, gate write `0x63924BEA`, step value `0x63924B9C` | the expected and reported states match on every frame (2 = 2, then 3 = 3) and the gate opens every frame; the new step is 6 for `0x3007` and **`0x60` for `0x300E`** |

CamMain variables in the run74 dump (declared warm, no lever) and the run78 dump (after the lever):

| word | run74 | run78 |
| --- | --- | --- |
| `0x64339E34` (state) | 2 | 6 |
| `0x64339E38` (current step) | 2 | `0x60` |
| `0x64339E28` | 2 | `0x20` |
| `0x64339E30` | 1 | 3 |
| `0x64339E4C` (current request) | `0x3003` | `0x300E` |

[C] `0x63924DD0` returns "work available" only when the current script word (`q+0xC[q+0x14]`)
has bit `0x8000` (the end marker). Otherwise it logs and returns 0, so the transfer never
dequeues the next request. [I] The step-`0x60` script of `0x300E` waits for something that never
arrives in this machine. The handlers that test `(byte & 0xF0) == 0x60` are at `0x6392AE96`,
`0x6392B224` and `0x6392FAAE`.

- **Superseded by [E0800](0800-ilce-7m3-cammain-0x300e-waits-module1-capturemanager-raw-capture.md).**
  `0x60` is the mode-sequencer script number, not a step, and the bit-`0x8000` word is a wait
  step (module mask), not an end marker. Script `0x60` is parked at step 18 (`WAIT 0x8201`):
  module 1 reports `0x011A` instead of `0x0104` until a CaptureManager RAW capture started at
  power-off completes, and in QEMU that capture fails in the sensor readout.

## 5. Checks

- Two independent dumps agree on the warm-path state: run74 (stacks, task records, hook word) and
  run75 (probes from a cold boot).
- The lever path is the same in four resumes (run76, run79, run80 and run81: no task-8 probe, no
  suspend entry) and in E0797's cold-boot run54 (LOGB).
- No emulator code or test changed. `tools.research.knowledge_map check`: OK. Guardrails
  (`tools.research.ci_check --summary`): 6/6.

## 6. Assumptions and limits

- [A] The `hdmi-lwaitstat` assumption of E0798 is still active in every run.
- The lever is HMP `sendkey power`, mapped by the machine as in E0797; the real switch timing
  is not modelled.
- Counts: one run per row; the warm-path stacks are from one dump, cross-checked by run75's probes.
- [I] It is not established whether the camera reaches step `0x60` the same way, or what
  completes it there (a hardware event, the sub-micro, or another request). No data from an
  a7 III body exists.
- The 10,000-line plugin cap cut the end of run77 and run82. The conclusions use only lines
  before the cap or runs below it.

## 7. Next boundary

Superseded by [E0800](0800-ilce-7m3-cammain-0x300e-waits-module1-capturemanager-raw-capture.md),
which answers this boundary: script `0x60` waits at step 18 for module 1, which waits for a
CaptureManager RAW capture.


What completes CamMain step `0x60` of request `0x300E`:

- the script machinery at `q+0x8`/`q+0xC` (`0x63D3E388`, `0x63D3E398`, `0x63D3E3B8`,
  `0x63D3E484`);
- the step-`0x60` handlers listed in section 4.

Once `0x300E` completes, the expected chain is:

1. `CameraBackground` reports `0x940122`;
2. im.elf replies `0x920144` to upm (state `0x14`, then `0x21`);
3. upm sends `0x92014F` and im.elf writes the suspend state;
4. av-cam's suspend entry runs with task 8 able to release task 1.

After that comes `backup_suspend` (count-2 `Backup.bin`) and a `BACKUP_PICK_NEWER=1` reboot that
skips the wizard (E0797).
