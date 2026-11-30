# E9293 - ILCE-6700 AP PCIe PHY: the ASPM bit-5 word moves from PHY+0x2268 to PHY+0x20264 (the driver's RMW address, E9285), and the L0 gate still passes

Date: 2026-11-30. Model change, focused source tests, one observer-free QEMU
boot (`run-cp-aspm-offset1`). No camera, USB, SD, host `/dev/mem` or service
mode. The boot is observer-free (`-monitor none`, no gdbstub, no stepping).
Follows E9285 (the kernel decode that found the offset error), E9259 (the PCIe
link/ASPM/L0 model) and E9288 (the command set used for the receipt).

Labels: **[O]** observed in source, instruction bytes or a recorded log line;
**[I]** inference from [O] facts; **[A]** a chosen value; **[U]** unknown.

## 0. Result in brief

1. **[O] E9285's finding is applied.** The driver's ASPM bit-5 word is
   PHY+0x20264 (`aspmd` RMW at kernel VA `0xffffff80083232d0` ..
   `0xffffff8008323364`, `x23 = 0x20264`). The model's
   `A6700_PCIE_I_PHY_ASPM` was `0x2268`, which is base-relative
   `0xF11E0000 + 0x2268 = PHY+0x22268`, a word the driver never touches. It is
   now `0x264` (base-relative, `0xF11E0000 + 0x264 = PHY+0x20264`).
2. **[O] The LTSSM word is unchanged.** `A6700_PCIE_I_PHY_LTSSM` stays `0x268`
   (PHY+0x20268), the word `is_l0` (`0xffffff8008323098`) and
   `dw_pcie_lanes_dynamic_change` poll.
3. **[O] No other mapping used the old word.** The only references to `2268`
   in `emulators/qemu-a6700/` and `tests/` were the define, its `switch` cases,
   the `aspm_ctrl` storage comments and the PHY-page comments; all are updated.
   `tools/` and `src/` contain no reference to the model's ASPM word.
4. **[O] The no-regression boot keeps the L0 transition and the queue-5 counters.**
   `LTSSM -> L0 (0x11)` is logged at `model.log:27`; no `wait for L0 timeout`,
   no `aspmctrl.c` line and no kernel BUG in `uart0.log`, `model.log` or
   `run.out`; `ctransfers 1 bytes 0x140000` as before; `draw #1` only.
5. **[I] The ASPM set/clear now targets the word the driver RMWs.** The model
   logs only the *first* ASPM read, and it returned `0x00000000`
   (`model.log:464`). The set and clear writes are not logged, so whether bit 5
   latched is **[U]** in this receipt (see section 6).

## 1. Inputs and identities

| Input | SHA-256 |
| --- | --- |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (after this change) | `8fb383136c5c8b8fe71665d29d5e5299dbb5596c314664c984e200313dda3165` |
| `tests/test_a6700_pcie_aspm.py` (after this change) | `e44ecd60a928408502428fead4c2112a87f2fe1338f4ac43f769bf29f705e608` |
| QEMU binary (`$HOME/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64`) | `d40181614eb9358a719c958475c5050b0187a6c95bc45f8b426fe78d32c0b59f` |
| QEMU snapshot `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-d4018161` | `d40181614eb9358a719c958475c5050b0187a6c95bc45f8b426fe78d32c0b59f` |
| `docs/evidence/9285-a6700-kernel-aspm-decode.md` (read only) | `afa31d506aa6bb869f3b099885811871a5aba8a9627398c6828701156a121ac4` |
| `docs/evidence/9259-a6700-pcie-aspm-l0.md` (read only) | `e9158f3dbb4d3872779038c56f12b7cb128b69fb4939d027905156fd607aeddc` |
| `docs/evidence/9288-a6700-adf-status-011a.md` (read only, command set) | `c8b4ed503e5f3df19348fa229e77706263cd1d7edcd46dc45df96d67c788ffee` |
| `artifacts/a6700-boot/analysis/run-cp-aspm-offset1/model.log` | `f24153e586b4c7cb251dfb05947a02eb53e4a3e058f96516cbf473f1c23a2e48` |
| `artifacts/a6700-boot/analysis/run-cp-aspm-offset1/uart0.log` | `3d66f6657e9dba1bf163424710993b5782e7a5f9fe4abeaeb088138676f60592` |
| `artifacts/a6700-boot/analysis/run-cp-aspm-offset1/summary.json` | `776a05bac4139c576054354476d56cbbd10fbf3ea6243de76bb59a0c90d8dee4` |
| `artifacts/a6700-boot/analysis/run-cp-aspm-offset1/summary.txt` | `2abcf0ef712b2ebc0036535e2b2e05114294a95ca914a526bdd6deb9e8323806` |

The binary was built with `install_machine.sh` + `ninja` under the shared
`~/qemu-a6700-build/.build-lock` (build exit 0; `hw/arm/sony-a6700.c` and
`sony-a6700-cp.c` recompiled, the CP machine is unchanged).

## 2. The change

| Site (`sony-a6700.c`) | Before | After |
| --- | --- | --- |
| `#define A6700_PCIE_I_PHY_ASPM` | `0x2268` | `0x264` (`+0x20264`, bit 5) |
| `A6700PciePhy.aspm_ctrl` comment | `+0x2268 storage` | `+0x20264 storage` |
| PHY page header and map comments | `+0x2268` | `+0x20264` (base `+0x264`) |
| `A6700_PCIE_I_PHY_SIZE` comment | covers `+0x20268` and `+0x2268` | covers `+0x20264` and `+0x20268` |

The window size stays `0x4000`; both words are inside it. The `switch` cases,
the read/write `reg` filters and the `aspm_ctrl` storage semantics are
unchanged: the model still stores and returns the written bit 5 at that
offset. The log line `ASPM +0x%x read` now prints `+0x264`.

`tests/test_a6700_pcie_aspm.py`:

- `PHY_ASPM` is `0x264`, with `PHY_BASE = 0x20000` added so the test checks
  the absolute address (`0x20264`) and the LTSSM word (`0x20268`).
- `test_phy_window_covers_both_ltssm_registers` had `assertLess(PHY_LTSSM,
  PHY_ASPM)`, which was true only because of the wrong `0x2268`. It is now
  `assertLess(PHY_ASPM, PHY_LTSSM)`; the new order is the decoded one (E9285).
- The docstring names PHY+0x20264 and cites the E9259 word correction.
- Added pins: the define text equals `0x264` and the old `0x2268` define is absent.
- All other assertions are unchanged.

## 3. Run receipt `run-cp-aspm-offset1`

Command (the E9288 option set, fresh run dir, `QBIN` = the snapshot above):

```
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img \
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-d4018161 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/run-cp-aspm-offset1 --machine-opts \
  gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,cp-opt-reply=on,cp-capid-reply=on,cp-capidtbl-reply=on,cp-seq-reply=on,cp-dmm-reply=on,cp-osd-reply=on,cp-icdt-reply=on,cp-adf-016a-reply=on,cp-dmatx=on,cp-adf-async=on,cp-img-set-ack=on,cp-adf-status-reply=on \
  --timeout 240 --keep-big-logs
```

Runner exit: `timeout after 240.0 s (killed)`, the expected end state for this
set (`verdict.state: running`, `gate_reached: cp-reply`). `summary.txt`:
`device_prefixes` `a6700-pcie-phy: 15`, `a6700-pciedma: 152`, `a6700-cp: 509`.

Recorded lines (exact):

| Check | Line |
| --- | --- |
| LTSSM transition | `model.log:27`: `a6700-pcie-phy: LTSSM -> L0 (0x11) (link-up sampled, PERST released, LTSSM enable clear)` |
| ASPM word read by the driver (first read) | `model.log:464`: `a6700-pcie-phy: ASPM +0x264 read -> 0x00000000` |
| L0 read by `is_l0` | `model.log:465`: `a6700-pcie-phy: LTSSM read -> 0x11 (L0)` |
| Queue-5 route | `model.log:466`: `a6700-pciedma: cp-dmatx route bank A q=5: entries=2 bytes=0x140000 dst=0x39f00000 src=0x438fb4000 ... (ctransfers 1 bytes 0x140000)` |
| Copy | `model.log:467`: `a6700-pciedma: cp-dmatx copied 0x140000 bytes into the CP-side shadow at 0x39f00000` |
| Completion | `model.log:468`: `a6700-pciedma: completion bank A bits 0x20 (status 0x20, pending 0x20, ack 0x058, count 1)` |
| Draw | `model.log:450`: `a6700-gpe0: draw #1 fill16 op=0xe1 640x480`; `draw #` appears once |
| Counter at t=30 s and every later heartbeat | `ctransfers 1 bytes 0x140000` (model.log:583 through the last heartbeat) |
| ADF status | `adf-status acks 1/1/3/1 replies 5 trips 0` (same as E9288 `run-cp-adfstatus-011a1`) |
| Timeout / BUG check | `grep "wait for L0"`, `aspmctrl`, `Kernel BUG`, `Kernel panic`, `brk` over `uart0.log`, `model.log`, `run.out`: **0 hits** |

`gates.json`: `cp-reply` at guest t=15.44 s; `dma-copy` at 4.66 s; `next_gate:
pcieif-send`. The run stopped at the wall timeout (240 s) with the guest alive;
`summary.txt` has `exit_status: timeout after 240.0 s (killed)`. No QEMU from
this run is alive after the runner returned. No foreign QEMU was touched.

Comparison with E9259 (`run-cp-aspm8`, `model.log`): the same L0 line (`:27`),
the same q=5 route and completion lines (`:464`-`:466` there, `:466`-`:468`
here; the offset is two lines, cause not checked), and
`ctransfers 1 bytes 0x140000` at t=30 s. `run-cp-aspm8` has no ASPM read line:
its binary did not log that word, so the `+0x264` read line is new in this
receipt and no before/after ASPM value is available from E9259.

## 4. Tests

```
$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_pcie_aspm -q
# Ran 20 tests in 0.013s  OK
$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_run -q
# Ran 6 tests in 0.003s  OK
```

A repository search for the old `0x2268` pin found no other test module naming
it (`tests/test_a6700_pcie_aspm.py` was the only one). The full suite was not
run, per the task scope.

## 5. What this does and does not show

- **[O]** The model's ASPM word now sits where `aspmd`'s RMW reads and writes
  (E9285, section 5).
- **[O]** The L0 gate still passes with the corrected word: the first owned
  endpoint access latches L0 (E9259), and `is_l0` reads `0x11` at `model.log:465`.
- **[O]** The queue-5 completion chain is unchanged in this receipt.
- **[I]** The change is needed for the driver's bit-5 RMW to be meaningful; the
  L0 gate did not depend on it in this boot.
- **[U]** Whether the set/clear writes to `0x264` landed: not logged. The
  model logs only the first ASPM read.

## 6. Open issues

1. Add a bounded, one-shot log of the first ASPM *write* (value and the bit-5
   state) so a future receipt shows the set/clear pair. This is not in this
   change and needs its own review.
2. The `aspmd` timeout dump prints PHY+0x20268 (the LTSSM word), not the ASPM
   word. The model's `aspm` log line is therefore the only record of bit 5.
3. `dw_pcie_bus_write_config` size and the endpoint struct initialisers remain
   open (E9285 section 7).
4. The run's ADF/`cp-seq` boundary is unchanged: the next freeze is the
   `0x0429` row, E9288's contract, not this one.
