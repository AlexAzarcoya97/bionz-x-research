# E9246 - ILCE-6700 CP: a fail-closed PCIe DMAC model behind `cp-dmac-model=on` (`0xF6780000`, E9239 C1-C16)

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` plus its Python reference
twin; no camera, USB, SD or host `/dev/mem` access. Implements the contract of
[E9239](9239-a6700-cp-dmac.md) (rules C1-C16 and the section 7.4 list executor) as
the first F17 milestone; the chardev transport to a live peer (`cp-link`) is the
next one and is deliberately not part of this change. Labels: **[O]** observed in
bytes, machine source or a recorded guest measurement; **[I]** inference;
**[A]** assumption (a chosen model value); **[U]** unknown.

**Result.** `sony-a6700-cp` gains the opt-in machine boolean `cp-dmac-model`
(default off). Off keeps the `0xF6780000` window the plain 4 KiB `cp_create_regs`
storage of every receipt through E9228 — reproduced byte-identically here
(`cp-run-140`: exit 2, stop `0xf3511008` pc `0x00b44894`). On, the window is
replaced by a `CpDmac` MemoryRegionOps over the measured register set (`0x1200`
bytes: the q = 7 slot blocks end at `+0x11FF`) that implements C1-C16 and the
7.4 executor, fail-closed: reset all-zero, W1C never stored, kick = armed only,
list mode `control == 0x300` only, synchronous execution at the issue write,
kinds 1/9 copy in order, 9 breaks, 6 stops, everything else aborts with bit
`16+q` and no partial copy, peer operands (`0x8_03F8xxxx`, idx 0..3) resolve into
a separate model-internal 512 KiB shadow that is never mapped into guest address
space, bank-B destinations that overlap guest-owned structures are refused, and
completion/abort assert the INTID 403 level line exactly as the `cp-timer-irq`
property wires the timer. Unmodelled words are logged once and answered 0.

Two measured outcomes:

1. **The model is inert where the guest does not submit, and the boot is
   unperturbed**: `cp-run-141` (model on, fail-closed) stops at the same
   `0xf3511008` pc `0x00b44894`; the 20 s diagnostic `cp-run-142` reaches the same
   milestones as the E9227/E9228 diagnostics (`PCIDMA_INIT`, `PCIEIF_INIT`,
   `tsk_init end`, `LIF Init`, `CAIF Task Initialize`, `ADAM_BOOT`), the
   `pmemsave` of `0xF6780000:0x1000` is **exactly the all-zero page** (SHA-256
   `ad7facb2…` = the hash of 4096 zero bytes), and **no kick, slot, issue, copy,
   done or abort event exists in any window** — the guest never issues a real
   list without a peer, so no completion is claimed or fabricated here.
2. **A new [O] fact the plain-storage window silently absorbed** (§4): the boot
   path writes eight words of the DMAC file that the E9239 census marked
   "never accessed" — engine enables, mask clears and linked-list error enables
   from `PCIDMA_INIT`'s own tail, at guest PCs `0x56140C..0x56142E`. The model
   refuses/logs them without state change and the boot proceeds identically,
   which is exactly the C14 rule (no enable gate is invented, so refusing the
   enable the guest writes cannot deadlock anything).

## 1. Inputs and identities

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `cp-fw/tomco.txt` | `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| `analysis/cp-preload-smoke/Backup-mapB.bin` | `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `cp-fw/DmmCfg.bin` (preloaded `0x09A08E00`) | `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `cp-fw/loader_spi.bin` / `MIS.bin` (`0xFE049000` / `0xFE080000`) | `314d372d…` / `4cd3e9bc…` |
| `analysis/cp-loader-exec/rec-table.bin` / `bksb.bin` (`0xFE040050` / `0xFE048800`) | `752c3231…` / `93309381…` |
| QEMU, fail-closed runs (`cp-run-140`/`141`) | `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-58a35268`, full SHA-256 `58a352684685a783e1025be43b62dd39149f4a686b5f57ace8d0d40f701c8f08` |
| QEMU, diagnostic run (`cp-run-142`, PC-annotated model log) | `qemu-snapshots/qemu-system-aarch64-94724f0f`, full SHA-256 `94724f0f4427b1909806be3e6587bcad6d2516c135387861d6d18f303065e675` |
| QEMU, final source of this change (section 4's comment correction) | `qemu-snapshots/qemu-system-aarch64-abf6f1b7`, full SHA-256 `abf6f1b700d82e103614d33755439052b400328f9cd3ebdf6efa575361625cab`; same code as `94724f0f` minus the comment text, no receipt re-run |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` after this change | SHA-256 `24cc1e427be5fb713220a2972ce9406fb9cdcbf97048b2805b24ff3c7f4a2711` |
| `tools/research/a6700_cp_run.py` after this change | `9ab5912cf5eba96b37d174d6afa63463bc53a06c99676b863f3a9750e5a89bda` |
| `tools/research/a6700_cp_dmac.py` (new) | `7ce285e8a8301c9d8bbe9db658eb7f14c39ecdaff8e9cc8b4e64e51eb6ece1a5` |
| `tests/test_a6700_cp_dmac.py` (new) | `46f6763ba3725fd46a07bacf1841fd8848a3f8d78416ff6673356b4940d3baac` |

Note on the binaries: `58a35268` is the first build of this change; between
runs the model's stderr lines gained the guest-PC suffix (same pattern as
`cp_unmapped`), producing `94724f0f` used only for `cp-run-142` so the refused
writes in section 4 carry their writer PCs. After the runs, the contract
comment in the C source and the Python docstring were corrected for the
section 4 measurement ("never accessed" -> written once by `PCIDMA_INIT`'s
tail); that comment-only rebuild is snapshotted as `abf6f1b7` and changes no
behaviour, so the receipts above stand on their named snapshots.

## 2. What was built

### 2.1 The Python reference twin `tools/research/a6700_cp_dmac.py` (new)

The E9239 register file and executor as pure testable state: a `GuestMemory`
sparse byte store over `[0, 0x10000000)`, the `CpDmacModel` with
`read(off, size)`/`write(off, value, size)`, a visible `log` list, the
model-internal `peer` bytearray (`0x80000`, four 128 KiB pages, never guest
memory) and the `irq_level` line state; helpers `write_list()` (the 0x18-stride
`{kind, len, src, dst}` entries) and `program()` (the guest's exact programming
order: kick first, the 64-bit llp as one 8-byte store at slot `+0x1C`, control
`0x300` last). The semantics are the C model's, rule by rule (C1-C16), so unit
tests assert the contract without QEMU.

### 2.2 The C device in `sony-a6700-cp.c` (the DMAC/pcie section only)

`cp-dmac-model=on` creates one `CpDmac` (`cp_create_dmac_model(sysmem,
qdev_get_gpio_in(gic, CP_DMAC_SPI))`, INTID 403 = GIC input line 371, wired the
same way `cp-timer-irq` wires the timer) over `CP_DMAC_WINDOW = 0x1200`; the
default branch keeps `cp_create_regs(sysmem, "cp-pcie-dmac", 0xF6780000, 0x1000,
false)` untouched. Word offsets `+0x200..+0x11FF` decode as the 16 alternating
slot blocks (`block = (w - 0x200) >> 8`, bank `block & 1`, queue `block >> 1`).
Every model log line carries the guest PC (AArch32 `regs[15]` / AArch64 `pc`,
as `cp_unmapped`); monitor-side reads (`pmemsave`) have no vCPU context and so
appear without a PC — guest traffic and host sweeps distinguish themselves.

Choices the firmware does not measure, each [A] and visible in the source
contract comment: only aligned 4/8-byte accesses are modelled (every measured
access is `ldr`/`str`/the `strd` of the llp pair [O]); odd sizes and unaligned
words are refused with a log; reads of the write-only words (`+0x010`, `+0x030`,
`+0x058`, `+0xAC`) return 0 and log once, kick reads return the stored armed
bit, slot words read back what was written; writes to the read-only status words
are refused (census: the ISR only reads them [I]); a kick value other than 1 is
refused (the firmware writes 1 [O]); an issue needs the queue kicked and the
slot in list form — an un-kicked queue, a never-programmed slot (control 0) and
the inline form (control 8) are refused with no state change and never
half-executed (C7); a second issue on a queue whose done/abort bits are still
set is refused, not queued (C13 — the guest's own ISR W1Cs before its next
issue, so the observable proxy for "a list is outstanding" is exactly those
bits); the list walk is capped at 64 entries (a malformed list without a
kind-6/9 terminator aborts instead of walking unbounded); the once-only dedup
table is `CP_MAX_LOGGED = 64` keys of `(offset, direction)`.

The executor is two-pass (E9239 7.4 exactly): pass 1 reads each entry from CP
DRAM through `address_space_rw` on the system address space ([A] identity
mapping for DMA operands, E9239 6.1), validates kind/len/operands and records
the copy plan — a refusal anywhere returns before any byte moves; pass 2
performs the copies local->shadow (bank A) or shadow->local (bank B) in entry
order with a 0x100-byte bounce. Bank A requires `src` in `[0, 0x10000000)` and
`dst` in the peer page set (high word 8, low word `0x03F80000..0x03FFFFFF`,
idx 0..3, whole range inside the 512 KiB shadow); bank B the reverse, and a
bank-B `dst` that overlaps any guest-owned range is refused (C10/C16):

| Range | Length | Name in the log |
| --- | ---: | --- |
| `0x03F80000` | `0x00080000` | ring pages (incl. their indices/flags) |
| `0x011DFA00` | `0x60` | command-list buffer |
| `0x011A729C` | `0x19C` | DMAC config/context |
| `0x016ADE20` | `0x420` | ring/send contexts and DMAC status table (through `0x016AE240`) |
| `0x019CA558` | `0x20` | link flags (wait object `0x019CA558`, lock `0x019CA564`, doorbell shadows, `snd_init_done`, the send-context base word, per C16) |

Completion sets bit `q`, a refusal bit `16+q`, both then assert the INTID 403
line if not already asserted; the line deasserts exactly when both status words
are zero (the W1C path). The peer shadow is a `g_malloc0(0x80000)` buffer owned
by the model and never registered as a guest MemoryRegion — the loopback guard
of E9215 section 8: no list can write guest DRAM through a "peer" operand.

### 2.3 The runner

`tools/research/a6700_cp_run.py` gains `--cp-dmac-model` (machine option
`cp-dmac-model=on`, appended last in `-M`, summary field `cp_dmac_model`), one
docstring paragraph, one `build_cmd` parameter and one `getattr`/summary line —
the minimal localized edit; `tests/test_a6700_cp_run.py` (owned by the parallel
session) was not touched and stays green.

## 3. Receipts

Exact commands (only the run directory and the snapshot change between them;
`cp-run-142` adds `--cp-dmac-model --mmio-stop off --dump-mem` and uses the
`94724f0f` snapshot):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-58a35268 \
python -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-140-dmac-off \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20
```

| Run | Options | Verdict |
| --- | --- | --- |
| `cp-run-140-dmac-off` | E9228 command unchanged, model **off** | exit 2, stop `read addr=0xf3511008 size=4 pc=0x00b44894` — the E9228 `cp-run-116` stop reproduced; no `cp-dmac` line in stderr; `summary.json` `cp_dmac_model: false` |
| `cp-run-141-dmac-model` | + `--cp-dmac-model` | exit 2, the **same** stop `0xf3511008` pc `0x00b44894`; model init line + the eight §4 events; `cp_dmac_model: true` |
| `cp-run-142-dmac-diag` | + `--cp-dmac-model --mmio-stop off --dump-mem 0xF6780000:0x1000:cp-dmac` | exit 0 (the guest's known diagnostic data abort, `CAM_INIT`, DFAR 0); first-unmapped list starts at `0xf3511008` answered 0; dumps produced at 20 s |

`tsk_init end` and the init flags: `cp-run-142`'s boottime window has
`UIN B/E PCIDMA_INIT`, `UIN B/E PCIEIF_INIT` with the `PCIeIF Trigger to other
chip` line, `tsk_init end` (the `cp-timer-irq` contract that drives the whole
`tsk_init` sequence), then `LIF Init`, `CAIF Task Initialize`, `ADAM_BOOT` —
the same post-tsk_init profile as the E9227/E9228 diagnostics. The fail-closed
runs stop at the post-`tsk_init` AIF port walk (the E9227/E9228 receipts proved
that stop sits after `tsk_init end`), before their 20 s dump, so they write no
klog file — their `--dump-klog --dump-after 20` is inert, exactly as in E9228's
`cp-run-116`.

### 3.1 The DMAC window in the diagnostic (reset/inert proof)

`cp-run-142` stderr holds exactly 67 `cp-dmac` lines: the init line, the eight
guest write events of §4, and 58 once-only `read of unmodelled word +0x0xx -> 0`
lines from the `pmemsave` sweep (host-side, no PC suffix, deduped). There is no
`kick`, `control`, `issue`, `copy`, `done` or `abort` line: **the guest never
submits a list in this window** (the send threads stay gated on
`snd_init_done == 0` without an INTID 290 edge or a `P17.2` sample), so no list
execution, completion or INTID 403 assert is claimed. The
`0xF6780000:0x1000` dump read back through the model answers the reset state:
`cp-dmac.bin` is 4096 zero bytes (SHA-256
`ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7`,
byte-identical to `hashlib.sha256(bytes(4096))`), and `PCIeIF Trigger from
other chip` is absent from both klog and UART, as the no-peer baseline requires.

## 4. New [O] fact: `PCIDMA_INIT`'s tail writes the "never accessed" words

The fail-closed model refused, visibly and without state change, eight writes
the plain-storage window used to absorb silently (`cp-run-142`, PC-annotated;
the same eight in `cp-run-141` in the same order):

| Word | Value | Guest PC | E9239 role |
| --- | --- | --- | --- |
| `+0x00C` | `0x1` | `0x0056140C` | write-engine enable ("never", section 2.4) |
| `+0x058` | `0xFFFFFFFF` | `0x0056140E` | bank-A W1C (modelled: a clear-all on zero status) |
| `+0x02C` | `0x1` | `0x00561410` | read-engine enable ("never") |
| `+0x0AC` | `0xFFFFFFFF` | `0x00561412` | bank-B W1C (modelled) |
| `+0x054` | `0x0` | `0x00561420` | bank-A interrupt mask ("never") |
| `+0x0A8` | `0x0` | `0x00561422` | bank-B interrupt mask ("never") |
| `+0x090` | `0xFF0000` | `0x0056142A` | bank-A linked-list error enable ("never") |
| `+0x0C4` | `0xFF0000` | `0x0056142E` | bank-B linked-list error enable ("never") |

All eight PCs sit inside `PCIDMA_INIT` (`0x561320`, error exit `0x561432`):
this is `cpapp-b.bin`'s own DMAC initialiser, not the loader stage, writing an
engine-enable/mask/ll-error-enable tail that the E9239 section 2.1 decode stopped
short of (it covered the base load `0x561354`, the eight-block build
`0x56137E..0x5613BC` and `ena_int` `0x5613BE..0x5613C2`, then jumped to the
failure print). **Correction to E9239 section 2.4:** the access column for
`+0x00C/+0x02C/+0x054/+0x0A8/+0x090/+0x0C4` is "written once by `PCIDMA_INIT`'s
tail, `0x56140C..0x56142E`", not "never". The W1C-all clears are the modelled
C2 path (no-ops on zero status) and were accepted.

The consequence for the contract is the one C14 already anticipated, now with
the polarity measured: the guest *does* open an "enable" the census never saw.
The model still must not invent that gate — treating "engine enabled" as the
reset state and refusing the enable write is what lets `cp-run-141` keep the
identical stop and `cp-run-142` the identical boot profile. Nothing in the
reached path reads those words back (no unmodelled-read line from a guest PC),
so their refusal is unobservable to the firmware [O, the logs].

## 5. Tests

`tests/test_a6700_cp_dmac.py` (new, 30 tests) covers every rule C1-C16 and the
executor edges: reset zero sweep over the whole measured file; W1C exact-bits
and never-stored on both banks; the status bit shape (bits 8..15/24..31 zero);
unmodelled write/read refusal with once-only logging; kick = armed only; the
transfer starts only on the issue write; inline/unprogrammed control never
half-executed; kinds 1/9/6 with the 9-break and the 5-entry list (no reliance on
the three-entry bound); bad kinds, `len 0`, `len > 0x100000`, the `len ==
0x100000` interaction with the 512 KiB peer window, and the legal whole-shadow
`0x80000` copy; wrong-bank operands and the loopback refusals; all protected
bank-B destinations with their log names; no partial copy on a refused
multi-entry list; one-bank-per-completion and the line drop only when both
status words clear; the outstanding-then-W1C-then-execute sequence; no enable
gate; q bounds, `idx > 3`, peer high-word checks, un-kicked issue; the
guest-owned words never written. Plus the runner tests (option appended last,
summary field via a stub QEMU) and two source-pin tests: the C model implements
the measured set, and default off keeps the plain-storage path (the guard, the
`else` branch and the unchanged `cp_create_regs` call).

```
$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_dmac -q
Ran 30 tests in 0.043s
OK
```

Unmodified existing suites with this change in the tree:
`tests.test_a6700_cp_run` **50 tests OK** (including the real-machine tests
against the rebuilt binary), and the 43 non-QEMU tests of the same module before
the real runs.

## 6. What is not yet proven

- **No guest-driven list execution.** The executor's guest-visible path
  (kick -> llp -> control -> issue -> copy -> bit q -> INTID 403 -> ISR W1C ->
  callback) has not run in any window: without a peer the send threads never
  leave `snd_init_done`, so no submit exists. The C1-C16 semantics and the 7.4
  executor are proven by the unit tests over the Python twin and by source
  parity pins, not by a guest receipt. A real completion needs the `cp-link`
  chardev transport (the next milestone) or a deliberate host-issued kick
  experiment, neither of which this change performs.
- **The INTID 403 line assert/deassert is wired but unobserved** (no completion
  ever fires); the wiring shape is the same `qdev_get_gpio_in(gic, …)` contract
  as the timer's.
- **The eight init-tail writes are decoded only as events** (word, value, PC).
  The instruction-level decode of `0x5613CC..0x561432` (which register each
  store actually targets on the silicon and what `0xFF0000` in `+0x090/+0x0C4`
  means) is open; the model's refusal of them is safe because nothing reads
  them back on any reached path.
- **The 64-entry once-log cap** (`CP_MAX_LOGGED`) truncates the unmodelled
  logging after 64 distinct (word, direction) keys; the `cp-run-142` sweep hit
  58 read keys, below the cap, so nothing was suppressed there [O].
- **`+0x1200..0x1FFF` of the old 4 KiB page is now unmapped on the model path**
  (fail-closed stop instead of plain storage); no measured access exists there —
  the slot blocks end at `+0x11FF` and the census saw nothing beyond `+0xC4`
  outside them.
- Registration of this record in `docs/INDEX.md`, the knowledge map
  (`docs/map/sources/qemu-a6700.toml`) and the dashboard is the owning session's
  follow-up, as in E9239 section 10 item 8.

## 7. Next boundary

1. The `cp-link` chardev transport on the CP machine: feed the shadow from a
   host/chardev peer, then the first guest-driven bank-A publish
   (kick `+0x128`, llp `0x011DFA00`, control `0x300`, issue `+0x010`) must
   produce the three copies slot -> tail -> flag into the shadow, bit 0 of
   `+0x4C`, INTID 403, the ISR's W1C and the `0x019CA558` wake — the E9239
   section 9.2 dump expectations, at last observable.
2. With the link live, the E9239 section 2.2 item 2 invariant (one bank per
   completion; a second ISR entry when both banks hold bits) becomes assertable.
3. Decode `PCIDMA_INIT`'s tail (`0x5613CC..0x561432`) instruction by
   instruction, so section 4's eight events become a register-accurate row of
   the E9239 table instead of a correction note.
