# E9256 - ILCE-6700 opt-in `cp-dmatx` models the queue-5 OSD transfer; the enlarged CP extent makes icdt's own size check pass, but the guest dies in the pciedma ASPM daemon waiting for PCIe L0 before the queue is ever programmed

Date: 2026-11-30. Emulation, static source review and one QEMU boot line
(plus a flag-off control). No camera, USB, SD, host `/dev/mem` or service
mode; no Ghidra analysis was run for this record. The boot receipts are
observer-free (no gdbstub, no monitor stop, no stepping; the harness passes
`-monitor none`). Follows E9249 (the decoded AP-side transfer contract),
E9248 (the icdt `0x2a` reply it builds on) and E9252 (the previous boot
boundary). Labels: **[O]** observed in source, bytes or a recorded guest
log/receipt; **[I]** inference from [O] facts; **[A]** a chosen value, not
derived; **[U]** unknown.

## 0. Result in brief

1. **[O] The extent conflict is resolved in one place.** The icdt resolver
   size-checks the destination against the measured `0x140000`-byte AP DMM
   transfer (E9249 3.2). `A6700_CP_DMM_EXT_SIZE` was the first [A] `0x80000`;
   it is now **[A] `0x200000`** (2 MiB, one power-of-two step above the
   measured requirement, still inside CP DmmCfg extent id `0x22`
   `[0x39F00000, +0x6000000)`). The `0x8020` alloc reply and the `0x802a`
   resolve reply read the one constant, so the same handle can no longer
   describe two different extents (E9249 5.1 option (a)).
2. **[O] With the property on, the run has no
   `[Icdt](987)interchip_dmm_size_check Err size(140000) dma_size(80000)`
   line** (acceptance row D1): the guest's own size check passes and its
   resolver publishes and consumes the resolve reply
   (`run-cp-dmatx1/model.log:485`, extent `0x39f00000 size 0x200000`).
3. **[O] The queue-5 transfer is still not observed, for a new and
   different reason.** The guest now dies at guest t=31.90 s in the pciedma
   ASPM daemon: `PCI0:wait for L0 timeout`, `LTSSM: 00000000`, then
   `kernel BUG at drivers/misc/pciedma/aspmctrl.c:281` (`Comm: pcidma0`,
   PC `aspmd+0x52c/0x548`). No `issue bank A <- q=5` line, no
   `cp-dmatx` line, `ctransfers 0` in the last heartbeat, and no DMAC issue
   after the resolve reply: **the transfer never reaches the engine**
   (`run-cp-dmatx1/uart0.log:494,563`,
   `run-cp-dmatx1/model.log:482-490`).
4. **[O] The crash is caused by the passing size check, not by the new
   route.** A control run with `cp-dmatx` **off** and the same binary and
   extent reproduces the identical BUG at guest t=31.386 s
   (`run-cp-dmatx1-noflag2/uart0.log:490,559`) while the `0x80000` baseline
   `run-cp-panelevf1` printed the size-check error at 31.880757 s and ran to
   172 s (E9252). The new `cp-dmatx` gate is never reached in either run.
5. **[O] `cp-dmatx` is implemented behind an opt-in, fail-closed property**
   (default off; hard error without `cp-icdt-reply=on` and `cp-peer=on`;
   stage 3 only). It records the extent triple from the reply this model
   publishes, accepts only channel 0 / bank A / queue 5 / slot cmd `0x300`
   with the decoded dw-edma v0 list, copies into a stub-private CP-side data
   shadow, completes with done bit 5 / INTID 198 exactly like the existing
   pciedma completion, sets error bit `16+q` on every refusal with no partial
   copy, and logs the first list verbatim plus `ctransfers`/`ctransfer_bytes`.
   Because the guest never submits the queue, none of that path executed in
   these receipts; it is pinned by source tests, not by a log.
6. **[O] No second draw and no visible content.** The GPE draw count stays 1
   (`draw #1 fill16 op=0xe1 640x480`), no capture run was made, and the
   `0x92840747` ADF boundary was never reached because the guest stops
   first. No framebuffer claim is made.
7. **The next boundary is the guest's pciedma ASPM/L0 link-state contract**
   (section 9), not the queue-5 route: the endpoint config space above
   `0x3C` reads 0, the link-speed read fails, and the daemon's deliberate
   `BUG()` kills the machine before any DMA is programmed.

## 1. Inputs and identities

| Input | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/emmc-full-live2.img` (qcow2 backing file) | `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8` |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (after this change) | `6c188a144d02d70fb972db73fbc41821da5a9dbfa3c60b2560cd796bde79361f` |
| `tests/test_a6700_cp_dmatx.py` (new) | `019dfe94d8b531405d1103b793e62e66de119c55e768396de0b5eea1da3f064f` |
| `tests/test_a6700_cp_icdt_reply.py` (pin updated) | `66461f3dea11dfcc2cdbe094a89c0a87f9c4054aa22c6e2d514048b23c4a476a` |
| `tests/test_a6700_cp_dmm_reply.py` (pin updated) | `7ab66607d90e62d699f1243c6c7d4654737993e687b8779f6181b9c1fc4bf7cf` |
| QEMU binary of every receipt below | `eddeb831ccaaa89049b739ce994223ec742f4714ba72cac1ce145a1c7ea8f68c` |
| `docs/evidence/9249-a6700-pciedma-cp-transfer.md` (contract) | `8fcfcb32e2616ee82f489d8ebbd40561f672b87dafbe37aab6d9e099cf08d77d` |
| `run-cp-dmatx1/model.log` | `d4a3e13b4977964923f17fdbc01c2ca145bdfd21ae3baf063beeb42fcdcbef6d` |
| `run-cp-dmatx1/uart0.log` | `8f21880cd6638ace23519ac673e3408f122613861df3934e6b3f9694273d9c62` |
| `run-cp-dmatx1/summary.json` | `0adf6708b033575c27b3b0fb4566016a74adb759beb05a2f569e3c6a0b2011de` |
| `run-cp-dmatx1-noflag2/model.log` (control) | `f8f69f4e6e82991d5bfcf793967051b9ffda21b31a43dd3a5490c68eb64c02d9` |
| `run-cp-dmatx1-noflag2/uart0.log` (control) | `655e0a3c52692f58346a7efa3a866fec0776543912e4b1afe04bd040181fa9a7` |
| `run-cp-dmatx1-noflag2/summary.json` (control) | `347c59d9f29595a7d10287376ef76618b30d9d2796fce58efc247b8e5a9e99a1` |
| `run-cp-dmatx1-noflag/*` (incomplete 90 s control) | `c8beb37f…`, `19a43b7c…`, `31340532…` |

QEMU snapshot used by both runs (the harness was pointed at it via `QBIN`):
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-eddeb831`. The build
also carries the concurrent agents' uncommitted `sony-a6700-cp.c` edits that
`install_machine.sh` copies; none of those code paths run in the AP machine's
`cp-*` log lines quoted here. Nothing is committed.

## 2. Contract implemented (E9249 2.5/2.6, 5.2)

The guest path, unchanged from E9249: after the OSD `0x2001` reply av-cam
calls `interchip_transfer_async`; icdt.ko resolves the source (AP DMM) and
destination (CP) handles through the `0x9061003C` type `0x2a` resolve,
size-checks both extents, builds a 0x18-byte-entry dw-edma v0 list and calls
`pcidma_transfer_async` with **channel 0, bank A, queue 5, length 0** (the
list is the work). The model accepts exactly that shape:

| Property | Accepted value | Source |
| --- | --- | --- |
| channel | 0 (this one-channel engine) | [O] `strb wzr,[node]` |
| bank | A (`0x010` issue) | [O] node+2 = direction 1 |
| queue | 5 | [O] type 1 + dir 1 |
| slot cmd | `0x300`, len 0 | [O] `str wzr,[node+4]` |
| list PA | readable AP DRAM, 4-entry parse window | [O] `node+8 = phys(list)` |
| entries | 1..3 data entries + one kind-6 link; kind 1 data, the last data entry kind 9 | [O] builder `.text 0x5d0` |
| link | `{kind 6, len 0, src = list PA, dst 0}` | [O] terminator |
| dst | every data entry's dst is `ext_addr + copied` (linear from the replied CP extent) | [I] |
| src | every data entry's src readable AP DRAM | [I] |
| total | sum of data lengths <= the replied extent size | [I] |

Refused visibly (error bit `16+5`, nothing copied, one log line per class,
the first of each class prints the parsed entries): bank B on queue 5, any
other slot command, no recorded CP extent, list outside AP DRAM / no kind-6
terminator, a missing or non-zero-length link, wrong terminator `llp`, a
zero-length entry, kind 9 anywhere but the last data entry, kind 1 on the
last data entry, the `0x80000`-style three-entry "rewind" list (all entries
onto one dst base), a dst outside the linear replied extent, a src outside
AP DRAM, and a sum larger than the extent. Queues 2/3/4/6/7 keep the
previous `q != 0` refusal.

The copied bytes go into `cp->dmatx_shadow`, a stub-private host buffer of
`A6700_CP_DMM_EXT_SIZE` bytes; the destination is never resolved into AP
DRAM and the list/slot words are never written by the model. Completion is
the existing pciedma path: the issue handler sets `status[bank] |= BIT(q)`
(done bit 5 of `0x04C`), or `BIT(16+q)` on refusal, and calls
`a6700_pciedma_update_irq()`, which raises INTID 198 only while
`status & enable` is non-zero; clearing stays W1C-only through `0x058`.
There is no new enable gate or status bit the guest does not already read.

Source anchors (`emulators/qemu-a6700/hw/arm/sony-a6700.c`): property
registration 9234, getter/setter 8450, prerequisites 8570/8576, stub wiring
8671, shadow allocation 8683, stage note 8725, queue constant 6458, kind-9
macro 6277, matcher 6520, refusal 6486, gate in `a6700_pciedma_peer_issue`
6686, extent recording 5746, heartbeat suffix 5840.

## 3. The extent decision

| Item | Old | New | Label |
| --- | --- | --- | --- |
| `A6700_CP_DMM_EXT_SIZE` | `0x80000` | **`0x200000`** | [A] |
| `A6700_CP_DMM_EXTENT` | `0x39F00000` | `0x39F00000` (unchanged) | [A]/[I] |
| measured transfer length (AP DMM extent) | - | `0x140000` | [O] E9249 3.2 |
| DmmCfg extent id `0x22` range | - | `[0x39F00000, 0x3FF00000)` | [I] E9249 4 |

Why this is the smallest consistent change:

- The guest, not the model, performs the check: `interchip_dmm_size_check`
  compares the requested length against `sum(extent sizes) - offset` for the
  destination. The only lever is the size the model publishes in the `0x802a`
  reply.
- The alloc (`0x8020`) and the resolve (`0x802a`) describe the same handle
  (`0x8001`), so a second, resolve-only size would make one handle own two
  extents. Both builders read the one constant; a source test asserts there
  is exactly one `#define` for each of the address and the size and that both
  reply builders store them at `+0x18`/`+0x20`.
- `0x200000` is [A], not derived: it is the smallest power-of-two step above
  the measured `0x140000`, keeps the address inside extent id `0x22`, and
  over-estimates the `0x63a` unit's allocation instead of under-estimating
  the OSD one. The real per-unit CP carve is [U]; appFw never dereferences
  the CP physical address, and both replies are logged.
- E9249 5.1 option (a) recommended exactly this; option (b) (a dedicated OSD
  handle and extent) is deferred until the real CP carve is decoded.

Stale test pins were updated visibly, not silently:
`tests/test_a6700_cp_icdt_reply.py:143` and
`tests/test_a6700_cp_dmm_reply.py:173` now pin `0x200000U` with a comment
citing the `0x140000` requirement and the alloc/resolve agreement. The reply
layout, field-width and store-order pins are unchanged.

## 4. Exact commands

```
# build (one shell invocation, serialized on the build lock)
LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done; \
  trap 'rmdir "$LOCK"' EXIT; \
  sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0" && \
  ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64

# snapshot (full sha256 eddeb831ccaaa89049b739ce994223ec742f4714ba72cac1ce145a1c7ea8f68c)
cp "$HOME/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64" \
   artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-eddeb831

# tests
$HOME/qemu-a6700-build/venv/bin/python -m unittest \
  tests.test_a6700_cp_dmm_reply tests.test_a6700_cp_icdt_reply \
  tests.test_a6700_cp_seq_reply tests.test_a6700_cp_adf_reply \
  tests.test_a6700_cp_dmatx -q
$HOME/qemu-a6700-build/venv/bin/python -m unittest discover -s tests \
  -p 'test_a6700_cp_*.py' -q

# boot (flag on; the harness argv is in run-cp-dmatx1/summary.json)
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img \
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-eddeb831 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/run-cp-dmatx1 --machine-opts \
  gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,cp-opt-reply=on,cp-capid-reply=on,cp-capidtbl-reply=on,cp-seq-reply=on,cp-dmm-reply=on,cp-osd-reply=on,cp-icdt-reply=on,cp-adf-016a-reply=on,cp-dmatx=on \
  --timeout 180 --keep-big-logs

# control (same set minus cp-dmatx, same binary and extent)
... --machine-opts <the same list without ,cp-dmatx=on> --timeout 120
```

Build: clean (only `sony-a6700.c` / `sony-a6700-cp.c` recompiled and the
binary relinked). Test results are in section 7.

## 5. Run table

| Run | Properties | End state | Draws |
| --- | --- | --- | --- |
| `analysis/run-cp-dmatx1` | E9252 stage-3 set + `cp-dmatx=on` | guest BUG at **31.902915 s**, wall 180 s timeout; no size-check line; resolve replied (`0x39f00000/0x200000`) and consumed; no q=5 issue, `ctransfers 0`; ring head 4 (last arrival idx 3) | 1 |
| `analysis/run-cp-dmatx1-noflag2` | the same set, **no** `cp-dmatx` | guest BUG at **31.385929 s**, wall 120 s timeout; no size-check line; resolve replied and consumed; no q=5 issue; no dmatx log/counters (flag off) | 1 |
| `analysis/run-cp-dmatx1-noflag` | the same set, no `cp-dmatx`, 90 s wall | **incomplete control**: host contention with another agent's co-sim harness slowed the guest to t=25 s at the timeout; kept as a receipt, nothing concluded from it | 0 |
| `analysis/run-cp-panelevf1` (E9252, extent `0x80000`) | E9252 set, no `cp-dmatx` | size-check error at 31.880757 s, no crash, ran to 172.010639 s | 1 |

Decisive lines (`run-cp-dmatx1`, flag on):

```
482: a6700-cp: ICDT resolve request (dst 0x9061003C, type 0x2a) queued:
     ch 0 mode 0 pending slot 0 (idx 2, head=2 tail=3) len=40 src=0x828261cd;
     cp-icdt-reply=on
483: a6700-cp: arrival ch 0 mode 0 idx 2: dst=0x9061003c len=40
     src=0x828261cd pay16: 2a 00 00 00 00 00 00 00 01 80 00 00 00 00 00 00
485: a6700-cp: replied ICDT resolve (handle 0x00008001, reply qid
     0x828261cd): message 0x28 bytes {type 0x802a, result 0, extent count 1,
     handle echo 0x00008001, extent PA 0x39f00000 size 0x200000} to qid
     0x828261cd published (payload pool PA 0x600000000, ring tail 14,
     msgs 14, icdt replies 1)
489: a6700-cp: absorbed AP receive-ack ch 0 mode 0: msg buffer 0
     dst=0x828261cd delivery status 0, payload pulled=1; retired
490: a6700-cp: peer heartbeat virtual t=35.0 s: acks 66 msgs 14 absorbed 14
     refused 0 shadow head=4 tail=4 bells 59 pulls 14 dmm allocs 2 trips 0
     ... icdt replies 1 trips 0 adf-016a replies 0 trips 0
     ctransfers 0 bytes 0x0 dmatx trips 0
uart0.log:494: [   31.890792] ERROR:PCI0:wait for L0 timeout(t1=31880788)
uart0.log:563: [   31.896418] kernel BUG at drivers/misc/pciedma/aspmctrl.c:281!
uart0.log:565: [   31.897452] CPU: 0 PID: 123 Comm: pcidma0 ...
uart0.log:568: [   31.897700] PC is at aspmd+0x52c/0x548
```

The last `a6700-gpe0` line is `draw #1 fill16 op=0xe1 640x480 ...`
(`model.log:468`). `uart0.log` has **zero** `interchip_dmm_size_check`
lines and exactly **one** pre-existing `irq 198: nobody cared` line at
5.532262 s (line 200), the same single event E9249 5.3 records.

Control (`run-cp-dmatx1-noflag2`, flag off, same binary and extent):

```
474: a6700-cp: ICDT resolve request ... (idx 60, head=60 tail=61) ...; cp-icdt-reply=on
477: a6700-cp: replied ICDT resolve ... extent PA 0x39f00000 size 0x200000 ...
uart0.log:490: [   31.380744] ERROR:PCI0:wait for L0 timeout(t1=31370739)
uart0.log:559: [   31.385929] kernel BUG at drivers/misc/pciedma/aspmctrl.c:281!
```

The heartbeat has no `ctransfers` suffix when the property is off, so the
flag-off machine log is the previous format.

## 6. List hex receipt

There is **no queue-5 list receipt in these runs**, because the guest never
programmed the slot (no `issue bank A <- q=5`, no `cp-dmatx` line,
`ctransfers 0`, and no peer route after the resolve reply). The model-side
copy receipt (E9249 D3) is therefore also absent: `cp->ctransfers == 0`.

The expected bytes, from the decoded builder (E9249 2.6), are [I] and are
recorded here only as the acceptance target for the run that finally
programs the queue (one src extent `0x140000`, one dst extent `0x200000`):

```
list + 0x00: 09 00 00 00  00 00 14 00  <src lo hi, AP PA>  <dst: 00 00 f0 39 00 00 00 00>
list + 0x18: 06 00 00 00  00 00 00 00  <llp = list PA>      00 00 00 00 00 00 00 00
```

(a single kind-9 data entry of `0x140000` bytes to `0x39F00000`, then the
kind-6 link whose llp is the list PA). The first `0x140000` bytes of the
AP-side staged record would then appear at shadow offset 0, and the model
would print them as the "first 16:" hex receipt.

## 7. Tests

- New `tests/test_a6700_cp_dmatx.py` (35 tests): property/default-off,
  the two prerequisites, stage note and shadow allocation, extent
  consistency (one constant, both builders, bounds), the queue gate order and
  the unchanged flag-off `q != 0` text, the accepted list shape and each
  refusal class, the no-copy-before-validation order, the CP-shadow
  separation (one guest read, zero guest writes), completion/W1C ownership,
  the recorded extent triple, the first-list/copy/heartbeat logs, and a
  Python mirror of the list predicate exercised on the accepted shape, the
  `0x80000` rewind shape, foreign dst, wrong kinds, missing link, wrong llp,
  foreign src, oversize sum and wrong bank/cmd.
- Focused suite (`-q`): `Ran 106 tests ... OK` for
  `test_a6700_cp_dmm_reply`, `test_a6700_cp_icdt_reply`,
  `test_a6700_cp_seq_reply`, `test_a6700_cp_adf_reply`,
  `test_a6700_cp_dmatx`.
- All CP modules: `Ran 295 tests ... OK`
  (`unittest discover -s tests -p 'test_a6700_cp_*.py'`).
- Only two assertions changed, both literal extent pins; no assertion was
  weakened, and no reply-layout pin was touched.

## 8. Acceptance rows (E9249 5.4)

| # | Result |
| --- | --- |
| D0 | **Partially met.** With the flag off the machine emits no `cp-dmatx` line/counter and keeps the previous `q != 0` refusal text. The guest behaviour is *not* identical to `run-cp-icdt1`, because the shared extent change is unconditional by design; the control run proves the crash is independent of the flag. |
| D1 | **Met.** No `interchip_dmm_size_check` line; the resolve reply's extent size is `0x200000` >= `0x140000`. |
| D2 | **Not met.** No `issue bank A <- q=5`, no `cp-dmatx route ...`, `ctransfers 0`. |
| D3 | **Not met.** No copy happened; no shadow hex receipt exists. |
| D4 | **Not met.** No done bit 5 / W1C / INTID 198 event for queue 5; the single pre-existing `irq 198: nobody cared` at 5.532262 s is unchanged. |
| D5 | **Not met** (no first transfer). |
| D6 | **Partially met.** All q=0 ring routes before the crash behave as before and no new refusal text appears; the `0x016a` freeze was never reached. |
| D7 | Out of scope; no second draw. |

## 9. Next boundary

**[O]** After the size check passes, the guest's pciedma ASPM daemon takes a
deliberate `BUG()` before the DMA is programmed:

```
[   31.890792] ERROR:PCI0:wait for L0 timeout(t1=31880788)
[   31.890863] PCI0:LTSSM:
[   31.894268] PCI0:LTSSM: 00000000
[   31.896418] kernel BUG at drivers/misc/pciedma/aspmctrl.c:281!
[   31.897452] CPU: 0 PID: 123 Comm: pcidma0 ...
[   31.897700] PC is at aspmd+0x52c/0x548
```

preceded, in both the baseline and this run, by 103 `read_link_speed:908:
unexpected Link Speed (val=0x0000, cls=0x0000)` / `pcie_set_link: failed to
read current Link Speed: ch=0, err=-14` messages (101 at t=10.0, one at
t=30.8, one at t=31.8). **[I]** The proximate model gap is that the endpoint
config space only defines dwords `0x00..0x3C` (link-status and link-capability
words above that read 0) and no LTSSM/L0 state exists, so the link-speed read
fails and the ASPM daemon's L0 wait times out; the daemon's contract is
therefore a precondition of the queue-5 submission. **[U]** the exact guest
call chain from `pcidma_transfer_async` into `aspmctrl.c` was not decoded
here (no pciedma disassembly in this record); the correlation with the
passing size check is [O] in two runs plus the `0x80000` baseline, the
mechanism is [I].

The next record must model the link state the guest's pciedma driver reads
(link speed/DLL status at the addresses its `read_link_speed` uses, and the
L0 transition the ASPM daemon waits for) behind its own opt-in, before
`cp-dmatx` can produce a queue-5 receipt. Only then do D2/D3/D4 become
observable. The ADF `0x92840747` boundary (E9250/E9252) remains behind that.

## 10. Limits, open issues and assumptions

1. **[O] No queue-5 receipt.** The implementation is pinned by source tests
   only. Whether the real list has one entry or three, and whether its src
   PA is inside the modelled AP DRAM, is still unobserved (E9249 open
   question 1).
2. **[A] The extent size `0x200000`** is a chosen value justified by the
   measured `0x140000`; the real CP carve and the real `0x2a` address form
   are [U] (E9249 open questions 2-4).
3. **[I] The ASPM/L0 diagnosis** rests on the guest log and the model's
   config-space layout; it is not a decoded pciedma call chain.
4. **The control run was slowed by host contention.** Another agent's co-sim
   harness was running two `sony-a6700-cp` machines during the 90 s control;
   that run only reached guest t=25 s and is kept as an incomplete receipt.
   The 120 s control and the main run were started with no foreign QEMU
   visible at launch; a foreign CP machine appeared again during the 120 s
   control, which is why its guest end time (31.386 s) differs by ~0.5 s from
   the main run.
5. **No second draw, no pixels.** Nothing on the display path changed; the
   transparent 640x480 OSD A/B frame of E0657/E9252 is unchanged.

## 11. Files changed

| File | Change |
| --- | --- |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` | `A6700_CP_DMM_EXT_SIZE` 0x80000 -> 0x200000 with the E9249 rationale; new `cp-dmatx` property (registration, getter/setter, `cp-peer`/`cp-icdt-reply`/stage-3 gates, stub wiring, CP-side shadow); `A6700_PCIEDMA_CP_QUEUE`, `A6700_PCIEDMA_KIND_LAST`; `a6700_pciedma_dmatx_issue`/`_refuse` and the gate in `a6700_pciedma_peer_issue`; extent-triple recording in the ICDT publish branch; heartbeat suffix |
| `tests/test_a6700_cp_dmatx.py` | new: property/gates, extent consistency, queue matcher, list semantics and refusals, shadow separation, completion/W1C, logging, Python rule mirror |
| `tests/test_a6700_cp_icdt_reply.py` | one literal extent pin updated to `0x200000U` with the E9249 comment |
| `tests/test_a6700_cp_dmm_reply.py` | the same literal extent pin updated (authorized follow-up; no other assertion touched) |
| `docs/evidence/9256-a6700-dmatx-queue5.md` | this record |

Not touched: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c`,
`tools/research/a6700_cp_run.py`, `tools/research/a6700_run.py`,
`tools/research/a6700_link_harness.py`, other tests and evidence records,
shared docs/maps, `README.md`, `docs/CURRENT_STATE.md`, `docs/INDEX.md`, and
every other run directory. Nothing is committed.
