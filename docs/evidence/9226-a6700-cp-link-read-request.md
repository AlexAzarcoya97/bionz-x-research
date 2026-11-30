# E9226 - ILCE-6700 AP-side `cp-link` READ_REQ/READ_RESP: the peer publishes one CP->AP message, the AP pulls it through bank B, the completion is deferred until the READ_RESP bytes are in AP DRAM, a mismatched response fails closed, and a stalled peer no longer blocks the VM

Date: 2026-11-30. Offline QEMU 10.0.0 (`sony-a6700`) only: no camera, USB,
SD or host `/dev/mem` access. Observer-free runs (no gdbstub, no monitor, no
stepping; E9211 rule). Follows
[E9225](9225-a6700-cp-link-ap-loopback.md) and
[9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md). Labels: **[O]** observed in
bytes, machine source, guest memory or a recorded model/peer log; **[I]**
inference; **[A]** assumption (a chosen value, not derived); **[U]** unknown.

Scope: the **AP side** of the typed link. The peer is a host test double; no
CP firmware runs. This record closes the E9225 limit 2 ("READ_REQ/READ_RESP
not exercised in QEMU") and limit 5 ("a stalled peer blocks the VM").

## 1. Inputs

| Item | Identity |
| --- | --- |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (AP machine, changed) | 346,434 B, SHA-256 `9c3bc005751814f81141636508e482074c9d7136f304517a4a8e0eb6f318fcbb` |
| `tools/research/a6700_run.py` (runner, **unchanged this task**) | SHA-256 `d6329d5c888472713a3fc5cdd450bdf40c78f6c3b489905885e4b582599bab6c` (the E9225 value) |
| `artifacts/a6700-boot/analysis/a6700-link/peer.py` (extended fake peer) | 23,252 B, SHA-256 `9dbd87c0c7b50813d0b1e342378cb0768bdeb5c8b508a379b9863709e9f6352a` |
| `tests/test_a6700_link_backend.py` (codec, mirrors, source pins) | SHA-256 `ea3c968438c7db44758cfc0b17af06a5c477553c0163adcbb7f9def3349a927d` |
| `tools/research/a6700_link.py` (read-only, **not edited**) | SHA-256 `1b7b6deb4f8298e275fcecc9de2e45dcd7ef6be4c66d26624a353ec3b1a7a2d3` (the current revision E9225 7.1 documents) |
| QEMU used by receipts 1-3 | 33,916,368 B, SHA-256 `a5902a17f171034f0a774d683d68a33d7c4c973b1ba1f0f3e0c55d12107d559c`, preserved as `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-a5902a17...` and selected with `QBIN=` |
| QEMU used by the stall **control** only (pre-change endpoint) | SHA-256 `f435bee32159b3a2c484cbed91e1ef10a59a6822cfcb5140d1f939180efe273b` (`~/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64.pre9226`); built from the byte-identical pre-change `sony-a6700.c` (verified with `diff` before this task's edits) plus the parallel CP workstream's `sony-a6700-cp.c`, which `-M sony-a6700` does not use |
| `artifacts/a6700-boot/vmlinux.bin` / `cxd90057.dtb` / `initrd.img` | `bf878384…b16da` / `c5735ad9…ad280` / `76e56da1…a19` (E9225 values, re-verified) |
| `artifacts/a6700-boot/emmc-full.img` (qcow2 backing) | SHA-256 `a35527844e76202507ba40e923e868a18f5e20bc343c027db98ccb14e0cdd36d` |
| `artifacts/a6700-boot/run/fat/Backup.bin` / `av-cam.bin` | `63a1f044…25823` / `d31bdf03…80ad` |

Run directories (git-ignored, preserved): `run-cp-link-read-2` (good path),
`run-cp-link-badread-2` (wrong-id), `run-cp-link-badlen-1` (wrong-len),
`run-cp-link-stall-3` (stall, new binary), `run-cp-link-stall-old-2` (stall,
pre-change binary). Earlier same-purpose runs made while the record was
being prepared (`-read-1`, `-badread-1`, `-stall-1`, `-stall-2`,
`-stall-old-1`) are preserved as superseded; the final receipts below are the
`-2`/`-3`/`-1`-named runs on the final binary.

## 2. Machine change in this record

`sony-a6700.c` only; `sony-a6700-cp.c`, the loader/exec files and
`tools/research/a6700_link.py` are not changed.

1. **READ_RESP id mismatch is fail-closed.** Pre-change, a READ_RESP whose
   id did not match the outstanding pull was logged and ignored
   (E9225's "ignored" line) while `9241-a6700-cp-link-ap.md` 3.4 promised the
   error bit. The code now matches the document: with a pull outstanding, a
   wrong id frees the pull, discards the bytes, sets `BIT(16+q)` and raises
   the DMA IRQ (the same refusal tail as a non-zero status or a wrong
   length). A READ_RESP with **no** pull outstanding is a late duplicate of
   an already-finished pull: logged and ignored ([A] nothing can be blamed
   for it; failing the whole link for it would also kill the ack path).
2. **First-completion byte receipt.** The successful READ_RESP log line now
   carries the first 16 payload bytes it wrote (once per run), so the
   peer's payload and the AP DRAM content are byte-comparable from the two
   logs alone.
3. **Non-blocking outbound path.** `qemu_chr_fe_write_all` is gone from the
   endpoint. Every frame leaves through `qemu_chr_fe_write` (one
   non-blocking attempt); a short or refused write parks the remainder in a
   bounded 8 KiB backlog retried by a 1 ms virtual-time drain timer. The
   bound is one full ring burst: the guest's own 61-outstanding send rule
   caps a publish burst at ~7 KiB, so a peer that keeps reading never queues
   a byte, and a stalled peer can wedge at most the bound before the link
   fails visibly (log + `failed`, the guest's DMA issue takes its error
   bit). `CHR_EVENT_OPENED`/`CLOSED` discard a stale backlog with a log
   line, never silently. All send sites run under the BQL (vCPU MMIO
   writes, the chardev read handler, the drain timer), so the backlog needs
   no lock of its own.
4. The **cp-peer route is untouched** (`a6700_pciedma_peer_issue` and the
   shadow path are not edited); the local backend remains installed but
   never selected while `s->peer` is set, now pinned by
   `tests/test_a6700_link_backend.py` (the `if (s->peer)` before
   `else if (s->link)` order in `a6700_pciedma_issue`).

## 3. The extended fake peer

`peer.py` (host test double, [A] values documented inline):

- after acking the first bank-A publish it publishes **one CP->AP message**
  into the AP ring page 0 HIGH window: a 32-byte descriptor at slot 0
  (`payload PA 0x600000000`, `len 8`, `dst 0x90A67001`, `src 0x8A670002`,
  `status 0`, `waiter 0`), the HIGH tail `+0x2004 = 1`, the HIGH flag
  `+0x3CE8 = 1`, then one `BELL` - the ownership-table publish of
  A6700_CP_AP_LINK 5.4 rule 4. The qids are synthetic and name no decoded
  sender, so the guest-side delivery is expected to fail closed rather than
  fabricate a consumer effect; the payload PA is the CP payload pool base
  the machine model defines.
- it serves **only** a READ_REQ that matches that message (`space CP_POOL`,
  the published payload PA and length) with `READ_RESP id status 0` + the
  8 message bytes `{0xA6700001, 0}`; any other READ_REQ is logged and left
  unanswered (no fabricated CP bytes).
- `--probe-bad-read {id,len}` answers the matched pull with a self-
  consistent but mismatched READ_RESP (wrong id `+0x10000`, or wrong len
  `8+4` with 12 bytes).
- `--stall` sends 800 `ACK_REQUIRED` BELL frames and then holds the socket
  open, blocking, without reading for the whole window; `--probe-bad-write`
  and `--once` are unchanged from E9225.

## 4. Receipt 1 - `run-cp-link-read-2` (good path, observer-free)

```sh
QBIN=<repo>/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-a5902a17... \
python3 -m tools.research.a6700_run artifacts/a6700-boot/analysis/run-cp-link-read-2 \
  --machine-opts gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,\
sysv-clock=on,adc-complete=on,gpio-model=on,cp-stub=on,pcie-ep=on,pciedma=on,\
crypt-window-wait=on \
  --cp-link /private/var/folders/.../T/opencode/a6700-link-read-2.sock \
  --timeout 40 --keep-big-logs
```

The peer is started first (`--timeout 90 --connect-timeout 40`, receipt
`run-cp-link-read-2/peer.json`). Status: `timeout after 40.0 s (killed)`,
last UART guest time `14.901178`; no gdbstub, no monitor. The exchange
(`model.log`, all **[O]**):

```
a6700-cp-link: WRITE #2 space AP parts 3: [PA 0x403f82020 len 32]
  [PA 0x403f82004 len 4] [PA 0x403f83ce8 len 4]
  first 32 bytes: 00 00 00 00 06 00 00 00 08 00 00 00 01 70 a6 90
                  02 00 67 8a 00 00 00 00 00 00 00 00 00 00 00 00
a6700-cp-link: BELL ch 0 kind 1 level 1 -> P17.4 (bell 2)
...
a6700-pciedma: issue bank B <- q=0 (count 15)
a6700-cp-link: READ_REQ id 1 space 2 PA 0x600000000 len 8 -> peer
a6700-pciedma: link bank B pull id 1 q=0 len 0x8 awaiting READ_RESP
a6700-cp-link: READ_RESP id 1 status 0 len 8 (read 1)
a6700-pciedma: READ_RESP id 1 -> AP DRAM 0x4081fd140 len 8; bank B done
  bit 0; first 8 bytes: 01 00 70 a6 00 00 00 00
a6700-pciedma: issue bank A <- q=0 (count 16)
a6700-cp-link: WRITE #15 to peer: parts 3 bytes 40
a6700-cp-link:   part 0 PA 0x3f80020 len 32      <- the AP's receive-ack
a6700-cp-link:   part 1 PA 0x3f80004 len 4       (CP page LOW window)
a6700-cp-link:   part 2 PA 0x3f81ce8 len 4
a6700-pciedma: link route bank A q=0 cmd=0x300: A1 AP send -> CP ring LOW
  window page 0 slot 0
a6700-cp: ch 0 mode 0 PA 0x403f80000 flag=0 head=1 tail=1 (change 3)
```

| Question | Answer | Evidence |
| --- | --- | --- |
| READ_REQ fields | `id 1`, `space 2 (CP_POOL)`, `PA 0x600000000`, `len 8` - exactly the published descriptor's payload PA and length | [O] model.log + peer.log (`READ_REQ id 1 ... matches the published message`) |
| Bytes in AP DRAM | `01 00 70 a6 00 00 00 00` at `0x4081fd140` = the peer's message bytes `{0xA6700001, 0}` little endian, byte for byte | [O] both logs |
| Completion deferred | `link bank B pull ... awaiting READ_RESP` at issue, no done bit until the READ_RESP arrives; the write, the latch (`bank B done bit 0`) and `a6700_pciedma_update_irq` (INTID 198) are in that order in the source and the log | [O] |
| No early free | one pull at a time; the pull stayed armed between READ_REQ and READ_RESP; the guest's next bank-B issue would have been refused by the single-outstanding guard (unit-pinned) | [O]/[I] |
| Guest consumed the message | AP HIGH head `0->1`, both attention flags clear (`flag=0 head=1`), and the AP published its receive-ack into the CP page LOW window (`CP ring LOW window page 0 slot 0`), which the peer logged (`receive-acks_seen 1`) | [O] |
| INTID 198 delivery | the receive thread gates its receive-ack on the DMA completion callback, so the receive-ack is the guest-side completion receipt | [I] |
| Clean | 0 `link REFUSE`, 0 `BUG: write to AP page`, 0 `PCIeDMAC transfer fail` lines; peer `bad_writes 0` | [O] |

The read-only stub observer also saw the message and printed its
pre-peer-copy classification `unmodelled request dst=0x90a67001 len=8 ... no
reply` plus a raw slot dump that independently confirms the descriptor bytes
in AP DRAM; it writes nothing and replies nothing (model.log line 1:
"read-only observer"). Its HIGH-window classification is a leftover of the
loopback-era stub design (see limits, item 6).

## 5. Receipt 2 - fail-closed probes (wrong id / wrong len)

`run-cp-link-badread-2` (peer `--probe-bad-read id`), 35 s, same binary and
options; `run-cp-link-badlen-1` (peer `--probe-bad-read len`), 35 s:

```
badread-2:                                badlen-1:
a6700-cp-link: READ_RESP id 65537 ...     a6700-cp-link: READ_RESP id 1 status 0 len 12
a6700-pciedma: READ_RESP id 65537 does     a6700-pciedma: READ_RESP id 1 refused
  not match the outstanding pull 1;          (status 0 len 12, expected 8);
  error bit 16                               error bit 16
```

- No `bank B done bit` line in either run: **no completion**, no byte
  written, the pull freed so a later issue is not blocked by a stale guard.
- The wrong-id line is the changed fail-closed path (pre-change it printed
  "ignored" and left the pull armed).
- The guest's own driver logged `(pcieif_dma_cb:65)PCIeDMAC transfer fail`
  in the wrong-id run and not in the good run: the failure is guest-visible,
  not silent. **[O]**
- **New guest-behaviour observation**: after the refused pull the guest's
  receive path still consumed the message (head `0->1`, one receive-ack
  seen at the peer). The AP's receive loop does not gate consumption on
  pull success; the body it delivered was never written by the model (the
  destination buffer holds whatever the guest's allocator left there
  **[U]**). The model's contract held - no fabricated success, no
  completion, no bytes - and the guest's own policy is now a recorded
  boundary, not a model claim.

## 6. Receipt 3 - a stalled peer cannot block the VM (before/after)

Mechanism first **[O]**: on this host an AF_UNIX stream socket accepts
exactly **8192 bytes** before the writer sees EAGAIN, regardless of a
shrunk `SO_RCVBUF` (measured 128..2048 all yield 8192). The guest's ring
traffic alone cannot reach that (a 61-publish burst is ~7 KiB), so the
`--stall` probe obliges the AP to send more: 800 `ACK_REQUIRED` BELL
frames => 19.2 KiB of auto-ACKs, then the peer holds the socket open,
blocking, and reads nothing. The bells arrive before the stub's handshake
window, so `a6700_cp_peer_bell_raise` drops every one
(`!s->handshake_pulsed`): no guest doorbell is ever taken; the flood is a
pure ACK-volume generator.

**After (the changed binary, `run-cp-link-stall-3`, 30 s):**

```
a6700-cp-link: peer is not taking bytes: frame buffered (24 bytes pending, 1 buffered so far)
...                                          (first 8, then every 100th)
a6700-cp-link: peer is not taking bytes: frame buffered (7200 bytes pending, 300 buffered so far)
a6700-cp-link: outbound backlog is full (8184 of 8192 bytes pending, overflow 1):
  the 24-byte ACK frame is refused and the link is closed; the guest's DMA
  issue takes its error bit
a6700-pciedma: link REFUSE bank A q=0 cmd=0x300: the cp-link peer is not ready (refused #1)
```

The guest ran the whole 30 s: 451 UART lines to `usbcore: registered new
interface driver usb-storage` (last guest time `11.252978`), 683 bells
processed, the overflow at ACK #684 (341 to the kernel + 342 buffered
exceeds the 8 KiB bound - the arithmetic matches the measured kernel
buffer), every later publish refused visibly with the pciedma error path.

**Before (the pre-change binary `f435bee3`, `run-cp-link-stall-old-2`,
same probe, 30 s):** the VM **froze**. The main loop entered
`qemu_chr_fe_write_all`'s EAGAIN retry (`g_usleep(100)`, char.c
`qemu_chr_write_buffer`) at ACK #343 and never returned: the UART stopped at
guest time `0.002557` with **5 lines total**, `model.log` stopped at bell
342 (349 lines), and nothing else executed for the remaining ~29 s until
the runner's kill. The peer held the socket open the entire time (flood
sent, then stalling), which is what made the block indefinite. **[O]** the
before/after pair; the two runs differ only in the QEMU binary.

## 7. Tests

Focused (QEMU build venv):

```sh
~/qemu-a6700-build/venv/bin/python -m unittest \
  tests.test_a6700_link_backend tests.test_a6700_link \
  tests.test_a6700_run tests.test_a6700_cp_boot_chain -q
# Ran 115 tests ... OK   (35 backend + 65 link + 6 run + 9 boot-chain)
```

`tests.test_a6700_link_backend.py` now carries: the two golden frames (the
E9225 first AP publish - provenance corrected to `run-cp-link-5`, E9225
5.5, byte-identical in the earlier `run-cp-link-3` - and the new HIGH-window
message publish, decoded part by part and field by field), the READ_REQ /
READ_RESP shapes including the probe bodies (self-consistent so the mismatch
lands in the pciedma matcher, not the frame parser), the ACK-flood bell
frame, an allow-list mirror (`ap_put_ok`) that proves both golden publishes
pass the C predicate and the AP-owned words do not, a bank-B route mirror
(single-outstanding refusal, pool/ring space selection with the
`0x4_00000000` drop, len/dst bounds) and a completion-matching mirror
(match => done bit q; wrong id/len/status => error bit 16; no pull =>
ignored), and **source pins** for the C guards: the `cp-link` prerequisite
hard errors (cp-stub, gpio-model), the cp-peer mutual exclusion, the
snapshot blocker text, the single-outstanding guard before the pull is
armed, the bytes-before-latch-before-IRQ ordering inside
`a6700_pciedma_link_read_resp` (with the refuse tail latching only
`BIT(16 + q)`), the peer route selected before the link route (the local
backend is never selected while `s->peer` is set), and the non-blocking
backlog (no `qemu_chr_fe_write_all(&l->chr` call, the bounded push, the
overflow failing the link, the drain timer, the refused-link bank route).

Full suite (same venv):

```sh
~/qemu-a6700-build/venv/bin/python -m unittest discover -s tests -q
# Ran 3547 tests in 98.6 s
# FAILED (failures=5, errors=1, skipped=411)
```

All 6 non-skips are in the repository meta modules
(`test_knowledge_map`, `test_research_status_dashboard`,
`test_research_status_sync`) and name the parallel CP workstream's
not-yet-indexed evidence records (for example
`9228-a6700-cp-f3411008-family.md`, count `1482 != 1483`), which exist in
the shared working tree independently of this task; no module that touches
this task's files fails. The E9225 3468-test receipt predates the same
meta drift.

## 8. Limits

1. **One message, one pull, one run per receipt.** Steady state (repeated
   pulls, the 61-slot bound, ack pacing over the chardev) is not measured.
2. **The guest consumes a failed pull's message anyway** (receipt 2). The
   model fails closed; the guest's receive policy is its own contract - the
   delivered body was never written by the model, and what the guest's
   consumer did with it (a synthetic qid with no receiver) is **[U]**.
3. **The message's qids are [A] synthetic** (`0x90A67001`/`0x8A670002`),
   chosen to name no decoded sender; this is a transport receipt, not a
   decoded-consumer claim. The E9215/E9216 reply contracts remain the
   authority for real traffic.
4. **INTID 198 delivery is [I]** (inferred from the guest's
   completion-gated receive-ack); no HMP dump was taken (observer-free
   rule). The latch/IRQ order after the byte write is [O] in the source and
   pinned by tests.
5. **The overflow bound (8 KiB) is [A]**, sized to one full ring burst so
   a reading peer never queues; the stall probe's bell flood is a synthetic
   volume generator that no real peer emits (the real bound on ring traffic
   is the guest's own 61-outstanding rule, which the kernel's measured
   8192-byte buffer already covers).
6. **The stub observer's HIGH-window classification** ("unmodelled
   request ... no reply") is a leftover of the pre-peer-copy stub design
   and mislabels a CP->AP message as a request; it is read-only and wrote
   nothing here. Correcting it belongs to the stub owner, not this task.
7. **The pre-change control binary** (`f435bee3`) also contains the
   parallel CP workstream's `sony-a6700-cp.c` state; its AP-machine code is
   byte-identical to the pre-change repo file (verified before any edit),
   and `-M sony-a6700` does not instantiate the CP machine.
8. **No CP firmware ran.** Nothing here is a camera or CP boot claim; the
   peer remains a host test double.

## 9. Next boundary

1. **Steady state over the chardev:** ack every publish, publish repeated
   messages, and measure the 61-outstanding bound and the receive-ack
   pacing end to end.
2. **The CP-side endpoint** (the E9225 next-boundary item 1): answer these
   frames from `cpapp-b.bin` rather than a host double, now that both
   directions of the transport have a proven host-side loop.
3. **A bounded HMP `pmemsave`** of `0x403F80000:0x20` and `+0x3CE8` after a
   pull (the E9225-proposed read-only exception) to make the flag/head
   clear **[O]** at memory level alongside the model log.
4. **The stub observer's HIGH-window classification** (limits, item 6) is a
   doc/code follow-up for the stub owner.

## 10. Files

Changed by this task: `emulators/qemu-a6700/hw/arm/sony-a6700.c`
(READ_RESP id fail-closed + byte receipt; the non-blocking bounded backlog
and its timer; the ACK label in the overflow log),
`tests/test_a6700_link_backend.py` (golden HIGH publish, mirrors, source
pins, provenance fix),
`docs/evidence/9241-a6700-cp-link-ap.md` (contract update), this record, and the
git-ignored `artifacts/a6700-boot/analysis/a6700-link/peer.py` plus the run
directories above. Not edited: `tools/research/a6700_link.py`,
`sony-a6700-cp.c`, the loader/exec files, `tools/research/a6700_run.py`
(hash-identical to E9225), and any other document.
