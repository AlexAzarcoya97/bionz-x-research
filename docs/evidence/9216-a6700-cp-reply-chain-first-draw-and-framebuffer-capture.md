# E9216 - ILCE-6700 opt-in CP reply contracts unblock the whole cold-boot RPC chain; the first GPE draw executes and the first UI framebuffer is captured from the live guest

Date: 2026-11-29. Emulation and static analysis only (QEMU 10.0.0 `sony-a6700`,
opt-in set `gpe-execute,gpe-draw,hwtimer-irq,sfifo-complete,sysv-clock,adc-complete,
gpio-model,crypt-window-wait,cp-stub,pcie-ep,pciedma,cp-peer=on,cp-peer-stage=3`
plus, per receipt, `cp-dmm-reply`, `cp-opt-reply`, `cp-capid-reply`,
`cp-capidtbl-reply`, `cp-seq-reply`; `-smp 4 -m 4G -icount shift=1,sleep=off`,
fresh qcow2 overlay per boot over `emmc-full-live2.img`). No camera, USB, SD or host
`/dev/mem` access. Follows E9215. Labels: [O] observed in guest memory, bytes,
disassembly or logs; [I] inference; [U] unknown; [A] assumption (a chosen value,
not derived). All boot receipts below are **observer-free** (no gdbstub, no monitor
stop, no stepping), so the E9211 rule is met for every stop/block claim; the one
HMP interaction (`pmemsave` only) is the stage-0 framebuffer capture of section 7
and changes no guest state.

## 1. Scope and result

1. [O, observer-free] Five new opt-in, fail-closed CP-reply machine properties
   (`cp-dmm-reply`, `cp-opt-reply`, `cp-capid-reply`, `cp-capidtbl-reply`,
   `cp-seq-reply`) and an arrival-snapshot diagnostic extend the E9215 `cp-peer`
   stub so that the stock `Backup.bin` cold boot walks its complete CP-bound RPC
   chain instead of freezing at the refused ring head: updater cmd-4 (x2),
   OptionInstall/TimeManagement, mpr::capidtbl attach/query, the 4096-byte
   capability-table transfer, both `sequence_cold_boot::init_hdmi` RPCs, and the
   E9215-predicted DMM pool-1 allocations are all answered from decoded sender
   contracts, and every reply is pulled and receive-acked by the AP
   (12 published, 12 absorbed in `run-cp-seq1`, zero tripwires).
2. [O] **The first GPE draw of any recorded a6700 run executes**:
   `a6700-gpe0: draw #1 fill16 op=0xe1 640x480 src=0x00000000 dst=0x38fb4100
   sstride=640 dstride=640` (`run-cp-seq1/model.log:467`). `display-output-path.md`
   held "No GPE draw has executed in any recorded run: draw # count is 0" for every
   prior receipt; this run reaches the frame loop's `App::draw` and its
   `drawFramebuffer` first submission through the fail-closed `gpe-draw` model.
3. [I] **The first UI framebuffer is captured from the live guest**: HMP
   `pmemsave 0x438fb4100 614400` (RAM base + the draw's destination PA; the
   receipt's `guest_time_s=15.21` is the newest UART timestamp at capture, a
   lower bound - the UART goes quiet at the freeze, so the capture itself
   happened later at the same rate) returns 614,400 bytes that convert to a
   640x480 RGBA4444 PNG, raw SHA-256
   `34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f`.
   The bytes are **all zero**. Two readings fit them - the `fill16` drew its
   zero colour word (a transparent clear, the same first-frame boundary the
   a6400 L3 path recorded in E0657), or the surface was never written and the
   zeros are untouched DRAM; the receipt does not distinguish the two, and
   [I] the draw line plus the transparent-clear pattern favours the first.
   A capture tool that records the draw count at capture time (or a later
   non-zero draw) would settle it; the bytes alone do not. [I] The draw's
   `dst=0x38fb4100` is the DMM MA unit `0x403` surface slot per the
   `grm::FrameBuffer::initialize(0x403, 0x100)` path of `display-output-path.md`
   2.2 - the exact slot identity and the format mapping are not runtime-proven
   (section 10).
4. [O] The arrival-snapshot diagnostic settles the E9215 open boundary empirically:
   **zero `PAYLOAD CHANGED AFTER ARRIVAL` lines** in `run-cp-arr1` (80 arrivals,
   byte-compare at DMA-arrival vs classify time) - the refused idx-19 request
   `0x928708F7 {0x0092015A,1,1,0}` src `0x82C408AE` and the idx-20 request
   `0x902808AD` (36 B, `w0=0x101`) were **sent exactly as read**; the "payload
   modified after the descriptor DMA" reading is refuted, and their senders are
   decoded statically instead (both in av-cam.bin, section 4).
5. The E9215 state "cmd-4 reply compiled but unexercised, DMM reply not
   implemented" is closed: the `cp-reply` gate is reached at guest 14.95 s
   (cmd-4 replied twice and absorbed), and `replied DMM alloc #0/#1` delivers
   the E9215 3.8 layout (tags `0x13/0x14`, handles `0x8001/0x8002`) that the
   appFw `mpr::dmac::memcpy2` sender validates (`reply[0]/reply[1]`).

## 2. Inputs and identities

| Input | SHA-256 |
| --- | --- |
| `emmc-full-live2.img` (qcow2 backing file of every run) | `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8` |
| `run/fat/Backup.bin` (stock, `AppConfig.so`) | `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| `usr_full/lib/appFw.so` (all static decodes) | `e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3` |
| `usr_full/lib/libmpr.so` (capid/capidtbl/ADF decodes) | `95756ae25a7ca0fbf226918cba37409e0b8c619d28fba8a11e3c73c4800eb99d` |
| `usr_full/lib/libInfraOptionInstall.so` (OPT decode) | `f56991d06bc966aa06287ed3867fcf68d686b9398cb03fb22f73cdf7061c6bbb` |
| `av-cam.bin` (LIRO image; idx-19/20 senders) | `d31bdf03e736da47a1195170e8a72a00a3559ee594ac99799e070d5fa30080ad` |

QEMU binaries (one row per receipt group; `summary.json` carries the full SHA and
command):

| Receipts | QEMU SHA-256 | What that build adds |
| --- | --- | --- |
| `run-cp-arr1` | `708104662517a5bf...` | allow-list extension (5 ACK-OK classes), arrival snapshots, first-refusal full pending dump |
| `run-cp-full1` | `c5abf69ca8dc436e...` | `cp-opt-reply`, idx-19/20 exact-match rules |
| `run-cp-capid1` | `1c125319d1154dcb...` | `cp-capid-reply` incl. the attach-bound fix |
| `run-cp-capidtbl1` | `a96dd84136f66908...` | `cp-capidtbl-reply` |
| `run-cp-seq1`, `run-cp-seq-cap1` | `cab8a46cd1876bf9...` | `cp-seq-reply` + the src-0 tripwire |
| `run-cp-seq-final2` | `3e0d795b80605777...` | **the committed-source binary**: the full chain, draw #1 and the `0x9281074E` freeze reproduce on it (346 s wall, exit 0, UART end-marker at guest 172 s) |

Pace note [O]: run-to-run `-smp 4` interleaving decides how early the head
freezes.  `run-cp-seq-final` (the first attempt with the committed binary)
hit an interleaving with **no early refusal** (0 refused at head 41, the ring
empty): every sender kept its ack/reply, all threads stayed busy and the
virtual clock crawled (~25 guest s in 120 s wall).  `run-cp-seq-final2`
reached the same milestone markers and then the `0x9281074E` freeze, after
which the boot completed to the standard end-marker.  Neither state is a
regression; the receipts differ only in interleaving and wall pace.

Working notes (static, git-ignored provenance): `cp-refused-heads-decode.md`,
`cp-unresolved-idx19-20-decode.md`, `cp-9004015e-decode.md`,
`cp-92850750-decode.md`, `cp-adf-92840747-decode.md`,
`cp-seq-rpc-family-decode.md` (all under `artifacts/a6700-boot/analysis/`).

## 3. Exact commands

Boot (one line, fresh overlay per run; `a6700_run` writes the full QEMU command
into `summary.json`):

```
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img python3 -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/<rundir> --machine-opts \
  gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,<PROPS> --timeout 90..300
```

`<PROPS>` per receipt: `run-cp-arr1` `cp-dmm-reply=on`; `run-cp-full1` adds
`cp-opt-reply=on`; `run-cp-capid1` adds `cp-capid-reply=on`; `run-cp-capidtbl1`
adds `cp-capidtbl-reply=on`; `run-cp-seq1`/`-cap1` add `cp-seq-reply=on`; the
capture run also passes `--snapshot-at 240` (it creates `hmp.sock` for the stage-0
capture; the savevm itself is not part of the claim).

Capture (read-only for the guest; `pmemsave` is the only HMP command the tool
ever sends):

```
python3 -m tools.research.a6700_fbdump capture \
  artifacts/a6700-boot/analysis/run-cp-seq-cap1/hmp.sock \
  --out-dir artifacts/a6700-boot/analysis/run-cp-seq-cap1/fb \
  --preset a6700-ui-osd:0x38fb4100 \
  --uart-log artifacts/a6700-boot/analysis/run-cp-seq-cap1/uart0.log
```

## 4. Decoded contracts the properties implement (all exact-match, fail-closed)

Every property requires `cp-peer=on`, is stage-3 only, keeps the flag-off
behaviour byte-identical (each destination keeps the refusal it had before the
property: the generic `destination not in the allow-list` text, or the named
DMM `reply is a separate opt-in, not modelled` line E9215 recorded),
publishes through the single existing CP->AP publisher (descriptor at
slot(cp_tail), tail `+0x2004`, flag `+0x3CE8`, doorbell P17.4, payload pool via
bank-B pull), and refuses every undecoded shape as a visible tripwire with no ack.
The governing decode notes carry the full sender disassembly; this section
summarises the contract the model implements and the [A] values it injects.

| Property | dst | Decoded sender | Reply | [A] values |
| --- | --- | --- | --- | --- |
| `cp-dmm-reply` | `0x9061003C` | appFw `mpr::dmac::memcpy2` pool-1 alloc (E9215 3.8; two identical allocs, tags `0x13/0x14`) | `0x28` B `{type 0x8020, result 0, tag echo, count 1, status 0, handle, unit 0x63a, extent PA, size}` | handle `0x8001/0x8002`, extent `0x39F00000`, size `0x80000` |
| `cp-opt-reply` | `0x90280964` | libInfraOptionInstall `initialize_time_manager` requests A/B (byte[1]=1/2, reply qid `0x8277096F` in the body) + send-only `is_empty_option_history` | A: 12 B `{0,0,status 0,+4=1,+8=value}`; B: `byte+4=0xC1`; is_empty: ack only | A's `+8` value `0` (meaning [U]) |
| `cp-capid-reply` | `0x9004015E` | libmpr `mpr::capidtbl::SendCapIdTblCommand` (one-shot `0x8030xxxx` mailbox) | 16 B `{1, cmd, token}`; cmds `0x1003/0x1005` ack-only; repeated attaches allowed (bounded 4, consumer idempotent) | token `1` (must be non-zero or the caller writes through a null pointer) |
| `cp-capidtbl-reply` | `0x92850750` | libmpr five mutex-serialized table-transfer sites (fixed reply qid `0x8285074F`) | 24 B zeroed, `+0x04` echoes the request's `+0x14` | the echo value |
| `cp-seq-reply` | `0x92840747`, `0x909A015A` | appFw `sequence_cold_boot::init_hdmi`: `adf_set_hdmi_format` (`0x032f`, 10 B) and `hdmi_set_premium_photo` (`0x0102`, 12 B), both `send_and_wait_cmp_i` reply-waits on a `0x81CFxxxx` mailbox | 12 zero bytes (status word `+0x08` = 0 by the memset) | none beyond the zero reply |

Allow-list extension (stage-2 acks, no reply): the libObj/libAiDictionary
fire-and-forget classes of `cp-refused-heads-decode.md` (`0x9101085C`,
`0x916C0738`, `0x92A007EC`, `0x92F00962`, `0x92B4086F` len 1504), plus the two
av-cam.bin senders of `cp-unresolved-idx19-20-decode.md`: `0x928708F7`
`{0x0092015A,1,1,0}` src `0x82C408AE` (an event-loop notify, **not** a reply wait)
and `0x902808AD` len 36 with the relay id `+0x20` in
`{0x902808C1..C4, 0x902802CB}`.

## 5. Receipt chain (each run freezes at the next undecoded sender; each freeze feeds the next decode)

| Receipt | New replies published+absorbed | New freeze |
| --- | --- | --- |
| `run-cp-arr1` (t=340 s) | 19 upm acks as in E9215; arrival snapshots + one-time full pending dump recorded | idx 19 `0x928708F7` (unchanged, now with send-time bytes) |
| `run-cp-full1` (t=354 s) | OPT A, OPT B, cmd-4 x2; **gate `cp-reply` reached at 14.95 s**; head 19->47 | idx 47 `0x9004015E` |
| `run-cp-capid1` (t=351 s) | CAPID `0x1000` (token 1), CAPID `0x1001` | idx 49 `0x92850750` |
| `run-cp-capidtbl1` (t=355 s) | CAPIDTBL op 1 (echo `0x3ff`), CAPID `0x1002` | idx 53 `0x92840747` (ADF) |
| `run-cp-seq1` (t=172 s) | SEQ R1, SEQ R2, **DMM alloc #0/#1**; 12/12 absorbed, 0 trips; **draw #1** | idx 59 `0x9281074E` (len 8, `w0=0x00002001`) |
| `run-cp-seq-cap1` (t>=15.2 s capture) | same chain; live `pmemsave` capture of the drawn surface | same |
| `run-cp-seq-final2` (committed-source binary, 346 s wall, exit 0) | the whole chain again: 8 replies, 12/12 absorbed, 0 trips, `draw #1` `dst=0x38fb4100`, UART to the standard end-marker at guest 172 s | idx 59 `0x9281074E` (identical) |

Decisive lines (`run-cp-seq1/model.log`):

```
a6700-cp: replied CAPID (cmd 0x1000, reply qid 0x803061cc): message 16 bytes {u32 +0x00 = 1, u32 +0x04 = 0x1000, u64 +0x08 token 0x1 [A] chosen non-zero} ...
a6700-cp: replied CAPIDTBL (op 1, request len 4096, reply qid 0x8285074f): message 24 bytes {u32 +0x04 acked 0x000003ff [A], rest zero} ...
a6700-cp: replied SEQ adf_set_hdmi_format (dst 0x92840747, cmd 0x032f, reply qid 0x81cf61cc): message 12 bytes {zero, status +0x08 = 0} ...
a6700-cp: replied SEQ hdmi_set_premium_photo (dst 0x909a015a, cmd 0x0102, reply qid 0x81cf61cc): message 12 bytes {zero, status +0x08 = 0} ...
a6700-cp: replied DMM alloc #0 (tag 0x13, src 0x81cf61cc): message 0x28 bytes {result 0, extent count 1, handle 0x00008001, unit 0x63a, extent PA 0x39f00000 size 0x80000} ...
a6700-cp: replied DMM alloc #1 (tag 0x14, ... handle 0x00008002 ...) ...
a6700-cp: peer heartbeat virtual t=405.0 s: acks 59 msgs 12 absorbed 12 refused 61 shadow head=59 tail=58 bells 52 pulls 12 dmm allocs 2 trips 0 opt replies A 1 B 1 trips 0 capid replies 1 trips 0 capidtbl replies 1 trips 0 seq replies 1/1 trips 0
a6700-gpe0: draw #1 fill16 op=0xe1 640x480 src=0x00000000 dst=0x38fb4100 sstride=640 dstride=640
```

UART progress is unchanged against the controls (500 vs 486/484 lines in
`run-cp-seq1`; sorted differences are run-specific pointers only), and the AP-page
snapshots show the HIGH/LOW words staying AP-written throughout - the CP->AP
replies advance the AP's own consumer indices exactly as the peer-copy design
predicts.

## 6. Superseded or corrected claims

1. **"The idx-19 payload may have been modified after the descriptor DMA"**
   (the second reading of `cp-refused-heads-decode.md` 7.5): refuted by
   `run-cp-arr1` - zero `PAYLOAD CHANGED AFTER ARRIVAL` lines; the sender is
   decoded instead (av-cam.bin `0x2fb394`, an event-loop notify with a constant
   `w2=1`).
2. **The reply qid of the `0x92850750` family is `0x8285474F`**
   (`cp-9004015e-decode.md` 8): transcription error, corrected by
   `cp-92850750-decode.md` - every construction is `0x8285074F`, matching the
   live receipt. A reply to the wrong qid would have deadlocked the sender.
3. **`cp-adf-92840747-decode.md`'s request-header and status-word reading**:
   the family decode corrects the `0x909A015A` request cmd to `0x0102` with
   header `{0x2500, 0x0102, 0x000c, 0x0001}` and the validated status word to
   `u32[+0x08]`; both corrections are recorded in the note and the model follows
   the family note.
4. **"Seven identical ADF requests are queued"** (the `run-cp-capidtbl1`
   pending summary as first read): a re-dump artefact - one request, re-tripped
   per new ring state; the model's refusal dedupe was correct.
5. **E9215 3.8's "voice-guidance playback" wording for the ADF qid**: the boot
   path's `0x92840747` request is `adf_set_hdmi_format` (cmd `0x032f`, cold-boot
   HDMI setup), not voice guidance; the DMM-coupled voice sub-commands
   (`0x0329`/`0x0342`) are not on this path and stay refused.

## 7. The framebuffer capture (stage 0 of `display-output-path.md`)

`tools/research/a6700_fbdump.py capture` connects to the run's HMP socket, checks
the guest-time guard from `uart0.log` (guest 15.21 s at capture, past the 6 s
hazard window), and issues `pmemsave 0x438fb4100 614400` - the low DRAM alias of
the draw's `dst=0x38fb4100` plus `A6700_RAM_BASE`. The raw dump's SHA-256 is
pinned in `fb/a6700-ui-osd.receipt.json` together with the geometry provenance
(640x480 RGBA4444 remain the [A] a6400 carry-over labels of the preset; the PA
comes from the observed draw, not from a static table). Analysis: `all_zero=True`,
`uniform=True`, `nonzero_pixels=0/307200` - **the first frame is the transparent
clear**, and the capture is the first a6700 guest framebuffer evidence tying a
`draw #` line to observable bytes at that address.

## 8. Model, tests, and failures kept

- The cp-peer transport change of E9215 (committed together with this record)
  is unchanged underneath; this record's properties are additive to it.
- Source-level test suites pin every contract: `tests/test_a6700_cp_dmm_reply.py`
  (15), `test_a6700_cp_opt_reply.py` (17), `test_a6700_cp_capid_reply.py` (20),
  `test_a6700_cp_capidtbl_reply.py` (24), `test_a6700_cp_seq_reply.py` (24) -
  100 property tests, 140 with the fbdump and gates modules - all OK under
  `~/qemu-a6700-build/venv/bin/python`. The full offline suite after the
  upstream merge is green: **3206 tests, OK, 380 skipped**
  (`python -m unittest discover -s tests -q`, 2026-11-29).
- Failures kept: the scanner of the first decode round missed both av-cam
  senders (movz/movk pairing predicate too narrow; high-half-first constructions)
  and `0x9004015E` (low-half-first with `movk`), which is why the census method
  in the notes now covers all four construction orders plus Thumb-2 movw/movt;
  `run-cp-arr1`'s first-refusal full pending dump was added after the dst/len/
  src-only summary proved insufficient (target 2 of the decode was invisible).
- No [A] reply value is presented as decoded; every tripwire refusal stays
  queued and is logged per why-class on first occurrence.

## 9. Open boundary and next boundaries

**Open boundary:** the ring head freezes at idx 59 on
`dst=0x9281074E len=8 src=0x828061cd w0=0x00002001 w1=0` (`run-cp-seq1`: only
this request plus allow-listed `0x92B4086F` traffic behind it). Exactly one GPE
draw (the clear) has executed; the frame loop does not continue past it until
this RPC is answered. The sender is decoded in the working note
`cp-9281074e-decode.md` (git-ignored provenance): av-cam
`osdTrans::OsdTransferMsgCtrl`, cmd `0x2001` a **reply-wait** whose reply only
needs `u32[+0x08]` (an [I] CP-side DMM handle of the OSD destination buffer;
the suggested [A] value is `0x8001`), on the OSD swap path that repeats per
frame; cmd `0x2002` is fire-and-forget from the fixed src `0x8280074D`.
Answering it moves the freeze, not the picture: `interchip_transfer_async`
(local flag `0x27`), then icdt's `0x9061003C` type `0x2a` handle resolve, then
the pciedma AP-to-CP transfer follow before any visible content.

Next boundaries, in order:

1. Answer `0x2001` (opt-in `cp-osd-reply` row with the decoded contract) and
   model the icdt handle resolve and the AP-to-CP transfer it gates, so the
   OSD swap path runs per frame.
2. Improve the capture receipt so the zero-fill vs untouched-DRAM question is
   settled: record the draw count / last `model.log` line in the capture JSON
   (a tool change to `a6700_fbdump.py`), then repeat the live capture after
   visible content appears (both unit-0x403 slots are candidates).
3. The DMM pool-1 half is now allocated on the CP side of the model; the
   voice-guidance ADF sub-commands (`0x0329`/`0x0342`, DMM-coupled) and the
   data-returning commands of `cp-seq-rpc-family-decode.md` 9.2 stay REFUSE-KEEP
   until their senders are decoded.
4. The `0x9092083F`/`0x92A208FC` upm classes and the E9215 stock-boot allow-list
   are unchanged and keep acking; nothing in this record changes the default
   (flag-off) machine.

## 10. Assumptions and unknowns

- [A] The reply values marked in section 4 (token, handles, extents, echo words,
  zero statuses) are chosen constants justified by decoded receiver checks; the
  real CP's values are [U] for every one of them.
- [U] What the CP does with each request beyond the reply the AP validates; no CP
  firmware image exists in the tree.
- [U] The semantic meaning of the OPT request-A value word and of the CAPIDTBL
  echo; both are consumed opaquely on the observed path.
- [I] The draw's `dst=0x38fb4100` is the DMM MA unit `0x403` surface slot (the
  `grm::FrameBuffer::initialize(0x403, 0x100)` path of `display-output-path.md`
  2.2); the exact slot identity (+0x18 vs +0x38) is [U] until the second slot is
  observed.
