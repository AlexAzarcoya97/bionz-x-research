# E9274 - ILCE-6700 opt-in `cp-img-set-ack` acks the send-only `0x90030001` imaging PID sets (IMG-0/IMG-2/IMG-3), the boot head advances 5 -> 8 in one run, and the next boundary is the `0x92840747` cmd `0x0159` row

Date: 2026-11-30. Simulator only, in the `feat/a6700-cp-sim-e9245`
checkout: no camera, USB, SD, host `/dev/mem` or service mode, no Ghidra write
or re-analysis. One observer-free QEMU boot (`run-cp-img1`, no gdbstub, no
monitor, no stepping; the runner passes `-monitor none`). Follows E9270 (the
decoded send-only imaging parameter set and its implementation contract),
E9267 (the `0x0118` acceptance receipt whose frozen head was this request) and
E9271 (the current stage-3 option set and acceptance shape).

Labels: **[O]** observed in bytes, disassembly/decompile, the machine source or
a recorded guest log; **[I]** inference from [O] facts; **[A]** a chosen value,
not derived; **[U]** unknown.

---

## 1. Result in brief

1. **[O] The property is implemented and acks the request end to end.**
   `cp-img-set-ack` is a new opt-in boolean machine property (default off, hard
   error without `cp-peer=on`, stage 3 only). It matches the 12-byte
   `0x90030001` `TYPE_PARAM_SET` requests byte-exactly against four rows
   (`IMG-0`..`IMG-3`), publishes the shared LOW send-ack, and publishes nothing
   else: the act is not in the `need_msg` list, so no descriptor, tail, flag or
   doorbell follows and the message-buffer pool is untouched.

2. **[O] The head advances through all three live imaging rows in one run.**
   In `run-cp-img1` (binary `ee2b7c86`) the head goes `4 -> 5` on the `0x0118`
   ack, `5 -> 6` on `IMG-0` (`0x40b8`, `w2=0`), `6 -> 7` on `IMG-2`
   (`0x402a`, `0x80000001`, `1`) and `7 -> 8` on `IMG-3` (`0x40af`, `0`, `0`).
   Three `img-set ack` lines name the rows and their counters; the heartbeat
   reports `img-set acks 1/0/1/1 trips 0` from t=30.0 s to the last heartbeat
   at t=65.0 s. `IMG-1` (`w2=1`) was not present in this boot [O].

3. **[O] Nothing was published to the imaging thread's inbox.** There is no
   `replied ...` line addressed to `0x80020002`, no `absorbed AP receive-ack`
   for `0x80020002`, and no fabricated message on the ADF/message path for any
   imaging row. The only completion published in the whole run is the `0x1118`
   ADF completion of the preceding row (`model.log:500`, retired at
   `model.log:507`).

4. **[O] The next boundary is `0x92840747` cmd `0x0159`, len 10,
   `src 0x81cf61d0`, body `0d 20 59 01 0a 00 01 80 07 00`, at head 8.**
   It is the row E9270 section 9 predicted behind the imaging block; the model
   refuses it with the existing `cp-seq TRIPWIRE` (no ack) and the head stays
   at 8 for the rest of the run while the tail grows to 53 (refusal cadence
   1/2/4/8/16/32). One ordering correction to E9270 section 9: this run shows
   `IMG-3` at idx 7 and the ADF `0x0159` row at idx 8, not the reverse; the
   identity of the block-clearing rows and of the next boundary is unchanged.

5. **[O] No second draw and no pixels.** The GPE draw count is 1
   (`draw #1 fill16 op=0xe1 640x480 dst=0x38fb4100`, `model.log:449`), the same
   single transparent clear as E9216/E9259/E9267. Nothing on the display path
   changed, so no capture run was started and no image is claimed.

6. **[O] No regressions in the earlier rows.** The `0x016a` reply, the icdt
   `0x2a` resolve, the OSD `0x2001`/`0x2002` rows, the DMM allocations, the
   OPT A/B replies, the CAPID/CAPIDTBL replies, the SGDMA `0x2a` seq rows, the
   `0x0118` async completion and the queue-5 transfer keep their counts. The
   UART has zero `wait for L0 timeout`, zero `kernel BUG at
   drivers/misc/pciedma/aspmctrl.c`, zero `irq 198: nobody cared` and zero
   `unknown cate`/`unknown msg` lines.

7. **[I] Flag-off behaviour is unchanged.** The new case is a separate
   `case 0x90030001U:` whose flag-off/low-stage branch assigns the identical
   `destination not in the allow-list` text, so with the property off the
   request keeps the byte-identical refusal of
   `run-cp-adfasync2/model.log:501`. No flag-off boot was run this round (one
   receipt per change); the claim is the code structure plus the new test pins.

---

## 2. Inputs, identities and hashes

| Input / output | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/analysis/usr_full/lib/appFw.so` (89,027,992 B) | `e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3` |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` (17,892,024 B) | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/emmc-full-live2.img` (qcow2 backing file) | `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8` |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (after this change) | `bc88c4f3a2c27c3ad192b9d6926e2d0d4dfc9bafd40f6e08b7f347d47c66db7c` |
| QEMU binary of `run-cp-img1` | `ee2b7c86ba83aaa3cf4570d5da35887b95e36bbd657bccc251c691f1c55b02bb` |
| Snapshot | `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-ee2b7c86` |
| `tests/test_a6700_cp_img_ack.py` (new) | `76281b36aa77f67c747f7e7b0922774f6b65c51c0bb10807fd61b92ebde7314d` |
| `run-cp-img1/model.log` | `bc8f22196df94af368b377e23fa22414ce672d1fb9c0762f1a19b205a60d8126` |
| `run-cp-img1/uart0.log` | `3d66f6657e9dba1bf163424710993b5782e7a5f9fe4abeaeb088138676f60592` |
| `run-cp-img1/summary.json` | `afc448fa8680c285d9da184d477bbd7e296b3af964a544bad33cf497d86f0842` |
| `run-cp-img1/summary.txt` | `710044603b4cd943af0efd85a10f9f116342e9774ece8be6640a99c609ab5fb4` |
| `run-cp-img1/gates.json` | `e5d8644efefb2f31b3c4a1cdc08b159504990dd4288cd0d2a5620ce64828c8a7` |
| `docs/evidence/9270-a6700-imaging-90030001.md` | the contract this round implements |
| `docs/evidence/9267-a6700-adf-async-0118.md` | the receipt that froze on this head |
| `docs/evidence/9271-a6700-display-scanout.md` | the current stage-3 option set |

---

## 3. The contract that was implemented (E9270 section 8, re-stated)

### 3.1 Request [O]

The live request is `dst 0x90030001, len 12, src 0x80020002,
w0 0x40B80005, w1 0, w2 0`, i.e.
`{u16 0x0005 TYPE_PARAM_SET, u16 0x40b8
PID_SET_EE_FRAME_RATE_MODE_BY_EVF, u32 0, u32 0}`, wire bytes
`05 00 b8 40 00 00 00 00 00 00 00 00` (this run: `model.log:499`).

E9270 section 4/5 established [O] that `sequence_display_setup::run()` sends it
through `execute_infra_cmd_i` with a NULL reply buffer, that the descriptor has
no waiter, and that `0x80020002` is the AP imaging thread's own long-lived
receive queue rather than a one-shot reply mailbox. The AP reads no answer, so
the only faithful model action is consume + ring ack.

### 3.2 Rows (exact; no masks, no AP DRAM re-read) [O]/[A]

Common predicate: `dst == 0x90030001`, `len == 12`, `rawlen >= 12`,
`src == 0x80020002`, `(w0 & 0xFFFF) == 0x0005`.

| Row | `w0` (type + PID) | `w1` | `w2` | Meaning |
| --- | --- | --- | --- | --- |
| `IMG-0` | `0x40B80005` | `0x00000000` | `0x00000000` | live request: `PID_SET_EE_FRAME_RATE_MODE_BY_EVF`, value 0 |
| `IMG-1` | `0x40B80005` | `0x00000000` | `0x00000001` | same PID with `sel == 0`; decoded, not observed [I]/[A] |
| `IMG-2` | `0x402A0005` | `0x80000001` | `0x00000001` | `PID_SET_DISP_RESOLUTION`, this configuration |
| `IMG-3` | `0x40AF0005` | `0x00000000` | `0x00000000` | `PID_SET_STILL_EE_FRAME_RATE_MODE` |

`IMG-2`/`IMG-3` are exact for the E9270 receipt only (their payload words are
display-configuration-derived); a boot with a different display configuration
must be allowed to trip before they are widened.

### 3.3 Ack semantics, ordering and bound

* Action `A6700_CP_ACT_IMG_SET`: the shared ack block only (verbatim
  descriptor copy with `+0x14 = 0`, LOW tail write, LOW flag, doorbell). No
  HIGH message, no `need_msg` room check, no message-buffer use.
* Ordering: ack -> nothing. The per-row counter `img_set_acks[row]`
  increments after the ack write succeeds, then `cp_head_hi` advances
  (`sony-a6700.c`, single head-advance site). There is no ack-before-completion
  pair for this class.
* Dedupe: the single head advance per consumed descriptor is the dedupe; a
  room-failure retry re-presents the same descriptor and re-acks idempotently.
* Bound **[A]**: `A6700_CP_IMG_SET_BOUND = 8` per row, one counter per row, so
  a re-run of one row cannot consume another row's budget. The 9th exact match
  of a row is a named `cp-img-set TRIPWIRE` with no ack.
* Anything else on `0x90030001` (another type, PID, source or length) is a
  named tripwire: no ack, request stays queued, no publish.
* Log: the shared ack line carries the class suffix `(img-set: send-only PID
  set, ack only; CP-side store not modelled)`, and a per-row line
  `img-set ack IMG-n (PID ..., w1=..., w2=...): TYPE_PARAM_SET consumed,
  nothing published (row acks k/8; img-set acks a/b/c/d)`. The heartbeat
  suffix is `img-set acks a/b/c/d trips t`. A queued-entry scan line names the
  first `dst 0x90030001, len 12` entry.

---

## 4. Implementation

`emulators/qemu-a6700/hw/arm/sony-a6700.c` (AP machine only):

* **Property** `cp-img-set-ack` (boolean, default off via `g_new0` state and an
  untouched `instance_init`), hard error without `cp-peer=on`, stage < 3
  warning, `cp->img_set_ack = ms->cp_img_set_ack`, and a
  `object_class_property_set_description` naming the exact shape.
* **Classifier**: a new `case A6700_CP_IMG_SET_QID:` (`0x90030001U`) in
  `a6700_cp_classify`'s `switch (r->dst)`, after the `0x92840747` block and
  before `default`. Flag off or stage < 3 assigns the unchanged
  `destination not in the allow-list`; otherwise the exact-row matcher runs,
  the per-row bound is checked, and `A6700_CP_ACT_IMG_SET` is returned.
* **Matcher** `a6700_cp_img_set_row()`: the common predicate plus the table
  scan (`pid`, `w1`, `w2`). `len 12` caps `rawlen` at the whole body, so the
  match is byte-exact with no AP DRAM re-read.
* **Row table** `a6700_cp_img_set_rows[4]` with the four rows of section 3.2
  and a per-row `bound_why` tripwire string.
* **Publisher**: no new publisher. The act is deliberately absent from the
  single `need_msg` list; the shared ack block publishes the LOW ack, the
  per-row counter/log runs, and the shared head advance completes the
  iteration.
* No other file in the machine changed; `sony-a6700-cp.c`, `a6700_run.py`,
  `a6700_cp_run.py` and `a6700_link_harness.py` were not touched.

---

## 5. Exact commands

```
cd "$(git rev-parse --show-toplevel)"   # run every command below from the repository root

# build (one shell invocation, serialized on the build lock)
LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done; \
  trap 'rmdir "$LOCK"' EXIT; \
  sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"; \
  ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64

# snapshot (full sha256 ee2b7c86ba83aaa3cf4570d5da35887b95e36bbd657bccc251c691f1c55b02bb)
cp "$HOME/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64" \
   artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-ee2b7c86

# focused tests (the full suite is reserved for the final-verification agent)
$HOME/qemu-a6700-build/venv/bin/python -m unittest \
  tests.test_a6700_cp_img_ack tests.test_a6700_cp_adf_async \
  tests.test_a6700_cp_adf_reply tests.test_a6700_cp_seq_reply \
  tests.test_a6700_cp_dmm_reply -q

# the one boot: the E9271 stage-3 set (display-scanout omitted = off) plus
# cp-img-set-ack=on
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img \
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-ee2b7c86 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/run-cp-img1 --machine-opts \
  gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,cp-opt-reply=on,cp-capid-reply=on,cp-capidtbl-reply=on,cp-seq-reply=on,cp-dmm-reply=on,cp-osd-reply=on,cp-icdt-reply=on,cp-adf-016a-reply=on,cp-dmatx=on,cp-adf-async=on,cp-img-set-ack=on \
  --timeout 180 --keep-big-logs

# hashes
shasum -a 256 emulators/qemu-a6700/hw/arm/sony-a6700.c \
    tests/test_a6700_cp_img_ack.py \
    artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-ee2b7c86 \
    artifacts/a6700-boot/analysis/run-cp-img1/model.log \
    artifacts/a6700-boot/analysis/run-cp-img1/uart0.log \
    artifacts/a6700-boot/analysis/run-cp-img1/summary.json \
    artifacts/a6700-boot/analysis/run-cp-img1/summary.txt \
    artifacts/a6700-boot/analysis/run-cp-img1/gates.json
```

Build: clean, only `sony-a6700.c`/`sony-a6700-cp.c` recompiling and the link
(the `.cp.c` object is another agent's already-present change; this round
touched only `sony-a6700.c`). No foreign QEMU was killed; the run used its own
process group.

---

## 6. Run table

One run, fresh qcow2 overlay, the E9271 option set plus `cp-img-set-ack=on`,
`--timeout 180 --keep-big-logs`.

| Run | Binary | Change under test | End state | Draws |
| --- | --- | --- | --- | --- |
| `run-cp-img1` | `ee2b7c86` | the new `cp-img-set-ack` property | `IMG-0`/`IMG-2`/`IMG-3` acked once each, head `5 -> 6 -> 7 -> 8`, next freeze on `0x92840747` cmd `0x0159` (cp-seq tripwire), `img-set acks 1/0/1/1 trips 0` to the end | 1 |

Acceptance facts (`run-cp-img1`, wall 180.0 s, ended by the wall timeout with
the guest alive, `gate_reached: cp-reply`, `stall_verdict: running`,
`last_uart_line: [UDTR_MEDIA] end`, 454 UART lines, 672 model-log lines):

| Item | Value |
| --- | --- |
| cp lines | 494 `a6700-cp:` lines |
| ring | `head=8` from the third imaging ack to the end of the run; `tail` grows to 53 |
| counters at t=60.0 s | acks 70, msgs 16, absorbed 16, refused 32 |
| new counters | `img-set acks 1/0/1/1 trips 0` in every heartbeat t=30.0 s .. t=65.0 s |
| arrivals with `dst=0x90030001` | 3 (idx 5 `IMG-0`, idx 6 `IMG-2`, idx 7 `IMG-3`); no `IMG-1` |
| imaging acks | 3 (`model.log:502`, `520`, `522`) with the three row lines `503`, `521`, `523` |
| `0x1118` completion | 1, published `model.log:500`, retired `model.log:507` |
| GPE draws | 1 (`model.log:449`) |
| UART error markers | 0 `wait for L0 timeout`, 0 `aspmctrl.c` BUG, 0 `nobody cared`, 0 `unknown cate`/`unknown msg` |

Decisive model-log lines (`run-cp-img1`, line numbers exact):

```
497  a6700-cp: IMG request (dst 0x90030001, len 12) queued: ch 0 mode 0
     pending slot 1 (idx 5, head=4 tail=6) src=0x80020002; cp-img-set-ack=on
499  a6700-cp: arrival ch 0 mode 0 idx 5: dst=0x90030001 len=12
     src=0x80020002 pay16: 05 00 b8 40 00 00 00 00 00 00 00 00
502  a6700-cp: peer ack ch 0 mode 0: dst=0x90030001 len=12 src=0x80020002
     w0=0x40b80005 w1=0x00000000 status 0 (acks 68, head 5->6)
     (img-set: send-only PID set, ack only; CP-side store not modelled)
503  a6700-cp: img-set ack IMG-0 (PID 0x40b8, w1=0x00000000 w2=0x00000000):
     TYPE_PARAM_SET consumed, nothing published (row acks 1/8;
     img-set acks 1/0/0/0)
509  a6700-cp: arrival ch 0 mode 0 idx 6: dst=0x90030001 len=12
     src=0x80020002 pay16: 05 00 2a 40 01 00 00 80 01 00 00 00
510  a6700-cp: arrival ch 0 mode 0 idx 7: dst=0x90030001 len=12
     src=0x80020002 pay16: 05 00 af 40 00 00 00 00 00 00 00 00
520  a6700-cp: peer ack ch 0 mode 0: dst=0x90030001 len=12 src=0x80020002
     w0=0x402a0005 w1=0x80000001 status 0 (acks 69, head 6->7)
     (img-set: send-only PID set, ack only; CP-side store not modelled)
521  a6700-cp: img-set ack IMG-2 (PID 0x402a, w1=0x80000001 w2=0x00000001):
     TYPE_PARAM_SET consumed, nothing published (row acks 1/8;
     img-set acks 1/0/1/0)
522  a6700-cp: peer ack ch 0 mode 0: dst=0x90030001 len=12 src=0x80020002
     w0=0x40af0005 w1=0x00000000 status 0 (acks 70, head 7->8)
     (img-set: send-only PID set, ack only; CP-side store not modelled)
523  a6700-cp: img-set ack IMG-3 (PID 0x40af, w1=0x00000000 w2=0x00000000):
     TYPE_PARAM_SET consumed, nothing published (row acks 1/8;
     img-set acks 1/0/1/1)
524  a6700-cp: cp-seq TRIPWIRE ch 0 mode 0 head=8 tail=17 dst=0x92840747
     len=10 src=0x81cf61d0 w0=0x0159200d w1=0x8001000a: SEQ 0x92840747: not
     the adf_set_hdmi_format 0x032f row (data-returning, DMM-coupled,
     send-only and other cmds are not modelled) (trips 1); no ack, no reply,
     request stays queued; payload PA 0x4081fe780 first 10 bytes:
     0d 20 59 01 0a 00 01 80 07 00
544  a6700-cp: peer heartbeat virtual t=30.0 s: acks 70 msgs 16 absorbed 16
     refused 1 shadow head=8 tail=17 bells 48 pulls 16 dmm allocs 2 trips 0
     opt replies A 1 B 1 trips 0 capid replies 1 trips 0 capidtbl replies 1
     trips 0 seq replies 1/1 trips 1 osd replies 1 acks 1 trips 0 icdt
     replies 1 trips 0 adf-016a replies 1 trips 0 adf async replies 1 trips 0
     img-set acks 1/0/1/1 trips 0 ctransfers 1 bytes 0x140000 dmatx trips 0
665  a6700-cp: peer heartbeat virtual t=60.0 s: acks 70 msgs 16 absorbed 16
     refused 32 shadow head=8 tail=48 ... img-set acks 1/0/1/1 trips 0
```

Line 502 is the LOW ack of `IMG-0` with `head 5->6`; line 503 is the per-row
receipt, in that order. The same pair repeats for `IMG-2` (`520`/`521`,
`head 6->7`) and `IMG-3` (`522`/`523`, `head 7->8`). Line 524 is the next
boundary and the head does not move again. Refusal/tripwire cadence at head 8
is 1/2/4/8/16/32 (`seq trips` = 1, 2, 4, 8, 16, 32 at the printed lines).

The queue behind head 8, from the one-time full pending dump at
`model.log:525-533`: idx 8 `0x92840747` len 10 `0x0159`, idx 9 `0x92840747`
len 40 `0x014c`, idx 10/11 `0x92a208fc` len 96, idx 12/13 `0x9092083f`, idx 14
`0x92840747` len 10 `0x013d`, idx 15/16 `0x9092083f`.

Everything before the imaging block keeps the E9267/E9271 counts: `dmm allocs
2`, `opt A 1 B 1`, `capid replies 1`, `capidtbl replies 1`, `seq replies 1/1`,
`osd replies 1 acks 1`, `icdt replies 1`, `adf-016a replies 1`, `adf async
replies 1`, queue-5 `ctransfers 1 bytes 0x140000`. The three extra acks over
E9267's 67 are exactly the three imaging acks; no earlier class changed.

---

## 7. Tests

`tests/test_a6700_cp_img_ack.py` (new, 19 tests, source-level like the other CP
reply modules):

* property is a boolean, default off, hard error without `cp-peer`, stage-3
  only, flag reaches the stub, stage note present, and the description names
  the exact shape;
* every matcher field pinned (`dst`, `len`, `rawlen`, `src`, the
  `w0 & 0xFFFF == 0x0005` type test, the table scan on `pid`/`w1`/`w2`), with
  no mask instead of compare and no AP DRAM re-read;
* a Python transcription of the matcher accepts the live 12-byte request and
  each of the four row bodies, rejects a single-byte mutation at every offset
  except `+0x08` bit 0 (which is exactly `IMG-1`), rejects `TYPE_PARAM_NOTIFY`,
  a wrong `IMG-2` `w2`, lengths 11/13, a different destination and a different
  or zero source;
* the row table has exactly the four rows in order with their `pid`/`w1`/`w2`;
* ack-only action: the act exists, is absent from the single `need_msg` list,
  has no reply builder and no reply length, and the ack line names the class;
* ordering: ack write -> per-row counter -> per-row log -> head advance, with
  exactly one head-advance site and one counter increment;
* unknown shape and the per-row bound are named tripwires that `break` before
  the return; the tripwire log precedes any ack and names `w2`;
* scan line and heartbeat suffix are flag-gated;
* flag-off: the branch assigns the byte-identical generic refusal, the
  `default:` arm still refuses everything else, there is one imaging case and
  no `0x90030001` row in the seq reply table.

Focused results:

| Module | Result |
| --- | --- |
| `tests.test_a6700_cp_img_ack` | `Ran 19 tests ... OK` |
| `tests.test_a6700_cp_adf_async` | `Ran 19 tests ... OK` |
| `tests.test_a6700_cp_adf_reply` | `Ran 15 tests ... OK` |
| `tests.test_a6700_cp_seq_reply` | `Ran 24 tests ... OK` |
| `tests.test_a6700_cp_dmm_reply` | `Ran 15 tests ... OK` |
| combined | `Ran 92 tests in 0.076s ... OK` |

The full suite was not run in this round by instruction; the final-verification
agent owns it.

---

## 8. E9270 acceptance rows, measured

| # | E9270 row | This run |
| --- | --- | --- |
| `A1` | one `peer ack ... dst=0x90030001 len=12 src=0x80020002 w0=0x40b80005 w1=0 status 0 (acks N, head 5->6)` | `model.log:502`, exact |
| `A2` | no `replied ...` whose reply qid is `0x80020002` | 0 lines (grep) |
| `A3` | no `absorbed AP receive-ack ... dst=0x80020002` | 0 lines (grep) |
| `A4` | heartbeat `img-set ... acks 1 trips 0`, `msgs` unchanged | `img-set acks 1/0/1/1 trips 0`, `msgs 16` (same as E9267) |
| `A5` | head after the ack is 6; next is `IMG-2`'s ack (`0x402a`) or a refusal at idx 6, never a second `0x40b8` | head `6 -> 7` on `IMG-2` (`model.log:520`), then `7 -> 8` on `IMG-3`, no repeat of `IMG-0` |
| `A6` | 0 UART markers | 0/0/0/0 |
| `A7` | flag-off keeps the byte-identical refusal | pinned by the new test module; no second boot (E9267/`run-cp-adfasync2/model.log:501` is the reference text) |
| `A8` | mutated body / `src != 0x80020002` / len 11/13 / 9th repeat -> named tripwire, no ack | pinned by the new test module; no live trip occurred because every present imaging row matched |

`A5` is the decisive row: the head advanced by exactly the acked imaging
descriptors, and the row at the new head is the predicted `0x92840747`
`0x0159` shape, not another copy of `0x40b8`.

---

## 9. What remains unproven

1. **[I] Flag-off byte identity.** No flag-off boot was run this round. The
   argument is the single new case whose flag-off branch assigns the identical
   refusal text, plus the new test pins, plus the E9267 receipt that shows the
   same request refused with that text.
2. **[U]/[A] `IMG-1` (`0x40b8` with `w2 = 1`).** Decoded from
   `sequence_display_setup::run()` but not present in this boot; its exact
   matcher is pinned by tests only.
3. **[U] Row order in a re-run.** This run shows `IMG-2`/`IMG-3` at idx 6/7 and
   the ADF `0x0159` row at idx 8; E9270 section 9 predicted the reverse order
   for idx 7/8. The identity of the three rows and of the next boundary is
   unchanged, but the queue order is an observation of this boot, not a
   contract.
4. **[U] The CP-side `TYPE_PARAM_SET` store.** E9270 section 6.2 keeps the
   store at `param_base+0x40b8` as [I]; the model does not emulate CP internals,
   so the ack is a stated non-effect, not a fabricated one.
5. **[A] The per-row bound of 8.** A choice, not a measurement; no legitimate
   `display_setup` re-run occurred in this run (`row acks 1/8` for every row).
6. **[U] Whether the real CP ever answers `0x90030001`.** No AP waiter and no
   decoded CP reply exist; nothing on this path would change if one appeared.
7. **[O] No second draw and no pixels.** The frame is still the single
   640x480 transparent clear, so no capture run was started and no image is
   claimed.

---

## 10. Next boundary

**[O] idx 8: `dst=0x92840747 len=10 src=0x81cf61d0
w0=0x0159200d w1=0x8001000a`**, body `0d 20 59 01 0a 00 01 80 07 00`
(`model.log:524`). It is the first row after the imaging block and is currently
a `cp-seq TRIPWIRE`: the seq reply table's two rows (`0x032f`/`0x0102`) do not
cover it. The head does not move for the rest of the run.

Behind it (`model.log:525-533`):

1. idx 9 `0x92840747` cmd `0x014c`, len 40, `src 0x81cf61d0`, body
   `0d 20 4c 01 28 00 01 80 07 01 01 00 ...`;
2. idx 10/11 `0x92a208fc` len 96 (already has an ack-only row);
3. idx 12/13 `0x9092083f` len 8/36 (already acked by the existing broad row);
4. idx 14 `0x92840747` cmd `0x013d`, len 10, `src 0x81cf61cd`,
   body `0d 20 3d 01 0a 00 01 80 00 01`;
5. idx 15/16 `0x9092083f` len 8/36.

None of these rows is modelled in this round. If a second draw appears in a
later run, the next step is a capture run; this round produced none, so none
was started (per the round's instruction).
