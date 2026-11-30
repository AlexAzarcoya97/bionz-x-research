# E9275 - ILCE-6700 opt-in `cp-adf-status-reply` acks `0x0159`, answers `0x014c` and `0x013d` with the 12-byte status-0 reply, and advances the boot head 8 -> 18 in one run; the next boundary is the `0x92840747` cmd `0x011a` row

Date: 2026-11-30. Simulator only, in the `feat/a6700-cp-sim-e9245`
checkout: no camera, USB, SD, host `/dev/mem` or service mode, no Ghidra write
or re-analysis. Two observer-free QEMU boots (no gdbstub, no monitor, no
stepping; the runner passes `-monitor none`): `run-cp-adfstatus1` is the first
receipt of the new property and it FAILED open on a co-existing row, so it is
kept as a failed receipt; `run-cp-adfstatus2` is the acceptance receipt after
the one gate fix that receipt forced. Follows E9273 (the decoded three
`0x92840747` status rows and their implementation contract), E9274 (the
`cp-img-set-ack` receipt this round starts from) and E9267 (the `0x0118`
completion that opened the queue).

Labels: **[O]** observed in bytes, disassembly/decompile, the machine source or
a recorded guest log; **[I]** inference from [O] facts; **[A]** a chosen value,
not derived; **[U]** unknown.

---

## 1. Result in brief

1. **[O] The property is implemented.** `cp-adf-status-reply` is a new opt-in
   boolean machine property (default off, hard error without `cp-peer=on`,
   stage 3 only). With it on, three exact `0x92840747` rows are classified
   inside the existing `case A6700_CP_SEQ_HDMI_QID: case A6700_CP_ADF_QID:`
   block, after the `0x016a` and `0x0118` gates and before the `cp-seq`
   dispatch: `ST1` `0x0159` (send-only, ack only), `ST2` `0x013d` and `ST3`
   `0x014c` (status-only waits, ack + 12-byte reply).

2. **[O] The head advances through all three rows, plus the two hidden
   repeats, in one run.** In `run-cp-adfstatus2` (binary `2f89ef55`) the head
   goes `8 -> 9` on `ST1` (ack only, no reply), `9 -> 10` on the first `ST3`
   (ack + reply), `14 -> 15` on `ST2` (ack + reply), and `17 -> 18` on the
   second `ST3` the same caller emits with a byte-identical body (ack + reply).
   The counters end at `adf-status acks 1/1/2 replies 3 trips 0`.

3. **[O] Each reply was consumed by the AP's own receive-ack on the
   descriptor's scoped qid.** `absorbed AP receive-ack ... dst=0x81cf61d0` (two
   of the `ST3` replies) and `dst=0x81cf61cd` (the `ST2` reply), payload pulled
   in every case. No `unknown cate` / `unknown msg` line appears.

4. **[O] The first receipt failed and forced a contract correction.** With the
   first binary (`20b3141f`) the gate treated EVERY `0x92840747` shape it did
   not match as its own tripwire. In `run-cp-adfstatus1` the `0x032f`
   `adf_set_hdmi_format` row - still owned by `cp-seq-reply` - was the ring
   head at slot 52, so the new gate refused it with `cp-adf-status TRIPWIRE`
   and froze the whole boot at head 52 (0 drawing, 0 imaging acks, 0 DMM
   allocs, `refused` 43). That is a regression of E9271's option set, not a
   property of the new rows. The gate now trips only on a malformed variant of
   its own three rows (the row's command word, and for `ST3` its length);
   every other `0x92840747` shape keeps the verdict of the pipeline behind the
   gate (`cp-seq`, the dmm-gated ADF message, the generic refusal). This
   **corrects** E9273 section 10.2 ("anything else on `0x92840747` ... is a
   named tripwire"), which did not consider the co-enabled `cp-seq-reply` rows.

5. **[O] The next boundary is the `0x92840747` cmd `0x011a` row, len 14,
   `src 0x81cf61cd`, body `0d 20 1a 01 0e 00 01 80 01 0e 00 0e 06 00`, at head
   18.** It is a `cp-seq TRIPWIRE` (no ack), exactly as E9273 section 11
   predicted. Behind it: the third `ST3` (idx 19, len 40), the cmd-4 row
   `0x912503D0` (idx 20) and 1504-byte `0x92B4086F` rows (idx 21+).

6. **[O] No second draw and no pixels.** The GPE draw count is 1
   (`draw #1 fill16 op=0xe1 640x480 dst=0x38fb4100`, `model.log:450`), the same
   single transparent clear as E9216/E9259/E9267/E9274. Nothing on the display
   path changed, so no capture run was started and no image is claimed.

7. **[O] No regressions in the earlier rows.** The `0x032f`/`0x0102` seq
   replies (1/1), the `0x016a` reply, the icdt `0x2a` resolve, the OSD
   `0x2001`/`0x2002` rows, the DMM allocations (2), the OPT A/B replies, the
   CAPID/CAPIDTBL replies, the SGDMA seq rows, the `0x0118` completion and the
   queue-5 transfer (`ctransfers 1 bytes 0x140000`) all keep their E9274
   counts. The UART has zero `wait for L0 timeout`, zero `kernel BUG at
   drivers/misc/pciedma/aspmctrl.c`, zero `irq 198: nobody cared` and zero
   `unknown cate`/`unknown msg` lines.

8. **[I] Flag-off behaviour is unchanged.** The new gate is a single
   `if (s->adf_status_reply && s->stage >= 3 && r->dst == A6700_CP_ADF_QID)`
   placed before the unchanged `cp-seq` gate, and no other branch gained a
   condition or a byte. With the flag off the same rows keep the E9274 verdict
   (`cp-seq TRIPWIRE` for `0x0159`/`0x013d`-family shapes, `SEQ` replies for
   `0x032f`/`0x0102`). No flag-off boot was run this round (one receipt per
   change); the claim is the code structure plus the new test pins.

---

## 2. Inputs, identities and hashes

| Input / output | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/analysis/usr_full/lib/appFw.so` (89,027,992 B) | `e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3` |
| `artifacts/a6700-boot/emmc-full-live2.img` (qcow2 backing file) | `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8` |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (after this change) | `ace66cfab4866ef89477cb0e9598acdbd9c5a809ffc8603e22d24574f415ad2a` |
| `tests/test_a6700_cp_adf_status.py` (new) | `793641d527de6580ba9d1801afe26a81a5d69a105e112b157941de6faa9d7ab8` |
| `tests/test_a6700_cp_seq_reply.py` (one pin updated) | `d4a5b43b9814e1b44c74035b1a3d3118de21918e64ebdfb40ba0c95ed398ca1e` |
| QEMU binary of `run-cp-adfstatus1` (first, failed gate) | `20b3141f13ca7a718a20c40fb78d1ba5ac074fe372716226c2e7cf45d46d24cf` |
| `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-20b3141f` | same |
| QEMU binary of `run-cp-adfstatus2` (acceptance) | `2f89ef5513d568903a7dd76dc4cee016aa1c18b33ba583d3e60c4763ac1cc2ec` |
| `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-2f89ef55` | same |
| `run-cp-adfstatus1/model.log` | `22ee7765b85fe49f8b57d88666474637e4314dba91024da3694793317e6011fd` |
| `run-cp-adfstatus1/summary.json` | `a188be5b545805c86324c3fcd6b0578f21efb105a94d915a7c6852146473c2ed` |
| `run-cp-adfstatus2/model.log` | `4a2f9d5fc54767a409092e544af4e70a20846805348412fd5269ae55e0136b84` |
| `run-cp-adfstatus2/uart0.log` | `3d66f6657e9dba1bf163424710993b5782e7a5f9fe4abeaeb088138676f60592` |
| `run-cp-adfstatus2/summary.json` | `79d72b5fc604478c1d25659654297a06abd6c9d378df8cbd133edcba9aaedc67` |
| `run-cp-adfstatus2/summary.txt` | `90fe40b2c009eda01d04f83b8eb5642f1341c9efeeec3e707bc146c86beb230e` |
| `run-cp-adfstatus2/gates.json` | `e5d8644efefb2f31b3c4a1cdc08b159504990dd4288cd0d2a5620ce64828c8a7` |
| `docs/evidence/9273-a6700-adf-rows-0159-013d-014c.md` | the contract this round implements |
| `docs/evidence/9274-a6700-img-set-ack.md` | the receipt that froze on this head |

`run-cp-adfstatus2/uart0.log` is byte-identical to
`run-cp-img1/uart0.log` (`3d66f665...`): the guest UART content up to the run's
end is the same, i.e. the new property changed only CP-side model traffic, not
any guest-visible UART line.

---

## 3. The contract that was implemented (E9273 sections 9 and 10, re-stated)

### 3.1 Rows [O]

Common predicate: `dst == 0x92840747`, plus the exact fields below. `raw` holds
`min(len, 32)` payload bytes (`sony-a6700.c`, `a6700_cp_classify`), so the match
is byte-exact with no AP DRAM re-read.

| Row | Predicate | Action |
| --- | --- | --- |
| `ST1` | `len == 10`, `rawlen >= 10`, `w0 == 0x0159200D`, `w1 == 0x8001000A`, `raw[8] == 0x07`, `raw[9] == 0x00` | ack only (`A6700_CP_ACT_ADF_STATUS_ACK`) |
| `ST2` | `len == 10`, `rawlen >= 10`, `w0 == 0x013D200D`, `w1 == 0x8001000A`, `raw[8] == 0x00`, `raw[9] == 0x01` | ack + 12-byte reply (`A6700_CP_ACT_ADF_STATUS`) |
| `ST3` | `len == 40`, `rawlen >= 32`, `w0 == 0x014C200D`, `w1 == 0x80010028`, `raw[8..0x0a] == 07 01 01`, `raw[0x0b..0x0f] == 0`, `raw[0x10..0x13] == 80 02 e0 01`, `raw[0x14..0x1f] == 0` | ack + 12-byte reply |

`ST3`'s `+0x20..+0x27` (`03 00*7`) is outside the 32-byte window and is never
re-read; the first 32 bytes already pin the case-0 branch uniquely (E9273
section 7.1). A `ST2`/`ST3` match with `src == 0` is a named tripwire; `ST1`
cannot occur with `src 0` (the send-only helper always stamps a fresh scoped
qid) and is acked normally.

### 3.2 Reply layout and value sources

12 bytes to `r->src`, `src = 0x92840747`, `memset` first; only `+0x08` is
written:

| Off | Width | Value | Label |
| --- | --- | --- | --- |
| `+0x00` | u16 | `0x0000` | [A] unread (no class/command echo) |
| `+0x02` | u16 | `0x0000` | [A] unread |
| `+0x04` | u16 | `0x0000` | [A] unread; the AP never checks a reply length |
| `+0x06` | u16 | `0x0000` | [A] unread |
| `+0x08` | u32 | `0x00000000` | [A] "CP accepted"; mapper A `0 -> 0`; the only word read |

Wire bytes: `00 00 00 00 00 00 00 00 00 00 00 00`. Nothing is echoed from the
request and no CP-side value is invented.

### 3.3 Ordering, dedupe and bounds

* Ordering: shared LOW ack first (verbatim descriptor, `+0x14 = 0`), then the
  HIGH reply for `ST2`/`ST3`. `ST1` publishes only the ack.
* Dedupe: the single `cp_head_hi` advance per consumed descriptor, after both
  writes succeed. The model never dedupes on bytes, so the byte-identical
  `ST3` repeats the same caller emits (`sel 2` and `sel 4`) are separate heads;
  the receipt shows two of them consumed and a third still queued.
* Bound [A]: `A6700_CP_ADF_STATUS_BOUND = 8` per row through three separate
  counters; the 9th exact match of a row is a named tripwire with no ack.
* Tripwire: only a malformed variant of one of the three rows (same row
  command word, and for `ST3` the same length) is a `cp-adf-status TRIPWIRE`.
  Every other `0x92840747` shape keeps the verdict of the gate chain behind it.
  This is the correction forced by `run-cp-adfstatus1` (section 5).
* Logging: the shared ack line carries the generic suffix for `ST1` and no
  suffix for the two reply rows; a per-row `adf-status ack <row> (cmd, len)`
  line follows, then for `ST2`/`ST3` a `replied ADF status 0x<cmd>` line with
  the 12 bytes, the reply qid and the running counters. The heartbeat suffix
  is `adf-status acks a/b/c replies r trips t`.

---

## 4. Implementation

`emulators/qemu-a6700/hw/arm/sony-a6700.c` (AP machine only):

* **Property** `cp-adf-status-reply` (boolean, default off via `g_new0` state
  and an untouched `instance_init`), hard error without `cp-peer=on`, stage < 3
  warning, `cp->adf_status_reply = ms->cp_adf_status_reply`, and an
  `object_class_property_set_description` naming the exact shape.
* **Gate**: inside `case A6700_CP_SEQ_HDMI_QID: case A6700_CP_ADF_QID:`,
  after the `0x016a` gate and the `0x0118` gate, before
  `if (s->seq_reply && s->stage >= 3)`. Condition:
  `s->adf_status_reply && s->stage >= 3 && r->dst == A6700_CP_ADF_QID`.
* **Matcher** `a6700_cp_adf_status_row()`: the three exact predicates of
  section 3.1, no masks, no `a6700_cp_read`, `const A6700CpReq *`.
* **Family test** `a6700_cp_adf_status_family()`: command word (and, for
  `ST3`, length) only; used solely to decide whether a rejected body is this
  property's tripwire.
* **Row table** `a6700_cp_adf_status_rows[3]` with `name`, `bound_why`, `cmd`,
  `len`, `replies`.
* **Reply builder** `a6700_cp_adf_status_build_reply()`: `memset` + one
  `stl_le_p(out + 0x08, 0)`.
* **Publisher**: `A6700_CP_ACT_ADF_STATUS` joins the single `need_msg` list and
  the single build/log chains (`m->len = 12`, `m->src = 0x92840747`,
  `m->dst = r.src`). `A6700_CP_ACT_ADF_STATUS_ACK` deliberately stays out of
  `need_msg`, so the ack-only row reserves no message buffer.
* **Counters**: `adf_status_acks[3]` (per row, 0..8), `adf_status_replies`,
  `adf_status_trips`; first trip of each why-class logged.
* **Scan line**: one flag-gated line for the first queued
  `dst 0x92840747, len 10 or 40` entry, named by descriptor only.
* **Heartbeat**: ` adf-status acks %u/%u/%u replies %u trips %u`, flag-gated.
* No other file in the machine changed; `sony-a6700-cp.c`, `a6700_run.py`,
  `a6700_cp_run.py` and `a6700_link_harness.py` were not touched.

---

## 5. The failed first receipt and the gate correction

`run-cp-adfstatus1` (binary `20b3141f`) ran the E9274 option set plus
`cp-adf-status-reply=on`. Its head reached slot 52 on a `0x92840747` len 10
`w0=0x032F200D` row - the `adf_set_hdmi_format` row that `cp-seq-reply` owns -
and the first version of the gate refused it:

```
415  a6700-cp: ADF status request (dst 0x92840747, len 10) queued: ...
417  a6700-cp: cp-adf-status TRIPWIRE ... w0=0x032f200d w1=0x8001000a ...
     ADF status 0x92840747: not one of the 0x0159 / 0x013d / 0x014c status
     rows (every other 0x92840747 shape is not modelled) (trips 1); no ack,
     no reply, request stays queued
```

The head did not move again: `acks 52`, `refused 43`, `seq replies 0/0`,
`img-set acks 0/0/0/0`, `dmm allocs 0`, `adf-status acks 0/0/0`, 0 GPE draws.
That is a full stall of the E9271 boot, caused by one property stealing another
property's row. E9273 section 10.2 assumed the `0x032f` row had already been
consumed before these rows appear (true in `run-cp-img1`, where it sat at a low
slot); this boot shows it can still be the head.

Fix: the gate now trips only for a body that carries one of the three rows' own
command words (`0x0159`/`0x013d` len 10, `0x014c` len 40). Any other
`0x92840747` shape falls through to the unchanged `cp-seq` / ADF / generic
chain. `run-cp-adfstatus2` is the acceptance receipt of that rule: the
`0x032f` row gets its normal `SEQ adf_set_hdmi_format` reply at slot 52 and the
boot continues to the rows this record is about.

The failed receipt and its binary are preserved.

---

## 6. Exact commands

```
cd "$(git rev-parse --show-toplevel)"   # run every command below from the repository root

# build (one shell invocation, serialized on the build lock)
LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done; \
  trap 'rmdir "$LOCK"' EXIT; \
  sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"; \
  ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64

# snapshots (full sha256 in section 2)
cp "$HOME/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64" \
   artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-20b3141f   # first gate
cp "$HOME/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64" \
   artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-2f89ef55   # family rule

# focused tests (the full suite is reserved for the final-verification agent)
$HOME/qemu-a6700-build/venv/bin/python -m unittest \
  tests.test_a6700_cp_adf_status tests.test_a6700_cp_adf_async \
  tests.test_a6700_cp_adf_reply tests.test_a6700_cp_seq_reply \
  tests.test_a6700_cp_dmm_reply tests.test_a6700_cp_img_ack -q

# the one boot (binary 2f89ef55): the E9274 option set plus cp-adf-status-reply=on
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img \
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-2f89ef55 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/run-cp-adfstatus2 --machine-opts \
  gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,cp-opt-reply=on,cp-capid-reply=on,cp-capidtbl-reply=on,cp-seq-reply=on,cp-dmm-reply=on,cp-osd-reply=on,cp-icdt-reply=on,cp-adf-016a-reply=on,cp-dmatx=on,cp-adf-async=on,cp-img-set-ack=on,cp-adf-status-reply=on \
  --timeout 180 --keep-big-logs

# the failed first receipt used the same command with binary 20b3141f and
# rundir artifacts/a6700-boot/analysis/run-cp-adfstatus1

# hashes
shasum -a 256 emulators/qemu-a6700/hw/arm/sony-a6700.c \
    tests/test_a6700_cp_adf_status.py tests/test_a6700_cp_seq_reply.py \
    artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-20b3141f \
    artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-2f89ef55 \
    artifacts/a6700-boot/analysis/run-cp-adfstatus1/model.log \
    artifacts/a6700-boot/analysis/run-cp-adfstatus2/model.log \
    artifacts/a6700-boot/analysis/run-cp-adfstatus2/uart0.log \
    artifacts/a6700-boot/analysis/run-cp-adfstatus2/summary.json \
    artifacts/a6700-boot/analysis/run-cp-adfstatus2/summary.txt \
    artifacts/a6700-boot/analysis/run-cp-adfstatus2/gates.json
```

Build: clean; only `sony-a6700.c`/`sony-a6700-cp.c` recompiled and the link
(the `.cp.c` object is another agent's already-present change; this round
touched only `sony-a6700.c`). No foreign QEMU was killed; each run used its own
process group and its own qcow2 overlay.

---

## 7. Run table

Both runs use a fresh qcow2 overlay, the E9274 option set plus
`cp-adf-status-reply=on`, `--timeout 180 --keep-big-logs`.

| Run | Binary | Change under test | End state | Draws |
| --- | --- | --- | --- | --- |
| `run-cp-adfstatus1` | `20b3141f` | first gate: every non-matching `0x92840747` shape is a `cp-adf-status` tripwire | the `0x032f` seq row at slot 52 is stolen and tripped; head frozen at 52, `refused 43`, `adf-status acks 0/0/0 trips 43`, 0 imaging acks, 0 DMM allocs, no seq replies | 0 |
| `run-cp-adfstatus2` | `2f89ef55` | the family rule (tripwire only for this property's own commands) | `0x032f` gets its seq reply; `ST1` acked, first `ST3` acked+replied (`8 -> 9 -> 10`), `ST2` acked+replied (`14 -> 15`), second `ST3` acked+replied (`17 -> 18`); frozen on the `0x011a` row at head 18; `adf-status acks 1/1/2 replies 3 trips 0` | 1 |

Acceptance facts (`run-cp-adfstatus2`, wall 180.1 s, ended by the wall timeout
with the guest alive at guest t~30 s, `gate_reached: cp-reply`,
`stall_verdict: running`, `last_uart_line: [UDTR_MEDIA] end`, 454 UART lines,
575 model-log lines, 397 `a6700-cp:` lines):

| Item | Value |
| --- | --- |
| ring | `head=18` from the second `ST3` ack to the end; `tail` grows to 24 |
| counters at t=30.0 s (last heartbeat) | acks 80, msgs 19, absorbed 19, refused 2 |
| new counters | `adf-status acks 1/1/2 replies 3 trips 0` |
| `ST1` `0x0159` | 1 ack, 0 replies (`model.log:525-526`), head `8 -> 9` |
| first `ST3` `0x014c` | 1 ack, 1 reply to `0x81cf61d0` (`527-529`), head `9 -> 10` |
| `ST2` `0x013d` | 1 ack, 1 reply to `0x81cf61cd` (`534-536`), head `14 -> 15` |
| second `ST3` `0x014c` (byte-identical) | 1 ack, 1 reply to `0x81cf61d0` (`547-549`), head `17 -> 18` |
| replies absorbed by the AP | 3 (`541` `0x81cf61d0`, `546` `0x81cf61cd`, `556` `0x81cf61d0`), all `payload pulled=1` |
| next boundary | `0x011a` len 14 at head 18, `cp-seq TRIPWIRE` (trips 1/2/4) |
| earlier rows | seq 1/1, `0x016a` 1, `0x0118` 1, img-set 1/0/1/1, opt A 1 B 1, capid 1, capidtbl 1, osd 1+1, icdt 1, dmm 2, ctransfers 1 / 0x140000 |
| GPE draws | 1 (`model.log:450`) |
| UART error markers | 0 `wait for L0 timeout`, 0 `aspmctrl.c` BUG, 0 `nobody cared`, 0 `unknown cate`/`unknown msg` |

Decisive model-log lines (`run-cp-adfstatus2`, line numbers exact):

```
415  a6700-cp: ADF status request (dst 0x92840747, len 10) queued: ...
     src=0x81cf61cc; cp-adf-status-reply=on        (the 0x032f row, scan only)
417  a6700-cp: peer ack ... dst=0x92840747 len=10 src=0x81cf61cc
     w0=0x032f200d w1=0x8001000a status 0 (acks 53, head 52->53)
418  a6700-cp: replied SEQ adf_set_hdmi_format ... (seq replies 1/0)
491  a6700-cp: peer ack ... w0=0x016a200d ... (acks 66, head 3->4)
501  a6700-cp: peer ack ... w0=0x0118200d ... (acks 67, head 4->5)
502  a6700-cp: replied ADF async 0x1118 completion ... (adf async replies 1)
504  a6700-cp: img-set ack IMG-0 ... (img-set acks 1/0/0/0)
522  a6700-cp: img-set ack IMG-2 ... (img-set acks 1/0/1/0)
524  a6700-cp: img-set ack IMG-3 ... (img-set acks 1/0/1/1)
525  a6700-cp: peer ack ch 0 mode 0: dst=0x92840747 len=10 src=0x81cf61d0
     w0=0x0159200d w1=0x8001000a status 0 (acks 71, head 8->9)
     [A] CP-side effect not modelled; message dropped after ack
526  a6700-cp: adf-status ack ST1 (cmd 0x0159, len 10): [A] CP-side effect
     not modelled; message dropped after ack (row acks 1/8; cp-adf-status
     acks 1/0/0 replies 0 trips 0)
527  a6700-cp: peer ack ... dst=0x92840747 len=40 src=0x81cf61d0
     w0=0x014c200d w1=0x80010028 status 0 (acks 72, head 9->10)
528  a6700-cp: adf-status ack ST3 (cmd 0x014c, len 40): status wait row:
     12-byte status-0 reply follows the shared publisher (row acks 1/8;
     cp-adf-status acks 1/0/1 replies 0 trips 0)
529  a6700-cp: replied ADF status 0x014c (reply qid 0x81cf61d0): message
     12 bytes {zero, status +8=0} to qid 0x81cf61d0 published (payload pool
     PA 0x600000000, ring tail 17, msgs 17, cp-adf-status acks 1/0/1
     replies 1)
534  a6700-cp: peer ack ... dst=0x92840747 len=10 src=0x81cf61cd
     w0=0x013d200d w1=0x8001000a status 0 (acks 77, head 14->15)
535  a6700-cp: adf-status ack ST2 (cmd 0x013d, len 10): status wait row: ...
     (cp-adf-status acks 1/1/1 replies 1 trips 0)
536  a6700-cp: replied ADF status 0x013d (reply qid 0x81cf61cd): message
     12 bytes {zero, status +8=0} to qid 0x81cf61cd published (payload pool
     PA 0x600001000, ring tail 18, msgs 18, cp-adf-status acks 1/1/1
     replies 2)
547  a6700-cp: peer ack ... dst=0x92840747 len=40 src=0x81cf61d0
     w0=0x014c200d w1=0x80010028 status 0 (acks 80, head 17->18)
548  a6700-cp: adf-status ack ST3 (cmd 0x014c, len 40): ... (row acks 2/8;
     cp-adf-status acks 1/1/2 replies 2 trips 0)
549  a6700-cp: replied ADF status 0x014c (reply qid 0x81cf61d0): message
     12 bytes {zero, status +8=0} to qid 0x81cf61d0 published (... msgs 19,
     cp-adf-status acks 1/1/2 replies 3)
550  a6700-cp: cp-seq TRIPWIRE ch 0 mode 0 head=18 tail=19 dst=0x92840747
     len=14 src=0x81cf61cd w0=0x011a200d w1=0x8001000e: SEQ 0x92840747: not
     the adf_set_hdmi_format 0x032f row ... (trips 1); no ack, no reply,
     request stays queued; payload PA 0x4081fe840 first 14 bytes:
     0d 20 1a 01 0e 00 01 80 01 0e 00 0e 06 00
560  a6700-cp: peer heartbeat virtual t=30.0 s: acks 80 msgs 19 absorbed 19
     refused 2 shadow head=18 tail=20 ... seq replies 1/1 trips 2 ... img-set
     acks 1/0/1/1 trips 0 adf-status acks 1/1/2 replies 3 trips 0 ctransfers
     1 bytes 0x140000 dmatx trips 0
```

Lines 525/526 are the `ST1` ack and its row receipt; there is no `replied`
line naming `0x0159` anywhere in the run. Lines 527/528/529 and 534/535/536 are
the ack -> row receipt -> reply order for the two wait rows, and 547/548/549
repeat it for the byte-identical second `ST3`. Line 550 is the next boundary.

The queue behind head 18, from the last refusal's pending dump:

1. idx 18 (head) `0x92840747` len 14, `src 0x81cf61cd`,
   `0d 20 1a 01 0e 00 01 80 01 0e 00 0e 06 00` - the `0x011a` row;
2. idx 19 `0x92840747` len 40, `src 0x81cf61d0`, the third byte-identical
   `ST3` (`sel 4`), unanswered;
3. idx 20 `0x912503D0` len 8, `src 0x811D61CF`, payload `04 00 00 00 ...`
   (the cmd-4 row an earlier gate would answer);
4. idx 21+ `0x92B4086F` len 1504, `src 0x00A1E057` (three arrived).

---

## 8. Tests

`tests/test_a6700_cp_adf_status.py` (new, 23 tests, source-level like the other
CP reply modules):

* property is a boolean, default off, hard error without `cp-peer`, stage-3
  only, flag reaches the stub, stage note present, and the description names
  the exact shape (including the `0x92840747`-only, per-row bound and
  head-index dedupe wording);
* the gate sits after the `0x016a` and `0x0118` gates and before the `cp-seq`
  gate, and is conditioned on `dst == A6700_CP_ADF_QID`;
* every matcher field pinned (`dst`, both lengths, `rawlen`, both `w0`/`w1`
  pairs, `raw[8]`/`raw[9]`/`raw[10]`, the two zero loops and the
  `raw[0x10..0x13]` compare), with no mask instead of compare, no
  `a6700_cp_read`, and no `r->raw[0x20]` access;
* a Python transcription of the matcher accepts the three live bodies and
  rejects a single-byte mutation at every offset of all three (10+10+32
  offsets), lengths 9/11/39/41/31, a different destination, and another
  `0x014c` sender's body; two identical `ST3` bodies both match (the dedupe is
  the head advance, not the bytes);
* the row table has exactly the three rows in order with `cmd`/`len`/`replies`
  and one ack-only row;
* the reply builder is `memset` + one `stl_le_p(out + 0x08, 0)`, length 12,
  `m->dst` not rewritten; `A6700_CP_ACT_ADF_STATUS` is in the single `need_msg`
  list and `A6700_CP_ACT_ADF_STATUS_ACK` is not;
* ack -> counter -> row receipt -> reply -> single head advance ordering, and
  the reply counter increments only after the shared publisher wrote the
  descriptor and the tail; no byte comparison/hash gates the act;
* the bound trips before the act and the tripwire precedes any ack; `src == 0`
  trips only the reply rows; the family test names only the three own commands
  (`0x032f`/`0x011a` are not in it);
* scan line and heartbeat suffix are flag-gated and the scan line is
  descriptor-only;
* flag-off: the gate owns no unconditional refusal, the seq gate and the
  dmm-gated ADF handling behind it are unchanged, and the seq table has no
  `0x0159`/`0x013d`/`0x014c` entry.

`tests/test_a6700_cp_seq_reply.py`: one pin updated. The "only things before
the seq gate" list is now three flag-gated gates (`0x016a`, `0x0118`,
`cp-adf-status`), so `before.count("return")` is 3 and the new gate's matcher
call is asserted.

Focused results:

| Module | Result |
| --- | --- |
| `tests.test_a6700_cp_adf_status` | `Ran 23 tests ... OK` |
| `tests.test_a6700_cp_adf_async` | `Ran 19 tests ... OK` |
| `tests.test_a6700_cp_adf_reply` | `Ran 15 tests ... OK` |
| `tests.test_a6700_cp_seq_reply` | `Ran 24 tests ... OK` |
| `tests.test_a6700_cp_dmm_reply` | `Ran 15 tests ... OK` |
| `tests.test_a6700_cp_img_ack` | `Ran 19 tests ... OK` |
| combined | `Ran 115 tests in 0.126s ... OK` |

The full suite was not run in this round by instruction; the final-verification
agent owns it.

---

## 9. E9273 acceptance rows, measured

| # | E9273 row | This run |
| --- | --- | --- |
| `A1` | exactly one `peer ack ... w0=0x0159200d ... head N->N+1` | one (`model.log:525`, `head 8->9`) |
| `A2` | no `replied ...` naming cmd `0x0159` | 0 lines (grep) |
| `A3` | `replied ADF status 0x013d ... 12 bytes {status +8=0} to qid <src>` after its ack | one (`534`/`535`/`536`, qid `0x81cf61cd`) |
| `A4` | one reply per consumed `0x014c` descriptor, each to that descriptor's src | two consumed, two replies, both qid `0x81cf61d0` (`529`, `549`); the third is still queued behind the blocked `0x011a` |
| `A5` | head order, one ack per slot, no double ack, no skipped row | `8 -> 9` `ST1`, `9 -> 10` `ST3`, `10..14` upm rows, `14 -> 15` `ST2`, `15..18` upm rows and the second `ST3`; one ack each |
| `A6` | heartbeat `acks 3 replies 2 trips 0` after the first lap | `adf-status acks 1/1/2 replies 3 trips 0` at t=30.0 s (three rows acked, two consumed `ST3` + one `ST2` replied, the extra reply is the byte-identical repeat) |
| `A7` | each reply retired by the AP's own receive-ack on the descriptor's scoped qid; no `unknown cate`/`unknown msg` | 3 absorbed lines (`541`, `546`, `556`), 0 unknown lines |
| `A8` | 0 `wait for L0 timeout`, 0 `aspmctrl.c` BUG, 0 `nobody cared` | 0/0/0 |
| `A9` | flag off: byte-identical refusals | pinned by the new tests and the unchanged seq gate; no second boot (one receipt per change) |
| `A10` | one-byte mutation / wrong len / `src 0` / 9th repeat -> named tripwire, no ack, request queued | pinned by the tests; no live trip occurred (`trips 0`) because every present row matched |

`A5` and `A4` are the decisive rows: the head advanced by exactly the answered
descriptors in identity order, and the two byte-identical `0x014c` requests were
both answered, so the bytes were not used as a dedupe key.

---

## 10. What remains unproven

1. **[I] Flag-off byte identity.** No flag-off boot was run this round. The
   argument is the new gate's placement (a single flag+stage+dst condition
   before the unchanged seq gate), the unchanged refusal text, and the new
   test pins that keep the seq gate and the dmm-gated ADF handling intact.
   E9274's `run-cp-img1` is the flag-off reference for the `0x0159` row and
   `run-cp-adfstatus2` line 418 is the reference for the `0x032f` row.
2. **[A] The status value 0.** Mapper A maps `0 -> 0`; a non-zero value would
   make the `0x014c` caller assert (E9273 section 7.3) and would add one
   failure log line for the `0x013d` caller. A physical capture would supersede
   it without changing any other AP-visible byte.
3. **[A] The four unread reply header words.** They stay zero like the shipped
   `cp-seq` replies; the AP never validates them and never checks the length.
4. **[U] Which `0x013d`/`0x014c` callers ran.** The wire bytes cannot
   distinguish the decoded candidates (E9273 sections 6.3/7.4). This run shows
   the `0x011a` follow-up (the `0x013d` caller's next command), which narrows
   the `0x013d` sender to a caller that emits it, but not which one.
5. **[U] The CP-side effect of the three commands.** No CP handler is decoded;
   the messages are consumed and, for `0x0159`, dropped after the ack, and the
   log says so.
6. **[A] The per-row bound of 8.** A choice, not a measurement; the highest row
   count observed is `ST3` at 2/8.
7. **[U] `ST3` `+0x20..+0x27`.** The `03 00*7` tail is disassembly-only (it is
   outside the 32-byte match window) and nothing in this run contradicts it.
8. **[O] No second draw and no pixels.** The frame is still the single
   transparent clear, so no capture run was started and no image is claimed.
9. **[U] Boot-order variability.** `run-cp-adfstatus1` reached the `0x032f` row
   at slot 52 with only 52 acks and no draw, while `run-cp-adfstatus2` passed it
   at slot 52 and continued through the whole E9267/E9274 chain to head 18.
   Slot indices and counter values are observations of a boot, not a contract;
   the row identities and the ack/reply ordering are.

---

## 11. Next boundary

**[O] head 18: `dst=0x92840747 len=14 src=0x81cf61cd
w0=0x011a200d w1=0x8001000e`**, body
`0d 20 1a 01 0e 00 01 80 01 0e 00 0e 06 00` (`model.log:550`). It is a
`cp-seq TRIPWIRE`: the seq reply table's two rows (`0x032f`/`0x0102`) do not
cover it, and this property's family test deliberately does not claim it. It is
the row E9273 section 11 predicted behind `ST2`, and it needs its own decode
(reply-wait versus send-only, reply length and layout) before it can be
modelled.

Behind it, unanswered:

1. idx 19 `0x92840747` cmd `0x014c` len 40, `src 0x81cf61d0` - the third
   byte-identical `ST3` (`sel 4`). The property would answer it immediately if
   it reached the head; it cannot, because the head is the `0x011a` row.
2. idx 20 `0x912503D0` len 8, `src 0x811D61CF`, `04 00 00 00 ...` - the cmd-4
   row the earlier stage answers, queued behind.
3. idx 21+ `0x92B4086F` len 1504, `src 0x00A1E057` (three arrived, growing).

The `0x011a` row gates the `0x013d` caller's continuation; answering it is the
next step on this path. If a second draw appears in a later run, the next step
is a capture run; this round produced none, so none was started.
