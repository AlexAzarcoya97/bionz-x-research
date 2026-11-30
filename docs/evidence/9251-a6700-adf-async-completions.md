# E9251 - The AP-side contract of the `0x92840747` asynchronous completion family: `0x0118` to `0x1118`, `0x0148` to `0x1148`, `0x032b` to `0x132b`, and why `0x014e` has no AP-visible completion

Date 2026-11-30. Static analysis only, in the `feat/a6700-cp-sim-e9245` checkout:
no QEMU run, no gdb, no camera/USB/SD, no host `/dev/mem`, no Ghidra import or
write, no tracked-file edit other than this new evidence file. The appFw
headless bridge at `127.0.0.1:8090` (`force_decompile`, `get_xrefs_to`, both
read-only) and `llvm-objdump` were the only tools. The one runtime receipt cited
(`analysis/run-cp-icdt1/model.log`, produced by the parallel E9248 round) is used
only to read the bytes that are queued today, not as a new run.

Labels: **[O]** observed in bytes/disassembly/decompile/receipts, **[I]**
inference, **[A]** assumption (a chosen value), **[U]** unknown.

Address conventions are those of `cp-seq-rpc-family-decode.md` section 1: the
tables use the **appFw ELF VA** seen by `llvm-objdump` (file offset == VA in
`.text`); the Ghidra/HTTP address is **ELF VA + `0x100000`**, and the `FUN_`
names quoted below are the Ghidra names (that is, `FUN_035ba668` is ELF
`0x34ba668`).

---

## 1. Scope and result

1. **[O] One dispatcher receives every class-`0x200d` message the AP consumes:
   thread A (`infra_wrapper_bb::detail::task_main`, ELF `0x34ba668`) on the
   long-lived dynamic qid `DAT_142640f8`.** It accepts only `u16[+0x00] ==
   0x200d`, switches on `u16[+0x02]`, and has explicit arms for `0x1118`,
   `0x1148`, `0x132b`, `0x2107`, `0x2108`, `0x2109`, `0x210b`, `0x210c`,
   `0x2110`, `0x2401`, `0x2402`, `0x2403`, `0x2407`, `0x2411`. Any other
   class or command is logged (`cate=0x%X msg=0x%X unknown cate/msg`) and the
   message is freed.
2. **[O] `0x0118` is a send-only ADF request whose completion is `0x1118`.**
   Two senders build it: `vdf_set_panel_out` (ELF `0x34b81d8`, wrapper
   `0x3494384`, lock `(0,0x20)`) and a second 22-byte sender (ELF `0x34b848c`,
   wrapper `0x34943c4`, lock `(0,0x21)`). Both send it through the send-only
   helper `FUN_035acb20` (ELF `0x34acb20`), which stamps **`src = DAT_142640f8`**
   and does **not** wait. The request header is `{u16 0x200d, u16 0x0118,
   u16 0x0016, u16 0x8001}`; the live queued request is
   `0d 20 18 01 16 00 01 80 03 01 00 00 00 00 00 00 ...` with
   `src = 0x81cf6194` (the value of `DAT_142640f8` in that run).
3. **[O] The `0x1118` completion must be addressed to `DAT_142640f8`, which is
   exactly the request's `src` (`0x81cf6194` in the live receipt) - never a
   scoped qid.** Thread A reads only three things: `u16[+0x00] == 0x200d`,
   `u16[+0x02] == 0x1118`, and `u32[+0x08]` (the status word), maps the status
   through `FUN_035abe0c` (mapper C, `0 -> 0`), decrements the outstanding
   counter `DAT_14264100`, and posts a 12-byte AP event `{u32 0xb6,
   u8 mapped_status, u32 counter}`. It does not read the length word, the
   flags word, or any other payload byte.
4. **[O] Delivery is the same CP-to-AP producer path as every other reply**
   (HIGH ring slot, `+0x2004` tail, `+0x3CE8` flag, doorbell P17.4, payload in
   the stub pool served by the AP's bank-B pull). The completion itself needs
   no CP-side ack; the AP's normal receive-ack retires it in the model. The
   **request** still needs the LOW send-ack (status 0) that retires the AP's
   send slot, exactly as for every other request.
5. **[O] `0x0148` (`vdf_set_histogram`) has two wire-distinguishable modes.**
   `raw[+0x09] == 1, raw[+0x0a] == 0` is the asynchronous mode: the sender
   registers a one-shot completion handler keyed `0x148` and then blocks on a
   future; thread A routes the `0x1148` completion to that handler, and
   `vdf_set_histogram` reads **`u32[+0x08]`** of the completion through mapper A.
   `raw[+0x09] == 0, raw[+0x0a] == 1` is the two-reply mode: a 12-byte status
   reply followed by a separate class-`0x200d`, cmd-`0x210c` message carrying
   four `0x100`-byte blocks at `+0x0a/+0x10a/+0x20a/+0x30a` (histogram data the
   AP consumes; not sourceable from the AP side).
6. **[O] `0x032b` has two branches that build the *same* 16-byte request.**
   The WAIT branch uses `send_and_wait_cmp_i` on a one-shot scoped qid and
   expects a 12-byte status reply; the send-only branch uses
   `FUN_035acb20` (src `DAT_142640f8`) and expects a `0x132b` completion, whose
   handler reads **no payload field at all** and only decrements
   `DAT_142640fc` and posts event `{u32 0x5e, u32 counter}`. Because the wire
   bytes are identical and both qid families are `0x81CFxxxx`, the model
   cannot tell the branches apart from the request alone; this row must stay
   REFUSE-KEEP unless the global qid is already known from a matched `0x0118`.
7. **[O] `0x014e` has no AP-visible completion.** Its only sender
   (`FUN_035b8578`, wrapper `0x3493e84`) calls `osal_set_msg_src(msg, 0)` and
   `osal_snd_msg`, and thread A has no `0x114e` arm. The counter
   `DAT_14264070` is adjusted by that sender (and one other writer,
   `FUN_035b80a4`) and is never read by a completion handler. The request is
   therefore either refused or ack-only; no completion exists to emit.
8. **Model recommendation:** a new opt-in, fail-closed property
   `cp-adf-async=on` (stage 3 only, requires `cp-peer=on`) with explicit
   per-row exact-match rows: **AS1** answers the `0x0118` request with the
   request ack plus exactly one 12-byte `0x1118` completion (status `+0x08 =
   0`) to `r->src`; **AS2** (optional, not on the current boot head) answers
   the `0x0148` mode-1 request with one `0x1148` completion (status `+0x08 =
   0`). The `0x032b`, `0x014e`, `0x0145`, `0x0148` mode-0 and every other
   shape stay REFUSE-KEEP with a named tripwire. Section 9 gives the exact
   matcher, byte layout, ordering, dedupe and bound; section 10 gives the
   observer-free acceptance rows.

---

## 2. Inputs and identities

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `analysis/usr_full/lib/appFw.so` | 89,027,992 | `e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3` |
| `analysis/run-cp-icdt1/model.log` (receipt, queue bytes only) | - | `a51e563ffd7416bb16eae3145d19bf711081ed91ae6fa33fbc6f61858adbc559` |
| `analysis/run-cp-icdt1/summary.txt` | - | `cf01752c484e230cd4635b6cf4cb6131ea41429b9a0d23d59a5c33816537b988` |
| `analysis/cp-seq-rpc-family-decode.md` (predecessor tables) | - | `a265172006ab8c69cb37e40a18eca310435e90714963217af9bd7e7ea50f1b5e` |
| `docs/evidence/9248-a6700-cp-icdt-reply.md` (previous boundary) | - | `39adc33e9fd05759a95562fa98022ec52c7cef345ae3799d862d5cf48b868952` |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (current stub) | - | `bdc04d0edeeb16ef0dc67ec60882e80766eda740573d6c64a3293c78446b1f94` |

Bridge metadata: program `appFw.so`, `AARCH64:LE:64:v8A`, base `0x00100000`,
93,477 functions. The `AppleSilicon` vs `v8A` variant caveat was reported; all
claims below were cross-checked against `llvm-objdump` on the same bytes, and
the decode is plain A64 integer code.

---

## 3. The dispatcher: thread A (`FUN_035ba668`, ELF `0x34ba668`)

### 3.1 Reception and qid [O]

`infra_wrapper_bb::detail::initialize()` (`FUN_035ae094`, ELF `0x34ae094`)
allocates the long-lived dynamic qid and starts three threads:

```
DAT_142640f8 = osal_dynamic_id(2, osal_subsystem_id())   -> 0x81CFxxxx
  thread A  FUN_035ba668  prio 0x30  (DAT_142640c8)
DAT_142640f4 = osal_dynamic_id(2, osal_subsystem_id())   -> 0x81CFxxxx
  thread B  FUN_035acf20  prio 0x31  (DAT_142640b8)
  thread C  FUN_035ab888  prio 0x35  (DAT_142640c0)
```

Thread A loops `osal_rcv_msg_tmo(DAT_142640f8, &msg, -1)`. It first compares
`osal_get_msg_src(msg)` with `DAT_142640f8`; on equality it treats the message
as its own shutdown request and returns. **A CP completion must therefore not
carry `src == DAT_142640f8`**; every model reply uses `src = <request dst>`
(e.g. `0x92840747`), which is safe. Thread A then reads
`sVar12 = u16[+0x00]`, `uVar2 = u16[+0x02]` and dispatches.

Thread B is a different protocol (it receives `0x2003`/`0x2500` messages through
`DataflowInfraReceiver::ReceiveASync`, not class `0x200d`); thread C receives
`0x802a0116` notifications from `0x91CA0816`. **No class-`0x200d` message is
consumed anywhere except thread A** [O].

### 3.2 The class-`0x200d` command table [O]

All reads below are from thread A's decompile; `psVar4` is typed `short *`, so
`psVar4[4]` is byte `+0x08` and `psVar4[5]` is byte `+0x0a`.

| `u16[+0x02]` | Action | Fields read | AP event |
| --- | --- | --- | --- |
| `0x1118` | decrement `DAT_14264100`, unlock, post event | `u32[+0x08]` through mapper C; `DAT_14264100` | `0xb6` (182): `{u32 0xb6, u8 mapped, u32 counter}` |
| `0x1148` | lookup hash-map key `0x148`, invoke and erase the one-shot handler | none decoded in thread A; the handler chain copies the message pointer | no event; resolves `vdf_set_histogram`'s future |
| `0x132b` | decrement `DAT_142640fc`, unlock, post event | `DAT_142640fc` only (no payload read) | `0x5e` (94): `{u32 0x5e, u32 counter}` |
| `0x2107` | post event | `u8[+0x08]` | `0x184` (388): value `2` if `+8 == 1`, else `1` |
| `0x2108` | post event | `u32[+0x08]` | `0x185` (389) |
| `0x2109` | post event | `u8[+0x08]` | `0x186` (390): value `0` if `+8 == 1`, else `1` |
| `0x210b` | free only | - | - |
| `0x210c` | alloc `0x104`, post event | `0x100` bytes at `+0x0a` | `0xba` (186): `{u32 0xba, u8[0x100]}` |
| `0x2110` | post event | `u8[+0x08]` (must be 0 or 1, else assert) | `0x1d3` (467) |
| `0x2401`, `0x2403`, `0x2407`, `0x2411` | free only | - | - |
| `0x2402` | post event | `u8[+0x08]`, `u8[+0x09]`, `u8[+0x0a]` (switch 0..4) | `0x166` (358): `{u32 0x166, u32 +8, u32 +9, u32 +0x0a}` |
| other | log `unknown msg`, free | - | - |

Two consequences for the model: (a) `0x1118` and `0x1148` are the only rows in
this table that read a *status* word at `+0x08`; `0x132b` reads nothing; (b) a
completion id that is not in this table (e.g. `0x114e`) is logged and dropped,
so emitting one would be noise, not a contract.

---

## 4. `0x0118` to `0x1118` (the row on the current boot head's queue)

### 4.1 Senders and callers [O]

| Sender (ELF) | Wrapper (lock) | Callers (ELF) | Purpose |
| --- | --- | --- | --- |
| `0x34b81d8` (`vdf_set_panel_out`) | `0x3494384` `(0,0x20)` | `0x324dd84` (`sequence_display_setup`), `0x341af44` (`sequence_prepare_power_off`) | panel-out path |
| `0x34b848c` (`[U]`, same 22-byte shape) | `0x34943c4` `(0,0x21)` | `0x3236e50` (`sequence_change_power_save_display_off`) | display-off path |

Both call `FUN_035acb20(msg, len)`, which is the send-only helper: it allocates,
copies `len` bytes, stamps `osal_set_msg_src(msg, DAT_142640f8)`, calls
`osal_snd_msg(0x92840747, msg)`, and returns. Neither sender waits; neither
allocates a scoped qid.

### 4.2 Request byte layout, sender A (`vdf_set_panel_out`, `0x34b81d8`) [O]

`in` is an array of `u32` at `x0` (`param_1[0..5]`). The message is 22 bytes.

| Offset | Width | Value | Source |
| --- | --- | --- | --- |
| `+0x00` | u16 | `0x200d` | constant class |
| `+0x02` | u16 | `0x0118` | constant command |
| `+0x04` | u16 | `0x0016` | total length = 22 |
| `+0x06` | u16 | `0x8001` | constant header word |
| `+0x08` | u8 | `0x03` | constant (`local_10 = ... , 3`) |
| `+0x09` | u8 | `1` iff `in[0] == 1` else `0` | `in[0]` |
| `+0x0a` | u8 | `1` iff `in[0] == 0` else `0` | `in[0]` |
| `+0x0b..+0x0f` | u8 | `0` | zeroed |
| `+0x10` | u8 | `0` | zeroed |
| `+0x11` | u8 | `in[4]` (asserted `1` or `2`) | `in[4]` |
| `+0x12` | u8 | `0` | zeroed |
| `+0x13` | u8 | `1` iff `in[3] == 1` else `0` | `in[3]` |
| `+0x14` | u8 | `1` if `in[1] in {1,2}` and the `0x8201 >> in[2]` mask passes, else `2` | `in[1]`, `in[2]` |
| `+0x15` | u8 | `1` iff `in[5] == 1` else `0` | `in[5]` |

### 4.3 Request byte layout, sender B (`0x34b848c`) [O]

Same 8-byte header, then:

| Offset | Width | Value |
| --- | --- | --- |
| `+0x08` | u8 | `0x03` |
| `+0x09..+0x11` | u8 | `0` |
| `+0x12` | u8 | `1` iff `in[0] != 0` else `0` |
| `+0x13` | u8 | `0` |
| `+0x14` | u8 | `1` |
| `+0x15` | u8 | `0` |

Both senders increment `DAT_14264100` under the lock `DAT_14264118` **before**
calling the send helper; `FUN_035b8534` (ELF `0x34b8534`) is a getter for that
counter.

### 4.4 The live request in `run-cp-icdt1` [O]

`analysis/run-cp-icdt1/model.log:486` (the ring head is the `0x016a` request at
idx 1; this `0x0118` is queued at idx 2 behind it):

```
arrival ch 0 mode 0 idx 2: dst=0x92840747 len=22 src=0x81cf6194
pay16: 0d 20 18 01 16 00 01 80 03 01 00 00 00 00 00 00
```

That is sender A with `in[0] == 1` (`+0x09 = 1`, `+0x0a = 0`) and `+0x08 = 3`;
the remaining six bytes are outside the 16-byte arrival snapshot and are
predicted by section 4.2 [I]. Because both `0x0118` senders use
`FUN_035acb20`, which stamps `src = DAT_142640f8`, the observed
`src = 0x81cf6194` is the value of `DAT_142640f8` for that boot [O from the
sender decode].

### 4.5 The `0x1118` completion [O]

Thread A's handler at `0x34babd8`:

```
lock(DAT_14264118)
  DAT_14264100 -= 1
unlock
e = alloc(12)
*(u32 *)e          = 0xb6                  /* event id 182 */
*(u8  *)(e + 4)    = mapper_C(u32[msg+8])
*(u32 *)(e + 8)    = DAT_14264100
post_event(e)
free(msg)
```

Byte layout of the completion the model must publish:

| Offset | Width | Value | Source / status |
| --- | --- | --- | --- |
| `+0x00` | u16 | `0x200d` | constant class [O] |
| `+0x02` | u16 | `0x1118` | constant command [O] |
| `+0x04` | u16 | `0x000c` | [A] total length 12; the AP does **not** read it [O] |
| `+0x06` | u16 | `0x8001` | [U] flags; not read by the AP; [A] mirror of the request header |
| `+0x08` | u32 | `0x00000000` | status, mapper C `0 -> 0` [O]; the only payload word the AP reads |
| `+0x0c` | - | end of message | length 12 |

Wire bytes: `0d 20 18 11 0c 00 01 80 00 00 00 00`.

The completion is the same message on the wire for both `0x0118` senders.

### 4.6 Destination qid, lifecycle and what the AP does with each field [O]

* **Destination = the request's `src` = `DAT_142640f8`** (`0x81cf6194` live).
  The sender never allocates a scoped qid, so there is no one-shot mailbox
  here. The qid is allocated once by `initialize()` and lives for the process.
* The AP does **not** correlate a completion with a specific request; it just
  decrements the outstanding counter and posts event `0xb6`. The model must
  therefore emit exactly **one** completion per request to keep the counter at
  zero.
* `u16[+0x00]` must be `0x200d`; otherwise thread A logs `unknown cate` and
  frees. `u16[+0x02]` must be `0x1118`; otherwise it logs `unknown msg` and
  frees.
* `u32[+0x08]` goes through mapper C: `0 -> 0`, `1 -> 0x91`, `2 -> 0x92`,
  `3 -> 0x93`, `4 -> 0x94`, `5 -> 0x95`, `6 -> 0x96`, `7 -> 0x97`, `0x10 -> 0`,
  `0x1003 -> 0x99`, `0x1005 -> 0x9a`, `0x10000000..0x10000002 -> 0`,
  `0xffffffff -> 0x9e`, anything else `2`. The mapped value is stored as one
  byte in the event; `0` is the only success value.
* No length check, no flags check, no echo check, no other branch.

### 4.7 Delivery and ack [O model, consistent with E9215]

The completion is published through the same CP-to-AP producer as every other
reply: descriptor at `slot(cp_tail_hi)` of the AP's real HIGH window, tail word
`+0x2004`, flag `+0x3CE8`, doorbell P17.4, payload in the stub pool served by
the AP's bank-B pull. The AP's receive-ack retires the in-flight message in the
model (`absorbed AP receive-ack ... payload pulled=1; retired`). **The
completion needs no CP-side protocol ack.** The *request* still needs the
existing LOW send-ack (verbatim descriptor with `+0x14 = 0`), which retires the
AP's send slot; the publisher already writes that ack before the HIGH message.

---

## 5. `0x0148` to `0x1148` (`vdf_set_histogram`)

### 5.1 Sender and two wire-distinguishable modes [O]

`FUN_035bc64c` = `infra_wrapper_bb::detail::vdf_set_histogram(in, out)`, wrapper
`FUN_035947c4` (ELF `0x34947c4`, lock `(0,0x31)`). Request header
`{u16 0x200d, u16 0x0148, u16 0x000c, u16 0x8001}`, then:

| Offset | Width | Mode 0 (`in[1] == 0`) | Mode 1 (`in[1] == 1`) |
| --- | --- | --- | --- |
| `+0x08` | u8 | `1` iff `in[0] != 0` else `0` | same |
| `+0x09` | u8 | `0` | `1` |
| `+0x0a` | u8 | `1` | `0` |
| `+0x0b` | u8 | `0` | `0` |

Mode 0 calls the two-reply helper `FUN_035adb28` (ELF `0x34adb28`): it sends the
12-byte request on a one-shot scoped qid, receives a 12-byte first reply (copied
into the caller's `out`, status at `+0x08` read through mapper A), then receives
a second message and, only if it is `{u16 0x200d, u16 0x210c}`, copies four
`0x100`-byte blocks from `+0x0a`, `+0x10a`, `+0x20a`, `+0x30a` into
`out+0x04/+0x104/+0x204/+0x304`. That is histogram data the AP consumes; it
cannot be sourced from the request or from any AP state the model holds.

Mode 1 registers a one-shot completion handler in the hash map at
`DAT_14264038` keyed `0x148`, calls the same send helper `FUN_035acb20`
(src `DAT_142640f8`, no wait), then blocks on a `std::future`
(`FUN_035bc16c`/`FUN_035bc0cc`). Thread A's `0x1148` arm looks up key `0x148`,
invokes the handler (`FUN_035ace30` / `FUN_035ba58c`), erases the map node, and
deletes it. `vdf_set_histogram` then reads `u64[+0x00]` (unused) and
`u32[+0x08]` (through mapper A) from the completion and frees it.

### 5.2 The `0x1148` completion [O]

| Offset | Width | Value |
| --- | --- | --- |
| `+0x00` | u16 | `0x200d` |
| `+0x02` | u16 | `0x1148` |
| `+0x04` | u16 | `0x000c` [A] (not read) |
| `+0x06` | u16 | `0x8001` [U] (not read) |
| `+0x08` | u32 | `0x00000000` status, mapper A `0 -> 0` [O] |

Wire bytes: `0d 20 48 11 0c 00 01 80 00 00 00 00`.

The completion is status-only in the AP's view. A duplicate `0x1148` after the
first has been consumed hits the "not found" assert path
(`infra_wrapper_bb.cpp:0x672`), so exactly one must be published per registered
request.

### 5.3 The `0x210c` second reply (mode 0) [O]

`0x210c` is a class-`0x200d` message consumed in two places depending on its
destination: `FUN_035adb28` receives it on its scoped qid and copies the four
blocks; thread A's `0x210c` arm (destination `DAT_142640f8`) copies only the
first `0x100` bytes at `+0x0a` into event `0xba`. Either way the body is
histogram data that the model cannot fabricate.

---

## 6. `0x032b` to `0x132b`

### 6.1 Request [O]

`FUN_035ba268` (ELF `0x34ba268`), wrapper `FUN_03595b84` (ELF `0x3495b84`, lock
`(0,0x80)`), 16 bytes:

| Offset | Width | Value |
| --- | --- | --- |
| `+0x00` | u16 | `0x200d` |
| `+0x02` | u16 | `0x032b` |
| `+0x04` | u16 | `0x0010` |
| `+0x06` | u16 | `0x8001` |
| `+0x08` | u8 | `0x01` |
| `+0x09` | u8 | `0` |
| `+0x0a` | u8 | low byte of `in[0]` |
| `+0x0b` | u8 | `0` |
| `+0x0c` | u32 | `in[1]` |

The function then branches on `in[2]`'s low byte:

* `== 0`: the send-only branch - lock `DAT_14264118`, `DAT_142640fc += 1`,
  unlock, `FUN_035acb20(msg, 16)`. Completion is `0x132b` on `DAT_142640f8`.
* `!= 0`: the WAIT branch - `send_and_wait_cmp_i(0x92840747, msg, 16, &out,
  0xc)` on a one-shot scoped qid (status `+0x08` through mapper A).

### 6.2 `0x132b` completion [O]

Thread A's arm at `0x34baa0c` decrements `DAT_142640fc`, allocates 8 bytes, and
posts `{u32 0x5e, u32 DAT_142640fc}`. **No payload field is read.** A 12-byte
completion with `{0x200d, 0x132b, 0x000c, 0x8001, u32 status 0}` is sufficient
and matches the family's status-word convention; the status value is ignored.

### 6.3 The WAIT/send-only ambiguity [O/I]

The request bytes are identical in both branches; only the `src` differs, and
both qids are `0x81CFxxxx` from the same allocator (`DAT_142640f8` for the
send-only branch, a per-call scoped id for the WAIT branch). The model cannot
decide from the message alone which reply shape the AP expects:

* WAIT expects one 12-byte reply to `r->src` with the status at `+0x08`;
* send-only expects one class-`0x200d`/`0x132b` completion to `r->src`.

Therefore `0x032b` must stay REFUSE-KEEP in the first implementation. A later
row could disambiguate by comparing `r->src` with the global qid learned from a
matched `0x0118` (the global qid is allocated once and is stable); if it has not
been learned, refuse.

---

## 7. `0x014e`: no AP-visible completion [O]

`FUN_035b8578` (ELF, wrapper `0x3493e84`, lock `(0,0xc)`), 28 bytes
`{0x200d, 0x014e, 0x001c, 0x8001, ...}`, sent with `osal_set_msg_src(msg, 0)`
and `osal_snd_msg` (no wait, no scoped qid). The body is
`+0x08 = 7`, `+0x09 = (in[0] != 0)`, `+0x0a = in[3]`, `+0x0b = 0`,
`+0x0c = 0`, `+0x0d = 0x80`, `+0x0e = 0x80`,
`+0x0f = 0`, `+0x10 = (in[1] == 0) ? 3 : 0`, `+0x14 = 0`, `+0x18 = 1`.

Thread A has no `0x114e` arm, and no other thread accepts class `0x200d`.
`DAT_14264070` is incremented/decremented by this sender and written by
`FUN_035b80a4`, but no completion consumer reads it. The request is therefore
**ack-only (or refuse)**; there is no completion to emit. Because `src == 0`,
the AP never observes the CP effect (yuv mute), so an ack-only model is faithful
at the transport level but does not claim the effect.

---

## 8. `0x0145` and the rest of the family

`0x0145` (two senders, ELF `0x34b11dc` and `0x34b124c`) is sent through the
scoped-qid helper `FUN_035ade48` (ELF `0x34ade48`), which allocates a one-shot
scoped qid, sends, and frees the qid on return. The `0x0145` body carries
`DAT_142640f8` at `+0x10` (a plausible notify qid), but thread A has no
`0x1145` arm and no other thread consumes class `0x200d`, so no AP-visible
completion is decoded. Keep REFUSE-KEEP; the `+0x10` field is [U].

Other send-only rows of the family (`0x0116`, `0x011b`, `0x0142`, `0x0150`,
`0x0154`, `0x0155`, `0x0159`, `0x015a`, `0x0160`, `0x033b`, `0x0429`, `0x0500`)
use the same two helpers (`FUN_035acb20` on `DAT_142640f8`, or `FUN_035ade48`
with a freed scoped qid) and have no decoded completion. They stay REFUSE-KEEP.

---

## 9. Proposed model contract

### 9.1 Property and rows

`cp-adf-async=on`, opt-in, default off, **stage 3 only**, **requires
`cp-peer=on`** (the completion uses the CP-to-AP producer path). It is
independent of `cp-seq-reply` so it can answer `0x0118` even when the HDMI
`0x032f` row is off; when both are on, the dispatch order is: `cp-seq-reply`
row first (`0x032f`, `0x0102`), then `cp-adf-async` rows, then the existing
named tripwire.

```
row AS1  (0x0118, sender A and B; the row needed by the current queue)
  dst == 0x92840747
  len == 22
  w[0] == 0x0118200d
  w[1] == 0x80010016
  raw[8] == 0x03
  raw[9] <= 1, raw[10] <= 1, raw[9] + raw[10] <= 1
  raw[11..0x10] == 0
  raw[0x11] <= 2, raw[0x12] <= 2, raw[0x13] <= 1,
  raw[0x14] <= 2, raw[0x15] <= 1
  r->src != 0
  -> A6700_CP_ACT_ADF_ASYNC_0118
     ack (status 0), then one 12-byte 0x1118 completion to r->src

row AS2  (0x0148 mode 1; not on the current head, optional in this round)
  dst == 0x92840747
  len == 12
  w[0] == 0x0148200d
  w[1] == 0x8001000c
  raw[8] <= 1, raw[9] == 1, raw[10] == 0, raw[11] == 0
  r->src != 0
  -> A6700_CP_ACT_ADF_ASYNC_0148
     ack (status 0), then one 12-byte 0x1148 completion to r->src

REFUSE-KEEP (named tripwire, no ack, request stays queued):
  0x0148 mode 0 (raw[9] == 0 && raw[10] == 1): 0x210c histogram data is not sourceable
  0x032b: WAIT and send-only share the same wire bytes (section 6.3)
  0x014e: src == 0 and no 0x114e handler
  0x0145 and every other send-only row: no decoded completion
  every other class-0x200d command, length, header or body
  any row with r->src == 0
  any row past its bound
```

The AS1 body ranges are the union of the two decoded senders; the completion is
status-only and does not depend on any body field except that the header and
length identify the command. If the owner prefers the repo's stricter style,
split AS1 into `AS1a` (sender A, `raw[9] + raw[10] == 1`) and `AS1b` (sender B,
`raw[9..0x11] == 0, raw[0x14] == 1`).

### 9.2 Completion layout and value sources

| Row | Bytes (12) | `+0x00` | `+0x02` | `+0x04` | `+0x06` | `+0x08` |
| --- | --- | --- | --- | --- | --- | --- |
| AS1 | `0d 20 18 11 0c 00 01 80 00 00 00 00` | `0x200d` | `0x1118` | `0x000c` [A] | `0x8001` [A] | `0` [A] success |
| AS2 | `0d 20 48 11 0c 00 01 80 00 00 00 00` | `0x200d` | `0x1148` | `0x000c` [A] | `0x8001` [A] | `0` [A] success |

Descriptor fields: `dst = r->src` (the global qid, `0x81cf6194` live),
`src = 0x92840747`, `len = 12`, payload as above. No field is echoed from the
request because the AP reads none; no sensor or counter value is invented. The
`0` status is the documented [A] "CP accepted" value, the same class of
assumption the existing `cp-seq-reply` / `cp-dmm-reply` rows make, and it does
not fabricate data (the AP's counter and event are AP-local).

### 9.3 Ordering, dedupe, bounds

* **Ordering:** LOW request ack first (verbatim descriptor, `+0x14 = 0`), then
  the HIGH completion. This is the existing publisher order and matches the
  fact that the send-only sender does not wait for either.
* **Dedupe key:** one completion per consumed request descriptor, keyed by the
  ring head index used to read it (`cp_head_hi` before the advance). Do not
  advance `cp_head_hi` or increment the row counter until the HIGH publish
  succeeds; the existing room-failure retry then re-acks idempotently without
  duplicating the completion.
* **Bound:** `A6700_CP_ADF_ASYNC_BOUND = 16` per row per boot [A]; the 17th
  matching request trips with a named log. The counter is a loop guard, not a
  protocol limit; raise it when the UI display sequences are modelled.
* **Rejection:** `r->src == 0` is a named tripwire (nowhere to publish).

### 9.4 Integration notes for the next implementation round

* Add `bool cp_adf_async` to `SonyA6700MachineState`, `bool adf_async` and the
  row counters/tripwires to `A6700CpStub`; wire the get/set, the
  `object_class_property_set_description`, the `cp-peer` requirement, the
  `stage < 3` warning, and `cp->adf_async = ms->cp_adf_async`.
* Add new acts `A6700_CP_ACT_ADF_ASYNC_0118` / `_0148`, add both to `need_msg`,
  and add explicit branches in the publisher **before** the final `else`
  (which currently means "cmd-4 reply" and would emit `{4,0}` for an unhandled
  act).
* In the `case A6700_CP_SEQ_HDMI_QID: case A6700_CP_ADF_QID:` dispatch, call
  `a6700_cp_seq_shape()` first when `seq_reply`, then `a6700_cp_adf_async_shape()`
  when `adf_async && stage >= 3`; keep the existing tripwire text when off.
* Flag-off behaviour must be byte-identical to `run-cp-icdt1`: the `0x0118`
  request stays a `cp-seq TRIPWIRE` and the ring head stays at `0x016a`.

---

## 10. Observer-free acceptance rows for the next QEMU run

The run must be observer-free (no gdbstub, no monitor stop, no stepping; E9211
applies). The current ring head is `0x016a` (`len 8`, `src 0x81cf61ce`,
`w0 = 0x016a200d`), a data-returning row; **the `0x0118` is only reached after
`0x016a` is answered**, so the run needs the `0x016a` contract (out of scope
here) or a head that already exposes the `0x0118`.

| # | Setup | Expected observation |
| ---: | --- | --- |
| A1 | `cp-adf-async` off, everything else as `run-cp-icdt1` | the `0x0118` still logs the existing `cp-seq TRIPWIRE ... not the adf_set_hdmi_format 0x032f row`; no new message is published; byte-identical flag-off behaviour |
| A2 | `cp-adf-async=on`, stage 3, plus the row that answers `0x016a` | `peer ack ... dst=0x92840747 len=22 src=0x81cf6194 w0=0x0118200d w1=0x80010016 status 0`, then exactly one `replied ADF async 0x1118 ... message 12 bytes {200d 1118 0c00 0180 status +8=0} to qid 0x81cf6194` |
| A3 | same run, heartbeat | the new counters read `adf async replies 1 trips 0` (AS1), and no `0x1118` is published again; the AP never logs `unknown cate` or `unknown msg` for the completion |
| A4 | same run, end | the AP-side `DAT_14264100` is not directly visible, but no new AP error/assert appears and the UART still reaches the standard end-marker (the completion is not on the blocking path) |
| A5 | negative: a 22-byte `0x0118` with `raw[8] != 3` or `raw[9] + raw[10] > 1` | named `cp-adf-async` tripwire, no ack, request stays queued |
| A6 | optional AS2: a live `0x0148` mode-1 request (`raw[9]=1, raw[10]=0`) | exactly one 12-byte `0x1148` to `r->src`; `vdf_set_histogram` completes; no duplicate (the map node is erased after the first) |

A2/A3 are the decisive rows. A3 also proves the dedupe: the AP's event `0xb6`
path must not see a second `0x1118` for the same request.

---

## 11. Open questions and unknowns

1. **[U] The `0x1118`/`0x1148` header flags word (`+0x06`).** The AP reads
   neither the length nor the flags; `0x8001` is an [A] mirror of the request
   header. The real CP value is not recoverable from the appFw side (the CP-side
   producer is not in `appFw.so`).
2. **[U] The CP-side condition and timing of `0x1118`.** The AP consumer is
   status-only, so the model emits the completion on request receipt; whether the
   real CP waits for a panel flip before answering is unobservable from the AP.
3. **[U] Whether the CP can emit more than one `0x1118` per request.** The AP
   counter would then underflow; the model must emit exactly one.
4. **[U] The event-`0xb6` consumer.** The mapped status and the counter are
   posted to the appFw event bus; what the UI/model does with them is outside
   this decode.
5. **[U] `0x0148` mode 0 histogram data format** and the exact `0x210c` block
   semantics; the AP consumes them, so mode 0 cannot be answered without a
   source.
6. **[U] `0x032b`'s WAIT/send-only disambiguation** (section 6.3) and the
   semantic name of the command.
7. **[U] `0x014e`/`0x0145` CP-side semantics and the `DAT_14264070` reader (if
   any).** No completion handler reads the counter.
8. **[U] The CP producer address of the completions.** `0x92840747` has zero
   producers in `av-cam.bin` (predecessor census); the ADF service that emits
   `0x1118`/`0x1148`/`0x132b` lives in a CP firmware image not identified here.

---

## 12. Next boundary

The immediate next boundary is unchanged from E9248: the data-returning ADF
command `0x016a` at the ring head (`model.log:482`, `len 8`, outlen `0x12`,
`u16`s at `+0x08/+0x0a/+0x0c`, no mapper). The `0x0118` contract above is what
the round after that one needs. The first implementation step is therefore:
answer `0x016a` faithfully (its own decode/row), then enable `cp-adf-async` AS1
so the `0x0118` is acked and completed exactly once.

---

## 13. Commands run

```
cd artifacts/a6700-boot/analysis
OBJDUMP=/opt/homebrew/opt/llvm/bin/llvm-objdump
T="${TMPDIR:-/tmp}/opencode/adf-async-9251"; mkdir -p "$T"

# thread A (completion dispatcher) and the three thread starters
$OBJDUMP -d --no-show-raw-insn --start-address=0x34ba668 --stop-address=0x34bae00 \
    usr_full/lib/appFw.so > "$T/threadA.dis"
$OBJDUMP -d --no-show-raw-insn --start-address=0x34bae00 --stop-address=0x34bafc0 \
    usr_full/lib/appFw.so
$OBJDUMP -d --no-show-raw-insn --start-address=0x34bafac --stop-address=0x34bb100 \
    usr_full/lib/appFw.so

# the 0x0118 senders, the 0x032b sender, the 0x0148/0x014e senders, the helpers
$OBJDUMP -d --no-show-raw-insn --start-address=0x34b81d8 --stop-address=0x34b8578 \
    usr_full/lib/appFw.so
$OBJDUMP -d --no-show-raw-insn --start-address=0x34ba268 --stop-address=0x34ba344 \
    usr_full/lib/appFw.so
$OBJDUMP -d --no-show-raw-insn --start-address=0x34bc64c --stop-address=0x34bcb00 \
    usr_full/lib/appFw.so
$OBJDUMP -d --no-show-raw-insn --start-address=0x34b8578 --stop-address=0x34b8970 \
    usr_full/lib/appFw.so
$OBJDUMP -d --no-show-raw-insn --start-address=0x34acb20 --stop-address=0x34acd80 \
    usr_full/lib/appFw.so
$OBJDUMP -d --no-show-raw-insn --start-address=0x34ade48 --stop-address=0x34ae030 \
    usr_full/lib/appFw.so
$OBJDUMP -d --no-show-raw-insn --start-address=0x34adb28 --stop-address=0x34ade48 \
    usr_full/lib/appFw.so
$OBJDUMP -d --no-show-raw-insn --start-address=0x34b11dc --stop-address=0x34b12cc \
    usr_full/lib/appFw.so

# appFw bridge (read-only; address = ELF VA + 0x100000)
curl -s http://127.0.0.1:8090/get_metadata
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35ba668'   # thread A
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35b81d8'   # vdf_set_panel_out
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35b848c'   # 0x0118 sender B
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35ba268'   # 0x032b
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35bc64c'   # vdf_set_histogram
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35b8578'   # 0x014e
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35ae094'   # initialize()
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35acf20'   # thread B
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35ab888'   # thread C
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35aada8'   # mapper A
curl -s 'http://127.0.0.1:8090/force_decompile?address=0x35abe0c'   # mapper C
curl -s 'http://127.0.0.1:8090/get_xrefs_to?address=0x35b81d8'
curl -s 'http://127.0.0.1:8090/get_xrefs_to?address=0x35b848c'
curl -s 'http://127.0.0.1:8090/get_xrefs_to?address=0x35ba268'
curl -s 'http://127.0.0.1:8090/get_xrefs_to?address=0x35bc64c'
curl -s 'http://127.0.0.1:8090/get_xrefs_to?address=0x35b8578'
curl -s 'http://127.0.0.1:8090/get_xrefs_to?address=0x14264070'
curl -s 'http://127.0.0.1:8090/get_xrefs_to?address=0x142640f8'
curl -s 'http://127.0.0.1:8090/get_xrefs_to?address=0x142640fc'
curl -s 'http://127.0.0.1:8090/get_xrefs_to?address=0x14264100'

# bytes in the live receipt (queue head + the 0x0118 behind it)
# (still in artifacts/a6700-boot/analysis after the disassembly above)
cd ..   # now artifacts/a6700-boot
grep -n "92840747\|81cf6194\|81cf619" analysis/run-cp-icdt1/model.log | head -40
cd ../..   # now repository root
shasum -a 256 artifacts/a6700-boot/analysis/usr_full/lib/appFw.so \
    artifacts/a6700-boot/analysis/run-cp-icdt1/model.log \
    artifacts/a6700-boot/analysis/run-cp-icdt1/summary.txt \
    artifacts/a6700-boot/analysis/cp-seq-rpc-family-decode.md \
    docs/evidence/9248-a6700-cp-icdt-reply.md \
    emulators/qemu-a6700/hw/arm/sony-a6700.c

# map check (query only; no build)
"$HOME/qemu-a6700-build/venv/bin/python" -m tools.research.knowledge_map query 0x92840747
"$HOME/qemu-a6700-build/venv/bin/python" -m tools.research.knowledge_map query 0x1118
"$HOME/qemu-a6700-build/venv/bin/python" -m tools.research.knowledge_map query E9248
```
