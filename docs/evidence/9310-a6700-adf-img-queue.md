# E9310 - the five `0x90030001` PID sets behind `0x401c` are send-only `PID_SET_*` rows: the five per-row opt-ins advance the head 31 -> 38, and the next stop is the `0x90040193` pid `0x4037` `PID_SET_STILL_UNLOCK` row

Date 2026-11-30. Simulator only: no camera, USB, SD, host `/dev/mem`, service mode
or Ghidra write. Ghidra was read-only over **direct per-port HTTP** (`:8090`
`appFw.so`, `:8089` `/cp/cpapp-b.bin`); no MCP bridge call was made in this
round's decode after the collision notice, and every query names its `program=`
explicitly. One build under the build lock, two control boots (the first
superseded by a watcher bug, section 9) and one opt-in boot, all observer-free
(`-monitor none`, no gdbstub, no stepping, `-icount shift=1,sleep=off`).
Follows E9307.

Labels: **[O]** observed in bytes, disassembly, a decompile or a guest/QEMU log;
**[I]** inference from [O] facts; **[A]** a chosen value, not derived; **[U]** unknown.

---

## 1. Result in brief

1. **[O] All five pids are named by the appFw id table.** `0x404e`
   `PID_SET_TRACKING_OFF`, `0x4043` `PID_SET_P_SHIFT_RESET`, `0x4070`
   `PID_SET_BRAKET_STATE_CLEAR`, `0x4028` `PID_SET_IRIS_DRIVE`, `0x409c`
   `PID_SET_RESET_EZOOM_MAG`. Section 3.1.
2. **[O] All five rows are send-only.** Each has exactly one encoder
   (`FUN_035ffae4`, `FUN_035fe3a0`, `FUN_035fe334`, `FUN_035f5f78`,
   `FUN_035ffb4c`), and each calls `execute_infra_cmd_i FUN_035f2360` with
   **x4 = x5 = 0** (NULL reply buffer, reply length 0), then writes 0 to its
   output word. No future, no pid key, no wait and no compare exists, so the
   E9270/E9274/E9307 send-only classification stands for all five. Section 3.2.
3. **[O] The bodies match the encoders.** The live rows are the encoder output
   for `in = {0x80000004}`, `{0x80000005}`, `{0x80000006, 0}`,
   `{0x80000007, 0, 1}` and `{0x80000008}`; the `0x4028` row is the `in[2] == 1`
   layout, not the `in[2] == 0` marker layout. Section 3.3.
4. **[O] The CP side has no producer.** The E9270 census (never a send or a
   blocking receive on `0x90030001`) still holds, and each pid's `movw` hits in
   `cpapp-b.bin` are parameter-block readers (`ldrb/ldrh [r2,r1]`), not message
   bodies. No completion is invented. Section 3.4.
5. **[O] Implemented as five ACK-only rows**, one opt-in per row
   (`cp-adf-img404e`, `cp-adf-img4043`, `cp-adf-img4070`, `cp-adf-img4028`,
   `cp-adf-img409c`; new, default off; each requires
   `cp-adf-status-reply=on` and `cp-img-set-ack=on`, stage 3). Strict matchers
   on the exact observed bytes; the action is the shared LOW ack only, nothing
   on the `need_msg` list. Section 4.
6. **[O] The opt-in boot consumes every queue row and advances the head
   31 -> 38.** Arrivals at idx 31..36, acks at `model.log:620`-`642`:
   `0x401c` 31->32, `0x404e` 32->33, `0x4043` 33->34, `0x4070` 34->35,
   `0x4028` 35->36, `0x409c` 36->37, then the second `0x90040193` pid `0x403d`
   row 37->38 (existing `cp-adf-svc9004`). No `replied` and no
   `absorbed AP receive-ack` line belongs to any of the five new rows.
   Section 7.
7. **[O] The measured final stop is head 38** on a new `0x90040193` len 16 row
   with pid **`0x4037` `PID_SET_STILL_UNLOCK`** (body
   `05 00 37 40 0a 00 00 80 12 00 00 00 ff ff ff ff`), refused by the existing
   `cp-adf-svc9004` matcher (`model.log:642`/`649`). The cmd-4 row `0x912503d0`
   is **not** at idx 38 in this boot: it arrived later at **idx 40**
   (`model.log:648`) and stays queued behind the refusal. Section 8.
8. **[O] Control.** With the five flags off, `run-imgqueue-ctl-off-b` freezes
   at head **23** on the same `0x404e` row with the E9274/E9305 refusal text
   (byte-identical after normalising the boot-varying head/tail/payload PA and
   trip count), 45.4 s after the refusal, 135.1 s wall. Section 6.
9. **[O] Fail-closed.** The classifier helper runs only after the four-row
   matcher and the `0x401c` branch, and with every flag off it returns
   `REFUSE` without setting `r->why`, so the byte-identical refusal below still
   runs. Section 4.3.

---

## 2. Inputs, identities and hashes

| Input / output | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/analysis/usr_full/lib/appFw.so` (89,027,992 B) | `e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3` |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` (17,892,024 B, base `0x00108000`) | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/emmc-full-live2.img` (qcow2 backing file) | `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8` |
| `artifacts/a6700-boot/vmlinux.bin`, `initrd.img`, `cxd90057.dtb`, `av-cam.bin` | unchanged from E9307 (same runner command) |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (after this change) | `92e8ff6c9a18862e62a25bae07541c6f571d2d331bff7fd95e810ad260f61cb8` |
| `tests/test_a6700_cp_adf_imgqueue.py` (new) | `c9411c90aec89d0757f4b475b1b1ba5428888615fc25d0c248474b6eea200e85` |
| `artifacts/a6700-boot/analysis/run-imgqueue-build/build.log` | `44924eb152de7bc6f6c4e7ea2dd69af4fc203257163e4eb5e7680c54f875df7e` |
| `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-imgqueue` (pinned, all boots) | `05036bc6c9d18cc8a4061dbf07d521dc6251ab0b8fdb8cf80ce15deb598ce9e1` |
| `artifacts/a6700-boot/analysis/run-imgqueue-ctl-off/model.log` (superseded stop) | `092f714a7533ef0f4b6483ae56a0981e7bf3623f25d268dd8d8c15fad08c1861` |
| `artifacts/a6700-boot/analysis/run-imgqueue-ctl-off/summary.txt` | `51436572b576e4002ec09024b7c70f076577a830a737140bcec4d5dcf54ceed9` |
| `artifacts/a6700-boot/analysis/run-imgqueue-ctl-off-b/model.log` (control, 670 lines) | `dd7e5d4195b810c6963d2016838a07219ca9cd390806a91a52e250b28c52b2e3` |
| `artifacts/a6700-boot/analysis/run-imgqueue-ctl-off-b/uart0.log` | `58ce61d3b84ca5ace4c656b1617862d8cf0471f0e6f48b13fef01fc066bd2a7f` |
| `artifacts/a6700-boot/analysis/run-imgqueue-ctl-off-b/summary.txt` | `8a3cc01a8846bb375eb34a1350b90fa6459f127fd8027b9597538f3b39aaa1a4` |
| `artifacts/a6700-boot/analysis/run-imgqueue-on/model.log` (opt-in, 712 lines) | `4b4a92cc0bee5dba3cf6f4b027a0d8d9539946ccd74637913ff9424f9528b8af` |
| `artifacts/a6700-boot/analysis/run-imgqueue-on/uart0.log` | `3d66f6657e9dba1bf163424710993b5782e7a5f9fe4abeaeb088138676f60592` (byte-identical to E9307 `run-img401c-ctl-off-b/uart0.log`) |
| `artifacts/a6700-boot/analysis/run-imgqueue-on/summary.txt` | `fd5c73d3ba4353ecfafc65dd0229df6f605689b665b5bf83bca5590b71a80aaf` |
| `artifacts/a6700-boot/analysis/run-imgqueue-tests/focused.txt` (254 tests, OK) | `fa9795fdad5600f2add3b5598715d726f35331d46b85c2060de54270f9e78111` |

Address conventions (unchanged from E9270/E9307): **ELF VA** for
`llvm-objdump`; **Ghidra/HTTP address = ELF VA + 0x100000** for appFw; **CP VA =
file offset + 0x108000** (Ghidra address = VA).

`artifacts/` is git-ignored; the logs stay under
`artifacts/a6700-boot/analysis/run-imgqueue-*` and are cited by hash. The runner
did not write `stop.json` in this round (the external watcher ends QEMU, so the
runner reports `exit 0`): the stop mechanism is recorded in `watch.log` and
`summary.txt` instead.

---

## 3. Decode of the five queued pids [O] unless marked

All queries were direct HTTP (no MCP bridge), read-only, with an explicit
`program=`:

| Program | Query | Result |
| --- | --- | --- |
| appFw | `search_instructions?mnemonic=mov&operand_pattern=0x404e` | 4 sites: `0x19960a8` (id registration), `0x1eeaf14`/`0x2079fb4` (dispatch tables), `0x35ffb10` (encoder) |
| appFw | same for `0x4043` | `0x1995fa0` (id), `0x1eeabe8`/`0x2079ca0` (tables), `0x35fe3cc` (encoder) |
| appFw | same for `0x4070` | `0x19963d8` (id), `0x1eeb924`/`0x207a958` (tables), `0x35fe364` (encoder), 5 unrelated x-register constants |
| appFw | same for `0x4028` | `0x1995d18` (id), `0x1eea388`/`0x20794c0` (tables), `0x35f5f98` (encoder), 2 unrelated x-register constants |
| appFw | same for `0x409c` | `0x19967f8` (id), `0x1eec64c`/`0x207b5b4` (tables), `0x35ffb78` (encoder) |
| appFw | `disassemble_function` on `0x35ffae4`, `0x35fe3a0`, `0x35fe334`, `0x35f5f78`, `0x35ffb4c` | the five encoders (section 3.2) |
| appFw | `force_decompile` on the same five | one body build + one `FUN_035f2360(0x90030001, body, len, 0, 0, 0)` + `*out = 0` |
| appFw | `get_xrefs_to` on each encoder | exactly one caller each (lock wrappers, section 3.2) |
| appFw | `disassemble_bytes` at each `_INIT_259` registration | name pointer + `mov w1,#pid` + `bl <register>` |
| appFw | `read_memory` at the five name pointers | the `PID_*` strings |
| appFw | `search_strings` for the five names | confirm `PID_SET_IRIS_DRIVE` is a defined string; the others are defined/undefined consistently with the read |
| cpapp | `search_instructions?mnemonic=movw&operand_pattern=<pid>` | 1 / 3 / 10 / 8 / 3 sites; all data or state-block readers (section 3.4) |
| cpapp | `disassemble_bytes` at `0x8e53e0` / `0x8e5450` | `movw r1,#pid` then `ldrb/ldrh [r2,r1]`, r2 = `0x2041870` |

### 3.1 The names [O]

Each `_INIT_259` entry loads the name into x2, the pid into w1 and calls a
registration helper:

| pid | Ghidra registration | name pointer | string |
| --- | --- | --- | --- |
| `0x404e` | `0x19960a8` | `0x41b3cb3` | `PID_SET_TRACKING_OFF` |
| `0x4043` | `0x1995fa0` | `0x41b3ba7` | `PID_SET_P_SHIFT_RESET` |
| `0x4070` | `0x19963d8` | `0x41b3fa9` | `PID_SET_BRAKET_STATE_CLEAR` |
| `0x4028` | `0x1995d18` | `0x4197f6e` | `PID_SET_IRIS_DRIVE` |
| `0x409c` | `0x19967f8` | `0x41b440e` | `PID_SET_RESET_EZOOM_MAG` |

The strings sit in the same `0x41b3xxx` table as `PID_SET_SHUT_DRIVE`
(`0x41b3869`, E9307), and each is followed by the next `PID_SET_*` entry, so
the pointer/pid pairing is observed, not inferred.

### 3.2 The encoders and the no-wait contract [O]

All five have the same shape: a 4-byte zeroed body header, `+0x00 = 5`
(TYPE_PARAM_SET), `+0x02 = pid`, the config words, then

```
x1 = &body ; x2 = <len> ; w0 = 0x90030001
mov w3,#0x0        ; api_id_t 0
mov x4,#0x0        ; reply buffer NULL
mov x5,#0x0        ; reply length 0
bl  0x035f2360     ; execute_infra_cmd_i
str wzr,[<out>]    ; *out = 0, unconditionally
```

| pid | encoder (Ghidra) | ELF VA | body layout beyond the header | len | caller (lock wrapper) |
| --- | --- | --- | --- | ---: | --- |
| `0x404e` | `FUN_035ffae4` | `0x34ffae4` | `+0x04 = in[0]` | 8 | `FUN_03599a04` (lock `0xa/0x47`) |
| `0x4043` | `FUN_035fe3a0` | `0x34fe3a0` | `+0x04 = in[0]` | 8 | `FUN_0359c304` (lock `0xa/0xeb`) |
| `0x4070` | `FUN_035fe334` | `0x34fe334` | `+0x04 = in[0]`, `+0x08 = 0` | 12 | `FUN_0359a444` (lock `0xa/0x70`) |
| `0x4028` | `FUN_035f5f78` | `0x34f5f78` | `+0x04 = in[0]`, `+0x08 = in[1] & 0xff`, `in[2]` selects the rest | 16 | `FUN_0359b244` (lock `0xa/0xa8`) |
| `0x409c` | `FUN_035ffb4c` | `0x34ffb4c` | `+0x04 = in[0]` | 8 | `FUN_035999c4` (lock `0xa/0x46`) |

`FUN_035f5f78` is the only named one: its assert strings carry
`infra_wrapper_imaging::detail::set_iris_drive(const
infra_wrapper_imaging::set_iris_drive_in_t&, ...)`. Its `in[2]` branches:

| `in[2]` | body `+0x08..+0x0f` |
| --- | --- |
| `0` | `+0x08 = 0`, `+0x09 = 2`, `+0x0c = (u16)in[1]` |
| `1` | `+0x08 = in[1] & 0xff`, tail zero |
| `>1` | assert (prints, `usleep(100000)`), then the `1` layout |

The live row is `in[2] = 1` with `in[1] = 0` (all eight tail bytes zero), which
is why the observed row has no `02` marker.
The decompiled `FUN_035f5f78` reads `local_10._2_2_` (the pid) into the trace
helper `FUN_0371766c`; that helper is the trace-frame writer E9307 already
identified, not a body packer.

Send-only test, applied to each encoder:

| Criterion | All five rows |
| --- | --- |
| reply buffer / length passed to `execute_infra_cmd_i` | `NULL` / `0` [O] |
| future registered, pid key, `future.get()` | none [O] |
| sender reads an answer | no; output word is written 0 unconditionally [O] |
| caller reads the output word | no (lock wrapper returns after unlock) [O] |
| CP publishes a reply | no producer exists [O] (3.4) |
| effect of the request on the AP boot path | the transport ack only [O] |

### 3.3 The live rows and the encoder cross-check [O]

`run-img401c-on/model.log:611`-`635` (E9307) and `run-imgqueue-on/model.log:615`-`642`:

| idx | body | pid | decoder |
| ---: | --- | --- | --- |
| 32 | `05 00 4e 40 04 00 00 80` | `0x404e` | `FUN_035ffae4({0x80000004})` |
| 33 | `05 00 43 40 05 00 00 80` | `0x4043` | `FUN_035fe3a0({0x80000005})` |
| 34 | `05 00 70 40 06 00 00 80 00 00 00 00` | `0x4070` | `FUN_035fe334({0x80000006})` |
| 35 | `05 00 28 40 07 00 00 80 00 00 00 00 00 00 00 00` | `0x4028` | `FUN_035f5f78({0x80000007, 0, 1})` |
| 36 | `05 00 9c 40 08 00 00 80` | `0x409c` | `FUN_035ffb4c({0x80000008})` |

(The idx numbers are this opt-in boot's; E9307's `0x404e` was idx 31 because
that boot had one fewer 1504-byte notification in front of the block. The
descriptors are identical.)

### 3.4 The CP side [O]/[U]

1. **Route census (E9270 section 6.1, unchanged).** cpapp-b.bin forms
   `0x90030001` as a source stamp or a source compare, never as a blocking
   receive and never as a send target, so no completion producer exists for
   these pids either.
2. **No code forms any of the five pids into a message.** The `movw` hits are
   data or state-block reads. Representative: at `0x8e53e0`
   `movw r1,#0x4043` then `ldrb r1,[r2,r1]` with `r2 = 0x2041870`, and at
   `0x8e5450` `movw r1,#0x404e` then `ldrh r1,[r2,r1]` - the
   register-indexed parameter block of E9270 section 6.2. The other hits are
   table constants or unrelated x-register loads.
3. **The pids are in the CP parameter attribute table** (`0xd718c0`, E9307
   section 3.3), the same "settable parameter" attribute as the decoded
   send-only rows. The store path itself stays **[U]**.
4. **No completion exists.** With the AP sender having no waiter and the CP
   having no producer, the honest model action is the ring ack.

---

## 4. The implementation

### 4.1 Properties, table, matcher and act

* Five properties, one per row, boolean, default off via `g_new0` state and an
  untouched `instance_init`: `cp-adf-img404e`, `cp-adf-img4043`,
  `cp-adf-img4070`, `cp-adf-img4028`, `cp-adf-img409c`.
  Start-up hard error unless `cp-adf-status-reply=on` **and**
  `cp-img-set-ack=on`; stage < 3 warning and the old behaviour; the flags reach
  the stub as `cp->adf_imgq[0..4]` (order pinned to
  `a6700_cp_img_queue_rows[]`).
* Table `a6700_cp_img_queue_rows[5]`: `{name, why, pid, len, w1, w2, w3}`.
  Matcher `a6700_cp_img_queue_is_request(r, row)`: `dst == 0x90030001`,
  `len == q->len`, `rawlen >= q->len`, `src == 0x80020002`,
  `raw[0..1] == 05 00`, `raw[2..3] == pid` little endian, and `w[1]` always,
  `w[2]` when `len >= 12`, `w[3]` when `len >= 16`. `len <= 16 <= sizeof(raw)`,
  so the match is byte-exact with no AP DRAM re-read.
* Classifier `a6700_cp_img_queue_classify(s, r)` is called from
  `case A6700_CP_IMG_SET_QID` **after** `a6700_cp_img_set_row()` returns -1 and
  **after** the `0x401c` branch, **before** the generic mismatch becomes the
  E9305 tripwire. A row whose flag is on but whose body/length is wrong sets
  `img_set_tripwire` and a named `why`; the case sees `r->why` and breaks.
* Act `A6700_CP_ACT_IMG_QUEUE`: the shared LOW ack only. It is deliberately
  **absent** from the `need_msg` list, so no descriptor, tail, flag, doorbell
  or pool buffer follows. Counter `imgq_acks[5]` (bound [A] 8), receipt line
  `img-queue ack (PID 0x%04x <name>, w1=... w2=...): send-only PID set
  consumed, nothing published (row acks n/8)`, ack suffix
  `(img-queue: send-only PID set, ack only; CP-side store not modelled)`,
  heartbeat suffix ` img-queue acks a/b/c/d/e`.
* No reply builder and no reply length exist for this act.

### 4.2 Files

| File | Change |
| --- | --- |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` | 5 properties + state, table + matcher + classifier, one act, receipt, suffix, heartbeat field, start-up checks, stub copy, stage note (391 insertions, 3 deletions) |
| `tests/test_a6700_cp_adf_imgqueue.py` | new: 25 tests (live bodies, five encoder transcriptions including the `0x4028` branch, no-completion pins, gating, property, counters) |

No other file changed. `tools/research/a6700_run.py` was not modified.

### 4.3 Flag-off path

With every queue flag off, `a6700_cp_img_queue_classify()` loops over disabled
rows and returns `A6700_CP_ACT_REFUSE` with `r->why` still `NULL`; the case then
assigns the E9274/E9305 refusal. The control boot reproduces that text
byte-identically after normalising the boot-varying head/tail/payload PA and
trip count (section 6), and its heartbeat has **no** `img-queue` field.

---

## 5. Exact commands

```
cd "$(git rev-parse --show-toplevel)"
PY=$HOME/qemu-a6700-build/venv/bin/python
A=$PWD/artifacts/a6700-boot/analysis

# --- Ghidra: direct per-port HTTP only, read-only, explicit program= ---
curl -s -m 90 "http://127.0.0.1:8090/search_instructions?program=/appFw.so&mnemonic=mov&operand_pattern=0x404e&limit=40"
# (same for 0x4043, 0x4070, 0x4028, 0x409c, and 0x4037)
curl -s -m 90 "http://127.0.0.1:8090/disassemble_function?program=/appFw.so&address=035ffae4"
# (same for 035fe3a0, 035fe334, 035f5f78, 035ffb4c)
curl -s -m 120 "http://127.0.0.1:8090/force_decompile?program=/appFw.so&address=0x35f5f78"
curl -s -m 60 "http://127.0.0.1:8090/get_xrefs_to?program=/appFw.so&address=0x35ffae4"
curl -s -m 60 "http://127.0.0.1:8090/disassemble_bytes?program=/appFw.so&start_address=0x19960a8&length=48&restrict_to_execute_memory=false"
curl -s -m 60 "http://127.0.0.1:8090/read_memory?program=/appFw.so&address=0x41b3cb3&length=48"
curl -s -m 90 "http://127.0.0.1:8089/search_instructions?program=/cp/cpapp-b.bin&mnemonic=movw&operand_pattern=0x404e&limit=20"
curl -s -m 90 "http://127.0.0.1:8089/disassemble_bytes?program=/cp/cpapp-b.bin&start_address=0x008e53d0&length=64&restrict_to_execute_memory=false"

# --- build (one shell invocation under the build lock) ---
LOCK=$HOME/qemu-a6700-build/.build-lock; mkdir "$LOCK" && \
  ( sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0" && \
    ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64 ) \
    > $A/run-imgqueue-build/build.log 2>&1; rmdir "$LOCK"
cp "$HOME/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64" \
   artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-imgqueue

# --- tests (focused; the full suite is not this round's) ---
$PY -m unittest tests.test_a6700_cp_adf_imgqueue \
  tests.test_a6700_cp_adf_img401c tests.test_a6700_cp_adf_async \
  tests.test_a6700_cp_adf_reply tests.test_a6700_cp_adf_st567 \
  tests.test_a6700_cp_adf_status tests.test_a6700_cp_img_ack \
  tests.test_a6700_cp_seq_reply tests.test_a6700_cp_svc9004 \
  tests.test_a6700_cp_svc909a tests.test_a6700_cp_svc909c \
  tests.test_a6700_cp_svc9284 tests.test_a6700_run \
  > $A/run-imgqueue-tests/focused.txt 2>&1

# --- boots (runner plus the generic head-freeze watcher) ---
export A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-imgqueue
BASE="gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,cp-opt-reply=on,cp-capid-reply=on,cp-capidtbl-reply=on,cp-seq-reply=on,cp-dmm-reply=on,cp-osd-reply=on,cp-icdt-reply=on,cp-adf-016a-reply=on,cp-dmatx=on,cp-adf-async=on,cp-img-set-ack=on"
SET="$BASE,cp-adf-status-reply=on,cp-adf-st5=on,cp-adf-st6=on,cp-adf-st7=on,cp-adf-svc909c=on,cp-adf-svc909a=on,cp-adf-svc9284=on,cp-adf-svc9004=on"
CTL="$SET,cp-adf-img401c=on"                       # control: new five flags off
ON="$CTL,cp-adf-img404e=on,cp-adf-img4043=on,cp-adf-img4070=on,cp-adf-img4028=on,cp-adf-img409c=on"
QBIN=$QBIN $PY -m tools.research.a6700_run $A/run-imgqueue-ctl-off-b \
  --machine-opts "$CTL" --timeout 600 --keep-big-logs &
RP=$!; python3 <scratch>/head_freeze_watch.py $RP $A/run-imgqueue-ctl-off-b 45 60 20; wait $RP
QBIN=$QBIN $PY -m tools.research.a6700_run $A/run-imgqueue-on \
  --machine-opts "$ON" --timeout 600 --keep-big-logs &
RP=$!; python3 <scratch>/head_freeze_watch.py $RP $A/run-imgqueue-on 45 60 20; wait $RP

# --- hashes ---
shasum -a 256 emulators/qemu-a6700/hw/arm/sony-a6700.c \
  tests/test_a6700_cp_adf_imgqueue.py \
  artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-imgqueue \
  $A/run-imgqueue-ctl-off-b/model.log $A/run-imgqueue-ctl-off-b/uart0.log \
  $A/run-imgqueue-ctl-off-b/summary.txt \
  $A/run-imgqueue-on/model.log $A/run-imgqueue-on/uart0.log \
  $A/run-imgqueue-on/summary.txt $A/run-imgqueue-tests/focused.txt
```

`<scratch>/head_freeze_watch.py` is a scratch watcher outside the repository
(`$TMPDIR/opencode/head_freeze_watch.py`). It tracks the ring head from
`peer ack ... head N->M`, any `TRIPWIRE` / `peer refuse ... head=N` and
`shadow head=N` (never a bare `head=(\d+)`), reads the log **incrementally**
(new bytes only, whole lines), and stops on **head-freeze** (head >= 20
unchanged for 45 s with a refusal at that head) or **silence** (no new
`model.log` line for 60 s), killing only the QEMU child found with
`pgrep -P <runner pid>`. `--timeout 600` is the runner's absolute ceiling, not
the primary bound.

---

## 6. Run table and stop mechanism

| Run | Binary | Change under test | End state | Stop mechanism, elapsed |
| --- | --- | --- | --- | --- |
| `run-imgqueue-build` | `05036bc6` | the change | `[6/9] hw_arm_sony-a6700.c.o`, 0 warnings | compile only |
| `run-imgqueue-ctl-off` | `05036bc6` | control, new flags off, **first watcher** | head 32 on the `0x404e` row at the ceiling | **NOT an end condition**: the first watcher re-read the whole log each poll and reset its freeze timer on every replayed `head N->M` line, so it never fired; the runner's 600 s ceiling ended it (600.1 s). Superseded |
| `run-imgqueue-ctl-off-b` | `05036bc6` | same control, watcher fixed to incremental reads | head **23** on the `0x404e` row, `model.log:596`, refusal text identical to E9307 after normalising head/tail/PA/trips | **head-freeze stop**: head unchanged 45.4 s after the refusal at head 23; 135.1 s wall; killed exact QEMU PID 30122 |
| `run-imgqueue-on` | `05036bc6` | all five queue flags on (plus the E9307 set) | head `31 -> 38` (`model.log:620`-`642`); blocked at **38** on the `0x90040193` pid `0x4037` row (`649`) | **head-freeze stop**: head unchanged 45.4 s after the refusal at head 38; 124.6 s wall; killed exact QEMU PID 31123 |

The first control is kept as a receipt (its endpoint is the same 0x404e
refusal); the repeat changed only the scratch watcher, never the binary or the
machine options.

The control's absolute head index differs between boots (23 here, 32 in the
superseded run, 31 in E9307) because the AP-side arrival order varies per boot
(E9298 section 8.2). The descriptor and the refusal are the same.

---

## 7. What the opt-in boot shows

Every intermediate row, in order (`run-imgqueue-on/model.log`):

| idx | row | ack line | receipt line | head |
| ---: | --- | --- | --- | --- |
| 31 | `0x90030001` len 12 pid `0x401c` `set_shut_drive` | 620 | 621 | 31 -> 32 |
| 32 | `0x90030001` len 8 pid `0x404e` `PID_SET_TRACKING_OFF` | 622 | 623 | 32 -> 33 |
| 33 | `0x90030001` len 8 pid `0x4043` `PID_SET_P_SHIFT_RESET` | 624 | 625 | 33 -> 34 |
| 34 | `0x90030001` len 12 pid `0x4070` `PID_SET_BRAKET_STATE_CLEAR` | 626 | 627 | 34 -> 35 |
| 35 | `0x90030001` len 16 pid `0x4028` `PID_SET_IRIS_DRIVE` | 628 | 629 | 35 -> 36 |
| 36 | `0x90030001` len 8 pid `0x409c` `PID_SET_RESET_EZOOM_MAG` | 633 | 634 | 36 -> 37 |
| 37 | `0x90040193` len 16 pid `0x403d` value 9 (existing `cp-adf-svc9004`) | 635 | 636/637 | 37 -> 38 |

* Each of the five new rows produced the ack suffix
  `(img-queue: send-only PID set, ack only; CP-side store not modelled)` and a
  receipt line naming the pid and its `PID_*` name; the counter is
  `row acks 1/8` for each.
* **Nothing was published for any of the five rows.** There is no `replied`
  line and no `absorbed AP receive-ack ... dst=0x80020002` between the ack and
  the next ack for any queue row (the only such lines in the block belong to
  the preceding `0x403d` reply at 612 and the following `0x403d` reply at
  643/645).
* **The head then stops at 38** on a new row:
  `dst=0x90040193 len=16 src=0x80020002 w0=0x40370005 w1=0x8000000a`,
  body `05 00 37 40 0a 00 00 80 12 00 00 00 ff ff ff ff`, refused by the
  existing `cp-adf-svc9004` matcher (`642`/`649`:
  `"0x90040193: not the pid 0x403d len 16 imaging row (not modelled)"`).
  `0x4037` is `PID_SET_STILL_UNLOCK` by the same id table
  (Ghidra `0x1995e80`, name `0x41b3a89`).
* **The cmd-4 row was not reached.** It arrived at **idx 40** (`648`,
  `dst=0x912503d0 len=8 src=0x811d61cf pay16: 04 00 00 00 00 00 00 00`) after
  the stop and stays queued behind the pid `0x4037` refusal; the pending dump
  also holds idx 38 (`0x4037`) and idx 39 (a third `0x403d` value `0x0b`
  enable `1`). The cmd-4 row is therefore still behind this new stop, not
  answered by it.
* **Counters**: `img-set acks 1/0/1/1 trips 0`, `img-401c acks 1`,
  `img-queue acks 1/1/1/1/1`, `adf-status acks 1/1/3/1/1/1/1 replies 6 trips 0`,
  `svc 0x90040193 acks 2 replies 2` (647, 665). The heartbeat gains
  ` img-queue acks 1/1/1/1/1`.
* **UART**: no `wait for L0 timeout`, no `aspmctrl.c` BUG, no `nobody cared`,
  no `unknown cate`/`unknown msg` (0 hits in both logs); both end with
  `[UDTR_MEDIA] end`. The opt-in `uart0.log` is byte-identical to E9307
  (`3d66f665...`), 454 lines.
* **No PC is claimed.** The stop is a CP-side refusal of a row the peer does
  not model.

---

## 8. Expectation against observation

| # | Expected | Observed |
| ---: | --- | --- |
| 1 | each queued pid is a send-only `PID_SET_*` | five names from the id table; five encoders with a NULL reply buffer, no future, output zeroed |
| 2 | flag off: head frozen at the first queue row with the E9305 text | head 23 on `0x404e`, normalised text identical to E9307 |
| 3 | flag on: the head advances through the five rows | 31 -> 38, five new rows plus the `0x401c` and `0x403d` rows |
| 4 | the next stop is the first unimplemented pid, not cmd-4 | head 38, pid `0x4037` `PID_SET_STILL_UNLOCK` |
| 5 | the cmd-4 row at idx 38 is reachable | **not reached**: idx 38 is a `0x4037` row in this boot; cmd-4 arrived at idx 40 (`648`) behind the stop |

The arrival order varies per boot (E9298 section 8.2): E9307 saw the `0x401c`
row at idx 30 and `0x404e` at 31; this boot saw them at 31 and 32 and put
`0x4037` at 38 where E9307 had cmd-4. The measured head and the stop row are
observations of these boots, not contracts.

---

## 9. Unknowns and the next boundary

1. **[U] The `0x90040193` pid `0x4037` row** (`PID_SET_STILL_UNLOCK`, len 16,
   body `05 00 37 40 0a 00 00 80 12 00 00 00 ff ff ff ff`). It is the next
   head stop; the existing `cp-adf-svc9004` matcher owns only pid `0x403d`, so
   a new opt-in and a decode of its sender are needed. Its third/ fourth words
   (`0x12`, `0xffffffff`) are not decoded.
2. **[U] The third `0x90040193` pid `0x403d` row** at idx 39 (value `0x0b`,
   enable `1`) is behind `0x4037`; the existing matcher allows any value and
   enable <= 1, so it should be acked and replied once the head reaches it.
   Not exercised this round.
3. **[U] The CP `TYPE_PARAM_SET` dispatch and store** (E9270 section 6.2) is
   still not modelled; the attribute table and the state-block readers are
   [O], the store is a stated non-effect.
4. **[A] `A6700_CP_IMG_QUEUE_BOUND` (8)** per row, the same choice as the
   E9274/E9307 rows.
5. **[O] No second draw and no pixels.** The GPE draw count is unchanged from
   E9307; nothing on the display path changed.

---

## 10. Limits and deviations

* **One control and one repeat of it.** The first control attempt
  (`run-imgqueue-ctl-off`) ended at the 600 s runner ceiling because the first
  watcher re-read the whole `model.log` on every size change and reset its
  freeze timer on the replayed head transitions; it was fixed to read only new
  whole lines and both runs used the fixed watcher. The binary and the machine
  options never changed between the control and its repeat. The first attempt is
  kept as a receipt.
* **Ghidra.** Read-only direct per-port HTTP on `:8090` and `:8089`, with an
  explicit `program=` on every query; no write, rename, analysis, save or MCP
  bridge call. The `:8090` project was opened with
  `POST /open_project {"path": "/Users/simon/ghidra-projects/a6700-appfw-full.gpr"}`
  and `/appFw.so` opened with `POST /open_program` early in the round.
* **No `stop.json`.** The runner does not write one when an external watcher
  ends QEMU (it saw `exit 0`); `watch.log` plus `summary.txt` are the stop
  receipts.
* **Unrelated working-tree files.** `docs/evidence/9308-a6700-bk4-idt-sa-init.md`
  and any other agents' files were not staged. `artifacts/` and the pinned
  snapshot are git-ignored.
* **The five matchers are deliberately narrow** to the observed config words
  (`0x80000004`..`0x80000008`, zero tails). A boot with a different input must
  trip rather than be acked; the `0x4028` matcher in particular pins the
  `in[2] == 1` layout and will trip on the `in[2] == 0` marker layout.
