# E9287 - the queued upm/updater rows behind `0x011a`: `0x92A208FC` and `0x9092083F` are one-way async notifies (ACK-only, already matched), `0x912503D0` stays cmd-4 ACK+reply, `0x92B4086F` stays drop-ACK; the upm call after `0x011a` never reaches the ring

Date 2026-11-30. Static analysis only, in the `feat/a6700-cp-sim-e9245` checkout:
no camera, USB, SD, host `/dev/mem` or service mode, no QEMU run, no build, no test
run, no `knowledge_map build`, no `render_research_status --write`, no Ghidra write,
rename, retype or re-analysis, no machine/runner/test/shared-doc edit. The only
tracked write is this file. Git state was not changed.

Follows E9276 (`0x011a` = ST4, and its open question 6 about the upm call after it),
E9215 section 3.6-3.7 (upm ack rules, cmd-4), E9250 (destination census, the
`0x92840747` family), E9270 section 3 (the CP `movw`/`movt` census method) and
`artifacts/a6700-boot/analysis/upm-cp-messages-contract.md`.

Labels: **[O]** observed in bytes, disassembly, decompile, bridge output or a receipt;
**[I]** inference from [O]; **[A]** a chosen value, not derived; **[U]** unknown.

---

## 1. Result in brief

1. **[O] Both queued upm qids are send-only, one-way, CP-space notifies.** Every
   appFw sender of `0x92A208FC` and `0x9092083F` ends in `osal_snd_msg` with no
   `osal_rcv_msg*`, no waiter, and returns on the local send result only. The CP
   image names neither qid (section 6). Decision: **ACK-only** for both. The
   matchers that already ship (`sony-a6700.c` 5517-5535) are the right rules.
2. **[O] `0x912503D0` (cmd 4) keeps ACK + `{4,0}` reply.** The AP side really waits
   on it (libupdaterufp, section 3.4). The CP image has one `movw`/`movt` site for
   `0x912503D0` at VA `0x400bd2`, passed to a reply-shaped call (section 6.2, [I] for
   the semantics). The shipped `CMD4` contract is consistent with it.
3. **[O] `0x92B4086F` (len 1504) stays drop-ACK.** No waiter is observed in any
   receipt and the existing `w0 0x2300..0x2304 / 0x23FF` rule matches every observed
   row. Its sender was not re-decoded here (E9215 6.5 stays the authority).
4. **[O] The upm call that follows `0x011a` does not reach the CP ring.**
   `sequence_display_setup::run` -> `FUN_035a5244` -> `FUN_03664590` -> `FUN_03662eec`
   -> `FUN_03662e00` -> `FUN_036624bc(0x80920871, ...)`. `0x80920871` is an AP-local
   queue (bit 28 clear), so E9276's open question 6 is **resolved: no CP row, no new
   contract**.
5. **[O] Correction to E9276 section 9, row 8.** The receipts do not show the order
   `0x9092083F, 0x92A208FC, 0x912503D0, 0x92B4086F` after `0x013D`. After ST2 (pass-2
   idx 14) the observed walk is `0x9092083F, 0x9092083F, 0x912503D0, 0x92B4086F...`;
   the two `0x92A208FC` rows of that pass sit **before** ST2 (idx 10, 11). Section 9
   gives the exact order.
6. **[O] Correction to the upm contract (`upm-cp-messages-contract.md` section 5).**
   The first `0x92A208FC` in the stock receipt is sub **3**, not sub 4 (both
   `run-cp-img1` pass 1 idx 0 and `run-cp-adfasync2` idx 0 read `w1 = 3`). In the
   appFw decode sub 3 = `set_dfs_factor`, sub 4 = `unset_dfs_factor` (section 4.1).
7. **[O] Correction to E9276 section 11, Q6 and to its "parked caller" explanation.**
   In `run-cp-img1` pass 2 the head stopped at **idx 8 (ST1, `0x0159`)** on a
   `cp-seq TRIPWIRE`, not at idx 14. ST2 was never consumed in that receipt. The
   absence of `0x011a` is still explained, but by the ST1 tripwire, not by the
   parked caller alone.

---

## 2. Inputs, identities and tools

| Input | SHA-256 (prefix; full via the command in section 14) |
| --- | --- |
| `artifacts/a6700-boot/analysis/usr_full/lib/appFw.so` | `e65fd595052be5d0...` (full value in E9276 section 2) |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` (17,892,024 B, flat base `0x108000`) | `61b7fe5c0ce227ea...` |
| `artifacts/a6700-boot/analysis/run-cp-img1/model.log` (stage 3, cp-adf-status-reply **off**) | `bc8f22196df94af3...` |
| `artifacts/a6700-boot/analysis/run-cp-adfasync2/model.log` | `cc9f200d66936ddd...` |
| `artifacts/a6700-boot/analysis/upm-cp-messages-contract.md` | `696a9fe298c0411d...` |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (read only; the matchers of section 9) | `ac96e208b9d21c4c...` (moves with parallel rounds) |
| `docs/evidence/9276-a6700-adf-row-011a.md` | `97c900f4504e5abe...` |
| `docs/evidence/9215-a6700-cp-peer-transport-and-upm-acks.md` | `b6d2bba5d7d655ac...` |

Tools: the read-only `appFw.so` Ghidra bridge (`http://127.0.0.1:8090`:
`force_decompile`, `get_xrefs_to`, `get_metadata`; Ghidra address = ELF VA + `0x100000`;
`variant_ambiguous: true`, the bridge chose `v8A`, and `llvm-objdump` on `FUN_03666194`
agrees with its decompile); `llvm-objdump` 19 (`/opt/homebrew/opt/llvm/bin/llvm-objdump`);
`capstone` 5.0.7 (venv, Thumb-2, for the single CP site); `python -m
tools.research.a6700_address_map check` (PASS for `appFw.so`, `cpapp-b.bin`);
a short read-only Python scanner in the session scratchpad (not committed, method in
section 6.1).

---

## 3. Live request shapes from the receipts [O]

Two receipts, one ring. `run-cp-img1` runs stage 3 with `cp-adf-status-reply` off (no
`adf-status` line; ST1 hits the `cp-seq` tripwire), so its head stops at ST1; `run-cp-adfasync2` shows the same pass-1 rows. The ring holds
62 slots: after idx 61 the arrival index restarts at 0 (`model.log` line 478, shadow
`HIGH head=61 tail=2`). The two passes below are that wrap, not two boots.

Format: `idx` (pass), `len`, `src`, first words as `w0 w1 w2 w3`, and the decoded
meaning.

### 3.1 `0x9092083F` (cp-comm forward; `src 0x80920021` on every row)

| pass/idx | len | w0 (cmd) | w1 | rest | decode |
| --- | ---: | --- | --- | --- | --- |
| 1/1 | 20 | `0x920256` | 0 | `6, 0x1a` | off-factor snapshot (contract 3.2, len 20) |
| 1/4 | 8 | `0x920254` | `0xffff004f` | - | property write (`{idx 0x4f, val}`) |
| 1/5 | 36 | `0x920255` | 0 | `ff..` | `k_upm`/command echo, len 36 |
| 1/9 | 40 | `0x920253` | `0x920112` | 0 | `{0x920253, 36 B}` (contract 3.2) |
| 1/15 | 44 | `0x920252` | 0 | `ff..` | len 44 `[U]` layout (contract 3.2) |
| 1/21 | 16 | `0x920257` | 6 | `0xffff03ff` | `{4 x u32}` (contract 3.2, len 16) |
| 2/0 | 8 | `0x920254` | `0x152` | - | property write |
| 2/1 | 36 | `0x920255` | 0 | `ff..` | command echo |
| 2/12 | 8 | `0x920254` | `0x52` | - | property write |
| 2/13 | 36 | `0x920255` | 0 | `ff..` | command echo |
| 2/15 | 8 | `0x920254` | `0x249` | - | property write |
| 2/16 | 36 | `0x920255` | 0 | `ff..` | command echo |

Every row carries `src 0x80920021`. The `0x80920021` stamp is written by
`upm_notify_wrapper_async` in the kernel `upm.ko` (contract section 3.1). See section
4.3 for why the appFw sender cannot produce these rows.

### 3.2 `0x92A208FC` (96 B; `src 0xA5A5A5A5` poison on every row)

| pass/idx | w0 | w1 (sub) | w2 | w3 | w4 | note |
| --- | --- | ---: | --- | --- | --- | --- |
| 1/0 | 0 | **3** | `0x0d` | 0 | 0 | first row of the stock boot |
| 1/3 | 0 | **4** | `0x1a` | `0xffffff80` | 0 | |
| 1/14 | 0 | **4** | `0x0d` | `0xffffff80` | 0 | |
| 1/42 | 0 | **4** | `0x08` | `0xffffffc0` | 0 | |
| 1/59 | 0 | **3** | `0x0b` | `0x22` | 0 | |
| 1/61 | 0 | **3** | `0x17` | `0x22` | 0 | |
| 2/10 | 0 | **4** | `0x0b` | `0x23` | 0 | before ST2 |
| 2/11 | 0 | **4** | `0x17` | `0x23` | 0 | before ST2 |

Words 2..4 are the three reply words of the local sync request (section 4.1), so they
are data, not constants. `w1` is always 3 or 4 in these receipts.

### 3.3 `0x912503D0` (cmd 4, len 8; `src = reply qid`)

Pass 1 idx 40 (`src 0x811d619c`) and idx 45 (`src 0x811d61cd`); pass 2 idx 17
(`src 0x811d61cf`). Words `04 00 00 00 | 00 00 00 00`. Pass 1 shows
`absorbed AP receive-ack ... dst=0x811d619c delivery status 0, payload pulled=1;
retired` (line 331), so the `{4,0}` reply was consumed by the AP waiter.

### 3.4 AP-side waiter for cmd 4 [O]

`libupdaterufp` (contract section 9) sends cmd 4 with `osal_snd_msg` and then
`osal_rcv_msg_tmo(reply qid, -1)`. This is the only reply-wait in this set.

### 3.5 `0x92B4086F` (len 1504; `src 0x00A1E057` or `0x92B4086F`)

Rows carry `w0 = 0x2300` (`00 23 00 00`, most rows) or `0x2304` (pass 1 idx 29),
`w1` varies. No `absorbed AP receive-ack` line exists for this dst in either receipt,
so no reply consumer was observed.

### 3.6 Observed head walk, pass 2 (`run-cp-img1`, stage 3, idx baseline)

`peer ack` lines are present for idx 0..7 only (up to the ST1 tripwire at idx 8):

```
idx 0  0x9092083f len 8   0x920254  ACK
idx 1  0x9092083f len 36  0x920255  ACK
idx 2  0x92b4086f len 1504          ACK (drop)
idx 3  0x92840747 len 8   ST-016a  ACK+reply (panel device info)
idx 4  0x92840747 len 22  0x0118    ACK+reply (async completion)
idx 5  0x90030001 len 12  IMG-0     ACK
idx 6  0x90030001 len 12  IMG-2     ACK
idx 7  0x90030001 len 12  IMG-3     ACK
idx 8  0x92840747 len 10  0x0159    ST1  TRIPWIRE (no adf-status, head stuck)
idx 9  0x92840747 len 40  0x014c    ST3  (queued behind ST1)
idx 10 0x92a208fc len 96  sub 4         (queued)
idx 11 0x92a208fc len 96  sub 4         (queued)
idx 12 0x9092083f len 8   0x920254      (queued)
idx 13 0x9092083f len 36  0x920255      (queued)
idx 14 0x92840747 len 10  0x013d    ST2  (queued; caller parked on reply)
idx 15 0x9092083f len 8   0x920254 w1 0x249 (queued)
idx 16 0x9092083f len 36  0x920255      (queued)
idx 17 0x912503d0 len 8   cmd 4         (queued)
idx 18.. 0x92b4086f len 1504            (queued, bulk)
```

Pass 1 after the first cmd 4 (idx 40, acked and replied): `41` bulk, `42`
`0x92A208FC` sub 4, `43` `0x9092083F` `0x920256` len 20, `44` bulk, `45` cmd 4, `46`
bulk, `47..51` `0x9004015E`, `52` `0x92840747` `0x032F` (`adf_set_hdmi_format`).

---

## 4. The appFw senders and what their return affects [O]

### 4.1 `0x92A208FC`: sub 3 and sub 4, one immediate site

Census (`cp-seq-rpc-family-decode.md` section 8.2: one entry, `0x92a208fc` at ELF
`0x3562434`); the decompile of `FUN_03662434` (Ghidra `0x3662434`) is that single
immediate site.

```
FUN_03662434(sub, rec12):        ; Ghidra 0x3662434
  valloc_msg_wait(0x92a208fc, &m, 0x60, 1)
  m[0]=0; m[1]=sub; m[2..3]=rec[0..1]; m[4]=rec[2]     ; no osal_set_msg_src -> src poison
  rc = osal_snd_msg(0x92a208fc)                         ; send-only, waiter 0
  if rc==0 return 0; osal_free_msg(...); return 0xffffff9f
```

Callers (xrefs): `FUN_03669130` (sub 3) and `FUN_03669194` (sub 4). Their sequence
wrappers:

| wrapper (Ghidra) | sequence (assert string) | sub | mutex key |
| --- | --- | ---: | --- |
| `FUN_035a5944` -> `FUN_03669130` | `sequence_set_dfs_factor::run` (`FUN_035513e8`) | 3 | `(0x1a, 0x22)` |
| `FUN_035a5984` -> `FUN_03669194` | `sequence_unset_dfs_factor::run` (`FUN_03590ff0`) | 4 | `(0x1a, 0x23)` |

Each of `FUN_03669130` / `FUN_03669194` does, before the send:

1. `FUN_03662708(model_dfs_factor)`: table lookup `DAT_04a1c1e8`, 24 pairs. A miss is
   an assert at `infra_wrapper_upm.cpp:0x1e4`. If the mapped value is **3 or 9**,
   nothing is sent and the return is 0 (no `0x92A208FC`).
2. `FUN_03662238(sub, {factor,0,0})` = **local sync** `osal_snd_sync_msg(0x80920901, 20
   B)`. If it fails, or if the reply's `+0x10` (`reply[4]`) is non-zero, the sender
   returns `0xffffff9f` and does **not** send `0x92A208FC`. On success the reply words
   1..3 are copied into the record that `FUN_03662434` writes into words 2..4.
   So words 2..4 are reply data from the local sync server (the server of
   `0x80920901` is [U]; see section 12).

**Send-only [O]:** `FUN_03662434` has no `osal_rcv_msg*`. The CP's send-ack status is
never seen by the caller (pcie-if end-send stores it in the AP's own header and frees
the message; E9215 3.6, contract 1).

**Return effect [O]:** `FUN_03669130/94` return `FUN_03663ec8(result)`. The caller
`FUN_035513e8` logs `Failure set_dfs_factor result = %d` when it is non-zero, and
`FUN_03590ff0` logs `Failure unset_dfs_factor result = %d`. Neither branches on it,
except that `set_dfs_factor` with `local_10[0] == 0xb` calls `FUN_035513c4(param_1)` and
`FUN_03551384(param_1)` with the sequence object only; the send status is not passed to
them. **The CP ACK has no effect on the boot path.**

### 4.2 `0x9092083F`: one immediate site, cmd `0x920125`, src 0

Census: one immediate site, `FUN_03666194` (ELF `0x3566194`). Disassembly (verified):

```
FUN_03666194(rc*, out*):         ; Ghidra 0x3666194
  r = FUN_03662090(0x80924127, 0x920125, 1, 0, 0, NULL, 0)   ; local SYNC, not CP
  if r != 0 goto L_ret
  FUN_036622fc(0x9092083f, 0x920125, 1, 0, 0, src = 0)        ; w5 = 0 -> osal_set_msg_src(m, 0)
L_ret:
  *out = FUN_0366076c(w0)           ; w0 = sync error if the sync failed, else the send result
```

`FUN_036622fc` (Ghidra `0x36622fc`): `valloc_msg_wait(qid, 0x10)`,
`osal_set_msg_src(m, param_6)`, `m = {cmd, 1, 0, 0}`, `osal_snd_msg(qid)`, free on
error. No receive.

Callers (xrefs): `FUN_035a52c4` (mutex `(0x1a, 8)`), called only by
`sequence_mode_transition::exit_rec_movie_mode_proc` (`FUN_034f50d4`, Ghidra
`0x34f50d4`) and `exit_rec_still_mode_proc` (`FUN_034f5d78`). Both log an assert line
(`error:%08x`) when the returned word is non-zero; the rest of those two functions was
not decoded.

### 4.3 Which producer makes the receipt rows? [I]

The appFw site sends cmd `0x920125`, length 16, **src 0**. The receipts show cmd
`0x9202xx` (lengths 8..44) and **src `0x80920021` on every row**. Neither matches the
appFw site, and `0x920125` never appears in either receipt. The receipt rows therefore
come from the kernel `upm.ko` forwarder (`k_upm_snd_cp_comm`, contract section 3),
which stamps `0x80920021`. The appFw `0x9092083F` site is a live but unobserved path
(its callers are exit-recording sequences, [I] the receipts do not reach them). The
existing `0x9092083F` rule (`8 <= len <= 0x84`, `len % 4 == 0`, `w0 >> 16 == 0x92`)
accepts both producers, so no change is needed.

### 4.4 `0x92A208FC` producer attribution [U]

Both the kernel contract (`k_upm_off_seq_*`, section 2.1) and the appFw path above
produce the same 96-byte wire shape with poison src. The receipts cannot separate
them. This does not change any decision: both are ACK-only.

### 4.5 The upm call after `0x011a` is AP-local [O]

```
caller FUN_0334dd84 (= sequence_display_setup::run, E9270 section 3 step 3; E9276
  section 1.6 also names sequence_set_lcd_brightness::run)
  -> FUN_035a5244(p1,p2)                  ; mutex (0x1a, 6) -> FUN_03664590
     FUN_03664590: a 1069-line decompile, mostly log/assert calls; the group-10
     sub-codes 0x1d..0x2e are E9276's and were not re-checked here
       -> FUN_03662eec(param)              ; the only send path in the function
          msg {0x920170, 1, b4, b5}        ; no other osal send in FUN_03664590
          -> FUN_03662e00 -> FUN_036624bc(0x80920871, msg, 0xd0)   ; LOCAL queue
```

`0x80920871` has bit 28 clear, so it is AP-local. The kernel contract (section 4)
names it as the upm framework-core local queue ("fed by `k_upm_mp_res_dfs` etc., never
by the CP"). **No CP row is introduced by the upm call after `0x011a`.** This is the
resolution of E9276 open question 6.

---

## 5. Send/wait and ACK semantics [O]

| row | AP-side wait | CP-side name | class |
| --- | --- | --- | --- |
| `0x92A208FC` (sub 3/4) | none (`osal_snd_msg` only) | none (section 6) | one-way notify |
| `0x9092083F` (cp-comm, `0x9202xx`) | none (`upm_notify_wrapper_async`) | none (section 6) | one-way notify |
| `0x912503D0` (cmd 4) | `osal_rcv_msg_tmo(reply qid, -1)` (libupdaterufp) | `src = 0x912503D0` on a reply (section 6.2) | request/reply |
| `0x92B4086F` (len 1504) | none observed | none strict (section 6.3) | one-way [U] |

The only AP-visible effect of an ACK on a one-way row is the pcie-if end-send, which
frees the message and decrements the outstanding count (E9215 3.6, `pcieif_send` does
not wait for async). Status 0 is the only value any sender treats as success.

---

## 6. CP-side check (`cpapp-b.bin`, E9270 section 3 method)

### 6.1 Method

Read-only. Thumb-2 only: the control `0x90030001` finds pairs in Thumb-2 and none in A32:

* `movw` / `movs #imm8` (low half) and `movt` (high half) on the same register,
  within a window of 4 or 8 bytes, either order;
* literal-pool search: aligned and unaligned 4-byte little-endian occurrences of the
  constant in the whole image.

Control (E9270 section 3, step 4): `0x90030001` gives **29** pairs at window 4 and
**31** at window 8, against E9270's **27** classified sites. This scanner **over-counts
by about 2-4** (non-adjacent `movs` pairs, not classified by next call), so the counts
below are upper bounds, and a count of 0 is the decisive value.

| qid | movw/movt window 4 | window 8 | literal (aligned / total) | reading |
| --- | ---: | ---: | --- | --- |
| `0x92A208FC` | **0** | **0** | 0 / 0 | not named by the CP [I] |
| `0x9092083F` | **0** | **0** | 0 / 0 | not named by the CP [I] |
| `0x912503D0` | 1 | 1 | 0 / 0 | one site, VA `0x400bd2` (6.2) |
| `0x92B4086F` | **0** | **0** | 0 / 0 | not named strictly [U] (window 12 gives 1 loose pair at `0xbe5356`, not used) |
| `0x92840747` (AP infra qid, control) | 15 | 30 | 0 / 0 | the scan does find AP-space qids in the CP image |
| `0x90030001` (E9270 control) | 29 | 31 | 51 / 109 | E9270 classified 27 |

### 6.2 The `0x912503D0` site, decoded [O] (capstone, Thumb-2)

```
0x400bc2 bl     #0x506b1c           ; allocate/receive a message into [sp+4]
0x400bd0 ldr    r0, [sp, #4]        ; msg
0x400bd2 movw   r1, #0x3d0
0x400bd6 movt   r1, #0x9125         ; r1 = 0x912503d0
0x400bda bl     #0xbcfbc4           ; set_msg_src(msg, 0x912503d0)-style call
0x400bde ldr    r0, [sp, #4]
0x400be0 mov    r1, r6              ; reply qid from caller
0x400be2 mov    r2, r5              ; reply length
0x400be4 blx    #0x612240           ; send msg to the reply qid
```

Instructions are [O]; the semantics are [I]. The message in `r0`, the id `0x912503D0`
in `r1`, and then a send to a caller-supplied reply qid (`r6`) with length `r5` read
as the shape of "set source id, then reply". So this is most likely the CP's cmd-4
reply helper, and the qid appears as a **source**, not a receive target. The model's
`CMD4` reply already stamps `m->src = A6700_CP_UFP_QID` (`sony-a6700.c` line 6988), so
the contract is consistent with it. No receive loop for the qid was found.

### 6.3 `0x9092083F`, `0x92A208FC`, `0x92B4086F` [I]

The CP image has no 32-bit constant for `0x92A208FC` or `0x9092083F`, neither as a
`movw`/`movt` pair nor as a literal. The CP does not name them as a receive, a source
or a reply target. So these are CP-bound one-way notifications: the CP needs no
service for them, and the ACK is a transport event, not a reply. `0x92B4086F` has no
strict pair either; its one loose window-12 hit is not used.

---

## 7. Send-only versus reply-wait summary (E9270 method)

* `0x92A208FC`, `0x9092083F`: **one-way notifications** (appFw and kernel send-only;
  CP names neither). ACK, no reply.
* `0x912503D0`: **request/reply** (AP waiter; CP `src` on the reply). ACK + `{4,0}`.
* `0x92B4086F`: **one-way [U]** (no AP waiter observed; CP names nothing strictly).
  ACK, drop.

---

## 8. Decision table

| row | sender / evidence | wait | decision | existing matcher (`sony-a6700.c`) |
| --- | --- | --- | --- | --- |
| `0x92A208FC` len 96, w0 0, w1 3 or 4 | appFw `FUN_03662434`; kernel `k_upm_off_seq_*` | none | **ACK-only** | 5517-5524 (stage >= 2, `w1 <= 0xff`) |
| `0x9092083F` len 8..44, `w0 >> 16 == 0x92` | kernel `k_upm_snd_cp_comm`; appFw `FUN_03666194` (unobserved) | none | **ACK-only** | 5526-5534 (stage >= 2) |
| `0x912503D0` len 8, w0 4, src != 0 | libupdaterufp cmd 4; CP reply at `0x400bd2` | AP `rcv(-1)` | **ACK + `{4,0}` to src** | 5653-5675 (stage 3) |
| `0x92B4086F` len 1504, w0 in `0x2300..0x2304` / `0x23FF` | libObj GPS/geo (E9215 6.5) | none observed | **ACK-only (drop)** | 5641-5652 (stage >= 2) |
| `0x011A` len 14, LCD layout (E9276 8.2) | appFw display sender (E9276 section 5) | `send_and_wait_cmp_i`, `outlen 0xc` | **ACK + 12-byte status 0** (ST4) | not yet (E9276 8.2) |
| upm call after `0x011a` (`0x80920871`) | AP-local | - | **no row** | not on the ring |

No row in this table needs a new `need_msg` term, a new property or a new act.

---

## 9. Implementation contract (no new mechanism)

### 9.1 Keep verbatim

The four existing upm/updater matchers stay as they are (`sony-a6700.c` 5517-5675).
Do not change their predicates.

* `0x92A208FC`: keep `r->len == 96 && r->w[0] == 0 && r->w[1] <= 0xff`. **Do not
  tighten `w[1]` to `{3, 4}`**: the kernel contract (section 2.1) lists
  `k_upm_mp_res_dfs` and `upm_mp_dfs_state_machine_state_trans` with a register `sub`,
  so a tighter rule would refuse unseen subs and park the ring at the first
  one. This is a recommendation, [A].
* `0x9092083F`: keep `8 <= len <= 0x84`, `len % 4 == 0`, `(w[0] >> 16) == 0x92`. It
  accepts the kernel cp-comm rows and the unobserved appFw `0x920125` row.
* `0x912503D0`: keep the `CMD4` act (ACK + `{4,0}` to `src`), stage 3.
* `0x92B4086F`: keep `len == 1504` and the `w0` set.

### 9.2 The four tripwires stay as they are

Each refusal keeps its named `r->why` string. No ack, no reply, no consume. The
existing strings are: `0x92A208FC: not len 96 / w0 0 / w1 <= 0xff`, `0x9092083F: not
len 8..0x84 mult. of 4 / w0>>16 0x92`, `0x912503D0: not len 8 / cmd 4`, `0x92B4086F:
not len 1504 with w0 0x2300..0x2304/23ff`. Add nothing.

### 9.3 ST4 (`0x011a`) is unchanged

E9276 section 8.2 stays the matcher: `w[0] == 0x011A200D`, `w[1] == 0x8001000E`,
`raw[8] == 0x01`, `raw[9] == 0x0e`, `raw[10] == 0x00`, `raw[11] == 0x0e`,
`raw[12] in {0x01,0x02,0x04,0x06,0x08,0x0a,0x0e}`, `raw[13] == 0x00` -> `ACT_ADF_STATUS`
(ACK, then one 12-byte status-0 reply). Nothing in this record changes it.

### 9.4 Bounds and ordering

* No reply counter for the four one-way rows (they produce no reply). The ACK count
  is the existing `acks` heartbeat.
* cmd 4 stays unbounded by design (the reply is consumed by the one-shot waiter).
* ST4 keeps its own bound of 8 (E9276 8.4).
* Ordering: rows are consumed strictly in ring order (`head` advances only after the
  ACK succeeds). Nothing in this table is deduplicated by bytes.

### 9.5 Stage requirement [O]

With cp-peer stage 2 the head stops at cmd 4 (`0x912503D0 recognised; reply not
enabled at this stage`), so any run that must reach `0x92B4086F`, ST4 or the frame
loop needs **cp-peer-stage=3** and `cp-adf-status-reply=on` together.

---

## 10. Expected head order (stage 3, existing ACKs plus ST1-ST4)

Baseline: pass 2 of `run-cp-img1` (section 3.6). The identity order is the contract;
the indices are the baseline and move with run timing.

| # | identity | action | next |
| ---: | --- | --- | --- |
| 1 | ST1 `0x0159` (idx 8) | ACK only | ST3 |
| 2 | ST3 `0x014C` (idx 9, 3 descriptors) | ACK + reply | `0x92A208FC` |
| 3 | `0x92A208FC` sub 4 (idx 10) | ACK-only | `0x92A208FC` |
| 4 | `0x92A208FC` sub 4 (idx 11) | ACK-only | `0x9092083F` |
| 5 | `0x9092083F` `0x920254` len 8 (idx 12) | ACK-only | `0x9092083F` |
| 6 | `0x9092083F` `0x920255` len 36 (idx 13) | ACK-only | ST2 |
| 7 | ST2 `0x013D` (idx 14) | ACK + reply | `0x9092083F` (ST4 appended later) |
| 8 | `0x9092083F` `0x920254` len 8 (idx 15) | ACK-only | `0x9092083F` |
| 9 | `0x9092083F` `0x920255` len 36 (idx 16) | ACK-only | `0x912503D0` |
| 10 | cmd 4 `0x912503D0` (idx 17) | ACK + `{4,0}` | `0x92B4086F` bulk |
| 11 | `0x92B4086F` len 1504 (idx 18..k) | ACK (drop), one per row | bulk until ST4 |
| 12 | ST4 `0x011A` (appended at the tail by the resumed display caller) | ACK + 12-byte status 0 | **[U]** |
| 13+ | the first CP-bound row after ST4 | **[U]** | frame loop [U] |

Pass 2 has no `0x92A208FC` after ST2. Both sub-4 rows are at idx 10/11, before ST2.
Because the bulk rows keep arriving, ST4 lands after some `0x92B4086F` rows, not
directly after cmd 4. The exact count is [U].

Predicted receipt lines through ST4 (for the next run, observer-free, `-monitor none`):

* `B8` (new): one `peer ack` per `0x92A208FC` / `0x9092083F` arrival and **no**
  `replied` line for it.
* `B9` (new): exactly four `replied` lines up to ST4: ST3, ST2, cmd 4, ST4. ST1 gives an
  ACK line only.
* `B10` (new): no `0x80920871` or `0x80920901` arrival on the ring (both are local).
* `B3`, `B6`, `B7` from E9276 section 10 unchanged.

---

## 11. Open questions

1. **[U] Which producer made each pass-2 `0x92A208FC`** (kernel `k_upm_off_seq_*` or
   the appFw sequence, sections 4.1 and 4.4). Both are ACK-only, so this does not
   change a decision.
2. **[U] The server of local sync `0x80920901`** (appFw `FUN_03662238`) and of
   `0x80924127` (`FUN_03662090`). The receipts show the `0x92A208FC` send went out, so
   the gate passed, but the server is not decoded here.
3. **[U] Whether the appFw `0x920125` / src-0 `0x9092083F` row ever runs** (only via
   `exit_rec_*`, which the receipts do not reach).
4. **[U] Whether `0x92B4086F` needs a reply.** No AP waiter was observed in any
   receipt. A decode of its sender (E9215 6.5) would settle it.
5. **[U] The real CP ACK status and timing** for the one-way rows. Mapper A and the
   send-ack status are not CP-observable from the AP side (section 4.1).
6. **[U] The first CP-bound row after ST4**, and whether the frame loop begins there.
7. **[I] The CP reply function at `0x400bc2..0x400c00`** is the UFP reply helper; its
   name is not decoded. A symbol or a second decode would make this [O].
8. **[U] The bulk/ST4 interleave** (section 10 row 12). It depends on timing.

---

## 12. Corrections to earlier records

* **E9276 section 9, row 8**: the order `0x9092083F, 0x92A208FC, 0x912503D0,
  0x92B4086F` is not what either receipt shows after ST2. Use section 10 of this
  record.
* **E9276 section 11, Q6**: resolved. The upm call after `0x011a` is AP-local
  (`0x80920871`), not a CP row (section 4.5).
* **E9276 section 1.6 and section 9**: "the head then advances to the upm ... rows" is
  correct for the rows, but the receipts show no `0x92A208FC` after ST2 (section 10).
* **E9276 section 4 (run-cp-img1 "stops at idx 14")**: in pass 2 the head stops at
  idx 8 (ST1 tripwire, no `cp-adf-status`). Idx 14 is never consumed in that receipt.
* **`upm-cp-messages-contract.md` section 5**: the first `0x92A208FC` of the stock boot
  is sub 3 (`set_dfs_factor`), not sub 4 (`enter_active`). Both subs occur later.
  Section 2.1 still names the kernel sites, which is not contradicted.

---

## 13. Exact commands

```
cd "$(git rev-parse --show-toplevel)"   # run every command below from the repository root
PY=$HOME/qemu-a6700-build/venv/bin/python
OBJ=/opt/homebrew/opt/llvm/bin/llvm-objdump
A=artifacts/a6700-boot/analysis

# address conventions (must print PASS)
$PY -m tools.research.a6700_address_map check
$PY -m tools.research.a6700_address_map convert --program appFw.so --from elf-va --value 0x3562434   # -> 0x3662434
$PY -m tools.research.a6700_address_map convert --program appFw.so --from elf-va --value 0x3566194   # -> 0x3666194

# hashes (full values)
shasum -a 256 $A/usr_full/lib/appFw.so artifacts/a6700-boot/cp-fw/cpapp-b.bin \
    $A/run-cp-img1/model.log $A/run-cp-adfasync2/model.log $A/upm-cp-messages-contract.md \
    emulators/qemu-a6700/hw/arm/sony-a6700.c docs/evidence/9276-a6700-adf-row-011a.md \
    docs/evidence/9215-a6700-cp-peer-transport-and-upm-acks.md

# receipts: the qid rows, the ring wrap and the head stop
grep -n "arrival ch 0 mode 0 idx" $A/run-cp-img1/model.log | grep -E "9092083f|92a208fc|912503d0|92b4086f"
sed -n '474,478p' $A/run-cp-img1/model.log | cut -c1-160                    # ring wrap at idx 61 -> 0
grep -n "cp-seq TRIPWIRE" $A/run-cp-img1/model.log | head -2
grep -n "absorbed AP receive-ack ch 0 mode 0: msg buffer 0 dst=0x811d" $A/run-cp-adfasync2/model.log | head

# appFw: the three senders and their xrefs (Ghidra addresses; bridge read-only)
for a in 0x3662434 0x3666194 0x3669130 0x3669194 0x36622fc 0x3662090 0x36624bc 0x3662e00; do
  curl -s "http://127.0.0.1:8090/force_decompile?address=$a"
  curl -s "http://127.0.0.1:8090/get_xrefs_to?address=$a"; done
for a in 0x35a5944 0x35a5984 0x35a52c4 0x35a5244 0x3590ff0 0x35513e8 0x34f50d4 0x34f5d78; do
  curl -s "http://127.0.0.1:8090/force_decompile?address=$a"; done
$OBJ -d --no-show-raw-insn --start-address=0x3566194 --stop-address=0x35661f8 $A/usr_full/lib/appFw.so

# CP image: decode the single 0x912503d0 site (Thumb-2, flat base 0x108000)
$PY -I - <<'EOF'
import capstone
data = open("artifacts/a6700-boot/cp-fw/cpapp-b.bin", "rb").read()
va = 0x400bd2; start = va - 0x60
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
for i in md.disasm(data[start - 0x108000:start - 0x108000 + 0xC0], start):
    print("0x%x  %s %s" % (i.address, i.mnemonic, i.op_str))
EOF

# CP image: movw/movt + literal counts (scanner in the session scratchpad; method in section 6.1)
#   python -I cp_movwt_scan.py artifacts/a6700-boot/cp-fw/cpapp-b.bin 0x108000 \
#       90030001,92840747,92a208fc,9092083f,912503d0,92b4086f
#   (the literal count uses data.find(struct.pack("<I", value)) over the same image)
```

No `knowledge_map build`, no `render_research_status`, no QEMU, no build, no test,
no git mutation, no write outside this file.

---

## 14. Limits

* Static only. No boot, no build, no test run. Section 10 and the B8-B10 rows are
  predictions; no receipt shows a stage-3 pass that gets past ST1.
* The CP scanner over-counts (the `0x90030001` control gives 29/31 against E9270's 27).
  The zero counts for `0x92A208FC` and `0x9092083F` hold under both windows and the
  literal search; the single `0x912503D0` count is not a classified site list.
* The appFw census and the CP census are over the immediates the scanners see. A qid
  built from computed parts would not show; none was seen for these four qids.
* Producer attribution for `0x92A208FC` is [U] (section 4.4); the decisions do not
  depend on it.
* The CP reply helper at `0x400bc2` is not named (section 11, Q7).
