# E9248 - ILCE-6700 opt-in `cp-icdt-reply` answers the icdt.ko `0x9061003C` type `0x2a` handle resolve; the exponential retry stops, the OSD swap path advances to the `0x2002` notify, and the ring's next freeze is the data-returning ADF command `0x016a` on `0x92840747`

Date: 2026-11-30. Emulation and static analysis only (QEMU 10.0.0 `sony-a6700`,
opt-in set `gpe-execute,gpe-draw,hwtimer-irq,sfifo-complete,sysv-clock,adc-complete,
gpio-model,crypt-window-wait,cp-stub,pcie-ep,pciedma,cp-peer=on,cp-peer-stage=3,
cp-opt-reply,cp-capid-reply,cp-capidtbl-reply,cp-seq-reply,cp-dmm-reply,
cp-osd-reply,cp-icdt-reply=on`, `-smp 4 -m 4G -icount shift=1,sleep=off`, fresh
qcow2 overlay over `emmc-full-live2.img`). No camera, USB, SD or host `/dev/mem`
access. Follows E9215 and E9216. Labels: [O] observed in guest memory, bytes,
disassembly or logs; [I] inference; [U] unknown; [A] assumption (a chosen value,
not derived). The boot receipt is **observer-free** (no gdbstub, no monitor stop,
no stepping), so the E9211 rule is met for every stop/block claim; no HMP
interaction at all in this run. Governing decode:
`artifacts/a6700-boot/analysis/cp-dmm-9061003c-contract.md` sections 10.1 (the
icdt resolver), 10.2 (the `0x8020` reply layout the `0x802a` reply reuses) and
10.4 (the `0x2a` tripwire row); the previous boundary is E9216 section 9.

## 1. Scope and result

1. [O, observer-free] A new opt-in, fail-closed machine property `cp-icdt-reply`
   (default off, requires `cp-peer=on`, stage 3 only) answers the AP-side icdt
   handle resolve that E9216 section 9 named as the blocker after the OSD
   `0x2001` reply. The live request is byte-exact 40 bytes:
   `2a 00 00 00 00 00 00 00 01 80 00 00` + 28 zero bytes (`u16[0x00]=0x2a`,
   `u32[0x08]=handle`, rest zero), exactly the shape the contract's 10.4 row
   predicted and `run/ui-osd-213340/model.log:474` recorded as
   `icdt handle resolve 0x2a: not modelled (trips 1)` with an exponential retry
   (trips 1/2/4/8/16/32, frozen head).
2. [O] With the property on, the resolve is answered once and end-to-end through
   the single CP->AP peer publisher (E9215's descriptor, tail, flag, doorbell
   order; LOW send-ack first, payload served from the stub pool via the bank-B
   pull): `replied ICDT resolve ... published`, then `absorbed AP receive-ack
   ... payload pulled=1; retired` (`run-cp-icdt1/model.log:476-477`). The retry
   **stops**: exactly one `0x2a` arrival in the whole run, `icdt replies 1
   trips 0` in every heartbeat to the end, against six re-queued copies in the
   flag-off baseline.
3. [O] The OSD swap path advances past the resolve: the `0x2002` fire-and-forget
   notify (src `0x8280074D`) arrives and is acked immediately after
   (`model.log:478-480`, heartbeat `osd replies 1 acks 1`), which never happened
   in `run/ui-osd-213340` (`osd acks 0`, head frozen at the icdt request). The
   ring head moves `60->61->0->1` and freezes at the **next** undecoded sender.
4. [O] The new freeze is the data-returning ADF command `0x016a` on
   `0x92840747` (`len 8`, `src 0x81CF61CE`, `w0=0x016a200d`, `w1=0x80010008`),
   one of the deliberately REFUSE-KEEP rows of
   `cp-seq-rpc-family-decode.md` 9.1 (outlen `0x12`, the reply carries u16s at
   `+0x08/+0x0a/+0x0c` the AP consumes; a status-only zero reply would
   fabricate them). It trips as a `cp-seq TRIPWIRE` (the property that owns that
   destination), the head freezes at idx 1 from guest t~35 s, the sender's
   exponential retry runs (trips 1/2/4/8/16/32) and settles at 61 refusals by
   t=85 s, and the UART still reaches the standard end-marker at guest 172.13 s.
5. [O] **No second draw and no visible frame**: the GPE draw count stays 1 (the
   E9216 transparent clear, `draw #1 fill16 ... dst=0x38fb4100`), and no
   pciedma issue beyond the early q=0 ring traffic follows the icdt reply (all
   16 `issue bank` lines predate it). No framebuffer capture was attempted and
   none is claimed; E9216's zero-fill-vs-untouched-DRAM question stays open.
6. The flag-off behaviour is byte-identical to `run/ui-osd-213340`: with
   `cp-icdt-reply` off the `0x2a` request still falls through to the alloc
   matcher's `icdt handle resolve 0x2a: not modelled` cp-dmm TRIPWIRE and its
   counter, and the default (no property) machine is unchanged.

## 2. Inputs and identities

| Input | SHA-256 |
| --- | --- |
| `emmc-full-live2.img` (qcow2 backing file) | `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8` |
| `run/fat/Backup.bin` (stock, `AppConfig.so`) | `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| `usr_full/kmod/icdt.ko` (resolver decode, via the contract doc) | per `cp-dmm-9061003c-contract.md` section 0 inputs |
| `usr_full/kmod/dmm.ko` (reply layout `.text 0x5488`, via the contract doc) | per contract doc section 0 |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (the property's source) | `bdc04d0edeeb16ef0dc67ec60882e80766eda740573d6c64a3293c78446b1f94` |
| QEMU binary for every receipt below | `1e337ebb63912533f9ac333300e76a13c0c18d53af6dca4c2fb93f8a9e18437f` |

QEMU snapshot used for the run (the harness was pointed at it via `QBIN`):
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-1e337ebb`. The build
carries the CP-side machine edits of the parallel E9245/E9247 work
(`sony-a6700-cp.c`) in addition to this record's `sony-a6700.c` change; the
icdt receipts below are unaffected by those edits (all icdt/OSD/DMM log lines
come from the AP machine file).

## 3. The decoded request/reply contract (all labels per the contract doc)

### 3.1 Request [O]

`icdt.ko`'s handle->extent resolver (`.text ~0x2c0-0x580`, called from
`interchip_transfer_async` `.text 0xf18`) allocates a dynamic id
(`osal_dynamic_id(0x2a, 0x282)`, live src `0x828261CD`), sends a 0x28-byte
message to `0x9061003C` when `handle & 0x8000`, and waits `-1` for a reply of
type `0x802a` with `s16[+0x02] == 0`, reading `u16[+0x08]` = extent count and
per entry `{u64 addr at +0x18+0x10*i, u32 size at +0x20+0x10*i}` before calling
`pcidma_transfer_async` (contract 10.1). Live bytes
(`run-cp-icdt1/model.log:474` arrival, byte-identical to
`ui-osd-213340/model.log:474`):

```
u16[0x00] = 0x2a        2a 00
u32[0x08] = handle      01 80 00 00   (0x8001: the OSD 0x2001 reply's [A] handle,
                                      also the DMM alloc #0 reply's handle)
(all other 0x28 bytes zero, u16[0x14] tag included)
```

The model answers only when the handle is one it issued itself
(`{0x8001, 0x8002}` = `A6700_CP_DMM_HANDLE` + 0/1): a resolve for any other
handle would fabricate an extent the model never allocated, so it trips
visibly (`icdt resolve 0x2a for a handle this model never issued`). Any other
0x2a byte pattern, any other length, and every non-0x2a `0x9061003C` request
keep the existing verdicts (alloc matcher / `cp-dmm` tripwires).

### 3.2 Reply [O layout, A values]

0x28 bytes, the dmm.ko `0x8020` single-extent layout (contract 10.2) with the
resolver's type word; zeroed first, so `+0x04/+0x10/+0x14/+0x1c/+0x24` are
never written (`+0x10` stays zero because nothing on the AP side reads it - no
unit-type echo is invented):

| Off | Width | Field | Value | Label |
| --- | --- | --- | --- | --- |
| 0x00 | u16 | type | `0x802a` | [O] the type the resolver waits for |
| 0x02 | s16 | result | `0` | [O] `s16[2] == 0` is the accept check |
| 0x06 | u16 | tag echo | request `u16[0x14]` = `0` | [O] echo |
| 0x08 | u16 | extent count | `1` | [O] one extent entry |
| 0x0a | u16 | raw status | `0` | [O] |
| 0x0c | u32 | handle echo | request `u32[0x08]` (`0x8001` live) | [O] echo |
| 0x10 | u32 | (never written) | `0` | [O] nothing reads it |
| 0x18 | u64 | extent address | `0x39F00000` (`A6700_CP_DMM_EXTENT`) | [A] the same extent the alloc replies returned, so the handle stays consistent inside this model |
| 0x20 | u32 | extent size | `0x80000` (`A6700_CP_DMM_EXT_SIZE`) | [A] same as the alloc replies |

Golden reply for the live request (little endian, 0x28 bytes):
`2a 80 | 00 00 | 00 00 | 00 00 | 01 00 | 00 00 | 01 80 00 00 | 00 00 00 00 |
00 00 00 00 | 00 00 f0 39 00 00 00 00 | 00 00 08 00 | 00 00 00 00`.

Publication is the existing single CP->AP producer: LOW send-ack first, then
the HIGH descriptor at `slot(cp_tail_hi)`, tail `+0x2004`, flag `+0x3CE8`,
doorbell P17.4, payload from the stub pool via the AP's bank-B pull. The
dedupe key is the ring slot (the consume loop advances `cp_head_hi` once per
answered request), never the src qid: the resolver's dynamic id is per-call,
and the pre-reply retries are separate requests that must each be answered.
Unbounded by design like the cmd-4 reply: the resolve recurs per frame on the
OSD swap path, each reply is pulled and receive-acked (retiring its pool
buffer), the 4-buffer message pool bounds in-flight replies, and a runaway is
visible in the heartbeat counter. Stage 3 only; without the property every
request keeps the flag-off tripwire above.

## 4. Exact commands

Build (one invocation, serialized on the build lock; both machine files
compile):

```
LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done; \
  trap 'rmdir "$LOCK"' EXIT; \
  sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0" && \
  ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64
```

Snapshot: `cp` of the built binary to
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-1e337ebb`
(SHA-256 `1e337ebb...e18437f`, section 2).

Boot (fresh overlay; `a6700_run` writes the full QEMU command into
`summary.json`; the E9216 reply set plus the new property):

```
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img \
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-1e337ebb \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/run-cp-icdt1 --machine-opts \
  gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,cp-opt-reply=on,cp-capid-reply=on,cp-capidtbl-reply=on,cp-seq-reply=on,cp-dmm-reply=on,cp-osd-reply=on,cp-icdt-reply=on \
  --timeout 180 --keep-big-logs
```

No capture run and no `a6700_fbdump` invocation: the precondition (a second
draw) was not met, so the planned `run-cp-icdt1-cap` was deliberately not
created.

## 5. Run table

| Receipt | Properties beyond E9216's full set | Result |
| --- | --- | --- |
| `run/ui-osd-213340` (baseline, E9216-successor run) | `cp-osd-reply=on`, no icdt property | draw #1, OSD `0x2001` replied, then the `0x2a` resolve froze the head at idx 60 with the exponential retry (trips 1/2/4/8/16/32); `osd acks 0`; no `0x2002` |
| `analysis/run-cp-icdt1` (this record, fresh dir) | `+ cp-icdt-reply=on` | timeout after 180 s wall, exit killed by the harness, last UART guest t=172.130692 s (standard end-marker `uipc_stat_kernel.txt Created.`); gates through `cp-reply` (14.98 s); `draw #1` only; the `0x2a` resolve answered once (published, pulled, receive-acked); retry gone; `0x2002` acked; head froze at idx 1 on `0x92840747` cmd `0x016a` (refused 61 by t=85 s, then static) |

Decisive lines (`run-cp-icdt1/model.log`):

```
467: a6700-gpe0: draw #1 fill16 op=0xe1 640x480 src=0x00000000 dst=0x38fb4100 sstride=640 dstride=640
473: a6700-cp: ICDT resolve request (dst 0x9061003C, type 0x2a) queued: ch 0 mode 0 pending slot 0 (idx 60, head=60 tail=61) len=40 src=0x828261cd; cp-icdt-reply=on
474: a6700-cp: arrival ch 0 mode 0 idx 60: dst=0x9061003c len=40 src=0x828261cd pay16: 2a 00 00 00 00 00 00 00 01 80 00 00 00 00 00 00
475: a6700-cp: peer ack ch 0 mode 0: dst=0x9061003c len=40 src=0x828261cd w0=0x0000002a w1=0x00000000 status 0 (acks 61, head 60->61)
476: a6700-cp: replied ICDT resolve (handle 0x00008001, reply qid 0x828261cd): message 0x28 bytes {type 0x802a, result 0, extent count 1, handle echo 0x00008001, extent PA 0x39f00000 size 0x80000} to qid 0x828261cd published (payload pool PA 0x600000000, ring tail 14, msgs 14, icdt replies 1)
477: a6700-cp: absorbed AP receive-ack ch 0 mode 0: msg buffer 0 dst=0x828261cd delivery status 0, payload pulled=1; retired
478: a6700-cp: arrival ch 0 mode 0 idx 61: dst=0x9281074e len=8 src=0x8280074d pay16: 02 20 00 00 00 00 00 00
479: a6700-cp: peer ack ch 0 mode 0: dst=0x9281074e len=8 src=0x8280074d w0=0x00002002 w1=0x00000000 status 0 (acks 62, head 61->0) (osd 0x2002: fire-and-forget, nothing is dropped)
483: a6700-cp: cp-seq TRIPWIRE ch 0 mode 0 head=1 tail=2 dst=0x92840747 len=8 src=0x81cf61ce w0=0x016a200d w1=0x80010008: SEQ 0x92840747: not the adf_set_hdmi_format 0x032f row (data-returning, DMM-coupled, send-only and other cmds are not modelled) (trips 1); no ack, no reply, request stays queued; payload PA 0x4081fe500 first 8 bytes: 0d 20 6a 01 08 00 01 80
516: a6700-cp: peer heartbeat virtual t=35.0 s: acks 63 msgs 14 absorbed 14 refused 12 shadow head=1 tail=13 bells 57 pulls 14 dmm allocs 2 trips 0 opt replies A 1 B 1 trips 0 capid replies 1 trips 0 capidtbl replies 1 trips 0 seq replies 1/1 trips 12 osd replies 1 acks 1 trips 0 icdt replies 1 trips 0
613: a6700-cp: peer heartbeat virtual t=85.0 s: ... refused 61 shadow head=1 tail=0 ... seq replies 1/1 trips 61 ... icdt replies 1 trips 0   (constant to the end)
```

`pgrep` after the run: no `qemu-system-aarch64` remains (the harness killed its
own child at the timeout).

## 6. What the run proved and what it did not

Proved [O]:
- The decoded `0x2a` contract is sufficient to unblock the AP-side resolver:
  the one-shot reply is pulled by pciedma bank B, delivered to the resolver's
  dynamic qid, and the icdt thread stops retrying and proceeds (the `0x2002`
  OSD notify follows, the first run past that point).
- The `0x802a` reply shape (type, `s16` result 0, count 1, handle echo, one
  `{u64, u32}` extent) is accepted by the real av-cam/icdt code path; no other
  field of the 0x28 bytes was required on this path.
- The flag-off baseline behaviour (refusal text, counter, frozen head) is
  reproduced exactly when the property is absent, per the source-pinned tests.

Not proved / not claimed:
- **No second draw, no visible frame.** The frame loop did not reach another
  composited draw; no framebuffer capture was made and E9216's zero-fill
  question is untouched.
- The reply's extent/handle values are [A] model constants (consistent with
  the alloc replies); the real CP's carve is [U]. The run proves the AP accepts
  the shape, not the values.
- The icdt->`pcidma_transfer_async` step did **not** appear on the modeled
  pciedma engine: all 16 `issue bank` lines are the early q=0 ring traffic, the
  last at `model.log:155`, none after the icdt reply. Whether the av-cam flow
  skipped the transfer, issued it on an unmodeled channel/queue, or deferred it
  is [U]; the run does not distinguish. The E9216 prediction "the pciedma
  AP->CP transfer follows" is therefore not yet an observed step.
- The `0x016a` stall is a deliberate refusal (decode 9.1: its reply carries
  consumed u16 data; answering with zeros would fabricate it). The stall itself
  - not a model defect - is what holds the frame loop before draw #2 in this
  run.

## 7. Model, tests, failures kept

- `emulators/qemu-a6700/hw/arm/sony-a6700.c`: the property wiring (registration,
  getter/setter, `cp-peer` hard error, stub flag, stage-3 note), the classify
  gate (`if (s->icdt_reply && (r->w[0] & 0xFFFFU) == A6700_CP_DMM_T_ICDT)`),
  the byte-exact matcher `a6700_cp_icdt_is_resolve`, the reply builder
  `a6700_cp_icdt_build_reply`, the `A6700_CP_ACT_ICDT` publish/log/heartbeat/
  scan paths, and the `cp-icdt` tripwire class. The stub writes only the
  producer words it already owned (allow-listed slot/tail/flag writes); no
  AP-owned word is touched.
- `tests/test_a6700_cp_icdt_reply.py` (new, 17 tests): property registration and
  default-off guard, `cp-peer` requirement, the byte-exact request matcher
  (full 0x28-byte re-read, handle range, all-other-bytes-zero), the reply field
  widths (u16 at `+0x08/+0x0a`, handle echo `+0x0c`, extent u64 `+0x18`, size
  `+0x20`, type `0x802a`), the never-written `+0x10`, the single-publisher and
  ack-ordering pins, the scan/heartbeat gating, and the flag-off verdict (the
  alloc matcher's unchanged `not modelled` tripwire).
- Focused suite under `$HOME/qemu-a6700-build/venv/bin/python`:
  `tests.test_a6700_cp_icdt_reply` + the seven existing cp reply/boot-chain
  modules: **134 tests, OK**. Full offline suite (`python -m unittest discover
  -s tests -q`): 3687 tests, 10 failures, 431 skipped - every failure is the
  unindexed-evidence class of `test_knowledge_map`/`test_research_status_*`
  (the parallel work's `9245`/`9247` records and this `9248` are not yet in
  `docs/map/**`; the map/status regeneration is the orchestrator's step and was
  not run here, per the task's no-shared-docs rule). No failure touches this
  record's files.

## 8. Open boundary and next boundaries

**Open boundary:** the ring head freezes at idx 1 on `dst=0x92840747` cmd
`0x016a` (`src 0x81CF61CE`, len 8, `w1=0x80010008`), a reply-waiting
data-returning command (outlen `0x12`; the receiver copies u16s at
`+0x08/+0x0a/+0x0c`; sender ELF `0x34b1c10`, `cp-seq-rpc-family-decode.md`
6.1 row `016a`, refused per 9.1). The frame loop's second draw is behind it.

Next boundaries, in order:
1. Decode the `0x016a` sender and its consumed reply fields (what the three
   u16s feed: per the decode's 9.1 note, the `0x01xx` family is the
   video/imaging path) and either answer it from a decoded contract (a new
   opt-in row with pinned non-zero data semantics) or document it as a
   permanent visible stall. This is the single blocker between this run and
   draw #2.
2. Explain the missing icdt->pcidma step [U]: check whether av-cam issues the
   transfer on the modeled channel after the `0x016a` reply wait resolves, or
   whether the transfer goes through a path pciedma does not serve (a bounded
   read-only watch of the pciedma issue window across the resolve is the
   cheapest probe).
3. E9216's capture-receipt improvement (record the draw count at capture time)
   stays open until visible content exists; no second-draw capture was
   attempted here.

## 9. Assumptions and unknowns

- [A] The reply values (handle echo aside) are the model's own: extent
  `0x39F00000` and size `0x80000` are the same constants the `cp-dmm-reply`
  alloc replies return, chosen so a resolved handle stays consistent with its
  alloc inside this model; the real CP's per-alloc carve is [U] (contract 10.2
  records the per-alloc alternative as deliberately unused).
- [A] The answerable-handle set `{0x8001, 0x8002}` is exactly the set this
  model issued (DMM allocs, OSD `0x2001` reply); a stock-CP handle outside
  that set cannot occur in the model and trips visibly if one ever does.
- [U] What the real CP returns for a `0x2a` resolve, and what the AP does with
  the extent beyond `pcidma_transfer_async`; no CP firmware image exists in
  the tree.
- [U] The `0x016a` command's reply semantics (which u16 is which level/limit);
  refused until decoded, per the project's no-fabrication rule.
