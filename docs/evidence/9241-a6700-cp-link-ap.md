# E9241 - A6700 AP-side typed CP link (`cp-link` chardev): backend, frames, ownership, receipts

Date: 2026-11-30. Offline emulation only (QEMU 10.0.0 `sony-a6700`); **no camera, USB,
SD or host `/dev/mem` access**. Labels: **[O]** observed in bytes, guest memory or a
recorded model log; **[I]** inference from [O]; **[A]** a chosen value; **[U]**
unknown. This document owns the AP side. The CP-side transport contract stays in
[9240-a6700-cp-ap-link.md](9240-a6700-cp-ap-link.md) and E9214/E9215/E9216; the AP's ring
geometry is unchanged and cited there. Receipts: §5 = E9225 (the first
loopback), §6 = E9226 (the bank-B pull end to end and the non-blocking
backlog).

## 0. Result in one table

| Question | Answer | Where |
| --- | --- | --- |
| New machine option | `cp-link=<chardev id>` (string, default empty = off) | §1 |
| Requires | `cp-stub=on`, `gpio-model=on`; mutually exclusive with `cp-peer=on` | §1 |
| Backend interface | `write(space,pa,len,bytes)`, `flush()`, `read_req(id,space,pa,len)`, `bell(ch)`, `ready()` | §2 |
| Local backend | `A6700CpStub` over the existing allow-list, shadow and doorbell | §2.1 |
| Remote backend | `qemu_chr_fe_*` frames over one byte stream, non-blocking (bounded backlog) | §2.2 |
| Bank A (AP->CP) | one `WRITE` frame: slot 32 B, tail 4 B, flag 4 B, in that order | §3.1 |
| Bank B (CP->AP) | `READ_REQ`; the transfer is latched only after `READ_RESP` bytes are in AP DRAM | §3.2 |
| Inbound `WRITE` | must pass `a6700_cp_peer_put_ok` (slot, LOW/HIGH tail, LOW/HIGH flag) inside the four AP ring pages | §3.3 |
| Bell | `BELL` raises P17.4, the same INTID 92 line the cp-peer doorbell uses; event, not level | §3.4 |
| First receipt | QEMU `153f6f04…`, run `run-cp-link-5`: 27 publishes, first ack + BELL, 0 bad writes, 0 `PCIeDMAC transfer fail` | §5 |
| Fail-closed probe | an AP-space `WRITE` at `0x40000000` is rejected with `ERROR 1 "WRITE is outside the AP-page allow-list"` and no write | §5.3 |
| Bank-B receipt | QEMU `a5902a17…`, run `run-cp-link-read-2`: peer publishes one CP->AP message, AP pulls it with `READ_REQ id 1 space 2 PA 0x600000000 len 8`, the `READ_RESP` bytes land in AP DRAM, only then bit 0 + INTID 198, guest consumes and receive-acks | §6 |
| Mismatched READ_RESP | wrong id or wrong len -> no completion, bytes discarded, error bit `16+q`, guest-visible DMA failure; the guest then consumes the failed message anyway (its own policy) | §6.2 |
| Stalled peer | the outbound path never blocks: bounded 8 KiB backlog + 1 ms drain timer, overflow fails the link visibly; the pre-change binary froze the whole VM on the same probe | §2.2, §6.3 |
| Open | steady state (repeated pulls, the 61-slot bound) and the CP-side endpoint are the next boundaries | §7 |

## 1. Property and mode selection

```sh
-chardev socket,id=chl,path=/tmp/a6700-link.sock,server=on,wait=off,telnet=off
-M sony-a6700,gpio-model=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-link=chl
```

`cp-link` is an `object_class_property_add_str` property of the machine. An empty
string (the default) leaves the machine byte-identical: the `cp-peer` route is
checked first and the chardev endpoint is never created. When set:

- the chardev id is resolved with `qemu_chr_find`; a missing id exits with a
  message (no silent fallback);
- `cp-stub=on` and `gpio-model=on` are required, because the bell is GPIO P17.4 and
  the AP-page allow-list lives in the stub;
- `cp-peer=on` is refused: `cp-peer` is the in-process producer, `cp-link` is the
  frame transport; only one may define the peer;
- snapshots and migration are blocked with `migrate_add_blocker`, because the frame
  parser, the pending `READ_REQ` and the peer's indices are outside vmstate;
- `pciedma` and `pcie-ep` are optional but logged as "no AP traffic is routed" when
  absent.

The runner path is `tools/research/a6700_run.py --cp-link SOCKET`; it adds the
`-chardev` line above and appends `cp-link=chl` to the machine options, and it removes
a stale socket path at run start. A second `cp-link=` in `--machine-opts` is refused.

## 2. Backend interface

`emulators/qemu-a6700/hw/arm/sony-a6700.c` defines one vtable and two
implementations. Address spaces are explicit so a frame never has to guess the side:

| Space | Value | `pa` meaning |
| --- | --- | --- |
| `CP_RING` | 0 | CP-local ring physical address `0x03F80000 + idx<<17` (the AP mirror `0x4_03F8_0000 + idx<<17` minus `0x4_00000000`) |
| `AP` | 1 | AP physical address (only the four ring pages are accepted for writes) |
| `CP_POOL` | 2 | the CP payload-pool range `0x6_0000_0000 .. +4*0x40_0000` used by the cp-peer bank-B route |

```
bool write(opaque, space, pa, len, bytes);   /* buffer one contiguous part        */
bool flush(opaque);                          /* emit the buffered parts as 1 WRITE */
bool read_req(opaque, id, space, pa, len);   /* ask for peer bytes; answer is late */
void bell(opaque, ch);                        /* CP ring-back event -> P17.4       */
bool ready(opaque);                           /* HELLO complete and stream usable  */
```

`flush` is the only extension of the four methods named in the task: the bank-A
publish is three non-contiguous writes, and the ordering rule makes it one frame, so
the three `write` calls are committed by one `flush`. A `flush` that cannot send
returns `false`, and the DMA issue sets its error bit instead of reporting success.

### 2.1 Local backend

`a6700_link_local_create()` implements the same vtable over `A6700CpStub`:

- `write` into `AP` goes through the existing allow-list and
  `a6700_cp_peer_put`; `write` into `CP_RING` lands in the stub's CP-side shadow
  (cp-peer only);
- `read_req` serves an in-flight CP payload from the pool and calls the same
  `a6700_pciedma_link_read_resp` completion the chardev backend uses;
- `bell` uses the existing `a6700_cp_peer_bell_raise`;
- `ready` is `peer && handshake_pulsed`.

It is installed beside `cp-peer=on` for reference, but `a6700_pciedma_issue` checks
`s->peer` first, so the cp-peer receipts are unchanged (§5.4). The default machine
and every `cp-peer` run execute the same code as before this change.

### 2.2 Chardev backend

The endpoint is a `CharBackend` bound with `qemu_chr_fe_init` and
`qemu_chr_fe_set_handlers(can_read, read, event)`. `CHR_EVENT_OPENED` resets the
protocol state and sends `HELLO`; `CHR_EVENT_CLOSED` marks the peer not ready. The
receive path accumulates bytes, validates the 16-byte header before waiting for the
payload, and dispatches only whole frames. Every failure closes the link for further
inbound frames and sends `ERROR`; there is no retry, no resynchronisation and no
zero-length success.

The outbound path never waits for the peer (E9226): every frame leaves through
one `qemu_chr_fe_write` (non-blocking). A short or refused write parks the
remainder in a bounded 8 KiB backlog that a 1 ms virtual-time drain timer
retries; the bound is one full ring burst (the guest's own 61-outstanding rule
caps a publish burst at ~7 KiB), so a peer that keeps reading never queues a
byte. A backlog past the bound is refused visibly - the frame is logged, the
link fails and the caller's DMA issue sets its error bit - and a stale backlog
on reopen/close is discarded with a log line. The first version used
`qemu_chr_fe_write_all`, whose EAGAIN retry (`g_usleep(100)` under the BQL)
froze the whole VM against a peer that stopped reading; the before/after
receipts are in §6.3.

## 3. Frames

The header, magic, version, `HELLO`, `ACK`, `ERROR` bodies and the bell body are
those of `tools/research/a6700_link.py`. The module now carries `WRITE`, `READ_REQ`
and `READ_RESP`; the AP-side frames and the golden 112-byte first `WRITE` are pinned
in `docs/evidence/9225-a6700-cp-link-ap-loopback.md`. `BELL` is type `0x20`, the
module's `Doorbell(ch, EDGE, level)` body. The C endpoint and the fake peer implement
the table below.

### 3.1 Header (little endian, 16 bytes)

| Offset | Field | Value |
| --- | --- | --- |
| 0 | `magic` u16 | `0x4C41` (`"AL"`) |
| 2 | `version` u8 | `1` |
| 3 | `type` u8 | table below |
| 4 | `flags` u16 | only bit 0 (`ACK_REQUIRED`) is accepted; an ACK is sent when set |
| 6 | `header_len` u16 | `16` |
| 8 | `sequence` u32 | per direction, starts at 0; a mismatch is terminal |
| 12 | `payload_len` u32 | `<= 0x1000` (the CP send core's `len <= 0x1000` bound) |

### 3.2 Types

| Type | Name | Body | Direction |
| --- | --- | --- | --- |
| `0x01` | `HELLO` | `u32 role` (AP 1, CP 2), `u32 max_payload` (64..4096) | first frame both ways |
| `0x02` | `ACK` | `u32 sequence`, `u32 0` | only for `ACK_REQUIRED` |
| `0x03` | `NACK` | `u32 sequence`, `u16 reason`, `u16 0` | accepted, terminal |
| `0x04` | `ERROR` | `u16 code`, `u16 len`, `len` printable ASCII bytes | terminal |
| `0x20` | `BELL` | `u8 ch`, `u8 kind` (1 edge, 2 level), `u8 level`, `u8 0` | CP -> AP |
| `0x30` | `WRITE` | see §3.3 | both (peer -> AP is allow-listed) |
| `0x31` | `READ_REQ` | `u32 id`, `u8 space`, `u8[3] 0`, `u64 pa`, `u32 len`, `u32 0` | AP -> CP |
| `0x32` | `READ_RESP` | `u32 id`, `u16 status` (0 ok), `u16 len`, bytes | CP -> AP |

### 3.3 `WRITE` body

```
u8  space
u8  nparts           1..4
u8[6] reserved       0
nparts * { u64 pa; u32 len; u32 reserved=0 }   16 bytes each
sum(len) bytes       parts in order
```

`payload_len` must equal `8 + 16*nparts + sum(len)`; a shorter or longer body, a
non-zero reserved word, a part count outside 1..4 or a part above 4096 bytes is
refused. The AP validates **every** part before applying any, so a multi-part frame
is all-or-nothing.

The bank-A publish is one `WRITE` with `space=CP_RING` and three parts:
`slot(n) 32 B`, `tail 4 B`, `flag 4 B`. The CP peer applies them in that order, so a
descriptor is never visible without its tail and flag.

### 3.4 Inbound direction (CP -> AP)

The only inbound write space the AP accepts is `AP`, and only inside the four AP ring
pages (`0x403F80000 + index<<17`). Each part must satisfy
`a6700_cp_peer_put_ok`: a 32-byte descriptor at a real slot offset, or a 4-byte LOW
tail (`+0x4`) or LOW flag (`+0x1CE8`). The part must also lie inside the first MiB of
AP DRAM (`len <= 0x100000` and inside RAM). Any other space, page, offset or length
is refused with an `ERROR` frame; `bad_writes` and the existing "BUG: write to AP
page" line are the visible receipt. Producer-room preconditions are **not** enforced
for a remote peer: the peer owns its producer index, and the allow-list is the
safety boundary.

`READ_REQ` from the peer is not served by the AP (no peer-originated reads are
modelled); it is a terminal error. `READ_RESP` must match the outstanding
`READ_REQ` id and length; with a pull outstanding, a wrong id, a non-zero
status or a wrong length discards the bytes, frees the pull and sets the
error bit `16+q` (E9226 receipt 2; the pre-change code logged a wrong id and
ignored it, which contradicted this paragraph and is superseded). A
`READ_RESP` with no pull outstanding is a late duplicate of an already-
finished pull: logged and ignored - nothing can be blamed for it, and
failing the whole link for it would also kill the ack path.

## 4. Bank routing and ordering

### 4.1 Bank A (AP -> CP)

Only the decoded publish shape is routed: `q == 0`, command list `0x300`, three
entries `{kind 1 len 0x20, kind 1 len 4, kind 9 len 4}`, all destinations in one
window of one ring page and the first at a real slot. The three sources are read from
AP DRAM, the three parts are buffered, and one `WRITE` is flushed. Every other shape
is refused visibly and sets error bit `16+q`; nothing is copied or fabricated.

### 4.2 Bank B (CP -> AP)

Only `{kind 9}` pulls are routed. The source must be the CP pool or a CP ring page;
the destination must be AP DRAM; the length is `1..0x100000`. The AP sends one
`READ_REQ`, records `(id, q, dst, len)` and **does not latch a completion**. When the
matching `READ_RESP` arrives:

1. the payload is written into AP DRAM at `dst`;
2. only then is `status[1] |= BIT(q)` set and INTID 198 raised.

A second bank-B pull while one is outstanding, a mismatched id, a non-zero status or
a wrong length sets `BIT(16+q)` and raises the IRQ, so the guest sees a failure rather
than a timeout or a fabricated success.

### 4.3 Bell

`BELL` raises P17.4 through the existing `a6700_cp_peer_bell_raise`, which holds the
level until both AP attention flags are clear and drops it in the stub tick, the same
rule the local peer uses. The frame carries an event (`kind`/`level` are validated,
not replayed as a level), because the AP ring-back is a toggle, not a pulse. The
GPIO-to-INTID 92 wiring is the machine's existing one; this document makes no new pin
claim.

## 5. First observer-free receipt (E9225)

### 5.1 Inputs and identities

| Item | Identity |
| --- | --- |
| QEMU binary | `~/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64`, SHA-256 `153f6f04da674289d133dd6abe4d8b96e18857f983e028babe656bfa9ca9acd5` |
| Machine source | `emulators/qemu-a6700/hw/arm/sony-a6700.c`, SHA-256 `0be8a39a30456370a01d03a9854279d1f0d137a5d624caad3aeda5dfe61a9197` (the file the binary above was built from) |
| Runner | `tools/research/a6700_run.py`, SHA-256 `d6329d5c888472713a3fc5cdd450bdf40c78f6c3b489905885e4b582599bab6c` |
| Fake peer | `artifacts/a6700-boot/analysis/a6700-link/peer.py`, SHA-256 `015ca8927bc3b13136089a23b234f35826a0e709e3ec8f0aa5b60e84c89ad190` |
| Protocol module at run time (now extended) | `tools/research/a6700_link.py`, SHA-256 `831dc5d0fadc893381020f5e1f34e18866a4bcf4e326a31fa1daa3a475fe6053`; current extension `1b7b6deb4f8298e275fcecc9de2e45dcd7ef6be4c66d26624a353ec3b1a7a2d3` carries `WRITE`/`READ_REQ`/`READ_RESP` |
| Kernel / DTB / initrd | `bf878384…b16da` / `c5735ad9…ad280` / `76e56da1…a19` (E9214 values) |
| eMMC base | `artifacts/a6700-boot/emmc-full.img`, SHA-256 `a35527844e76202507ba40e923e868a18f5e20bc343c027db98ccb14e0cdd36d` |
| Backup / av-cam | `63a1f044…25823` / `d31bdf03…80ad` |

The run directory is `artifacts/a6700-boot/analysis/run-cp-link-5` (artifacts are
git-ignored; the receipt is reproduced by the commands in §7).

### 5.2 Command and result

```
python3 -m tools.research.a6700_run artifacts/a6700-boot/analysis/run-cp-link-5 \
  --machine-opts gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,\
sysv-clock=on,adc-complete=on,gpio-model=on,cp-stub=on,pcie-ep=on,pciedma=on,\
crypt-window-wait=on \
  --cp-link /private/var/folders/.../T/opencode/a6700-link-4.sock \
  --timeout 35 --keep-big-logs
```

Status: `timeout after 35.0 s (killed)` (the runner's own hard timeout; last UART
guest time `13.53291`). Observer-free: no gdbstub, no monitor, no stepping.

| Observation | Value |
| --- | --- |
| Handshake | AP `HELLO` (role 1, 4096) and CP `HELLO` (role 2, 4096); link ready at wall t+0.0 s |
| First bank-A publish | guest sends at wall t+16.0 s; 3 parts `0x3f82020`/32, `0x3f82004`/4, `0x3f83ce8`/4 |
| First `WRITE` payload | 96 bytes after the header; descriptor `c0f81f080400000060000000fc08a292a5a5a5a5010000000000000000000000`, tail `01000000`, flag `01000000` (§5.5) |
| Ack | peer `WRITE` into `0x403f80020`/32, `0x403f80004`/4 (`tail=1`), `0x403f81ce8`/4 (`flag=1`), then `BELL` ch 0 |
| AP applied ack | `a6700-cp-link: WRITE #1 space AP parts 3 … first 32 bytes: c0 f8 1f 08 …` |
| Bell | `a6700-cp-link: BELL ch 0 kind 1 level 1 -> P17.4 (bell 1)` |
| Publishes routed | 27 `WRITE` frames (parts 3, 40 data bytes each) before the 35 s timeout; slots 0..26 |
| Bad writes | 0 (`BUG: write to AP page` absent; peer `bad_writes` 0) |
| DMA failures | 0 `PCIeDMAC transfer fail` lines in `uart0.log` (the peer stayed connected for the whole run) |
| Peer counters | `hellos 1`, `acked_first_publish true`, `frames 30`, `reads_served 0`, `bad_writes 0` |

Because the fake peer acknowledges only the first publish, the AP ring fills and the
run is a *first-receipt* test, not a steady-state or timing model. The peer's exit
status is 1 only because QEMU was killed while the socket was still open.

### 5.3 Fail-closed probe

`run-cp-link-bad-3` (same QEMU SHA, 6 s timeout) runs the peer with
`--probe-bad-write`: after `HELLO` it sends `WRITE space=AP` with one part at
`PA 0x40000000` (AP DRAM, but not one of the four ring pages). The AP log is

```
a6700-cp-link: ERROR: WRITE is outside the AP-page allow-list (error 1); no further frame is applied
```

and the peer receives `ERROR code 1, "WRITE is outside the AP-page allow-list"`. No
guest byte was written; `bad_writes` stays 0 because the pre-validation rejects the
frame before the apply/hole path. The link closes for further inbound frames.

### 5.4 `cp-peer` control

`run-cp-peer-cl-ctl-3` (same QEMU SHA, `cp-peer=on`, no `cp-link`) reproduces the
pre-change receipt for the first publish: `peer route bank A … A1 AP send -> shadow
HIGH window (routed #1)` with the same sources/destinations and `first copy q=0
len=32 src=4081ff880 dst=403f82020` (compare `run-cp-peer-3`). The refactored
`a6700_cp_peer_put` keeps the same allow-list and the same rejection line; only the
predicate was split out. No `cp-link` log line appears in a cp-peer run.

### 5.5 Golden frame

The first AP `WRITE` frame (112 bytes, header + 96 body) starts:

```
414c0130000010000100000060000000   header: AL, v1, WRITE, flags 0, len 16, seq 1, payload 96
0003000000000000                     space CP_RING, nparts 3
2020f803000000002000000000000000     part 0: pa 0x3f82020, len 32
0420f803000000000400000000000000     part 1: pa 0x3f82004, len 4
e83cf803000000000400000000000000     part 2: pa 0x3f83ce8, len 4
c0f81f08…                           the 32-byte descriptor (payload PA 0x4081FF8C0, len 0x60, dst 0x92A208FC)
01000000 01000000                    tail 1, flag 1
```

`tests/test_a6700_link_backend.py` decodes this exact frame and asserts the three
parts and the descriptor fields, so a C-side drift from this document fails the unit
suite. The test also covers the header/version/length/part-count/reserved-word
refusals and the runner's `-chardev`/`cp-link=chl` construction.

## 6. Second receipt: the bank-B pull and the non-blocking backlog (E9226)

Full inputs, commands and logs are in
[evidence/9226-a6700-cp-link-read-request.md](9226-a6700-cp-link-read-request.md);
QEMU SHA `a5902a17…` (source `9c3bc005…`). The extended peer publishes one
synthetic **[A]** CP->AP message (payload PA `0x600000000`, len 8, dst
`0x90A67001`, src `0x8A670002`, status 0, waiter 0) into the AP page 0 HIGH
window after the first ack, and serves only the matching READ_REQ.

### 6.1 `run-cp-link-read-2` (good path)

```
a6700-cp-link: WRITE #2 space AP parts 3: [0x403f82020/32] [0x403f82004/4] [0x403f83ce8/4]
a6700-cp-link: BELL ch 0 kind 1 level 1 -> P17.4 (bell 2)
a6700-pciedma: issue bank B <- q=0 (count 15)
a6700-cp-link: READ_REQ id 1 space 2 PA 0x600000000 len 8 -> peer
a6700-pciedma: link bank B pull id 1 q=0 len 0x8 awaiting READ_RESP
a6700-cp-link: READ_RESP id 1 status 0 len 8 (read 1)
a6700-pciedma: READ_RESP id 1 -> AP DRAM 0x4081fd140 len 8; bank B done bit 0;
               first 8 bytes: 01 00 70 a6 00 00 00 00
a6700-pciedma: link route bank A ... -> CP ring LOW window page 0 slot 0
a6700-cp: ch 0 mode 0 PA 0x403f80000 flag=0 head=1 tail=1 (change 3)
```

The READ_REQ carries exactly the published descriptor's payload PA and
length; the READ_RESP bytes in AP DRAM are the peer's message bytes byte
for byte; the completion (`bank B done bit 0`, INTID 198) is latched only
after the byte write; the guest then consumed the message (HIGH head
`0->1`, attention flags cleared) and published its receive-ack into the CP
page LOW window, which the peer logged (`receive_acks_seen 1`). 0
refusals, 0 bad writes, 0 `PCIeDMAC transfer fail`. The receive-ack is the
guest-side completion receipt (the receive thread gates it on the DMA
callback) - **[I]**.

### 6.2 Fail-closed: a mismatched READ_RESP

`run-cp-link-badread-2` / `run-cp-link-badlen-1` (peer `--probe-bad-read
id|len`): a wrong id (`65537`) or a wrong len (`12` vs `8`, self-consistent
body) is refused with `error bit 16`, no completion, no byte written; the
guest's driver logged its own `(pcieif_dma_cb:65)PCIeDMAC transfer fail`
line (absent from the good run). **[O]** The guest's receive path then
consumed the failed message anyway (head `0->1`, one receive-ack): the AP
receive loop does not gate consumption on pull success. The model
fabricated nothing - the delivered body was never written by it - and what
the guest's consumer saw is **[U]**.

### 6.3 A stalled peer cannot block the VM

The kernel accepts 8192 bytes on this host's AF_UNIX sockets before EAGAIN
(measured; a shrunk `SO_RCVBUF` does not change it), and the ring's own
burst is ~7 KiB, so the `--stall` probe obliges 800 ACK-required BELLs
(19.2 KiB of auto-ACKs; every bell-raise is dropped pre-handshake, so no
guest doorbell is taken) and then holds the socket open without reading:

- **Changed binary (`run-cp-link-stall-3`)**: the backlog absorbs the
  refused ACKs (`frame buffered ... 300 buffered so far`), the overflow
  line fires (`outbound backlog is full (8184 of 8192 ...) the 24-byte ACK
  frame is refused and the link is closed`), the guest's later publishes
  are refused visibly (`link REFUSE ... not ready`), and the VM runs the
  whole 30 s (UART to guest 11.25 s).
- **Pre-change binary `f435bee3` (`run-cp-link-stall-old-2`)**: the same
  probe froze the VM at ACK #343 - the UART stopped at guest `0.002557`
  (5 lines total), `model.log` stopped at bell 342, and nothing ran for the
  remaining ~29 s until the runner's kill.

## 7. Limits and open issues

1. **Protocol module version.** `tools/research/a6700_link.py` now
   (`1b7b6deb…`) carries `WRITE`/`READ_REQ`/`READ_RESP` and decodes the
   golden frame byte-identically (E9225 7.1). E9229 `run-ap-protocol-1`
   drives the module's `Peer` against the C endpoint (27 frames, golden
   byte-identical, ack + BELL), so the codec/state-machine integration is
   proven; the CP-side endpoint remains open.
2. **~~`READ_REQ`/`READ_RESP` is not exercised in QEMU.~~ Closed by
   E9226 6.1** (`run-cp-link-read-2`): one publish, one pull, one response,
   deferred completion, guest consumption and receive-ack. Steady state
   (repeated pulls, the 61-slot bound) is still unmeasured.
3. **Only one ack.** The fake peer answers the first publish and serves the
   one message it published; the AP's ring still fills after 27 publishes
   in 35 s. Steady-state acking is the next boundary.
4. **Guest-side INTID 92 proof is partial.** The message path is now proven
   end to end: the guest's receive-ack of the published message (E9226
   6.1) is an INTID-92-gated action, and both attention flags cleared
   (`flag=0 head=1`). A bounded memory dump of the LOW send-ack path (the
   sender's message free) is still not taken; the E9225-proposed
   `pmemsave` of `0x403F80000:0x20`/`+0x1CE8` remains the follow-up.
5. **~~Blocking writes.~~ Closed by E9226 6.3**: the outbound path is
   non-blocking (bounded backlog, visible overflow); the pre-change binary
   froze the VM on the same probe.
6. **Shapes.** Only the decoded bank-A publish and the bank-B `{kind 9}`
   pool/ring pull are routed. Every other list shape is refused with
   `16+q`; the cp-peer route has richer producer logic that this endpoint
   deliberately does not duplicate.
7. **No timing model.** The frame transport is synchronous with the DMA
   issue; the real PCIe latency, doorbell edge timing and CP scheduling are
   [U]. The bank-B completion now also crosses a host round trip
   (READ_REQ -> peer -> READ_RESP) that the real link does not; the guest
   observed no timeout in the receipts, but no latency bound is claimed.
8. **The stub observer's HIGH-window classification** logs a CP->AP message
   as an "unmodelled request ... no reply" (E9226 limits item 6): read-only
   leftover of the pre-peer-copy stub design; correcting it belongs to the
   stub owner.
9. **Nothing here is a camera or CP boot claim.** The peer is a host test
   double. It does not run `cpapp-b.bin`, does not prove the CP firmware
   would answer these frames, and does not change any firmware or device
   identity.

## 8. Reproduction

```sh
SOCK=/tmp/a6700-link.sock
rm -f "$SOCK"
python3 artifacts/a6700-boot/analysis/a6700-link/peer.py \
  --socket "$SOCK" --timeout 160 --connect-timeout 40 \
  --receipt /tmp/a6700-link/peer.json &

QBIN=<repo>/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-a5902a17... \
python3 -m tools.research.a6700_run /tmp/a6700-link-run \
  --machine-opts gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,\
sysv-clock=on,adc-complete=on,gpio-model=on,cp-stub=on,pcie-ep=on,pciedma=on,\
crypt-window-wait=on \
  --cp-link "$SOCK" --timeout 35 --keep-big-logs
```

The default peer now also publishes one CP->AP message after the first ack
and serves the matching READ_REQ (§6.1). Negative probes: `--probe-bad-write`
(6 s run; expect the `ERROR 1` of §5.3), `--probe-bad-read id|len` (35 s;
expect `error bit 16` and no completion, §6.2) and `--stall` (30 s; expect
the backlog lines, the overflow and a VM that keeps running, §6.3 - against
a pre-`a5902a17` binary the same command freezes the VM).

Unit tests:

```sh
python3 -m unittest tests.test_a6700_link_backend tests.test_a6700_run -q
```

## 9. Files

Changed or added by this work (E9225 + E9226):

- `emulators/qemu-a6700/hw/arm/sony-a6700.c` — `cp-link` property, link vtable,
  chardev endpoint (E9226: non-blocking bounded backlog + drain timer), bank
  A/B routing, inbound allow-list dispatch, bell/ready, local backend, machine
  wiring and snapshot blocker; E9226 also made the READ_RESP id mismatch
  fail-closed and added the first-completion byte receipt.
- `tools/research/a6700_run.py` — `--cp-link` chardev/server path and
  `cp-link=chl` (E9225; unchanged by E9226).
- `tests/test_a6700_link_backend.py` — frame codec, golden first `WRITE` and
  the golden HIGH-window message publish, allow-list/route/completion
  mirrors, fail-closed cases, the C-guard source pins and runner plumbing.
- `docs/evidence/9241-a6700-cp-link-ap.md` — this document.
- `docs/evidence/9225-a6700-cp-link-ap-loopback.md` (E9225) and
  `docs/evidence/9226-a6700-cp-link-read-request.md` (E9226).
- `artifacts/a6700-boot/analysis/a6700-link/peer.py` and the run receipts
  (E9225: `run-cp-link-5` / `run-cp-link-bad-3` / `run-cp-peer-cl-ctl-3`;
  E9226: `run-cp-link-read-2` / `run-cp-link-badread-2` /
  `run-cp-link-badlen-1` / `run-cp-link-stall-3` /
  `run-cp-link-stall-old-2`) - git-ignored artifacts.

Not edited: `tools/research/a6700_link.py`, `sony-a6700-cp.c`, the
loader/exec files and any other document.
