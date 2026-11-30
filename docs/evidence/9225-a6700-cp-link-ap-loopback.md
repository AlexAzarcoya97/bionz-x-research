# E9225 - ILCE-6700 AP-side `cp-link` chardev loopback: the typed frame endpoint publishes the first ring request, the fake CP peer acks and rings the bell, and an out-of-range write is refused

Date: 2026-11-30. Offline QEMU 10.0.0 (`sony-a6700`) only: no camera, USB, SD
or host `/dev/mem` access. Observer-free runs (no gdbstub, no monitor, no
stepping; E9211 rule). Follows
[E9214](9214-a6700-cp-transport-ring-page-and-slot-decode-fixes.md),
[E9215](9215-a6700-cp-peer-transport-and-upm-acks.md),
[E9216](9216-a6700-cp-reply-chain-first-draw-and-framebuffer-capture.md) and
[9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md). Labels: **[O]** observed in
bytes, machine source, guest memory or a recorded model/peer log; **[I]**
inference; **[A]** assumption (a chosen value, not derived); **[U]** unknown.

Scope: the **AP side** of a typed AP<->CP link layer. This record is not a CP
model, not a CP boot and not a camera claim. The peer is a host test double.

## 1. Inputs

| Item | Identity |
| --- | --- |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (AP machine, changed) | 340,398 B, SHA-256 `0be8a39a30456370a01d03a9854279d1f0d137a5d624caad3aeda5dfe61a9197` |
| `tools/research/a6700_run.py` (runner, `--cp-link`) | SHA-256 `d6329d5c888472713a3fc5cdd450bdf40c78f6c3b489905885e4b582599bab6c` |
| `artifacts/a6700-boot/analysis/a6700-link/peer.py` (fake CP peer) | 13,848 B, SHA-256 `015ca8927bc3b13136089a23b234f35826a0e709e3ec8f0aa5b60e84c89ad190` |
| `tests/test_a6700_link_backend.py` (frame codec + golden WRITE) | SHA-256 `a94b57161aae9f3afb28cbcecaf195ded904229bb3fa174061091b2e2c2e34e8` |
| `tools/research/a6700_link.py` (read-only, **not edited**; current revision) | SHA-256 `1b7b6deb4f8298e275fcecc9de2e45dcd7ef6be4c66d26624a353ec3b1a7a2d3`; the receipt ran while the file was stage 1 at `831dc5d0fadc893381020f5e1f34e18866a4bcf4e326a31fa1daa3a475fe6053` (no `WRITE`/`READ_REQ`/`READ_RESP`), and the current revision adds them (see §7.1) |
| `docs/evidence/9241-a6700-cp-link-ap.md` (contract) | SHA-256 `94f1e3764d025deb6b724757570f6853089c067680d05a299049ccc63d8d02c6` |
| QEMU used by every receipt below | 33,915,728 B, SHA-256 `153f6f04da674289d133dd6abe4d8b96e18857f983e028babe656bfa9ca9acd5` |
| `artifacts/a6700-boot/vmlinux.bin` | SHA-256 `bf878384f09ac2fc7ca5cd673e7ededb803a214f3fb410e19102ce575d6b16da` |
| `artifacts/a6700-boot/cxd90057.dtb` | SHA-256 `c5735ad9c6da8c48fb24eeee0bb743d07c486a47d5db19bef13b5eaea24ad280` |
| `artifacts/a6700-boot/initrd.img` | SHA-256 `76e56da1585c60b3addede9e6180f8695a8aca7ab4077d3253300472df9a5a19` |
| `artifacts/a6700-boot/emmc-full.img` (qcow2 backing) | SHA-256 `a35527844e76202507ba40e923e868a18f5e20bc343c027db98ccb14e0cdd36d` |
| `artifacts/a6700-boot/run/fat/Backup.bin` | SHA-256 `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| `artifacts/a6700-boot/av-cam.bin` | SHA-256 `d31bdf03e736da47a1195170e8a72a00a3559ee594ac99799e070d5fa30080ad` |

Tools: QEMU 10.0.0 built with `emulators/qemu-a6700/install_machine.sh` and
`ninja`; `python3` plus the QEMU build venv for the tests. The macOS QEMU
wrapper is re-signed and re-linked on some rebuilds, so its SHA changes between
builds of the same source; the source hash above pins the machine code. The
runs recorded here all used the `153f6f04…` binary.

Run directories (git-ignored, preserved):
`artifacts/a6700-boot/analysis/run-cp-link-5` (first loopback),
`run-cp-link-bad-3` (fail-closed probe),
`run-cp-peer-cl-ctl-3` (cp-peer control). Each has `summary.json` with the
exact command and QEMU SHA; the link runs also have `peer.json`/`peer.log`.

## 2. Machine change in this record

`sony-a6700.c` only; `sony-a6700-cp.c` and the loader/exec files are not
changed by this work. `tools/research/a6700_link.py` is a read-only input and
was revised by its own workstream during this task (§1, §7.1); it is not part
of the machine change.

1. **`cp-link` (string property, default empty/off).** It names a chardev id;
   a missing id exits with `cp-link=<id>: no chardev with that id`. It requires
   `cp-stub=on` and `gpio-model=on` (the bell is GPIO P17.4 and the AP-page
   allow-list lives in the stub) and is mutually exclusive with `cp-peer=on`
   (in-process producer vs frame transport). With `cp-link` set, snapshots are
   blocked because the parser, the pending pull and the peer indices are
   outside vmstate. An empty value leaves the `cp-peer` path byte-identical.
2. **Backend vtable.** `write(space,pa,len,bytes)`, `flush()`
   (commits the buffered parts as one WRITE), `read_req(id,space,pa,len)`,
   `bell(ch)`, `ready()`. Two implementations: the existing `A6700CpStub`
   over the allow-list/shadow/doorbell (reference; installed beside `cp-peer`
   but never selected because `s->peer` is checked first) and a
   `qemu_chr_fe_*` endpoint.
3. **Frames.** Header and `HELLO`/`ACK`/`NACK`/`ERROR` follow
   `a6700_link.py`; `BELL` (`0x20`) is its `Doorbell(ch,EDGE,level)` body.
   `WRITE` (`0x30`), `READ_REQ` (`0x31`) and `READ_RESP` (`0x32`) are the
   AP-side extension defined in `9241-a6700-cp-link-ap.md` §3. At receipt time the
   Python module was stage 1 (hash `831dc5d0…`) and did not have those three
   types; the current module revision (`1b7b6deb…`) defines the same bytes,
   and §7.1 shows the captured frame decoding with it. The module is not used
   by the C endpoint or by the QEMU run.
4. **Bank A** routes only the decoded publish `{1 x 0x20, 1 x 4, 9 x 4}` into one
   WRITE (`CP_RING`, parts slot/tail/flag in that order). **Bank B** sends a
   READ_REQ and latches `BIT(q)` only after the READ_RESP bytes are written
   into AP DRAM. **Inbound WRITE** must pass `a6700_cp_peer_put_ok` (32-byte
   slot, LOW/HIGH tail, LOW flag, inside the four AP ring pages and the first
   MiB) for every part before any part is applied. **BELL** uses
   `a6700_cp_peer_bell_raise` (P17.4).
5. **Runner.** `--cp-link SOCKET` adds
   `-chardev socket,id=chl,path=SOCKET,server=on,wait=off,telnet=off` and
   appends `cp-link=chl`; a second `cp-link=` in `--machine-opts` is refused.

## 3. Protocol evidence used

The ring geometry, the slot decoder, the ack shape and the doorbell are
unchanged from E9214/E9215: page `0x403F80000 + (2*ch+mode)<<17`, window
`+0x2000`, 62 slots of 32 B, LOW tail `+0x4`, LOW flag `+0x1CE8`, ack = one
32-byte record + tail + flag, then one doorbell. The new transport only moves
those bytes through frames; it does not redefine them.

## 4. Receipt 1 - `run-cp-link-5` (first observer-free loopback)

The fake peer is started first with `--timeout 70 --connect-timeout 40`
(it connects to the QEMU server socket), then the runner with the opt-in set:

```sh
python3 -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/run-cp-link-5 \
  --machine-opts gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,\
sysv-clock=on,adc-complete=on,gpio-model=on,cp-stub=on,pcie-ep=on,pciedma=on,\
crypt-window-wait=on \
  --cp-link /private/var/folders/.../T/opencode/a6700-link-5.sock \
  --timeout 35 --keep-big-logs
```

The runner expands to (full text in `summary.json`):

```
-M sony-a6700,gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,
   sysv-clock=on,adc-complete=on,gpio-model=on,cp-stub=on,pcie-ep=on,
   pciedma=on,crypt-window-wait=on,cp-link=chl
-chardev socket,id=chl,path=.../a6700-link-5.sock,server=on,wait=off,telnet=off
-smp 4 -m 4G -display none -no-reboot -serial file:.../uart0.log -monitor none
-icount shift=1,sleep=off
```

Status: `timeout after 35.0 s (killed)` (the runner's hard timeout); last UART
guest time `13.53291`; no monitor and no gdbstub.

### 4.1 Handshake and first publish

`model.log`:

```
a6700-cp-link: chardev opened; sending HELLO (AP role, max payload 4096)
a6700-cp-link: handshake open (CP role, max payload 4096)
a6700-pciedma: issue bank A <- q=0 (count 1)
a6700-cp-link: WRITE #1 to peer: parts 3 bytes 40
a6700-cp-link:   part 0 PA 0x3f82020 len 32
a6700-cp-link:   part 1 PA 0x3f82004 len 4
a6700-cp-link:   part 2 PA 0x3f83ce8 len 4
a6700-pciedma: link route bank A q=0 cmd=0x300: A1 AP send -> CP ring HIGH window page 0 slot 0
a6700-pciedma: first copy q=0 len=32 src=4081ff880 dst=403f82020 (link route)
```

The AP sent its HELLO at wall t+0.0 s and the first publish at wall t+16.0 s
(`peer.log`). The first frame is 112 bytes (16-byte header + 96-byte body):

```
414c0130000010000100000060000000   AL, v1, WRITE, flags 0, header 16, seq 1, payload 0x60
0003000000000000                   space CP_RING (0), 3 parts
2020f803000000002000000000000000   part 0: CP PA 0x03f82020, len 32
0420f803000000000400000000000000   part 1: CP PA 0x03f82004, len 4
e83cf803000000000400000000000000   part 2: CP PA 0x03f83ce8, len 4
c0f81f080400000060000000fc08a292   descriptor +0x00: payload PA 0x4081FF8C0
a5a5a5a5010000000000000000000000   +0x08 len 0x60, +0x0C dst 0x92A208FC, +0x10 0xA5A5A5A5, +0x14 status 1, +0x18 0
01000000                           tail = 1
01000000                           flag = 1
```

The 32-byte descriptor is carried verbatim (**[O]** in `peer.log` and in
`tests/test_a6700_link_backend.py`'s golden frame); the payload PA
`0x4081FF8C0` and length `0x60` are the AP's own request, not a host-written
message.

### 4.2 The peer ack and the bell

The fake peer answered the first HIGH-window publish with one atomic WRITE into
the AP LOW window and one BELL (`peer.log`):

```
acked the first bank-A publish: page 0x403f80000 slot 0x20 tail 1 flag 1, then BELL ch 0
```

The ack WRITE has parts `0x403f80020`/32 (the request descriptor echoed with
`+0x14` set to 0), `0x403f80004`/4 = 1 and `0x403f81ce8`/4 = 1. The AP applied
it and rang P17.4:

```
a6700-cp-link: WRITE #1 space AP parts 3: [PA 0x403f80020 len 32]
  [PA 0x403f80004 len 4] [PA 0x403f81ce8 len 4]
  first 32 bytes: c0 f8 1f 08 04 00 00 00 60 00 00 00 fc 08 a2 92
                  a5 a5 a5 a5 00 00 00 00 00 00 00 00 00 00 00 00
a6700-cp-link: BELL ch 0 kind 1 level 1 -> P17.4 (bell 1)
```

The bell path is: `BELL` -> `a6700_cp_peer_bell_raise` -> GPIO P17.4 (port 17,
bit 4) -> the machine's existing GPIO interrupt wiring to INTID 92. The frame
and the raise are **[O]**; the INTID 92 delivery through that wiring is **[I]**;
whether the guest's INTID 92 handler consumed the ack in this run is **[U]**,
because no memory dump was taken. The 32-byte ack echo with status 0 is the E9215 ack shape; the echo
content beyond `+0x14` is **[A]** for this fake peer (the CP's real copy
behaviour is E9215/E9216, not measured here).

### 4.3 Counts

| Observation | Value |
| --- | --- |
| AP WRITE frames | 27 (`seq 1..27`, slots 0..26, 40 data bytes each) |
| Peer frames | 30 = 27 AP WRITE + CP HELLO + ack WRITE + BELL |
| `acked_first_publish` | `true` |
| `bad_writes` (peer) | `0` |
| AP `BUG: write to AP page` | 0 |
| `PCIeDMAC transfer fail` in `uart0.log` | 0 |
| `reads_served` (bank-B) | 0 |

The peer's `status: 1` is the QEMU kill closing the socket while the peer was
still in its 70 s window (`refused/closed: peer disconnected`), not a protocol
refusal. The AP's ring fills because the fake peer acknowledges only the first
publish; this is a first-receipt test, not a steady-state or timing model.

## 5. Receipt 2 - `run-cp-link-bad-3` (fail-closed out-of-range write)

Same binary and machine, 6 s timeout; the peer is started with
`--probe-bad-write`, and after HELLO it sends `WRITE space=AP` with one part at
`PA 0x40000000` (AP DRAM, not a ring page), bytes `de ad be ef`.

```
a6700-cp-link: ERROR: WRITE is outside the AP-page allow-list (error 1); no further frame is applied
a6700-cp-link: chardev closed; the peer is no longer ready
```

Peer receipt: `error_received = [1, "WRITE is outside the AP-page allow-list"]`,
`bad_writes: 0`, `status: 0`. The AP validated all parts before applying any,
so no guest byte was written; the refusal is visible on both ends and the link
closes for further inbound frames. `bad_writes` stays 0 because the
pre-validation (`a6700_cp_peer_put_ok`) rejects the part before the apply
counter is reached; the ERROR line is the receipt.

## 6. Receipt 3 - `run-cp-peer-cl-ctl-3` (control)

Same QEMU binary, `cp-peer=on` instead of `cp-link`, 30 s timeout. The first
publish follows the pre-change route and no `cp-link` line appears:

```
a6700-pciedma: peer route bank A q=0 cmd=0x300: A1 AP send -> shadow HIGH window (routed #1)
  [kind 1 len 0x20 src 0x4081ff880 dst 0x403f82020]
  [kind 1 len 0x4 src 0x403f81ce4 dst 0x403f82004]
  [kind 9 len 0x4 src 0x403f81ce0 dst 0x403f83ce8] [kind 6 ...]
a6700-pciedma: first copy q=0 len=32 src=4081ff880 dst=403f82020 (peer route: A1 AP send -> shadow HIGH window)
```

`grep -c "cp-link" model.log` is 0 and 26 `peer route bank A` lines are
present. The `a6700_cp_peer_put` refactor kept the allow-list and the rejection
line; only the predicate was split out. The default machine and every
`cp-peer` run therefore execute the same code as before this change.

## 7. Tests

Focused (`tests/test_a6700_link_backend.py` + `tests/test_a6700_run.py`):

```sh
~/qemu-a6700-build/venv/bin/python -m unittest \
  tests.test_a6700_link_backend tests.test_a6700_run -q
# Ran 18 tests ... OK
```

The new tests decode the golden 112-byte frame and assert the three parts and
descriptor fields, exercise HELLO/READ_REQ/READ_RESP/BELL/ERROR bodies, refuse
bad magic/version/header length/payload bound/part count/reserved words, and
check the runner's `-chardev`/`cp-link=chl` construction.

Full suite (same venv; `python3` alone lacks capstone/unicorn/pyelftools on this
host):

```sh
~/qemu-a6700-build/venv/bin/python -m unittest discover -s tests -q
# Ran 3468 tests in 109.428s
# OK (skipped=411)
```

The 3468-test receipt is the suite as it stood when the AP change was verified
(01:21). It predates the final peer-only `hashlib` edit (the tests do not import
the artifacts peer), and `tools/research/a6700_link.py` plus its tests were
revised afterwards (01:28), so this record does not claim the current tree's
count.

### 7.1 Current protocol module decodes the captured frame

`tools/research/a6700_link.py` was edit-frozen at stage 1 when the receipt ran
and now carries the typed layer. Its wire table matches the C endpoint: reading
the captured 112-byte frame through the module is an exact decode and an exact
re-encode (run from the repository root, no QEMU):

```python
from tools.research import a6700_link as l
from tests.test_a6700_link_backend import GOLDEN_WRITE
f = l.decode_frame(GOLDEN_WRITE[:16], GOLDEN_WRITE[16:])
# f.ftype == FrameType.WRITE (0x30); f.sequence == 1
# f.body.space == Space.CP_RING; parts == [(0x3f82020,32),(0x3f82004,4),(0x3f83ce8,4)]
l.encode_frame(f.body, f.sequence, f.flags) == GOLDEN_WRITE   # True
```

`ReadReq`/`ReadResp`/`Doorbell` (the module's name for `BELL`, type `0x20`)
round-trip through the same codec with the field layout in §2 item 3. The module
was not the transport in the QEMU run; this check is a codec agreement, not a
state-machine integration. `9241-a6700-cp-link-ap.md` §3 and §6 item 1 still describe
the module as stage 1; those paragraphs are superseded on this point by this
record and §7.1 (the contract document was left unchanged in this task).

## 8. Limits

1. **Protocol module revision (stage-1 gap at receipt time).** When the runs
   were made, `tools/research/a6700_link.py` was stage 1
   (`831dc5d0…`): `HELLO/ACK/NACK/ERROR/RING_PUBLISH/RING_CONSUME/DOORBELL/IRQ`
   only, with no `WRITE`/`READ_REQ`/`READ_RESP`. The C endpoint and the fake
   peer were therefore the only implementations on the wire. The current
   revision (`1b7b6deb…`) adds the three types with the same bytes (§7.1), but
   its `Peer` state machine has not been driven against the C endpoint, so
   sequence/ownership agreement beyond the codec is **[U]**. A later CP-side
   endpoint must prove that integration, not just decode one frame.
2. **READ_REQ/READ_RESP not exercised in QEMU.** The peer never published a
   CP->AP message, so no bank-B pull occurred (`reads_served 0`). The deferred
   completion code exists and is frame-tested, but the guest-side pull is the
   next boundary.
3. **One ack, no steady state.** The fake peer acks only the first of 27
   publishes; the AP ring fills. The 61-outstanding bound, repeated acks and
   the guest's own ack consumption are not measured.
4. **No guest-side INTID 92 consumption proof.** The BELL raises P17.4 through
   the same helper the cp-peer doorbell uses, and the P17.4 -> INTID 92 wiring
   is the existing machine wiring. The run has no HMP dump of the AP's LOW
   head/tail/flag, so "the guest consumed the ack" is **[I]**, not **[O]**.
5. **A stalled peer blocks the VM.** The endpoint uses
   `qemu_chr_fe_write_all` in the main loop; a peer that stops reading blocks
   QEMU. This is a test-double limitation, not a hardware timing claim, and it
   is visible as a hang rather than a silent success.
6. **Shapes.** Only the decoded bank-A publish and the bank-B `{kind 9}`
   pool/ring pull are routed; every other list shape sets `16+q`. The CP-side
   producer/reply logic is not duplicated.
7. **Not a CP boot.** The peer is host Python. It does not run `cpapp-b.bin`,
   does not prove the CP firmware would answer these frames, and changes no
   firmware or device identity.

## 9. Next boundary

1. **CP-side endpoint.** Implement the same frames on the CP side (a CP peer
   model first; then the stock `cpapp-b.bin` path) so the AP's request is
   answered by CP code rather than a host double. Prove that
   `a6700_link.py`'s `Peer` state machine and the C endpoint agree end to end
   (the codecs already agree, §7.1).
2. **Exercise a bank-B pull.** Have the peer publish a CP->AP message whose
   payload PA is in the CP pool, let the AP issue READ_REQ, answer READ_RESP,
   and confirm the transfer latches only after the bytes are in AP DRAM and
   that the AP then consumes the message.
3. **Prove the doorbell is consumed.** Add a bounded HMP `pmemsave` of the AP
   page (`0x403F80000:0x20`, `+0x1CE8`) after the ack+BELL to show the LOW
   tail/flag cleared, without gdbstub or stepping.
4. **Steady-state acking.** Ack the publishes in order to the 61-slot bound and
   record the ring-full behaviour, then replace the host peer with the real AP
   answerer when the CP side exists.

## 10. Files

Changed: `emulators/qemu-a6700/hw/arm/sony-a6700.c`,
`tools/research/a6700_run.py`, `tests/test_a6700_link_backend.py` (new),
`docs/evidence/9241-a6700-cp-link-ap.md` (new) and this record. Added as git-ignored
artifacts: `artifacts/a6700-boot/analysis/a6700-link/peer.py` and the three
run directories above. Not edited by this work: `sony-a6700-cp.c`, the
loader/exec files, any other document, and `tools/research/a6700_link.py`
(revised by its own workstream, §7.1).
