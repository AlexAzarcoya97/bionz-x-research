# E9242 - A6700 AP <-> CP link protocol (stage 1 + AP-backend extension)

Date: 2026-11-30. Host-side design document for the ILCE-6700 (`sony-a6700`)
co-processor link layer. **No QEMU run, no camera, USB, SD or `/dev/mem` access was made
for this document.** It describes the wire format implemented in
[tools/research/a6700_link.py](../../tools/research/a6700_link.py) and exercised by
[tests/test_a6700_link.py](../../tests/test_a6700_link.py), and the ring/doorbell/interrupt
constants it carries are taken from [9240-a6700-cp-ap-link.md](9240-a6700-cp-ap-link.md), which cites
[E9217](9217-a6700-cp-standalone-boot-and-unit-config-boundary.md),
[E9218](9218-a6700-cp-unit-config-stream-and-init1-progress.md) and the AP-side
[E9214](9214-a6700-cp-transport-ring-page-and-slot-decode-fixes.md),
[E9215](9215-a6700-cp-peer-transport-and-upm-acks.md),
[E9216](9216-a6700-cp-reply-chain-first-draw-and-framebuffer-capture.md).

Status against the AP endpoint: [9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) owns the AP
side (`cp-link=<chardev>` in `emulators/qemu-a6700/hw/arm/sony-a6700.c`). This document and
the module now carry its additive extension - `WRITE` (0x30), `READ_REQ` (0x31),
`READ_RESP` (0x32), and `BELL` as the AP-side name for the v1 `DOORBELL` (0x20) - with
the same header, magic, version, sequence and bounds as stage 1. Every stage-1 frame is
unchanged, and a peer that never sends or receives the new types behaves exactly as
before.

Labels: **[O]** observed in instruction bytes, data words or a recorded guest measurement;
**[I]** inference from [O] facts; **[A]** assumption (a chosen value, not derived);
**[U]** unknown. Section 9 lists every label claim in one place.

Purpose: give the emulator's CP side, the AP side (`pcie-if.ko` + `pciedma`) and the host
Python peer **one explicitly specified transport**, so a ring entry, a doorbell and an
interrupt can cross the link in a defined order without either side inventing hardware.
The protocol is a transport: it mirrors the guest words it describes and adds no device
behaviour. It is not a booted CP, not a DMAC model and not a claim about the physical
serial/PCIe wire.

---

## 1. Layer boundary

Two distinct things are being kept apart:

| Layer | Owns | Where |
| --- | --- | --- |
| Guest ring words | the 128 KiB pages, 62-slot windows, indices and flags | guest DRAM, CP DRAM |
| Link frames | *events* about those words: one publish, one consume, one doorbell, one interrupt | this protocol, over a byte stream |

A frame answers "which word changed, and to what", never "what the guest should decide".
The receiving endpoint replays the frame into the page named by the frame; the peer model
keeps its own shadow of that page (A6700_CP_AP_LINK 5.6: two shadows, two pages, one
translation; a single shared buffer is the self-acknowledging loopback E9215 8 recorded).

Stage 1 deliberately excludes:

- payload bytes (`payload_pa`) - a frame carries the descriptor, not what it points at;
- the constant/flag words as separate frames - they follow deterministically from a
  publish/consume and are written by the endpoint (section 5.4);
- the CP page LOW scratch window, whose only peer word is a flag (section 5.3);
- queue-id routing, `snd_init_done`, GPIO `P17.2`, DMAC register programming and
  interrupt acknowledge timing (section 10).

---

## 2. Wire format

Little-endian, length-prefixed, fixed 16-byte header plus a bounded body. Every integer
is unsigned little endian; every enumeration is a single byte.

```
offset 0   magic       u16   0x4C41   bytes b"AL"
offset 2   version     u8    1
offset 3   type        u8    see section 3
offset 4   flags       u16   bit 0 = ACK required; all other bits refused
offset 6   header_len  u16   must be 16
offset 8   sequence    u32   per-direction, starts at 0, increments by 1
offset 12  payload_len u32   0..4096
offset 16  payload     bytes payload_len
```

Rules that make the stream self-checking:

1. **Magic first.** A wrong magic means the stream is not this protocol; the frame is
   refused and the link is closed.
2. **Version.** A different version is refused (`BAD_VERSION`), never negotiated down.
3. **header_len** must equal 16 exactly. An extension that needs a longer header gets a
   new version, not a variable header.
4. **flags**: bit 0 (`FLAG_ACK_REQUIRED`) is the only defined bit. Any other bit is a
   `BAD_HEADER` refusal, so an ACK/QoS semantics nobody implemented cannot be silently
   ignored.
5. **payload_len <= 4096.** The bound is not arbitrary: the CP send core rejects
   `len > 0x1000` (`0x5591AE: cmp.w sb,#0x1000`, [O], A6700_CP_AP_LINK 3.2), so no body
   this protocol describes can legitimately be larger - a `WRITE` includes its 8-byte
   header and 16 bytes per part in that bound, not only the part data. The reader refuses
   an oversized length **before** reading the body, so a corrupt header cannot make it
   consume unbounded input.
6. **Every body has an exact size** except `ERROR` and `READ_RESP`, whose declared
   lengths must equal the bytes carried. A short body is `BAD_LENGTH`; it is never
   zero-padded and no field ever defaults to 0 silently.
7. **Clean close** is EOF at a frame boundary (a `StreamClosed`). EOF inside a frame is
   `BAD_HEADER`/`BAD_LENGTH`, never a truncated frame.
8. **Every frame body is validated on decode** - reserved bytes must be 0, enumerations
   must be known, indices and channels must be in range, a NACK reason must not be 0, an
   ERROR code must not be 0, an IRQ intid must not be 0. A body that fails is
   `BAD_BODY`, not a partially-filled object.

---

## 3. Frame types

| Type | Value | Body size | Direction | Meaning |
| --- | --- | ---: | --- | --- |
| `HELLO` | 0x01 | 8 | both, first | role and payload bound |
| `ACK` | 0x02 | 8 | both | frame `sequence` accepted |
| `NACK` | 0x03 | 8 | both | frame `sequence` (or `NO_SEQUENCE`) refused |
| `ERROR` | 0x04 | 4+n | both | non-protocol failure, printable ASCII message |
| `RING_PUBLISH` | 0x10 | 40 | producer -> consumer | one 32-byte descriptor at an index |
| `RING_CONSUME` | 0x11 | 8 | consumer -> producer | the head advanced past an index |
| `DOORBELL` / `BELL` | 0x20 | 4 | CP -> AP (ring-back) | one latch event on P18.3/P18.2 |
| `IRQ` | 0x21 | 8 | both | one interrupt event (289/290/403/...) |
| `WRITE` | 0x30 | 8+16n+sum(len) | both (peer -> AP allow-listed) | one atomic multi-part write |
| `READ_REQ` | 0x31 | 24 | AP -> CP | ask for peer bytes, answer is late |
| `READ_RESP` | 0x32 | 8+len | CP -> AP | the pull's answer |

The 0x30..0x32 types are the AP endpoint's extension ([9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) 3);
they are additive and share the stage-1 header, sequence and bounds. `BELL` is not a new
type: it is the C endpoint's name for the v1 doorbell body at 0x20. An unknown type byte
still closes the link rather than being skipped: skipping would hide a missing capability.

### 3.1 `HELLO` (8 bytes)

```
0  role         u32  1 = AP, 2 = CP
4  max_payload  u32  advertised inbound bound, 64..4096
```

Both peers send HELLO as sequence 0 and refuse anything else as the first frame. The two
roles must differ: the CP registers a single link object (`0x11A724C`, name `pcieif`,
A6700_CP_AP_LINK 1.6 [O]) and the AP is the other end; two APs or two CPs is a
misconfiguration, not a degraded link. `max_payload` is validated in `64..4096` and
refused rather than clamped; it is the sender's *inbound* bound. A three-part `WRITE` body
is 96 bytes and a `WRITE` body can be up to 4096 (one part of 4072 bytes, or four shorter
parts), so a peer that must receive bank-A publishes advertises at least 96 (both ends in
the receipts advertise 4096). The C
endpoint validates the value at handshake and always advertises 4096; the Python `Peer`
enforces its own bound on every inbound frame.

### 3.2 `ACK` (8 bytes)

```
0  sequence  u32  the sequence being accepted
4  reserved  u32  must be 0
```

An ACK accepts exactly one previously sent frame. An ACK whose sequence is not below the
sender's own next sequence is refused (`BAD_BODY`): it acknowledges something that was
never sent. ACK/NACK/ERROR consume their own sequence numbers like any other frame, so the
sequence gap check covers control traffic too.

### 3.3 `NACK` (8 bytes)

```
0  sequence  u32  the refused frame, or 0xFFFFFFFF (NO_SEQUENCE)
4  reason    u16  1..255 (section 8.1), 0 is not a reason
6  reserved  u16  must be 0
```

### 3.4 `ERROR` (4 + n bytes)

```
0  code    u16   non-zero, sender-defined
2  length  u16   1..200
4  message bytes printable ASCII 0x20..0x7E
```

`ERROR` is for failures outside the protocol (a refused DMA list, a bad frame from a
model); a protocol violation uses NACK.

### 3.5 `RING_PUBLISH` (40 bytes)

```
0  side    u8  1 = AP page (0x403F80000 base), 2 = CP page (0x03F80000 base)
1  ch      u8  0 or 1
2  mode    u8  0 (async) or 1 (sync)
3  window  u8  0 = LOW (page + 0x0000), 1 = HIGH (page + 0x2000)
4  index   u32 0..61, the producer's tail
8  descriptor 32 bytes, section 6
```

Semantics: "the producer wrote `descriptor` into `slot(index)` of this window". The
endpoint writes the 32 bytes at `slot_address`, then the tail word, then the flag word, in
that order (section 5.4). The receiver must see `index` equal to its modelled tail; a jump
is refused (`RING_STATE`), not wrapped.

### 3.6 `RING_CONSUME` (8 bytes)

Same 8-byte prefix with `index` at offset 4. Semantics: "the consumer read `slot(index)`
and advanced its head". The endpoint writes `(index + 1) mod 62` at the head word and must
not invent a descriptor for the slot.

### 3.7 `DOORBELL` (4 bytes)

```
0  ch         u8  0 or 1
1  kind       u8  1 = EDGE (one event / one toggle), 2 = LEVEL (steady level)
2  level      u8  0 or 1 - the level after an EDGE, or the level of a LEVEL
3  reserved   u8  must be 0
```

The CP's ring-back is a **toggle**, not a pulse: `0xBD2380(ch)` reads the latch and
inverts it, and the shadow byte at `0x019CA568`/`0x019CA56C` makes the next call invert
again ([O], A6700_CP_AP_LINK 1.4). A model that reports only "a set was written" loses
every second doorbell, which is why the frame carries the resulting level as well as the
event.

The AP endpoint calls the same body `BELL` and validates `kind` 1/2, `level` 0/1 and a
zero reserved byte; the frame is an event, never replayed as a level, because the AP-side
ring-back is the same toggle ([9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) 3.4).
The module exposes both names: `FrameType.BELL is FrameType.DOORBELL` and
`BELL is Doorbell`.

### 3.8 `IRQ` (8 bytes)

```
0  ch        u8  0, 1 or 0xFF (not channel-scoped)
1  kind      u8  1 = edge raise, 2 = level raise, 3 = level clear
2  reserved  u16 must be 0
4  intid     u32 non-zero
```

Edge versus level is part of the event because it decides how the receiver drives the GIC
line: 289/290 are edge and 403 is level ([O], A6700_CP_AP_LINK 1.2/1.3). A level raise
that is never followed by `LEVEL_CLEAR` keeps the line asserted - the endpoint must model
that, not collapse it into a pulse.

### 3.9 `WRITE` (8 + 16n + sum(len) bytes)

```
0   space       u8    0 = CP_RING, 1 = AP, 2 = CP_POOL (section 5.1)
1   nparts      u8    1..4
2   reserved    u8[6] all 0
8   nparts * { u64 pa; u32 len; u32 reserved = 0 }   16 bytes each
    sum(len) bytes, parts in order
```

`payload_len` must equal `8 + 16*nparts + sum(len)`; a non-zero reserved byte or word, a
part count outside 1..4, a part length outside 1..4096, a part whose data runs past the
body, or trailing data is refused (`BAD_BODY` for a field, `BAD_LENGTH` for the shape).
The frame is **atomic**: every part is validated before any is applied, so a multi-part
write is all-or-nothing. The AP's bank-A publish is exactly one `WRITE` with
`space=CP_RING` and three parts - `slot(index) 32 B`, `tail 4 B`, `flag 4 B` - which is
why a descriptor can never be visible without its tail and flag ([O], run-cp-link-5;
[9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) 3.3).

### 3.10 `READ_REQ` (24 bytes)

```
0   id        u32  correlates the answer; the AP rejects a mismatch
4   space     u8   0 = CP_RING, 1 = AP, 2 = CP_POOL
5   reserved  u8[3] all 0
8   pa        u64
16  len       u32  1..4096
20  reserved  u32  must be 0
```

The AP sends one `READ_REQ` for a bank-B pull, records `(id, q, dst, len)` and does **not**
latch a completion until the matching `READ_RESP` bytes are in AP DRAM. A second pull
while one is outstanding, or a mismatched id/length, is the AP's failure path (`BIT(16+q)`
plus an interrupt), not a transport retry.

### 3.11 `READ_RESP` (8 + len bytes)

```
0  id      u32  the request's id
4  status  u16  0 = ok; any other value is a legitimate failed-pull status
6  len     u16  must equal the bytes carried
8  bytes   len bytes
```

`status != 0` is carried, not refused: the AP maps it onto the pull's error bit. A
declared length that does not equal the body is `BAD_LENGTH`. A zero-length answer is
explicit (`len = 0`), never an implied zero fill.

---

## 4. State machine

```
            send_hello / recv_hello (sequence 0, roles differ)
CONNECTING ----------------------------------------------> OPEN
     |                                                      |
     | any refusal                                          | any refusal, NACK, ERROR,
     v                                                      v clean close
   CLOSED <-------------------------------------------------+---- (terminal in v1)
```

Per peer:

| State | Allowed inbound | Allowed outbound |
| --- | --- | --- |
| `CONNECTING` | HELLO at sequence 0 only | HELLO, plus NACK/ERROR for a refusal |
| `OPEN` | every type except HELLO; sequence must be next | every type except a second HELLO |
| `CLOSED` | nothing; reads report the closed link | nothing |

Rules:

1. **Strict sequence.** Each direction counts frames from 0. The receiver requires
   `sequence == expected`, then increments. A duplicate (lower) and a gap (higher) are both
   `SEQUENCE` refusals. There is no resynchronisation and no window: the stream is ordered,
   so a gap means a frame was lost in transport, which the ring contract cannot repair.
2. **HELLO exactly once, first.** A frame before HELLO is a `HANDSHAKE` refusal; a second
   HELLO is too. A peer that receives HELLO first and then sends its own reaches `OPEN`
   in the same way as the opposite order (host code may do either, the wire must show both
   HELLOs as sequence 0).
3. **Refusal is terminal.** A NACK, an ERROR, a malformed frame, a sequence gap, a bad
   HELLO or a ring contradiction closes the link after a best-effort NACK. Version 1 has
   no retry and no replay: retrying would require the ring state to be resynchronised,
   which is exactly the ambiguous case.
4. **ACK is advisory, NACK is not.** `FLAG_ACK_REQUIRED` means the sender wants an ACK
   frame for that sequence. The link stays usable without one (an ACK is a sequence
   number on the wire, not a retransmission request), but a missing ACK is visible to the
   sender as an unacknowledged sequence and must not be treated as success.

---

## 5. Ring geometry

### 5.1 Pages and windows

```
page(side, ch, mode) = BASE[side] + (2*ch + mode) << 17
  BASE[CP] = 0x03F80000     BASE[AP] = 0x403F80000
  index 0 = ch 0, async     index 1 = ch 0, sync
  index 2 = ch 1, async     index 3 = ch 1, sync
```

[O] CP base/index/step from `0xBD2718`/`0xBD272E`/`0xBD2710`; AP mirror from E9215 3.3
(`(0x201FC + 2*ch + mode) << 17`). The difference is exactly `0x4_00000000` (bit 34 to bit
35) - the translation the CP code applies to its peer addresses, and the reason the two
pages must stay separate buffers.

A `WRITE`/`READ_REQ` names an address space, never a side:

| `space` | Name | `pa` is | Ring page side |
| ---: | --- | --- | --- |
| 0 | `CP_RING` | CP-local page `0x03F80000 + idx<<17` | `Side.CP` |
| 1 | `AP` | AP physical address; writes only into the four AP ring pages | `Side.AP` |
| 2 | `CP_POOL` | CP payload pool `0x6_0000_0000 + q*0x40_0000` | none |

[9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) 2 owns the values and the AP-side routing;
`space_of_side()`/`side_of_space()` map the two ring-page values and refuse `CP_POOL` as a
page. The CP-local page is what a peer's `space=CP_RING` address resolves to; the AP
mirror is `pa + 0x4_00000000` and belongs to the DMA model, not to this protocol.

Each page carries two windows, at `page + 0x0000` (LOW) and `page + 0x2000` (HIGH). A
window is 0x1CE0 bytes of indices and slots (the region the CP clears at init) plus the
peer flag at `+0x1CE8`; both windows repeat the same layout:

| Window-relative | Guest address | Owner | Meaning |
| --- | --- | --- | --- |
| `+0x0000` | `page+0x0000` / `+0x2000` | page owner | head = consumer index, 0..61 |
| `+0x0004` | `page+0x0004` / `+0x2004` | peer | tail = producer index |
| `+0x0020 + off(i)` | 62 slots | peer | 32-byte descriptors |
| `+0x1CE0` | `+0x1CE0` / `+0x3CE0` | page owner | constant 1 |
| `+0x1CE4` | `+0x1CE4` / `+0x3CE4` | page owner | receive/send index |
| `+0x1CE8` | `+0x1CE8` / `+0x3CE8` | peer | flag, 1 = data available |

[O] `window = page | 0x2000` (`0xBD2770`), 0x1CE0-byte memset (`0xBD24A2`), the three
control triples (`0xBD2764..0xBD279C` HIGH, `0xBD28F6..0xBD28FE` LOW).

### 5.2 Slot arithmetic

```
n       = i + 1
off(i)  = 0x20 * ((n & 7) - 1 + (n >> 3) * 32 + 1)
slot(i) = window_base + off(i)
```

[O] verified identically in the CP send path (`0x560344..0x560360`), the CP ack path
(`0x55FB44..0x55FB58`) and the AP `queue_get_direct` (E9214 3.5). Measured anchors:
`off(0) = 0x20`, `off(7) = 0x400`, `off(61) = 0x1CC0`, and slot 61 ends exactly at the
constant word `+0x1CE0`. The 62 offsets are distinct; `ring_slot_index()` inverts the map
so an endpoint that observes a 32-byte DMA can recover the slot without re-deriving it.

### 5.3 Who produces what

| Ring | Producer | Consumer | Content |
| --- | --- | --- | --- |
| CP page, HIGH | AP | CP | AP requests |
| AP page, LOW | CP | AP | per-ack 32-byte record |
| AP page, HIGH | CP | AP | CP own messages (replies/notifies) |
| CP page, LOW | CP (scratch) | AP (flag only) | ack/send scratch, not a descriptor ring |

[O] per word, A6700_CP_AP_LINK 5.4; the CP page LOW window is `const`/`send index` written
by the CP plus a flag written by the AP, so a `RING_PUBLISH` or `RING_CONSUME` naming
`(CP, LOW)` is refused with `RING_OWNER` instead of being given an invented meaning.

### 5.4 What a publish implies on the wire

A publish is not just a descriptor write. Per the contract's table the producer writes the
slot, the tail, then the flag, and only then may the doorbell follow. The endpoint
therefore performs, in this order, for `(side, ch, mode, window, index, descriptor)`:

1. 32 bytes at `slot_address(index)`;
2. `(index + 1) mod 62` (4 bytes) at `tail_address` - `index` was the tail value before
   the write, so the tail word names the next free slot;
3. the flag word `+0x1CE8` is written as 1 by a producer that has data available
   ([O] address, [I] meaning, section 9);
4. after the DMA/DMAC completion the DMAC status/INTID path runs (section 10) and only then
   is a DOORBELL sent.

A consume is the mirror image: the consumer advances its head word to
`(index + 1) mod 62` and drops its copy of the slot; it writes no descriptor.

On the wire, stage 1 carries those same three writes as one `RING_PUBLISH` (the Python
loopback), and the AP endpoint carries them as one `WRITE` with three parts
(section 3.9). Both describe the same guest effect; a transport may use either, but the
three writes stay atomic with respect to the doorbell that follows them.

---

## 6. Descriptor (32 bytes)

| Offset | Field | Width | Notes |
| ---: | --- | ---: | --- |
| 0x00 | payload physical address | u64 | [I] byte order; see section 9 |
| 0x08 | payload length | u32 | [O] `len <= 0x1000` at the CP send core |
| 0x0C | destination qid | u32 | [O] |
| 0x10 | source qid | u32 | [O] `0xA5A5A5A5` when the sender set none |
| 0x14 | status | u32 | [O] 1 = request; an ack overwrites it |
| 0x18 | waiter handle | u64 | [O] sync only, 0 for async |

[O] size 32 (`movs r2,#0x20` at `0x56036A`/`0x55FB6E`), field offsets from the AP
writer/readers (E9215 3.2). The protocol carries the record verbatim: it never recomputes,
reorders or zero-fills a field, and a value it cannot interpret (an unknown `status`, a
source qid it does not know) is carried through rather than replaced.

---

## 7. Doorbell and interrupt maps

| Ask | ch 0 | ch 1 | Evidence |
| --- | --- | --- | --- |
| CP -> AP ring-back latch | P18.3 | P18.2 | [O] table `0xE7CC98`, `0xBD2380` toggles |
| AP -> CP doorbell line | INTID 290 | INTID 289 | [O] table `0xE8B664` entries 109/110, both edge, core 0 |
| DMAC completion | INTID 403 | - | [O] `0x11A7428`, handler `0x560D10`, level, core 0 |
| DMAC status/clear, bank A | `+0x4C` / `+0x58` | - | [O] W1C `0x00010001` |
| DMAC status/clear, bank B | `+0xA0` / `0xAC` | - | [O] W1C `0x00010001` |
| DMAC register base | `0xF6780000` | - | [O] struct `0x11A742C` |
| `snd_init_done` byte | `0x019CA570` | - | [O] only writer `0x560654` |

`doorbell_line(ch)` returns the (port, bit, intid) triple; `dmac_irq("A"|"B")` returns the
(bank, status, clear, intid, level) record. Note the crossed numbering: **ch 0 uses INTID
290 while ch 1 uses 289**, because entry 109 (`0x122`) is `pcie_rc_int_lo` and calls the
mode-0 receive with channel 0. Do not "fix" this ordering.

The GPIO pin and the INTID are **not** declared to be the same wire: nothing in either
image writes the pin->interrupt path (A6700_CP_AP_LINK 1.3/1.4, [O] for the absence,
[U] for the wiring). The protocol therefore carries an event, and the two maps stay
separate helpers.

---

## 8. Ordering and fail-closed rules

### 8.1 Refusal reasons

| Code | Reason | Raised by |
| ---: | --- | --- |
| 1 | `UNKNOWN_TYPE` | unknown type byte |
| 2 | `BAD_MAGIC` | first two bytes are not `b"AL"` |
| 3 | `BAD_VERSION` | version is not 1 |
| 4 | `BAD_HEADER` | `header_len != 16`, unknown flag bits, short header |
| 5 | `BAD_LENGTH` | payload bound exceeded, body size mismatch, short body |
| 6 | `BAD_BODY` | field out of range, reserved byte not 0, enums unknown |
| 7 | `SEQUENCE` | duplicate or gap |
| 8 | `HANDSHAKE` | first frame not HELLO, repeated HELLO, same role |
| 9 | `RING_STATE` | publish/consume contradicts the modelled tail/head/full/empty |
| 10 | `RING_OWNER` | frame names a window that is not a descriptor ring, or the wrong side publishes |
| 11 | `UNSUPPORTED` | a well-formed request this endpoint does not implement |

### 8.2 Atomicity and order

- Frames are applied in arrival order. The sequence number is the total order; a transport
  may not reorder, coalesce or duplicate frames.
- A refusal NACK is sent before the close, so the remote can distinguish "refused" from
  "transport died". The NACK names the refused sequence when it is known.
- A frame that has been ACKed has been fully applied to the local model; an ACK never
  precedes application.
- A ring frame is applied completely or not at all: on a refused publish the model keeps
  its previous tail, slot and flag.
- A `WRITE` is applied completely or not at all, across all of its parts. A refused part
  leaves the target unchanged; a partially applied publish is the failure this rule
  exists to prevent (a descriptor visible without its tail and flag, or the reverse).

### 8.3 Never do this

- Never answer an unmodelled `RING_PUBLISH` by moving the head. The AP's `0x9281074E`
  freeze (F12) exists because an unmodelled request was left at the head; a fabricated
  consume would hide it and a fabricated reply would invent a contract (AGENTS.md
  section 4; the map's refusal rule H11).
- Never synthesise a descriptor, index or qid to make a ring move.
- Never write `snd_init_done` from a peer model: it is guest code's byte, set only by an
  INTID 290 edge or a `P17.2 == 1` sample (A6700_CP_AP_LINK 1.5).
- Never derive INTID 289/290 from a GPIO pin, or `P17.2` from a ring word: both wirings
  are [U].
- Never merge the CP page and the AP page into one buffer (E9215 8).

### 8.4 Direction policy of the implemented AP endpoint

The codec is symmetric; the AP endpoint's policy is not, and a transport that reuses it
must reuse these rules ([9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) 3.4/4):

- **Inbound `WRITE`** must name `space=AP` and every part must pass the AP-page
  allow-list (a 32-byte descriptor at a real slot offset, or a 4-byte LOW/HIGH tail or
  flag word, inside the four AP ring pages and the first MiB of AP DRAM). Any other
  space, page, offset or length is refused before a byte is written. Producer-room
  preconditions are **not** enforced for a remote peer: the peer owns its producer index.
- **Inbound `READ_REQ`** is not served by the AP (no peer-originated reads are modelled);
  it is a terminal refusal. **Inbound `READ_RESP`** must match an outstanding request's
  `id` and length; otherwise the pull's error bit `16+q` is set, the bytes are discarded
  and the interrupt is raised.
- **Outbound `WRITE`** is always `space=CP_RING` (bank A) with 1..4 parts; **outbound
  `READ_REQ`** names `CP_RING` or `CP_POOL` with `len` 1..4096.
- **ACK behaviour.** The C endpoint sends an `ACK` automatically for any inbound frame
  that sets `FLAG_ACK_REQUIRED` (every type except `ACK`), and never sets the flag on its
  own frames. The Python `Peer` does not auto-ACK: a peer that sets the flag must read
  the ACK itself (`send_ack`, section 4 rule 4). Both ends must accept an ACK for any
  frame they sent.
- **Refusal encoding.** The C endpoint has no NACK; every refusal is `ERROR` (code 1,
  printable message) followed by closing the link for inbound frames. That is the same
  terminal outcome as a NACK, so a peer treats both identically.

---

## 9. [O] / [I] / [A] / [U] inventory

**[O] observed and carried as constants**

- Page base and index: CP `0x03F80000 + idx<<17`; AP `0x403F80000 + idx<<17`; four pages,
  channel step `0x40000`, mode step `0x20000` (0xBD2710/0xBD2718/0xBD272E, E9215 3.3).
- Window at `page | 0x2000`, 0x1CE0 bytes cleared at init; head `+0x0000`, tail `+0x0004`,
  slots from `+0x0020`, const `+0x1CE0`, index `+0x1CE4`, flag `+0x1CE8`.
- 62 slots, send bound 61 outstanding, slot offsets (section 5.2).
- Descriptor size 32 and the six field offsets (E9215 3.2).
- Doorbells: P18.3/P18.2 toggled; INTID 290 ch 0 / 289 ch 1, edge; INTID 403 level;
  DMAC base `0xF6780000`, status/clear `+0x4C/+0x58` and `+0xA0/+0xAC`, W1C `0x00010001`.
- `snd_init_done` at `0x019CA570`, one writer `0x560654`.
- CP send-core bound `len <= 0x1000` (`0x5591AE`).
- The first AP bank-A publish is one 112-byte `WRITE` with three parts
  (`slot 0x3F82020/32`, `tail 0x3F82004/4`, `flag 0x3F83CE8/4`) whose descriptor reads
  `payload_pa 0x4081FF8C0, len 0x60, dst 0x92A208FC, src 0xA5A5A5A5, status 1`
  (run-cp-link-5, A6700_CP_LINK_AP 5.5). The test decodes this exact frame.
- Wire space values `CP_RING=0`, `AP=1`, `CP_POOL=2` (A6700_LINK_SPACE_* in
  `sony-a6700.c`, A6700_CP_LINK_AP 2).

**[I] inference stated where used**

- The producer's flag word `+0x1CE8 = 1` means "data available", and a publish is complete
  when the descriptor, the tail and the flag are visible (addresses [O], meaning [I]).
- `RING_CONSUME` implies the consumer's head advanced and no descriptor write happens.
- The AP page LOW record is the CP's ack record (written by the CP, consumed by the AP,
  which reads only `+0x00` and `+0x14`, E9215 3.6).

**[A] chosen by this protocol, not derived from firmware**

- The 16-byte header, magic `b"AL"`, version 1, type codes, flag bit 0 and the payload
  bound advertisement in HELLO.
- Strict `expected` sequence with no resynchronisation or retransmission.
- NACK/ERROR/REFUSAL being terminal in version 1.
- The `side`/`ch`/`mode`/`window`/`index` prefix shape of the ring frames.
- The 64-byte minimum payload advertisement.
- The 200-byte printable-ASCII bound on ERROR messages.
- The `WRITE` (0x30), `READ_REQ` (0x31) and `READ_RESP` (0x32) type numbers and bodies,
  and the name `BELL` for the 0x20 body. They are the AP endpoint's encoding, chosen in
  [9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) 3 and implemented in `sony-a6700.c`; the
  firmware does not define a serial frame format that these could be read from.

**[U] unknown, and therefore not modelled**

- Which element drives the CP's `P17.2`, and whether any GPIO pin is physically wired to
  INTID 289/290.
- The byte order of the two 64-bit descriptor halves as seen by the CP (the record is
  carried verbatim, so the question does not affect the transport).
- The CP's use of descriptor `+0x18` and its behaviour for a status other than 1.
- The per-channel DMAC register blocks at `+0x200`/`+0x300` (written through the
  descriptor table, never read back by a decoded path).
- The DMAC-completion to sender-wake path; the ISR is the only decoded handler.
- Why the CP's ack record starts at its own `+0x3CE4` (the copy and the index are [O]).
- The PHY at `0xF11C0000` (a pointer only; no access exists in the image).

---

## 10. How the C endpoint connects (implemented)

The QEMU side is implemented, not planned: `cp-link=<chardev id>` in
`emulators/qemu-a6700/hw/arm/sony-a6700.c` binds a `CharBackend`, sends `HELLO` on
`CHR_EVENT_OPENED`, and dispatches whole frames only. The interface it exposes to the
device models is one vtable - `write(space, pa, len, bytes)`, `flush()`,
`read_req(id, space, pa, len)`, `bell(ch)`, `ready()` - and the frame codec here is the
reference for its bytes. Address spaces are explicit precisely so a frame never has to
guess the side:

| Space | Value | `pa` meaning |
| --- | ---: | --- |
| `CP_RING` | 0 | CP-local ring page `0x03F80000 + idx<<17` |
| `AP` | 1 | AP physical address (inbound writes: the four ring pages only) |
| `CP_POOL` | 2 | CP payload pool `0x6_0000_0000 .. +4*0x40_0000` |

The endpoint owns no guest state beyond a receive buffer, the per-window
`head`/`tail` shadows it validates against, and one pending outbound `WRITE` batch:

1. **Read**: accumulate 16 header bytes, validate magic/version/header_len/flags and
   `payload_len <= 4096`, then read exactly `payload_len` bytes. A short read is a
   disconnect, never a zero-filled body.
2. **Validate**: type known, body shape exact (section 3), reserved bytes/words 0,
   sequence equal to the expected value. On any failure send `ERROR` and close the link
   for further inbound frames; there is no retry and no resynchronisation.
3. **Apply**, in order:
   - `WRITE` -> validate **every** part against the target space and the AP-page
     allow-list, then apply the parts in order; a refused part is an `ERROR` and nothing
     is written;
   - `READ_RESP` -> match `id`/`len` against the outstanding `READ_REQ`, write the bytes
     into AP DRAM, and only then set the pull's status bit and raise the interrupt;
   - `BELL` -> raise P17.4 through the same helper the local peer uses (an event, not a
     replayed level);
   - `ACK`/`NACK`/`ERROR`/`HELLO` -> bookkeeping only; `READ_REQ` from the peer is a
     terminal refusal (section 8.4).
4. **Emit**, from the code path that performed the guest-side write, so the frame order
   equals the guest's write order (never on a timer: a polled emitter reorders against
   the guest and cannot distinguish two identical publishes):
   - bank A: one `WRITE` with `space=CP_RING` and the three parts `slot`, `tail`, `flag`;
   - bank B: one `READ_REQ`; the completion waits for the matching `READ_RESP`;
   - ring-back: one `BELL`;
   - handshake: `HELLO` on open.
5. **Never** implement a decision, a reply or a queue-id allow-list in the endpoint. A
   refused guest request stays at the head; a refusal is a log line and an `ERROR`,
   never a fabricated consume or a synthesised descriptor.

A host peer connects to the same socket with
`link.Peer(socket.socket(AF_UNIX), link.Role.CP)` and drives the loopback in the tests'
order (HELLO both ways, then frames). The endpoint's own HELLO carries `Role.AP`.

The integration sequence:

1. CP init reaches `PCIeIF_INIT` (A6700_CP_AP_LINK 1.6, E9217 user-init gate) and writes
   `+0x3CE0 = 1`, `+0x3CE4 = 0` on its four pages;
2. HELLO opens the link;
3. the AP sends one `WRITE` with the bank-A three parts into the CP page HIGH window; the
   CP consumes it, answers with the ack `WRITE` into the AP page LOW window, and `BELL`s;
4. a bank-B pull is one `READ_REQ` answered by `READ_RESP`, and the DMAC completion is
   reported as `IRQ 403` (level).

Only then does `snd_init_done` become reachable, and it is still set by the guest's own
code as a result of the INTID 290 edge - not by the peer.

---

## 11. Files, commands, limits

| File | Role |
| --- | --- |
| `tools/research/a6700_link.py` | wire codec, ring geometry, descriptor, maps, `Peer` |
| `tests/test_a6700_link.py` | codec, malformed frames, sequences, geometry, maps, loopbacks (65 tests) |
| `docs/evidence/9242-a6700-link-protocol.md` | this document |
| [9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) | AP-side owner: `cp-link` property, C endpoint, receipts |
| `tests/test_a6700_link_backend.py` | independent C-side codec + golden-frame check (12 tests) |

```
python3 -m unittest tests.test_a6700_link -q            # 65 tests
python3 -m unittest tests.test_a6700_link_backend -q    # 12 tests
```

The Python suite decodes the captured 112-byte first `WRITE` and re-encodes it byte for
byte, so a drift between the C encoder, [9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) and
this codec fails here.

Limits: the link is host-only. A frame that this protocol refuses is not proof that the
firmware would refuse it, and an accepted frame is not proof that the CP or AP guest code
acts on it. `READ_REQ`/`READ_RESP` is unit-tested at the frame level and in the Python
loopback; no QEMU run has yet exercised a bank-B pull end to end
([9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) 6.2). The next boundaries are the payload DMA
(bank A/B list contents, E9215 3.4), the DMAC register file beyond the decoded subset, and
the physical pin/interrupt wiring (section 9).
