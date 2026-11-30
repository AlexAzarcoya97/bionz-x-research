# E9254 - A6700 CP-side typed link transport (`cp-link=<chardev>`, F17 milestone)

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` plus a host test peer; **no
camera, USB, SD or host `/dev/mem` access, no gdbstub, no monitor**. Implements the
CP side of the frame transport that
[E9240](9240-a6700-cp-ap-link.md) section 5 defines and
[E9241](9241-a6700-cp-link-ap.md) implements for the AP; the DMAC model it binds to
is [E9246](9246-a6700-cp-dmac-model.md). The harness `--side both` wiring is the
next milestone and is deliberately not part of this change. Labels: **[O]**
observed in bytes, machine source, a model log or a recorded guest memory dump;
**[I]** inference from [O]; **[A]** a chosen value, not derived; **[U]** unknown.

**Result.** `sony-a6700-cp` gains the opt-in string property `cp-link=<chardev id>`
(default empty = off). With it set, the machine binds a socket `CharBackend` to a
frame endpoint that speaks the `tools/research/a6700_link.py` wire format: HELLO
(role CP), ACK/NACK/ERROR, WRITE, READ_REQ/READ_RESP and BELL. Inbound WRITE into
space `CP_RING` applies to the CP's own ring pages in guest DRAM (the six CP-owned
words of E9240 section 5.4 are refused); WRITE into space `AP` fills the
model-internal peer shadow the DMAC resolves from `0x8_03F8xxxx` operands; READ_REQ
is answered from CP DRAM; BELL raises INTID 290 (ch 0) / 289 (ch 1) as an edge.
Bank-A/B DMAC copies of `cp-dmac-model=on` are published as WRITE frames and read
from the same shadow, with the two memories kept separate. The outbound path never
blocks the vCPU (bounded 8 KiB backlog, 1 ms drain timer - the AP endpoint's
pattern). Three guest receipts:

1. `cp-run-150-link-off` (E9228 flag set, no link) and `cp-run-151-link-on` (same
   plus `--cp-dmac-model --cp-link`, host peer) both stop at the unchanged
   `read addr=0xf3511008 size=4 pc=0x00b44894` (exit 2), with the peer's HELLO,
   four-part WRITE, two READ_RESP answers and one BELL, and no link refusal.
2. `cp-run-152-link-peer` refuses a peer write of the CP-owned HIGH receive index
   with `ERROR 1 "WRITE PA 0x3f83ce4 len 4 is refused: the HIGH receive index"`;
   an out-of-range probe yields the same shape for `PA 0x5000000`.
3. A diagnostic BELL 1.5 s after the handshake **reaches the guest**: the
   `0x019CA570` `snd_init_done` byte reads `1` and the boottime window carries
   `PCIeIF Trigger from other chip` - the E9240 section 6 discriminating follow-up.

## 1. Property, wiring and defaults

```sh
-chardev socket,id=chl_2,path=/tmp/a6700-cp-link.sock,server=on,wait=off,telnet=off
-M sony-a6700-cp,cp-image=...,cp-dmac-model=on,cp-link=chl_2
```

- `cp-link` is an `object_class_property_add_str` property of the machine,
  default `""` (`->cp_link = g_strdup("");`). An empty string never creates the
  endpoint, so the default command is byte-identical to E9246 (`cp-run-150`).
- The chardev id is resolved with `qemu_chr_find`; a missing id exits with a
  message (`cp-link=%s: no chardev with that id`). There is no silent fallback.
- `cp-dmac-model=off` is **not** refused: the transport still serves WRITE,
  READ_REQ and BELL, but no bank-A/B traffic can reach it. The machine logs
  `cp-link is on but cp-dmac-model is off: the DMAC never routes` **[A]** (a
  convenience, not a decoded requirement).
- `migrate_add_blocker` blocks snapshots: the frame parser, the outbound backlog
  and the peer-shadow writes are outside vmstate **[A]**, the same rule E9241
  section 1 applies to the AP endpoint.
- The runner path is `tools/research/a6700_cp_run.py --cp-link SOCKET`; see
  section 7.

## 2. Frames

The header, magic, version and the HELLO/ACK/NACK/ERROR bodies are those of
`tools/research/a6700_link.py` (identity in section 8); the WRITE,
READ_REQ/READ_RESP and BELL shapes are the ones E9241 section 3 pins for the AP
endpoint. The C endpoint mirrors them with its own constants (`CP_LINK_*`).

| Item | C constant | Value |
| --- | --- | --- |
| magic | `CP_LINK_MAGIC` | `0x4C41` (`"AL"`) |
| version | `CP_LINK_VERSION` | `1` |
| header | `CP_LINK_HEADER_SIZE` | `16` (little endian: magic u16, version u8, type u8, flags u16, header_len u16, sequence u32, payload_len u32) |
| body bound | `CP_LINK_MAX_PAYLOAD` | `0x1000` (`[O]` the CP send core's `len <= 0x1000`, E9240 3.2) |
| HELLO `max_payload` | `CP_LINK_MIN_PAYLOAD` | `64..4096` |
| types | `CP_LINK_F_*` | HELLO `0x01`, ACK `0x02`, NACK `0x03`, ERROR `0x04`, BELL `0x20`, WRITE `0x30`, READ_REQ `0x31`, READ_RESP `0x32` |
| roles | `CP_LINK_ROLE_*` | AP `1`, CP `2` |
| spaces | `CP_LINK_SPACE_*` | CP_RING `0`, AP `1`, CP_POOL `2` |
| flags | `CP_LINK_FLAG_MASK` | only bit 0 (`ACK_REQUIRED`) is accepted |

Handshake and sequencing **[O in the source, O in the runs]**:

- On `CHR_EVENT_OPENED` the endpoint resets its sequence counters and sends
  `HELLO` with role CP and `max_payload 4096`:
  `41 4c 01 01 00 00 10 00 00 00 00 00 08 00 00 00 | 02 00 00 00 00 10 00 00`.
- A peer HELLO is accepted only with role AP (1), `max_payload` in 64..4096,
  exactly once. `HELLO is repeated or malformed`, `HELLO role or payload bound
  is not accepted`.
- Every frame's `sequence` must equal the next expected value (per direction);
  a mismatch is terminal.
- Any non-HELLO frame before the handshake is terminal
  (`frame before the HELLO handshake`); no frame is applied before HELLO.
- A frame with `ACK_REQUIRED` gets one ACK. ACK, NACK and ERROR are validated
  and (NACK/ERROR) terminal. A peer `READ_RESP` is terminal: this endpoint sends
  no READ_REQ.
- Any malformed frame sends `ERROR` (code 1 `[A]`, printable ASCII message) and
  closes the link for further inbound frames; there is no retry and no
  resynchronisation.

## 3. Address spaces, ownership and the two memories

The wire's space names the **receiver's** memory, exactly as on the AP side
(E9241 section 3.4). For the CP machine:

| Inbound frame | Space | PA | Effect |
| --- | --- | --- | --- |
| `WRITE` | `CP_RING` (0) | `0x03F80000..0x03FFFFFF` | write guest DRAM, one 128 KiB page per part, CP-owned words refused |
| `WRITE` | `AP` (1) | `0x403F80000..0x403FFFFFF` | write the model peer shadow (`CpDmac.peer`, `0x80000` B) |
| `READ_REQ` | `CP_RING` (0) | inside the four ring pages | read guest DRAM, answer `READ_RESP` |
| `READ_REQ` | `CP_POOL` (2) | inside CP DRAM `[0, 0x10000000)` | read guest DRAM, answer `READ_RESP` |
| `BELL` | - | - | raise INTID 290 (ch 0) / 289 (ch 1) |

**[O]** E9240 section 5.4 word ownership, enforced as a refuse list on any
`CP_RING` part (absolute PA is reduced to the page-relative offset; a part that
crosses a 128 KiB page boundary is refused):

| Page offset | Word | Owner | Peer write |
| --- | --- | --- | --- |
| `0x0000` | LOW head | no decoded writer `[U]`, treated as guest-owned `[A]` | refused |
| `0x0004` | LOW tail | AP | allowed |
| `0x0020..0x1CDF` | LOW slots (62 x 32 B) | AP | allowed |
| `0x1CE0` | LOW const `1` | CP | refused |
| `0x1CE4` | LOW send index | CP | refused |
| `0x1CE8` | LOW ack flag | AP | allowed |
| `0x2000` | HIGH head | no decoded writer `[U]` | refused |
| `0x2004` | HIGH tail | AP | allowed |
| `0x2020..0x3CDF` | HIGH slots (62 x 32 B) | AP | allowed |
| `0x3CE0` | HIGH const `1` | CP | refused |
| `0x3CE4` | HIGH receive index | CP | refused |
| `0x3CE8` | HIGH flag | AP | allowed |

**[O]** Slot 61 ends at `0x1CDF` (`ring_slot_offset(61) == 0x1CC0`), so no slot
range touches a refused word; `tests/test_a6700_cp_link_transport.py` asserts
that the protected offsets and every slot range are disjoint.

**[O]** A multi-part WRITE is all-or-nothing: every part is validated (space,
page bounds, refused words) before the first `address_space_rw`/`memcpy`, so a
descriptor is never visible without its tail and flag.

**Two memories, one translation, no shared buffer** (E9215 section 8,
E9240 section 5.6):

- `CP_RING` writes go through `address_space_rw(&address_space_memory, ...)`,
  never into `CpDmac.peer`.
- `AP` writes go into `CpDmac.peer`, never into guest DRAM; the shadow stays a
  private `g_malloc0` buffer, never a guest `MemoryRegion`.
- The `CP_POOL` space is read-only here. Its PA is interpreted as a CP DRAM
  physical address **[A]** because no CP-side pool window is decoded; anything
  outside `[0, 0x10000000)` is refused rather than remapped.

Receipt for the separation (`analysis/cp-link-shadow-write`): the peer writes
`"SHADOW!!"` to PA `0x403F82020` (space AP) and immediately reads PA `0x3F82020`
(space CP_RING); the model logs `WRITE #1 space AP(shadow)` and answers the read
with eight `00` bytes, i.e. the pattern did not reach guest DRAM.

## 4. Doorbell: INTID 290 / 289

**[O]** E9240 section 1.3: `pcie_rc_int_lo` = INTID 290 (ch 0) and
`pcie_rc_int_hi` = INTID 289 (ch 1), both **edge**, core 0. The GIC's external
input line is `INTID - 32` (the same convention as `CP_DMAC_SPI`), so ch 0 is
line 258 and ch 1 is line 257.

- A `BELL` body must be exactly 4 bytes `{ch, kind, level, 0}` with `ch <= 1`,
  `kind` 1 (edge) or 2 (level), `level <= 1`; anything else is terminal.
- The model raises **only** that line: `qemu_set_irq(l->bell[ch], 1)` and a
  1 ms virtual-time lower timer. **[A]** The 1 ms hold is chosen so a
  level-configured input would also see exactly one event; the decoded contract
  is edge. Nothing derives a bell from a DMAC status bit or a GPIO pin, and no
  GPIO state is read by the bell path.
- Every BELL is logged:
  `a6700-cp-link: BELL ch %u -> INTID %u (GIC input line %u), edge; bell %u on
  this line`.

Guest receipt (`analysis/cp-link-bell-consumed2`, `--mmio-stop off`, BELL 1.5 s
after the handshake, dump at 6 s): the `0x019CA560` window reads
`00000000 00000049 0000004b 0000004c | 00000001 016adf80 00000400 0000004c`, so
`0x019CA570` (`snd_init_done`) is **1**, and the boottime window carries both
`PCIeIF Trigger to other chip` (the CP published at init) and
`PCIeIF Trigger from other chip` (the INTID 290 handler path `0x560654`). That
is the follow-up E9240 section 6 asked for: the frame, not a status bit, started
the CP's own link init. **[O]**

Side observation, not explained here: the same dump shows `0x019CA568 = 0x4B`
and `0x019CA56C = 0x4C`, while E9240 section 1.4 records the doorbell shadows as
`1` and `2` after `0xBD235C`. The ring-back toggle (`0xBD2380`) and later init
writes are candidate writers; this record does not claim which. **[U]**

## 5. DMAC binding (bank A / bank B)

`cp-dmac-model=on` creates one `CpDmac`; `cp-link` is handed that model
(`static CpDmac *cp_create_dmac_model(...)` now returns it) and the model keeps a
`CpLinkChardev *link`.

- **Bank A (local -> peer)** **[O]**: after a copy entry has landed in
  `CpDmac.peer` at shadow offset `off`, the model queues one WRITE part
  `{PA = 0x403F80000 + off, len, bytes}`; `cp_dmac_issue` flushes the whole list
  as one `WRITE` frame (space AP) after `cp_dmac_do_copies`. The AP endpoint
  accepts exactly this space/PA shape, so a relayed frame is a real publish.
- **Bank B (peer -> local)** **[O for the read; I for the route]**: the copy
  reads `CpDmac.peer` unchanged, so a peer `WRITE` into the shadow (space AP) is
  what a later bank-B list reads. No guest bank-B list ran in these receipts.
- **Refusals are visible, never silent**: a publish while the peer is not ready,
  or one that does not fit one frame (`CP_LINK_MAX_PARTS` 4, 4096-byte body),
  is logged and the copy stays in the model shadow; the DMAC's own done/INTID
  403 path is unchanged.
- **Not claimed**: a real guest bank-A/B list. Without a live peer the CP's send
  threads stay gated on `snd_init_done` (E9240 section 1.5), and with a peer the
  firmware stopped before steady state, so no `WRITE #... to the peer` bank-A
  frame appears in any receipt. See section 10.

## 6. Non-blocking outbound path

**[O]** Copied from the AP endpoint (E9241 section 2.2, E9226 6.3) and pinned by
the tests: every frame leaves through one `qemu_chr_fe_write` (non-blocking). A
short or refused write parks the remainder in `txq[8 KiB]`; `cp_link_txq_drain`
retries from a 1 ms `QEMU_CLOCK_VIRTUAL` timer. `qemu_chr_fe_write_all` is not
used anywhere in the CP machine. An overflow
(`outbound backlog is full (...)`) logs the refused frame and closes the link
visibly; `CHR_EVENT_OPENED`/`CHR_EVENT_CLOSED` discard a stale backlog with a log
line. The bound is one full ring burst, as on the AP side.

## 7. Runner

`tools/research/a6700_cp_run.py --cp-link SOCKET`:

- appends `-chardev socket,id=chl_2,path=SOCKET,server=on,wait=off,telnet=off`
  and `cp-link=chl_2` **last** in `-M` (after `cp-dmac-model`); QEMU is the
  socket server;
- removes a stale entry at SOCKET only if it is a socket (`stat.S_ISSOCK`);
  any other file or directory is refused before anything starts;
- refuses a duplicate `cp-link=` (via `append_cp_link`) and a path containing
  `,` or `;`;
- writes `cp_link` and `cp_link_chardev` (`"chl_2"`) into `summary.json`;
- the default command is unchanged (no `-chardev`, no `cp-link=`).

## 8. Receipts

All runs are from the repository root, QEMU snapshot
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-e11644a9` (full SHA-256
`e11644a91157a537967d8bcfa7308232090fe3c2fc0b6ad533abee9f6bc3e5d8`), 4 cores,
observer-free (no gdbstub, no monitor stop, no stepping). Inputs:

| Item | SHA-256 |
| --- | --- |
| `cp-fw/cpapp-b.bin` | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` (17,892,024 B) |
| `cp-fw/tomco.txt` | `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| `analysis/cp-preload-smoke/Backup-mapB.bin` | `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `cp-fw/DmmCfg.bin` | `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `cp-fw/loader_spi.bin` | `314d372d0d2b9883c3b9dc04b40389edb3100e6d5ef529633cc427c3d0cab72e` |
| `cp-fw/MIS.bin` | `4cd3e9bc3a0a4aec4793bff77e7ca4dccdba8637212cd632cdc5ecbe550daf98` |
| `analysis/cp-loader-exec/rec-table.bin` | `752c323149fa7259a9a00c2251f68d313164c645000108f72d78e9ca89d857c8` |
| `analysis/cp-loader-exec/bksb.bin` | `933093817ce63fc153225392cd4945cf5abf60be955e612b2bfb22eecae0a534` |

Tool identities after this change:

| Item | SHA-256 |
| --- | --- |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` | `43d4fab45b6f2df1333fc14c83daff07b14d9e30c2d4725b0b8f0aea8e673b35` |
| `tools/research/a6700_cp_run.py` | `29d5c745e5443f2e7b033a33fce6c7e89c7fa988e8452f97e574ad602f9cf778` |
| `tests/test_a6700_cp_link_transport.py` | `60da9d569dfa7f21e6ace34519377a746a57d756748491c5b5f59ef61e0503ef` |
| `artifacts/a6700-boot/analysis/a6700-cp-link/peer_cp.py` (host test peer, artifact) | `98f705dd01fba1a695ef19b387f4c972f4dcd74a200d24908ee90d9e97eba237` |
| `tools/research/a6700_link.py` (read-only codec) | `2d06040b33be933a112b9aff2e4bcbd8ff3b2242a89393a797cd37e2385d062a` |

The single shared command (only the run directory and the two link flags change;
`analysis/cp-link-bell-consumed2` adds `--mmio-stop off --dump-klog
--dump-after 6 --dump-mem 0x019CA560:0x20:cp-link-state`):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-e11644a9 \
python -m tools.research.a6700_cp_run artifacts/a6700-boot/<rundir> \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20            # the link runs add:
                                         # --cp-dmac-model --cp-link <socket>
```

Peer (started first, connects and retries; QEMU is the server):

```sh
python3 artifacts/a6700-boot/analysis/a6700-cp-link/peer_cp.py \
  --socket "$SOCK" --timeout 120 --connect-timeout 40 \
  --receipt artifacts/a6700-boot/analysis/a6700-cp-link/receipt-151.json
```

| Run | Flags | Verdict |
| --- | --- | --- |
| `cp-run-150-link-off` | E9228 set, **no** `--cp-dmac-model`, no link | exit 2, stop `read addr=0xf3511008 size=4 pc=0x00b44894`; zero `cp-link` lines (regression control) |
| `cp-run-151-link-on` | + `--cp-dmac-model --cp-link` + peer | exit 2, **identical** stop; HELLO / WRITE / 2 READ_RESP / BELL; no link error |
| `cp-run-152-link-peer` | as 151, peer `--probe protected` | exit 2, identical stop; one `ERROR 1` refusal, link closed |
| `analysis/cp-link-probe-outside` | as 151, peer `--probe outside` | exit 2, identical stop; one `ERROR 1` for an out-of-range PA |
| `analysis/cp-link-shadow-write` | as 151, peer `--probe shadow` | exit 2, identical stop; space-AP write into the shadow, CP_RING read stayed zero |
| `analysis/cp-link-bell-consumed2` | as 151, peer `--probe bell --bell-delay 1.5`, `--mmio-stop off`, dump at 6 s | exit 0 (diagnostic quit); `snd_init_done` = 1 and `PCIeIF Trigger from other chip` |

`--dump-klog --dump-after 20` is inert in the fail-closed runs: they stop before
20 s, exactly as in E9246's `cp-run-116`. `cp-run-150` was produced by the
runner one edit before `cp_link` was added to `summary.json`; its `-M` string and
`-chardev`-free command are byte-identical to the final runner's default (the
`test_default_command_is_unchanged` pin), and the QEMU binary is the same
snapshot.

### 8.1 `cp-run-151-link-on` - HELLO, WRITE, READ, BELL

CP log (`stderr.log`, exact lines):

```
a6700-cp-link: chardev opened; sending HELLO (CP role, max payload 4096)
a6700-cp-link: handshake open (AP role, max payload 4096)
a6700-cp-link: WRITE #1 space CP_RING parts 4: [PA 0x3f82020 len 32] [PA 0x3f82004 len 4] [PA 0x3f83ce8 len 4] [PA 0x3f81ce8 len 4] first 32 bytes: 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f 20 21 22 23 24 25 26 27 28 29 2a 2b 2c 2d 2e 2f
a6700-cp-link: READ_REQ id 1 space 0 PA 0x3f82020 len 32 -> READ_RESP #1
a6700-cp-link: READ_REQ id 2 space 0 PA 0x3f81ce8 len 4 -> READ_RESP #2
a6700-cp-link: BELL ch 0 -> INTID 290 (GIC input line 258), edge; bell 1 on this line
```

and the only unmapped line is the control stop
(`a6700-cp: UNMAPPED read addr=0xf3511008 size=4 val=0x0 pc=0x00b44894`).

Peer receipt (`peer.json`, copied from
`analysis/a6700-cp-link/receipt-151.json`): `hello {role CP, max_payload 4096}`,
`slot_matches true`, `low_flag_matches true`, `error_received null`, frames in 3
(HELLO + 2 READ_RESP), frames out 5 (HELLO, WRITE, 2 READ_REQ, DOORBELL).

Frames, exact payload hex (header = 16 bytes; the peer's header for the WRITE is
`41 4c 01 30 00 00 10 00 01 00 00 00 74 00 00 00`, payload_len 0x74 = 116):

```
CP  HELLO      seq 0  payload 0200000000100000
peer HELLO     seq 0  payload 0100000000100000
peer WRITE     seq 1  payload 0004000000000000
                               2020f803000000002000000000000000
                               0420f803000000000400000000000000
                               e83cf803000000000400000000000000
                               e81cf803000000000400000000000000
                               101112131415161718191a1b1c1d1e1f
                               202122232425262728292a2b2c2d2e2f
                               01000000 01000000 01000000
peer READ_REQ  seq 2  payload 01000000000000002020f803000000002000000000000000
CP  READ_RESP  seq 1  payload 0100000000002000 1011..2f        (32 bytes, identical)
peer READ_REQ  seq 3  payload 0200000000000000e81cf803000000000400000000000000
CP  READ_RESP  seq 2  payload 0200000000000400 01000000
peer DOORBELL  seq 4  payload 00010100
```

The WRITE body is byte-identical to the `a6700_link.Write` encoding the unit test
pins (`test_golden_four_part_cp_ring_write`), so the C frame builder and the
shared codec cannot drift silently.

### 8.2 `cp-run-152-link-peer` - a refused CP-owned word

The peer sends one WRITE (space CP_RING) of `0xDEADBEEF` at PA `0x3F83CE4` (the
HIGH receive index, a CP-owned word). Model log:

```
a6700-cp-link: ERROR: WRITE PA 0x3f83ce4 len 4 is refused: the HIGH receive index (error 1); no further frame is applied
```

Peer receipt: `error_received {code 1, message "WRITE PA 0x3f83ce4 len 4 is
refused: the HIGH receive index"}`, frames in 2 (HELLO, ERROR). The ERROR body is
`0100 3b00` + 59 ASCII bytes. No byte was written: the refusal happens in the
validation pass, before any apply (source pin in the tests).

`analysis/cp-link-probe-outside` gives the same shape for a PA outside the ring
pages: `ERROR 1 "WRITE PA 0x5000000 len 4 is refused: PA is outside the CP ring
pages 0x03f80000..0x03ffffff"` (body `0100 5b00` + 91 bytes).

### 8.3 `analysis/cp-link-shadow-write` - the two memories stay separate

```
a6700-cp-link: WRITE #1 space AP(shadow) parts 1: [PA 0x403f82020 len 8] first 8 bytes: 53 48 41 44 4f 57 21 21
a6700-cp-link: READ_REQ id 1 space 0 PA 0x3f82020 len 8 -> READ_RESP #1
```

Peer frame out: `0101000000000000 2020f80304000000 08000000 00000000
534841444f572121`; the READ_RESP data is `0000000000000000`, and the peer
records `shadow_only true`.

### 8.4 `analysis/cp-link-bell-consumed2` - the guest takes INTID 290

`--mmio-stop off` (diagnostic: log and continue), peer BELL 1.5 s after HELLO,
`pmemsave 0x019CA560 32` at 6 s:

```
00000000 00000049 0000004b 0000004c 00000001 016adf80 00000400 0000004c
                ...                 ^ 0x019CA570 = 1 (snd_init_done)
```

and the boottime strings contain `PCIeIF Trigger to other chip` **and**
`PCIeIF Trigger from other chip`. Because the second string is logged only from
`0x560654`, reached only from the INTID 290 handler (`0xBD2334`) or the `P17.2`
sample, and no GPIO pin is driven by the model, the INTID 290 edge started the
CP's own link init **[O]**. The same bell at 0.2 s (before the GIC line is
configured) does not set the byte (`analysis/cp-link-bell-consumed`:
`0x019CA570 = 0`), which is why the 1.5 s delay is the receipt.

## 9. Tests

`tests/test_a6700_cp_link_transport.py` (new, 23 tests, offline): the wire
constants and role/space values against `a6700_link.py`; the CP HELLO bytes
(role 2); the golden four-part CP_RING WRITE body and the READ_REQ/READ_RESP
layouts; the BELL body and its refused shapes; that the six CP-owned offsets are
disjoint from every slot range; and C source pins for the property/default-off,
frame constants, HELLO role/only-AP, no-frame-before-HELLO, the bounded
non-blocking backlog (no `qemu_chr_fe_write_all`), the CP-ring bounds and refused
words, the separate shadow, the READ path, the INTID 290/289 bell mapping, the
machine wiring and snapshot blocker; plus the runner plumbing (default command
unchanged, `-chardev` + `cp-link=chl_2`, duplicate/`,`/`;` refusals, summary
fields, stale-socket handling).

```
$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_link_transport -q
Ran 23 tests in 0.122s
OK

$HOME/qemu-a6700-build/venv/bin/python -m unittest \
  tests.test_a6700_cp_run tests.test_a6700_cp_dmac tests.test_a6700_cp_icdt_reply \
  tests.test_a6700_link_backend tests.test_a6700_link_harness
Ran 169 tests in 38.841s
OK
```

Build: `install_machine.sh` + `ninja` in one locked shell invocation; the two
compiled objects (`sony-a6700-cp.c`, `sony-a6700.c`) built without warnings and
the binary was snapshotted as
`qemu-snapshots/qemu-system-aarch64-e11644a9`.

## 10. What is not yet proven

1. **No guest-driven bank-A/B list.** No receipt contains a
   `WRITE #... to the peer` publish or a bank-B pull: the CP stops at the
   post-`tsk_init` AIF port walk before its send threads publish, and the
   diagnostic bell run stopped before steady state. The bank routing is proven by
   source pins and by the space-AP apply receipt, not by a guest `0x300` list.
2. **Only ch 0's doorbell is proven end to end.** INTID 289 (ch 1) is wired with
   the same code but no guest-visible effect of `pcie_rc_int_hi` is observed
   here.
3. **The 1 ms bell hold is [A].** The decoded contract is edge; the hold is a
   choice that also serves a level-configured input and has no measured latency
   claim.
4. **`CP_POOL` reads are mapped to CP DRAM by [A]**; no CP-side pool window is
   decoded, and a PA outside DRAM is refused.
5. **No timing model.** Frames are synchronous with the DMA issue and the
   chardev read; real PCIe latency, doorbell edge timing and CP scheduling are
   [U]. The bell-consumed receipt shows *that* the handler runs, not when.
6. **`cp-run-150` predates the `cp_link` summary field** (section 8); its command
   and stop are the control, but the field is absent from that one summary.
7. **The harness `--side both`** is still refused: `CP_ENDPOINT_IMPLEMENTED` in
   `tools/research/a6700_link_harness.py` is untouched by this change, and no
   relay between the CP and AP machines is modelled.
8. **Two endpoint semantics need a decision in the harness milestone:** the AP
   endpoint publishes to the CP as `space CP_RING` (CP guest DRAM), while the
   CP's DMAC bank B reads the peer shadow from `space AP` frames. A middle peer
   must either relay an AP publish twice or the two sides must agree which
   memory each direction names. This record implements both spaces and claims no
   end-to-end AP<->CP message.
9. **No camera, CP boot or deployment claim.** The peer is a host test double;
   it does not run `cpapp-b.bin` and proves nothing about real silicon timing.

## 11. Next boundary

1. Wire `a6700_link_harness.py --side both`: one `SidePlan` per machine, two
   server sockets, one `Peer` per role in the middle, two shadows and two pages
   (never one merged buffer), and resolve item 8 above explicitly.
2. With the link live, drive the first guest-driven bank-A publish (kick
   `+0x128`, llp `0x011DFA00`, control `0x300`, issue `+0x010`) and assert the
   three ordered copies -> one WRITE frame -> bit 0 of `+0x4C` -> INTID 403 ->
   the ISR's W1C (the E9246 section 7 item 1 boundary).
3. Then a bank-B pull from a peer-populated shadow into CP DRAM, and the
   E9240 section 5.4 lockstep ack after the guest consumes the message.

## 12. Files

Changed or added by this work:

- `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` - `cp-link` property, the
  `CpLinkChardev` endpoint (frame parser, txq + drain timer, WRITE/READ/BELL
  paths, refused-word list), the DMAC publish hooks and the `CpDmac.link` /
  `CpDmac.peer` binding, machine wiring and the snapshot blocker.
- `tools/research/a6700_cp_run.py` - `--cp-link`, `append_cp_link`,
  `-chardev socket,id=chl_2`, stale-socket handling and the two summary fields.
- `tests/test_a6700_cp_link_transport.py` - new (23 tests).
- `docs/evidence/9254-a6700-cp-link-transport.md` - this record.
- `artifacts/a6700-boot/analysis/a6700-cp-link/peer_cp.py` (host test peer) and
  the run receipts under `cp-run-150-link-off`, `cp-run-151-link-on`,
  `cp-run-152-link-peer`, `analysis/cp-link-probe-outside`,
  `analysis/cp-link-shadow-write`, `analysis/cp-link-bell-consumed(2)`,
  `analysis/cp-link-timing` - git-ignored artifacts.

Not edited: `emulators/qemu-a6700/hw/arm/sony-a6700.c`, `tools/research/a6700_link.py`,
`tools/research/a6700_link_harness.py`, `tests/test_a6700_cp_run.py`,
`tests/test_a6700_cp_icdt_reply.py`, `tests/test_a6700_cp_dmm_reply.py`, any
shared document.
