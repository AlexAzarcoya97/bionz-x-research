# E9255 - A6700 link harness `--side both`: the host bridge as validating middle

Date: 2026-11-30. Offline host tooling plus one single-machine QEMU run:
**no camera, USB, SD or host `/dev/mem` access, no gdbstub, no monitor**. This
change implements the harness wiring E9243 section 2 and E9254 section 11 item 1
asked for: one server socket per machine, one `a6700_link.Peer` per role in the
middle, two shadows and two pages. It edits only the harness, its tests and this
record; `a6700_link.py`, the machine sources, the runners and shared documents
are untouched.

**Result.** `build_plan` now builds a `SidePlan` for each machine
(`--side cp|both`), with fresh run directories and sockets; the CP side uses
`a6700_cp_run` with the E9228 `--loader-exec` stage plus `--cp-dmac-model
--cp-link <socket>`. `--side both` starts both runners and drives a bounded,
ordered relay in this process, with explicit space/PA routing and fail-closed
refusals. Two dry-run plans are preserved. A real `--side cp` run (one QEMU)
passes all seven checks on HELLO + handshake before the CP's known AIF-walk
stop. A real two-QEMU run was **not started**: the host cannot hold the 6.02 GiB
of guest RAM both machines need (section 6).

## 1. Topology

```
--side both

harness process (owns both socket paths and harness.json)
 |-- spawn, own group   AP runner: python -m tools.research.a6700_run <dir>/ap
 |                           `-- QEMU sony-a6700, -m 4G, -icount shift=1,sleep=off
 |                               -chardev socket,id=chl,path=SOCK_AP,server=on,wait=off
 |                               -M sony-a6700,<opts>,cp-link=chl
 |-- spawn, own group   CP runner: python -m tools.research.a6700_cp_run <dir>/cp
 |                           `-- QEMU sony-a6700-cp, ~2G
 |                               -chardev socket,id=chl_2,path=SOCK_CP,server=on,wait=off
 |                               -M sony-a6700-cp,...,cp-dmac-model=on,cp-link=chl_2
 `-- bridge in this process
        AP QEMU SOCK_AP <-> Peer(role CP) [BridgeRouter] Peer(role AP) <-> CP QEMU SOCK_CP

--side cp

harness process
 |-- spawn, own group   CP runner (above)
 `-- ProtocolAPSession: Peer(role AP) on SOCK_CP
```

QEMU is the server on each socket; the bridge/session connects with the bounded
`connect_bounded` retry. The bridge handshake sends its HELLO to each machine
and receives the machine's HELLO (`Peer.send_hello` then `recv_hello`), so a
missing or wrong-role HELLO is terminal and recorded. Each machine socket keeps
its own sequence counter; the bridge assigns the next sequence of the target
socket when it forwards a frame, so a relayed frame is always in order for the
receiver.

`--side both` uses the in-process bridge regardless of `--peer`; `--side cp`
uses the in-process AP-role reference peer. The E9225 `peer.py` is a CP-role
peer for the AP machine, so it is only used by `--side ap --peer fake`. The
receipt records `peer_mode` (requested) and `effective_peer`
(`fake`/`protocol`/`protocol-ap`/`bridge`).

## 2. Routing and address translation

The wire `space` names the receiver's memory (E9241 3.4, E9254 3). The middle
checks the space and every part's PA before it sends anything; it never
remaps, merges or synthesises.

| Source machine | Frame | Space | PA | Middle action |
| --- | --- | --- | --- | --- |
| AP | `WRITE` | `CP_RING` (0) | every part inside `0x03F80000..0x03FFFFFF` | forward to CP as `WRITE` space `CP_RING`, same PA -> CP guest ring pages |
| AP | `WRITE` | `CP_RING` | any part outside that range | refuse (visible) |
| AP | `WRITE` | `AP` (1) | `0x403F8xxxx` | refuse: the AP peer-shadow side must not loop back into the AP's own DRAM |
| AP | `WRITE` | `CP_POOL` (2) | - | refuse: no decoded AP->CP pool write route |
| CP | `WRITE` | `AP` (1) | every part inside `0x403F80000..0x403FFFFFF` | forward to AP as `WRITE` space `AP`, same PA -> AP peer shadow via the AP's WRITE handling |
| CP | `WRITE` | `AP` | any part outside that range | refuse (visible) |
| CP | `WRITE` | `CP_RING` (0) | - | refuse: would loop back into the CP's own DRAM |
| CP | `WRITE` | `CP_POOL` (2) | - | refuse: no decoded CP->pool write route |
| AP | `READ_REQ` | `CP_RING` | any PA | forward to CP; the CP transport is the address authority and answers from CP DRAM or refuses the PA |
| AP | `READ_REQ` | `CP_POOL` | any PA | forward to CP; the CP transport answers from CP DRAM or refuses the PA (the AP's recorded `0x6_0000_0000` pool name reaches the receiver, never a bridge remap) |
| AP | `READ_REQ` | `AP` | - | refuse: not a CP memory space, so nothing on the CP side can serve it |
| CP | `READ_REQ` | any | - | refuse: the CP endpoint sends no `READ_REQ` (E9254 2) |
| CP | `READ_RESP` | - | - | forward to AP only when `request_id` is one outstanding AP `READ_REQ`; the request id, status and length are carried verbatim |
| AP | `READ_RESP` | - | - | refuse: nothing on the CP side issues a read |
| AP | `BELL` | - | - | forward to CP: ch 0 -> INTID 290, ch 1 -> INTID 289, edge, core 0 |
| CP | `BELL` | - | - | forward to AP: P17.4 / INTID 92 event |
| either | `ACK` | - | - | ignore: it acknowledges a frame the bridge sent |
| either | other (`RING_PUBLISH`/`RING_CONSUME`/...) | - | - | refuse: not routable in this bridge |

The decoded `ch`/`level` rules are the ones the endpoints implement: the CP
endpoint raises only INTID 290/289 as an edge and validates `ch <= 1`,
`kind in {1, 2}`, `level <= 1` (E9254 4); the AP endpoint raises P17.4 from the
CP doorbell event (9241 4.3). The bridge records the translation string on
every BELL decision.

## 3. Fail-closed rules

- A frame whose space or PA is not in the table above is refused; the refusal
  lands in `bridge.refusals` and `bridge.error`, the relay stops, and both
  runners are waited for under the harness deadline.
- The `a6700_link.Peer` state machine refuses a sequence gap, a duplicate, a
  pre-HELLO frame, a bad HELLO, a malformed frame and a peer NACK/ERROR; the
  bridge records `SequenceError`/`FrameError`/`RemoteError`/... text and stops.
  A sequence violation is a unit test (section 7).
- A `READ_REQ` is tracked by `request_id`. A duplicate id while outstanding, a
  `READ_RESP` with no outstanding id, or a read still outstanding at the end is
  refused/reported (`unserved_reads`), never answered from the wrong side and
  never fabricated. The middle routes `CP_RING`/`CP_POOL` reads by space; the
  CP transport is the address authority, so an out-of-range or undecoded PA
  reaches the receiver and its `ERROR` is the receipt (no bridge remap).
- No wait is unbounded: the handshake and the relay share the harness end
  deadline (`--connect-timeout + --qemu-timeout + 30 s`), the relay select step
  is 0.25 s, a per-frame read timeout is at most 2 s (a mid-frame timeout is
  terminal, never resynchronised), and each runner wait is bounded by the same
  end deadline. A stalled peer ends as a visible failure, not a wedged VM.
- A machine that closes its socket ends the relay with `closed_by` naming it;
  the remaining runner is waited for under the same deadline.

## 4. Exact commands

From the repository root, with `$HOME/qemu-a6700-build/venv/bin/python`:

```sh
# plan only: writes harness.json with both SidePlans, starts nothing
python -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/9255-both-dry-1 \
  --side both --dry-run

python -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/9255-cp-dry-1 \
  --side cp --dry-run

# one real CP machine (one QEMU) plus the AP-role reference peer
python -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/9255-cp-run-1 \
  --side cp --qemu-timeout 35 --connect-timeout 40
```

The CP runner command the plan builds (paths verbatim from `harness.json`):

```sh
python -m tools.research.a6700_cp_run <harness>/cp \
  --image artifacts/a6700-boot/cp-fw/cpapp-b.bin \
  --tomco artifacts/a6700-boot/cp-fw/tomco.txt \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --cores 4 --timeout 35.0 \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --no-hmp-sample \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --cp-dmac-model --cp-link <SOCK_CP>
```

The expanded `-M` string is
`sony-a6700-cp,cp-image=...,mmio-stop=on,cp-cores=4,tomco=...,backup=...,
cp-loader=on,cp-loader-exec=on,cp-pcie-ep=respond,cp-timer-irq=on,
cp-dma-window=on,cp-aif-window=on,cp-dmac-model=on,cp-link=chl_2,cp-preload=...`
and the chardev is
`socket,id=chl_2,path=<SOCK_CP>,server=on,wait=off,telnet=off`. The AP runner
command is the unchanged E9243 shape with `--cp-link <SOCK_AP>` and
`--machine-opts <AP_MACHINE_OPTS>`.

## 5. Dry-run plans

| Receipt | Side | Effective peer | Sockets | Verdict |
| --- | --- | --- | --- | --- |
| `analysis/a6700-link-harness/9255-both-dry-1/harness.json` | `both` | `bridge` | `$TMPDIR/opencode/a6700-link-harness-9255-both-dry-1.sock` and `...-cp.sock` | `dry-run` |
| `analysis/a6700-link-harness/9255-cp-dry-1/harness.json` | `cp` | `protocol-ap` | `$TMPDIR/opencode/a6700-link-harness-9255-cp-dry-1-cp.sock` | `dry-run` |

Both plans contain two entries in `commands` for `both`
(`runner`/`qemu` = AP, `cp_runner`/`cp_qemu` = CP), one CP entry plus
`cp_runner` for `cp`, `socket_cp` set for `both` and null for `cp`, no
`processes` block and no run directory. The `both` plan's `socket_cp` is the AP
socket with `-cp` before `.sock`; both paths pass the 104-byte `sun_path`
check.

## 6. The real two-machine run: not started (memory refusal)

Snapshot at 2026-11-30T03:44:31Z (`vm_stat`, page size 16384):

| Item | Pages | Bytes | GiB |
| --- | --- | --- | --- |
| free | 92,479 | 1,515,073,536 | 1.41 |
| inactive | 263,729 | 4,321,535,936 | 4.02 |
| speculative | 2,385 | 39,075,840 | 0.04 |
| purgeable | 7,433 | 121,733,120 | 0.11 |
| **optimistic reclaimable sum** | | **5,997,418,432** | **5.59** |

`hw.memsize = 17,179,869,184` (16 GiB); `vm.swapusage: total 4096.00M, used
2764.12M, free 1331.88M`; `memory_pressure` reports `System-wide memory free
percentage: 61%` (a coarse metric that counts reclaimable pages; the page
arithmetic above is the conservative bound). A concurrent 4G AP QEMU from
another session (`analysis/run-cp-dmatx1`) was resident at the snapshot and is
included in these figures.

Guest RAM alone: AP `-m 4G` = 4.00 GiB; CP `cp_ram[]` =
`0x10000000 + 0x24800000 + 0x40000000 + 0x0C000000 = 2,155,872,256 B` plus the
two 5 MiB loader windows = 2.02 GiB. **Both guests need 6.02 GiB** before any
QEMU overhead, TCG code cache, device state or macOS headroom. That already
exceeds the 5.59 GiB optimistic reclaimable sum while swap has only 1.30 GiB
free, so the harness was **not started** for `--side both`. This is the
documented refusal; the next receipt is a real both-sides run once memory (or
the machine sizes) allows it.

The single CP run above shows a second prerequisite: the CP machine reaches its
E9254 stop in about half a second of wall time. The AP machine boots a Linux
kernel first and issues bank-A publishes only after that (its 35 s wall window);
a real `both` run today would therefore very likely close the CP side before
the first AP publish and the `ap-to-cp-publish` / `cp-applied` gates would
(correctly) fail. The bridge is implemented and unit-tested; the live proof
needs the CP guest to stay past the first AP publish, which is the CP
guest-state boundary, not a harness issue.

## 7. Tests

`tests/test_a6700_link_harness.py` (updated) now covers the plan layer:
`CP_ENDPOINT_IMPLEMENTED` is true and can still refuse when forced false; the
`both` plan has two `SidePlan`s, two sockets, the AP runner and the CP runner
(`--loader-exec`, `--pcie-ep-respond`, `--cp-dmac-model`, `--no-hmp-sample`,
`--cores 4`, the E9254 `--backup` and five `--preload`s), and the CP QEMU
`-M`/`-chardev`; the `cp` plan has one side, the CP runner and one socket; the
`cp` dry-run writes a receipt; the duplicate `cp-link=` and existing-directory
refusals are unchanged.

`tests/test_a6700_link_both.py` (new, 15 tests) drives `BridgeRouter` with two
recording endpoints:

- a golden AP bank-A publish is forwarded to the CP as `space CP_RING` with the
  same three parts;
- a CP bank-A publish is forwarded to the AP as `space AP`;
- AP `WRITE` into `space AP` and CP `WRITE` into `space CP_RING` are refused
  (the loopback guards), as is an out-of-range part;
- an AP `READ_REQ` for CP DRAM reaches the CP and its `READ_RESP` returns to the
  AP; a CP_POOL read (including the AP's recorded `0x6_0000_0000` name) is
  forwarded to the CP transport, while an AP-space read, a duplicate id, a
  response without a request and a CP-originated `READ_REQ` are refused;
- `BELL` routes to the opposite machine (INTID 290/289 vs P17.4);
- `RING_PUBLISH` is refused as not routable; an unserved read is reported;
- `BridgeSession` over two `socket.socketpair()` pairs ends terminally on a
  sequence gap (`SequenceError`, `closed_by.ap = "refused a frame"`, both
  handshake roles recorded, zero forwarded frames).

```
$ $HOME/qemu-a6700-build/venv/bin/python -m unittest \
    tests.test_a6700_link tests.test_a6700_link_backend \
    tests.test_a6700_cp_link_transport tests.test_a6700_link_harness \
    tests.test_a6700_link_both -q
Ran 177 tests in 1.141s
OK
```

## 8. Real `--side cp` receipt

`analysis/a6700-link-harness/9255-cp-run-1` (git-ignored artifact): **pass,
7 of 7 checks, wall 0.5 s**.

| Observation | Value |
| --- | --- |
| CP runner | summary `exit_status` `2`, verdict `exited`, stop `read addr=0xf3511008 size=4 pc=0x00b44894` (the unchanged E9254/E9228 stop) |
| Handshake | CP `chardev opened; sending HELLO (CP role, max payload 4096)` then `handshake open (AP role, max payload 4096)`; the AP-role peer received role `CP`, max payload 4096 |
| Frames | 1 in (HELLO), 1 out (HELLO), no write/read/bell before the stop, no link error |
| Close | `peer closed the stream at a frame boundary (QEMU exit)`; the runner exited `0` |
| Checks | `runner-summary`, `cp-hello-sent`, `handshake`, `hello`, `sequence`, `no-link-error`, `peer-no-error` all ok |

This proves the new CP `SidePlan` and the AP-role reference session against the
real `sony-a6700-cp` endpoint; it is not a CP boot, a message exchange or a
camera claim.

## 9. Identities

| Item | SHA-256 |
| --- | --- |
| `tools/research/a6700_link_harness.py` | `2b61f4d24c41de231568f3c998d209ebd2eb40998ac4d69a790556d6057b5cd2` |
| `tests/test_a6700_link_harness.py` | `6dc1bf5902e6d29b0b609ec8a290137089d176f88b82388cbe4300806cbd7aa7` |
| `tests/test_a6700_link_both.py` | `f6beac14a1147baed1dd88641b3566c9a1da6e45eca71dd85c64bedb3c0be098` |
| `tools/research/a6700_link.py` (read-only codec) | `2d06040b33be933a112b9aff2e4bcbd8ff3b2242a89393a797cd37e2385d062a` |
| `tools/research/a6700_cp_run.py` (read-only) | `29d5c745e5443f2e7b033a33fce6c7e89c7fa988e8452f97e574ad602f9cf778` |
| `tools/research/a6700_run.py` (read-only) | `d6329d5c888472713a3fc5cdd450bdf40c78f6c3b489905885e4b582599bab6c` |
| QEMU (`~/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64`) | `954aa8ac134dd9637713c94631e2d8e9e87ab7fdde96ff20071ac24a86410429` |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/cp-fw/tomco.txt` | `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` | `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin` | `752c323149fa7259a9a00c2251f68d313164c645000108f72d78e9ca89d857c8` |
| `artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin` | `933093817ce63fc153225392cd4945cf5abf60be955e612b2bfb22eecae0a534` |
| `artifacts/a6700-boot/cp-fw/loader_spi.bin` | `314d372d0d2b9883c3b9dc04b40389edb3100e6d5ef529633cc427c3d0cab72e` |
| `artifacts/a6700-boot/cp-fw/MIS.bin` | `4cd3e9bc3a0a4aec4793bff77e7ca4dccdba8637212cd632cdc5ecbe550daf98` |
| `artifacts/a6700-boot/emmc-full.img` | `a35527844e76202507ba40e923e868a18f5e20bc343c027db98ccb14e0cdd36d` |

The receipt repeats these identities (`inputs`) plus the two runner and harness
hashes and the CP preload list.

## 10. What is not proven

1. **No two-machine run.** The 6.02 GiB guest-RAM requirement exceeds the
   host's optimistic reclaimable 5.59 GiB; `--side both` was planned and
   unit-tested, not executed.
2. **No AP->CP or CP->AP message on real machines.** The CP machine stops at
   `0xf3511008` within about half a second, almost certainly before the AP's
   first publish; the routing table is proven by `BridgeRouter` tests, not by a
   live exchange.
3. **No CP-side bank-A/B list.** As in E9254 10 item 1, the CP guest does not
   reach its send threads, so the bridge never sees a CP `WRITE space AP` from
   real firmware.
4. **`CP_POOL` naming is still ambiguous.** The AP receipts name the pool as
   `0x6_0000_0000`, while the CP transport accepts `[0, 0x10000000)`; the bridge
   forwards the former unchanged and the CP transport refuses it (outside CP
   DRAM), so a later bank-B receipt must settle which memory the pool names
   (E9254 10 item 4 and item 8).
5. **Timing is not modelled.** Handshake, relay and read answers are bounded
   host events; no PCIe latency, doorbell edge timing or CP scheduling claim is
   made.
6. **One ack, no steady state** remains as in E9243/E9225; the bridge forwards
   whatever the machines send and does not ack on their behalf.

## 11. Next boundary

1. A real `--side both` run on a host with >= 8 GiB free (or reduced machine
   RAM), preserving the exact two sockets and the routing table above.
2. Keep the CP guest alive past the first AP bank-A publish so the bridge can
   record AP->CP `WRITE` relocation into CP guest DRAM and the CP transport's
   own `READ_RESP`, then the E9254 section 11 item 2 lockstep ack.
3. Decide the `CP_POOL` address naming (AP `0x6_...` vs CP DRAM) with an
   identity-matched bank-B receipt before the bridge accepts either mapping.

## 12. Files

Changed by this work:

- `tools/research/a6700_link_harness.py` - two-side `build_plan`, CP runner/QEMU
  command, CP log parser, `--side cp` AP-role session, `BridgeRouter` /
  `BridgeSession` with the routing table, three validation paths and both-side
  receipts.
- `tests/test_a6700_link_harness.py` - updated plan tests (39 tests in the
  file).
- `tests/test_a6700_link_both.py` - new (15 tests).
- `docs/evidence/9255-a6700-link-both-sides.md` - this record.
- Git-ignored artifacts: `analysis/a6700-link-harness/9255-both-dry-1`,
  `9255-cp-dry-1` (dry-run plans) and `9255-cp-run-1` (the single CP run).

Not edited: `tools/research/a6700_link.py`, `tools/research/a6700_cp_run.py`,
`tools/research/a6700_run.py`, `emulators/**`, the other tests, any shared
document.

## 13. Live two-machine attempt (owner-requested follow-up)

Date: 2026-11-30. Same offline rules; no code changed for this attempt.

Command (from the repository root):

```sh
QBIN="$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-eddeb831" \
  $HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/9255-both-live-1 \
  --side both --qemu-timeout 45 --connect-timeout 45 --peer-timeout 60
```

Both side commands in `harness.json` use that one binary:
`qemu-system-aarch64-eddeb831`, SHA-256
`eddeb831ccaaa89049b739ce994223ec742f4714ba72cac1ce145a1c7ea8f68c`.

**Preconditions.** `pgrep -fl "ninja|install_machine"` was empty and
`pgrep -fl qemu-system-aarch64` was empty at 03:51:08Z after three 15 s polls.
A *foreign* CP QEMU appeared at ~03:51:14Z (pid 1934) before the harness
started; a later foreign CP QEMU (pid 2398) ran during/after teardown. They
were not killed; the monitor list shows them separately. The harness still
started both of its own machines.

**Memory.** Page size 16384, `hw.memsize` 16 GiB. The `sum` column is
free + inactive + speculative + purgeable (the optimistic reclaimable bound).

| Sample | UTC | free | inactive | sum | swap used/free | QEMU RSS (mine) |
| --- | --- | --- | --- | --- | --- | --- |
| before | 03:51:24Z | 1.446 GiB | 4.118 GiB | 5.713 GiB | 1988.88 / 1083.12 MiB | - (foreign CP 112 MiB) |
| first handshake | 03:51:25Z | 1.157 GiB | 4.213 GiB | 5.519 GiB | 1988.88 / 1083.12 MiB | AP 164,976 KB (161 MiB); CP had already stopped |
| after teardown | 03:52:09Z | 0.729 GiB | 5.219 GiB | 6.113 GiB | 1972.88 / 1099.12 MiB | none (foreign CP 112 MiB) |

Peak *observed* RSS: the AP at 164,976 KB one second after spawn. No sample
caught full boot; the AP's guest ceiling is `-m 4G` plus overhead, and the
post-teardown inactive count (5.22 GiB) is consistent with the freed AP guest
pages but is not a direct peak measurement.

**Outcome: both machines started; the run did not validate. Harness exit 1,
verdict `fail`, 3 of 12 checks failed, wall 45.5 s** (receipt
`analysis/a6700-link-harness/9255-both-live-1/harness.json`).

- Both handshakes succeeded: `{ap: {role: AP, max_payload: 4096}, cp: {role: CP,
  max_payload: 4096}}` at +0.18 s.
- The CP machine closed the stream at +0.47 s (`stream closed by the machine
  (QEMU exit)`), stop `read addr=0xf3511008 size=4 pc=0x00b44894`, runner
  `exit_status` 2.
- The bridge forwarded **0 frames** (W/R/B all 0), with no refusals and no
  unserved reads; the bridge ended on the CP close.
- The AP runner ran to `timeout after 45.0 s (killed)` (last UART guest time
  13.043681). Its model log shows `chardev closed; the peer is no longer ready`
  when the bridge dropped the AP socket at +0.47 s, and later the first bank-A
  issue:
  `a6700-pciedma: issue bank A <- q=0 (count 1)` then
  `a6700-pciedma: link REFUSE bank A q=0 cmd=0x300: the cp-link peer is not
  ready (refused #1)`.
- Failed checks: `ap-first-publish` (geometry none), `ap-to-cp-publish` (0
  forwarded), `cp-applied` (0 CP `WRITE` lines). The nine other checks
  (runner summaries, both handshakes, bridge handshake, no bridge error, no
  routing refusal, no link error, no DMA failure) passed.

**What this establishes.** Both guests do start together under macOS dynamic
memory with this snapshot, so section 6's memory refusal was conservative as a
*start* decision (the numbers there remain the sampled bound). The blocker is
guest state and teardown order: the CP reaches its AIF-walk stop in ~0.5 s and
the bridge ends on that close, which drops the AP chardev; the AP only reaches
its first bank-A publish afterwards, so the endpoint refuses it as "peer is not
ready". The next attempt must keep the CP guest (and the bridge/AP chardev)
alive until after that publish, as section 11 item 2 says.

Preserved artifacts: `9255-both-live-1/` (both run dirs, `harness.log`,
`harness.json`, `runner.out`, `cp-runner.out`) and
`9255-both-live-1-monitor/` (`memory-pre.txt`, `memory-handshake.txt`,
`memory-post.txt`, `harness.out`). No other files were changed.

### 13.1 Live attempt 2 (E9245 `--cp-aif-window2` + E9257 `--cp-aif-family 9`)

Date: 2026-11-30. Harness change: `CP_OPTION_FLAGS` now ends with
`--cp-aif-window2`, and the CP command adds `--cp-aif-family 9`; the expanded
`-M` string carries `cp-aif-window2=on,cp-aif-family=9`. The plan pins in
`tests/test_a6700_link_harness.py` assert both. Focused test set:

```
tests.test_a6700_link_harness tests.test_a6700_link_both \
tests.test_a6700_cp_link_transport tests.test_a6700_link tests.test_a6700_link_backend
Ran 177 tests in 1.172s
OK
```

Identities for this attempt (they supersede section 9 for the two changed
files): harness SHA-256
`8d7e9b1fbf0256544f45cce21a6b62025a4b1b03cad090a30e1e0cacd5885f04` (matches
`harness.json` `inputs.harness_sha256`), `tests/test_a6700_link_harness.py`
`fb71d9c413df723cdb816d373d79d90fb29b936c1434f8e48d6224a1287c690f`;
`tests/test_a6700_link_both.py` is unchanged at
`f6beac14a1147baed1dd88641b3566c9a1da6e45eca71dd85c64bedb3c0be098`.

Command (fresh directory; pinned snapshot
`qemu-system-aarch64-5ae477f3`, SHA-256
`5ae477f33170e3c079c9ba2fc023b0a21f33c9a6fb148f826347b9cf91dd327a`):

```sh
QBIN="$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-5ae477f3" \
  $HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/9255-both-live-2 \
  --side both --qemu-timeout 60 --connect-timeout 60 --peer-timeout 90
```

**Preconditions.** No QEMU at the 04:03:16Z check. A concurrent `ninja`/`ld`
build from another session (pids 5747/5763/6055) started at ~04:03:24Z, after
that check; its `ld` line appears in the pre/handshake process samples, so the
reclaimable sums below are low. It did not touch the pinned snapshot and no
repo file was changed by this attempt. No foreign QEMU was running at launch;
none was killed.

| Sample | UTC | free | inactive | sum | swap used/free | my QEMU RSS |
| --- | --- | --- | --- | --- | --- | --- |
| before | 04:03:24Z | 146.4 MiB | 4.689 GiB | 4.871 GiB | 1953.56 / 1118.44 MiB | - |
| first handshake | 04:03:25Z | 189.0 MiB | 4.668 GiB | 4.896 GiB | 1953.56 / 1118.44 MiB | AP 165,152 KB; CP already stopped |
| after teardown | 04:04:24Z | 1.751 GiB | 3.879 GiB | 5.705 GiB | 1953.56 / 1118.44 MiB | none |

**Outcome: both machines started, the run did not validate; exit 1, verdict
`fail`, 3 of 12 checks failed, wall 60.3 s** (receipt
`analysis/a6700-link-harness/9255-both-live-2/harness.json`).

- Handshakes at +0.21 s after spawn: AP role `AP`, CP role `CP`, both 4096.
- The CP closed at +0.53 s after spawn (+0.32 s after the handshake), QEMU
  `exit_status` 2. Its stop **moved** from `read addr=0xf3511008 size=4
  pc=0x00b44894` (attempt 1) to **`read addr=0xf3480010 size=4
  pc=0x007744bc`**; it still exits before link init and publishes nothing.
- Bridge counters all zero: no WRITE, READ_REQ/RESP or BELL crossed in either
  direction; no refusal, no error, no unserved read.
- The AP ran to `timeout after 60.0 s (killed)`. Its model log again shows
  `chardev closed; the peer is no longer ready` when the bridge ended on the
  CP close, then the first bank-A issue
  (`issue bank A <- q=0 (count 1)`) and the refusal
  `link REFUSE bank A q=0 cmd=0x300: the cp-link peer is not ready
  (refused #1)`.
- Same three failed checks as attempt 1: `ap-first-publish`,
  `ap-to-cp-publish`, `cp-applied`; the other nine passed.

**What changed.** The E9245/E9257 window set advanced the CP from
`0xf3511008` to `0xf3480010`, so the flags are active and the walk moved; the
new stop is the next boundary. Link init was not reached and no frame crossed.
The next attempt needs the page at `0xf3480010` (or a wider `--cp-aif-family`
set) served so the CP survives past the AIF walk, and it must still keep the
CP alive until the AP's first bank-A publish as section 11 item 2 says.

Preserved artifacts: `9255-both-live-2/` (both run dirs, `harness.json`,
`harness.log`) and `9255-both-live-2-monitor/` (`memory-pre.txt`,
`memory-handshake.txt`, `memory-post.txt`, `harness.out`). No other files were
changed.

### 13.2 Live attempt 3 (E9258/E9261/E9263/E9265 windows and the E9269 counted CamTdl port)

Date: 2026-11-30, 13:49:25Z to 13:50:55Z. Same offline rules; no camera, USB,
SD or host `/dev/mem`, no gdbstub or monitor.

**Harness change (uncommitted).** `CP_OPTION_FLAGS` gains `--cp-f348-window`,
`--cp-zpd-window`, `--cp-camtdl-window` and `--cp-tdlaif-window`; the new
`CP_CAMTDL_PORTS = 1` is passed as `--cp-camtdl-ports 1` after
`--cp-aif-family 9`. `_cp_qemu_command` mirrors the same set through
`build_cmd`. The kept flags are `--cp-aif-window`, `--cp-aif-window2`,
`--cp-aif-family 9`, `--cp-dmac-model`, `--cp-link` and the loader flags. The
`both`-plan pins in `tests/test_a6700_link_harness.py` assert each new flag and
the value `1`, and assert the ordered expanded `-M` suffix
`,cp-aif-family=9,cp-f348-window=on,cp-zpd-window=on,cp-camtdl-window=on,cp-tdlaif-window=on,cp-camtdl-ports=1,cp-dmac-model=on,cp-link=chl_2,`
(`cp-preload` follows). Focused set:

```
tests.test_a6700_link_harness tests.test_a6700_link_both \
tests.test_a6700_cp_link_transport tests.test_a6700_link tests.test_a6700_link_backend
Ran 177 tests in 1.227s
OK
```

Identities: harness `tools/research/a6700_link_harness.py` SHA-256
`52742401b83a6f7f3af49e49042f90c1c1a9e0b343a8e87be26f543f99ffb202` (equals
`harness.json` `inputs.harness_sha256`); `tests/test_a6700_link_harness.py`
`7321a7d557b2f66df80034ef734f24ecfb6d26d9269c1bac20417e9004675eab`.

**Snapshot.** `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-ee2b7c86`,
SHA-256 `ee2b7c86ba83aaa3cf4570d5da35887b95e36bbd657bccc251c691f1c55b02bb`. It is
the newest entry in that directory at launch (local mtime 14:31) and the newest
one that carries `cp-link`, `cp-f348-window`, `cp-zpd-window`,
`cp-camtdl-window`, `cp-tdlaif-window` and `cp-camtdl-ports` (string check on
the binary); it also carries the AP properties (`gpe-execute`,
`crypt-window-wait`, `sysv-clock`). It was pinned at launch and not switched
during the run. The directory was not re-listed after the run.

Command (fresh directory, one `QBIN` for both sides):

```sh
QBIN="$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-ee2b7c86" \
  $HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/9255-both-live-3 \
  --side both --qemu-timeout 60 --connect-timeout 60 --peer-timeout 90
```

**Preconditions.** No QEMU was running at 13:49:25Z. A foreign
`sony-a6700-cp` QEMU (pid 55971, not started by this run) was resident at
13:50:55Z, after my CP had exited; it was not killed and its RSS is not counted
below.

**Memory.** Page size 16384, `hw.memsize` 17,179,869,184. GiB; `sum` is
free + inactive + speculative + purgeable where all four were sampled.

| Sample | UTC | free | inactive | sum | swap used/free | AP QEMU RSS (mine) |
| --- | --- | --- | --- | --- | --- | --- |
| before (`memory-pre.txt`) | 13:49:25 | 0.145 | 3.720 | 3.960 | 1409.44 / 1662.56 MiB | - |
| handshake (`memory-timeline.txt`, speculative not sampled) | 13:49:34 | 0.070 | 3.630 | 3.751 (no spec) | 1409.44 / 1662.56 MiB | 165,584 KB |
| peak observed (last sample before the kill) | 13:50:32 | 0.060 | 3.492 | 3.611 (no spec) | 1409.44 / 1662.56 MiB | 361,440 KB |
| after teardown (fresh `vm_stat`) | 13:50:55 | 0.068 | 3.712 | 3.912 | 1409.44 / 1662.56 MiB | none of mine |

The CP QEMU exited about 0.5 s after spawn, so its RSS was never sampled. The
AP peak of 361,440 KB is the highest RSS of my own process in the 3 s sampler
(28 `vm_stat` rows). Swap did not change across the run.

**Outcome: both machines started; the run did not validate. Harness exit 1,
verdict `fail`, 3 of 12 checks failed, wall 60.4 s** (receipt
`analysis/a6700-link-harness/9255-both-live-3/harness.json`).

- Handshakes at +0.21 s after spawn: AP role `AP` and CP role `CP`, both
  max payload 4096.
- **CP stop:** `exit_status` 2, verdict `exited`, stop
  `write addr=0xf3a2f804 size=4 val=0x440 pc=0x0054017c` (`UNMAPPED`, in
  `cp/stderr.log`). The stop moved from the attempt-2 read of `0xf3480010` past
  the whole F348, ZPD, CamTdl and TdlAif window set, the AIF family and the
  first CamTdl port page `0xF3A2E804`, to the E9269 counted-port (N=1) frontier
  exactly. The CP closed the stream at +0.51 s after spawn, before any link
  init and before any frame.
- **Frames: none crossed.** Bridge counters are zero in both directions: frames
  in/out 0/0; WRITE, READ and BELL 0; no refusals, no unserved reads, no
  ignored frames, no bridge error.
- **AP:** the runner was killed at its 60.0 s timeout. Its model log shows
  `chardev closed; the peer is no longer ready` when the bridge ended on the CP
  close, then the first bank-A issue refused as
  `link REFUSE bank A q=0 cmd=0x300: the cp-link peer is not ready (refused #1)`,
  the same shape as attempts 1 and 2.
- Checks: `ap-runner-summary` (timeout after 60.0 s, killed), `cp-runner-summary`
  (2), `ap-handshake`, `cp-handshake`, `bridge-handshake`, `bridge-no-error`,
  `bridge-routes`, `no-link-error` and `no-dma-fail` passed. Failed:
  `ap-first-publish` (geometry none), `ap-to-cp-publish` (0 forwarded) and
  `cp-applied` (0 CP `WRITE` lines).

**What this establishes.** The CP machine, with the measured window set, now
reproduces the E9269 counted-port N=1 stop live (`0xF3A2F804`, PC `0x0054017C`,
value `0x440`), and the harness reaches the same handshakes as before. It does
not establish a pass: the CP guest still dies before link init, so no AP->CP
or CP->AP message was exchanged on real machines. The stop is an unmapped
write, not a status wait, and this run adds no mapping.

Preserved artifacts: `9255-both-live-3/` (both run dirs, `harness.json`,
`harness.log`, `runner.out`, `cp-runner.out`) and `9255-both-live-3-monitor/`
(`memory-pre.txt`, `memory-timeline.txt` (3 s sampler, 40 iterations),
`harness.out`). No other files were changed by this attempt, and nothing was
committed.

**Next boundary.** Serve the page at `0xF3A2F804` (the next measured CamTdl
port page of the counted `cp-camtdl-ports` order, E9269) with its own
measured receipt before any run, and keep the CP alive until the AP's first
bank-A publish (section 11 item 2). No wider window and no synthesised status
is justified by this run.

Flag rename (E9281): the harness's `--cp-tdlaif-window` (E9265) is now
`--cp-tdlaif-ports 1` (E9281); the runner refuses the old flag, and the
expansion is `cp-tdlaif-ports=1`. The attempt-3 command above is historical.
