# E9243 - A6700 AP<->CP link harness: one command, one socket, one receipt

Date: 2026-11-30. Offline host tooling only: **no camera, USB, SD or host
`/dev/mem` access, no gdbstub, no monitor**. The harness owns
[tools/research/a6700_link_harness.py](../../tools/research/a6700_link_harness.py)
and [tests/test_a6700_link_harness.py](../../tests/test_a6700_link_harness.py);
it changes no emulator C, no runner and no protocol module. The wire contract
it validates is [9242-a6700-link-protocol.md](9242-a6700-link-protocol.md) and the
AP-side endpoint is [9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md) (E9225). This
document is the harness's usage, ownership, failure modes and receipts.

## 1. What it is

A deterministic host harness that starts the AP machine (later the CP machine)
with a socket `cp-link`, runs a peer against it, validates the exchange
against the recorded contract, and writes one JSON receipt - starting nothing
else and killing only what it started. "Deterministic" here means bounded and
event-driven: every wait has an explicit deadline, QEMU runs under the
runner's own `-icount shift=1,sleep=off`, and no step of the harness sleeps on
a wall clock outside a bounded retry.

It is not a CP model, not a timing model, and not a claim that the CP firmware
would answer these frames. The fake peer remains a host test double; the
protocol peer is the reference Python state machine of
[tools/research/a6700_link.py](../../tools/research/a6700_link.py).

## 2. Topology

`--side ap` (today):

```
harness process (owns the socket path and the receipt)
 |-- spawn, own group   runner: python -m tools.research.a6700_run <dir>/ap
 |                           |-- spawn, own group  QEMU sony-a6700
 |                           |    -chardev socket,id=chl,path=SOCK,server=on,wait=off,telnet=off
 |                           |    -M sony-a6700,<opts>,cp-link=chl  (-icount, -monitor none)
 |                           +-- kills QEMU's group at --qemu-timeout, writes summary.json
 +-- peer on SOCK:  --peer fake      -> spawns artifacts/a6700-boot/analysis/a6700-link/peer.py
                                 --peer protocol -> drives a6700_link.Peer in-process
```

QEMU is the socket *server* (`server=on,wait=off`); the peer connects and
retries until the listening socket appears. The peer starts first (the
documented E9225 order), but either order works because of the bounded
connect retry.

`--side cp` / `--side both`: **pending**. The `sony-a6700-cp` machine has no
`cp-link` endpoint and `a6700_cp_run.py` has no `--cp-link` flag (E9225
section 9 next-boundary 1, knowledge-map frontier F17), so both are a clean
pre-flight refusal that starts nothing. The planned `both` topology is one
server socket per machine with the host peer in the middle - one `Peer` per
role, two shadows, two pages; merging the CP page and the AP page into one
buffer stays forbidden (E9215 8). When the CP endpoint lands, add a
`SidePlan` per side and flip `CP_ENDPOINT_IMPLEMENTED`.

## 3. Usage

From the repository root:

```sh
# plan only: writes harness.json with the exact commands, starts nothing
python3 -m tools.research.a6700_link_harness <fresh-dir> --dry-run

# the AP-only proof run with the fake peer (defaults shown)
python3 -m tools.research.a6700_link_harness <fresh-dir> \
  [--side ap] [--peer fake] [--qemu-timeout 35] [--connect-timeout 40] \
  [--peer-timeout 70] [--machine-opts <AP_MACHINE_OPTS>] [--socket PATH]

# same machine, reference state machine as the peer
python3 -m tools.research.a6700_link_harness <fresh-dir> --peer protocol
```

The harness directory must not exist (the runner refuses reused run
directories; the harness refuses reused harness directories the same way).
Its contents after a run:

| File | Owner |
| --- | --- |
| `harness.json` | the harness receipt (section 7) |
| `harness.log` | timestamped harness lines |
| `ap/` | the `a6700_run` run directory (`summary.json`, `model.log`, `uart0.log`, `gates.json`, `emmc.qcow2` overlay) |
| `runner.out` | the runner subprocess's stdout/stderr |
| `peer.json`, `peer.log`, `peer.out` | fake mode only: the peer's receipt, log and process output |

Default socket: `$TMPDIR/opencode/a6700-link-harness-<dir-name>.sock`. A
repository-internal socket path can exceed the macOS `sun_path` limit (104
bytes), so the default lives in the approved temp directory, and any
over-long path - default or `--socket` - is refused before anything starts.

## 4. Ownership and kill rules

- The harness spawns exactly two children at most (peer, runner), each with
  `start_new_session=True` so each leads its own process group. It kills with
  `os.killpg(child_pid)` and a bounded `wait` - never by name, never by
  pattern, never a group it did not create.
- QEMU is the runner's own child in the runner's own group chain: the runner
  kills it at `--qemu-timeout` and writes `summary.json`. The harness waits
  for the runner (bounded), and only if the runner does not exit before the
  harness deadline (`connect + qemu + 30 s`) does it kill the runner's group
  and record loudly that QEMU may still be running with the run directory
  named in the receipt.
- The fake peer normally exits on its own within a second of the QEMU kill
  (socket EOF -> it writes `peer.json`). If it is still alive
  `PEER_EXIT_WAIT_S` (10 s) after the runner exits, the harness kills its
  group and records that the receipt may be incomplete.
- The socket path is unlinked before the run (a stale entry that is not a
  socket or a regular file is a refusal, not an overwrite) and after the run
  (best effort; the path is the harness's own).
- No gdbstub: the harness passes only runner flags that exist, and the
  expanded QEMU command (recorded in the receipt and checked by the tests)
  carries `-monitor none`, no `-s`, no `-gdb`.

## 5. Validation gates

The receipt's `validation` list - the run passes only if every check is ok:

| Check | Evidence |
| --- | --- |
| `runner-summary` | the runner completed and wrote `summary.json` (`exit_status`) |
| `handshake` | the AP endpoint logged `handshake open (CP role, max payload ...)` |
| `hello` | fake: peer `hellos == 1`; protocol: remote HELLO role `AP` |
| `sequence` | fake: the peer's log tail is a documented ending; protocol: `a6700_link.Peer` validated `expected == received` on every frame |
| `first-publish` | the first bank-A publish is 3 parts (32/4/4) at a real slot, the LOW tail word `+0x4` and the LOW flag word `+0x1CE8` of one AP-produced CP ring window (geometry from `model.log`, both modes) |
| `peer-frames` | protocol only: the session's first WRITE passed the same geometry peer-side |
| `ack-applied` | the AP applied the derived ack shape: descriptor echo at `ap_page+0x20`, LOW tail `ap_page+0x4` = 1, LOW flag `ap_page+0x1CE8` = 1 |
| `bell-raised` | one `BELL ch 0 kind 1 level 1 -> P17.4` |
| `no-link-error` | zero `a6700-cp-link: ERROR:` lines |
| `no-dma-fail` | zero `PCIeDMAC transfer fail` lines in `uart0.log` |
| `peer-receipt` / `peer-acks` | fake: `hellos 1, acked_first_publish true, bad_writes 0, error_received null`; protocol: the session acked, rang the bell and holds no error |

Extra evidence recorded, never gated: the first WRITE's decoded descriptor
and its byte comparison with the golden 112-byte frame of
9241-a6700-cp-link-ap.md 5.5 (protocol mode), the peer's frame counts, and the
`model.log` parse (publish/applied/bell/error counts).

## 6. Failure modes

| Mode | Behavior | Exit |
| --- | --- | --- |
| `--side cp|both` | clean refusal: `the sony-a6700-cp machine has no cp-link endpoint yet (E9225 section 9 ...)`, nothing started | 2 |
| missing input (QEMU, eMMC, fake-peer script), over-long socket, existing harness directory, `cp-link=` in `--machine-opts`, non-positive timeout | pre-flight refusal, nothing started | 2 |
| peer never connects before `--connect-timeout` | run aborted, everything killed, refusal recorded | 1 |
| protocol session: bad HELLO, same role, sequence gap/duplicate, malformed frame, publish outside the ring geometry | the `Peer` refusal is terminal, recorded in `peer.error`, everything killed | 1 |
| fake peer refused a frame (NACK/ERROR/bad magic in its log tail) | `sequence` and/or `peer-receipt` fail with the tail line recorded | 1 |
| runner wedged past the harness deadline | runner group killed, loud `failures` entry, QEMU may still run (directory named) | 1 |
| any unexpected harness exception | traceback recorded, children killed, receipt still written | 1 |
| interrupted (Ctrl-C) | children killed in the `finally`, receipt written with the interruption | 1 |

## 7. Receipt schema

`harness.json` (schema `a6700-link-harness/1`) holds: the verdict
(`pass`/`fail`/`dry-run`); side, peer mode, machine opts and the three
timeouts; the exact `runner`/`peer`/`qemu` commands; input identities
(QEMU binary + SHA-256, peer script + SHA-256, `a6700_link.py`/`a6700_run.py`
SHA-256, the harness module's own SHA-256, eMMC path and size); process rows
(name, pid, killed, returncode); the AP block (the runner's full
`summary.json`, the parsed `model.log`, the UART transfer-fail count); the
peer block (fake receipt + log-tail classification, or the protocol session
summary); the validation list; and `failures`. The fake peer's own receipt
(`peer.json`) and the runner's `summary.json` remain in place beside it.

## 8. The AP-only receipts

All runs below were made on 2026-11-30 with the default options, from the
repository root, and are preserved under
`artifacts/a6700-boot/analysis/a6700-link-harness/` (git-ignored artifacts;
`harness.json` is the receipt).

Identities shared by the runs below:

| Item | Identity |
| --- | --- |
| QEMU binary | `~/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64`, SHA-256 `b0acf69a0567743152d30bc840e5201f09c2f0b84bc369b58d533c0b8a0cca12` (re-signed build; machine source `emulators/qemu-a6700/hw/arm/sony-a6700.c`, SHA-256 `aa21cf3cc016068e5ec3d03acbb14becdbfd75092525abc042d61974ba53ffad`) |
| Protocol module | `tools/research/a6700_link.py`, SHA-256 `1b7b6deb4f8298e275fcecc9de2e45dcd7ef6be4c66d26624a353ec3b1a7a2d3` (the revision 9241-a6700-cp-link-ap.md 5.1 calls the current extension) |
| Runner | `tools/research/a6700_run.py`, SHA-256 `d6329d5c888472713a3fc5cdd450bdf40c78f6c3b489905885e4b582599bab6c` (unchanged since E9225) |
| Harness | `tools/research/a6700_link_harness.py`, SHA-256 `1417d6e1c4f08c126ecb287075302c09e4538dd77b97721fc6c10b8d5084f560` |
| Machine opts | `gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,cp-stub=on,pcie-ep=on,pciedma=on,crypt-window-wait=on` |
| Socket | `$TMPDIR/opencode/a6700-link-harness-<run-name>.sock` (unlinked at the end of each run) |
| Boot inputs | the E9225 identities (`vmlinux.bin bf878384...`, `cxd90057.dtb c5735ad9...`, `initrd.img 76e56da1...`, `emmc-full.img a3552784...`, `Backup.bin 63a1f044...`, `av-cam.bin d31bdf03...`); the fresh `emmc.qcow2` overlay is inside each `ap/` |

### 8.1 `run-ap-fake-1` - AP only, fake peer (the proof run)

```
python3 -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/run-ap-fake-1
```

Fake peer script: `artifacts/a6700-boot/analysis/a6700-link/peer.py`, SHA-256
`aaa55a814d798e39c83cdace85c08ddacbe44f14f11badf63cebc3121d02673f`. This is a
**later revision than E9225's** (`015ca892...`): its own workstream extended
it to publish one CP->AP message into the AP HIGH window and to serve only the
matching bank-B pull. The harness treats the script as an external input, and
this run therefore exercised that newer behaviour as well.

Result: **pass, 10 of 10 checks, wall 35.6 s.**

| Observation | Value |
| --- | --- |
| Runner | exit 0; QEMU `timeout after 35.0 s (killed)`; last UART guest time `11.502022` |
| Handshake | `chardev opened; sending HELLO (AP role, max payload 4096)` then `handshake open (CP role, max payload 4096)` |
| First bank-A publish | parts `0x3f82020/32`, `0x3f82004/4`, `0x3f83ce8/4` - geometry ok, HIGH window, slot 0; the applied ack echo carries the request descriptor `payload_pa 0x4081FF8C0, len 0x60, dst 0x92A208FC, src 0xA5A5A5A5`, with `+0x14` zeroed by the ack |
| Ack applied | `WRITE #1 space AP parts 3: [PA 0x403f80020 len 32] [PA 0x403f80004 len 4] [PA 0x403f81ce8 len 4]`, then `BELL ch 0 ... (bell 1)` |
| CP->AP message applied | the peer's HIGH-window publish `0x403f82020/32, 0x403f82004/4, 0x403f83ce8/4` and a second bell |
| Bank-B pull | the peer logged `READ_REQ id 1 space 2 PA 0x600000000 len 8 matches the published message -> READ_RESP ...` and `reads_served: 1` - a harness-proved end-to-end `READ_REQ`/`READ_RESP` through the chardev endpoint (E9225 6.2 had `reads_served 0`) |
| Wire counts | 26 bank-A HIGH publishes + 1 LOW-window receive-ack = 27 bank-A WRITE frames reached the peer in the 35 s window (E9229 §3; the E9225 count); the peer's `frames 34` counts both directions (27 WRITE + the AP HELLO received, plus its HELLO, ack, message WRITE, two BELLs and READ_RESP sent) |
| `model.log` counts | 16 publishes recorded, 2 applied, 2 bells, 0 errors (the gate watcher polls every 0.5 s, so the SIGKILL can lag the peer's frame count; the sequences that land are contiguous from 1) |
| UART | 0 `PCIeDMAC transfer fail` |
| Peer receipt | `hellos 1`, `acked_first_publish true`, `bad_writes 0`, `error_received null`, `frames 34`, `reads_served 1`, exit 1 (the documented disconnect ending; its log tail `refused/closed: peer disconnected` is classified ok) |

### 8.2 `run-ap-protocol-1` - AP only, reference protocol peer

```
python3 -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/run-ap-protocol-1 \
  --peer protocol
```

No peer subprocess: the harness connected to the QEMU server socket and drove
`a6700_link.Peer` as the CP role against the C endpoint.

Result: **pass, 11 of 11 checks, wall 35.6 s.**

| Observation | Value |
| --- | --- |
| Session | connected; AP HELLO role `AP` max payload 4096; CP HELLO sent; link open |
| Frames | 27 received (1 HELLO + 26 WRITE, every one sequence-validated by the `Peer`), 3 sent (HELLO, ack WRITE, BELL); no session error; clean close at a frame boundary at the QEMU kill |
| First WRITE | **byte-identical to the golden 112-byte frame** (`matches_golden: true`): parts `0x3f82020/32, 0x3f82004/4, 0x3f83ce8/4`, descriptor `payload_pa 0x4081FF8C0, len 0x60, dst 0x92A208FC, src 0xA5A5A5A5, status 1, waiter 0` |
| Ack + bell | the session's ack (`0x403f80020/32` echo with status zeroed, `0x403f80004/4 = 1`, `0x403f81ce8/4 = 1`) was applied by the AP (`WRITE #1 space AP parts 3: [PA 0x403f80020 len 32] ...`), and one `BELL ch 0 ... (bell 1)` raised P17.4 |
| `model.log` | 16 publishes recorded, 1 applied, 1 bell, 0 errors; last UART guest time `11.863876`; 0 `PCIeDMAC transfer fail` |

This run closes the [U] of E9225 8.1: the Python `Peer` state machine has
now been driven against the C endpoint end to end (handshake, strict sequence,
26 publish frames, the ack and the bell), not just used as a codec. The
protocol session does **not** answer a `READ_REQ` (this run saw none): serving
reads needs a CP-side model, and fabricating one would hide the missing
endpoint. The fake peer stays the only serving test double.

### 8.3 `run-ap-fail-1` - the fail-closed mode

```
python3 -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/run-ap-fail-1 \
  --machine-opts gpio-model=on,cp-stub=off,pcie-ep=on,pciedma=on
```

QEMU refused the machine at init (`cp-link requires cp-stub=on: the P17.4
doorbell (INTID 92) and the AP-page allow-list belong to the GPIO-backed CP
stub`, in `ap/run.out`), the runner exited 1, and the harness failed closed:
**fail, 7 of 10 checks, wall 10.7 s, exit 1.** The never-connected peer was
killed by the harness 10 s after the runner exit (`peer_exit: killed after the
runner exit (receipt may be incomplete)`; the process row records
`killed: true, returncode: -9`), the socket was removed, and `harness.json`
still holds the refusal evidence: `handshake: None`, `first-publish: none`,
`peer-receipt: hellos=None ...` (no `peer.json` was written because the peer
never completed a connection). No process the harness did not start was
touched.

## 9. Limits

1. **Host-only.** No run here boots the CP or claims the CP firmware answers
   anything; the peers are host test doubles (section 1).
2. **`model.log` lags the wire.** The gate watcher copies model lines every
   0.5 s and QEMU is SIGKILLed at the wall timeout, so `model.log` can hold
   fewer publishes than the peer counted (16 recorded vs 26-27 WRITE frames on
   the wire in the passing runs). The harness uses `model.log` for shape and
   order, never for totals.
3. **Run-dependent guest bytes.** The first publish's descriptor payload PA
   is the AP's own request pointer, not a harness constant; E9214 measured
   placement differences between boots, and the harness therefore gates only
   the frame geometry and the ack shape while recording the descriptor and the
   golden-frame comparison per run. Both preserved passing runs happened to
   carry the golden placement `0x4081FF8C0`.
4. **One ack, no steady state.** Like E9225, both peers ack only the first
   publish, so the AP ring fills; the 61-slot bound and repeated acks are not
   measured by the harness.
5. **A stalled peer blocks the VM** (the endpoint writes synchronously in the
   main loop); the harness's bounded deadlines turn that into a visible
   failure, not a hang.
6. **A wedged runner is a named leak risk.** If the runner never exits, the
   harness kills its group and says in the receipt that QEMU may still be
   running; it will not pattern-kill a process it did not start.
7. **Protocol session receive steps are 2 s.** A timeout in the middle of a
   frame would drop partial bytes; the next read then fails closed on the
   header check and the refusal is recorded (it did not occur in either
   receipt).

## 10. Files

Owned by this work: `tools/research/a6700_link_harness.py` (new),
`tests/test_a6700_link_harness.py` (new, 37 offline tests), this document,
and the preserved receipts under
`artifacts/a6700-boot/analysis/a6700-link-harness/`
(`run-ap-fake-1`, `run-ap-protocol-1`, `run-ap-fail-1`). Not edited:
`a6700_link.py`, `a6700_run.py`, `a6700_cp_run.py`, the fake peer script, the
emulator C and any other document.
