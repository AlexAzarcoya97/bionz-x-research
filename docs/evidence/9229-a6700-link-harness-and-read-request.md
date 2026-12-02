# E9229 - ILCE-6700 link harness: one command, one socket, one fail-closed receipt; the reference `a6700_link.Peer` agrees with the C endpoint end to end and a bank-B pull completes

Date: 2026-11-30. Offline host tooling and QEMU 10.0.0 (`sony-a6700`) only: no
camera, USB, SD or host `/dev/mem` access. Every QEMU run below is
observer-free (no gdbstub, no monitor, no stepping; E9211 rule). Follows
[E9225](9225-a6700-cp-link-ap-loopback.md), whose AP-side `cp-link` endpoint
this harness drives; the wire contract is
[9242-a6700-link-protocol.md](9242-a6700-link-protocol.md), the endpoint contract
is [9241-a6700-cp-link-ap.md](9241-a6700-cp-link-ap.md), and the harness usage
document (written by the same work) is
[9243-a6700-link-harness.md](9243-a6700-link-harness.md). Labels: **[O]**
observed in bytes, machine source, guest memory or a recorded model/peer/harness
log; **[I]** inference from [O] facts; **[A]** a chosen value; **[U]** unknown.

Scope: a **host harness layer**, not a machine change. `sony-a6700.c`, the
runners, `a6700_link.py` and the fake peer script are read-only inputs here;
no emulator C, no runner and no protocol module was edited by this work. The
CP side of the link is still absent and this record does not change that.

## 1. Inputs and receipts

| Item | Identity |
| --- | --- |
| `tools/research/a6700_link_harness.py` (new, the harness) | SHA-256 `1417d6e1c4f08c126ecb287075302c09e4538dd77b97721fc6c10b8d5084f560` |
| `tests/test_a6700_link_harness.py` (new, 37 offline tests) | SHA-256 `9ef5913cc7afc2dd22abd33cacc4fa2e7087d5f43815d51d93378657742cb7c7` |
| `docs/evidence/9243-a6700-link-harness.md` (new, usage/topology/receipts) | SHA-256 `005883e92d55e22177f067f78c3d67b75e1ddb9d2ad1050ac67e6d10568305b7` |
| `tools/research/a6700_link.py` (read-only input; the protocol Peer) | SHA-256 `1b7b6deb4f8298e275fcecc9de2e45dcd7ef6be4c66d26624a353ec3b1a7a2d3` (the revision E9225 7.1 calls the current extension; unchanged by this work) |
| `tools/research/a6700_run.py` (read-only input; AP start path) | SHA-256 `d6329d5c888472713a3fc5cdd450bdf40c78f6c3b489905885e4b582599bab6c` (unchanged since E9225) |
| Fake peer `artifacts/a6700-boot/analysis/a6700-link/peer.py` (**at run time**) | SHA-256 `aaa55a814d798e39c83cdace85c08ddacbe44f14f11badf63cebc3121d02673f`, pinned per run in each `harness.json` (`inputs.peer_script_sha256`). This is a **later revision than E9225's** (`015ca892…`): its own workstream extended it to publish one CP->AP message and to serve only the matching bank-B pull. By the time this record was written the working tree had moved again (`6f7e86cc…`, the `a6700-link-badread` probes); the harness records the hash per run for exactly this reason. **[O]** |
| QEMU binary used by every receipt below | `~/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64`, SHA-256 `b0acf69a0567743152d30bc840e5201f09c2f0b84bc369b58d533c0b8a0cca12` (re-signed build). Machine source `emulators/qemu-a6700/hw/arm/sony-a6700.c`, SHA-256 `aa21cf3cc016068e5ec3d03acbb14becdbfd75092525abc042d61974ba53ffad` - **not** E9225's `0be8a39a…`; the machine file is owned by another workstream and changed after E9225. The observable link behaviour is unchanged (same HELLO/publish/ack/BELL shapes, same fail-closed refusal wording), which is an [O] comparison of the two receipts, not a claim about what changed inside the file. **[O]** |
| Boot inputs (re-verified at record time, identical to E9225) | `vmlinux.bin bf878384…b16da`, `cxd90057.dtb c5735ad9…ad280`, `initrd.img 76e56da1…a19`, `emmc-full.img a35527844e76202507ba40e923e868a18f5e20bc343c027db98ccb14e0cdd36d`, `Backup.bin 63a1f044…25823`, `av-cam.bin d31bdf03…80ad` |
| Run directories (git-ignored artifacts, preserved) | `artifacts/a6700-boot/analysis/a6700-link-harness/run-ap-fake-1`, `run-ap-protocol-1`, `run-ap-fail-1`; each holds `harness.json` (the harness receipt), `harness.log`, `runner.out`, the full `ap/` runner directory (`summary.json`, `model.log`, `uart0.log`, `gates.json`, fresh `emmc.qcow2` overlay) and, in fake mode, `peer.json`/`peer.log`/`peer.out` |

Run times (local): `run-ap-fail-1` 02:33:20 (10.7 s), `run-ap-fake-1` 02:33:35
(35.6 s), `run-ap-protocol-1` 02:34:11 (35.6 s). All three used the harness
SHA `1417d6e1…` above. Reproduction: the exact commands are section 3/4/5
here and [9243-a6700-link-harness.md](9243-a6700-link-harness.md) 8; each run
needs a fresh harness directory (existing directories are refused).

## 2. What the harness is

`python -m tools.research.a6700_link_harness <fresh-dir> [--side ap|cp|both]
[--peer fake|protocol] [--machine-opts …] [--socket PATH] [--qemu-timeout 35]
[--connect-timeout 40] [--peer-timeout 70] [--dry-run]`.

- **Topology [A]**: the harness owns one run directory and one UNIX socket
  path (default `$TMPDIR/opencode/a6700-link-harness-<dir>.sock`; over-long
  paths are refused before anything starts). It spawns at most two children,
  each in its own process group: the runner (`python -m
  tools.research.a6700_run <dir>/ap --cp-link SOCK --timeout 35
  --keep-big-logs`) and - in `--peer fake` mode - the artifacts peer script.
  QEMU is the socket server (`server=on,wait=off`); the peer connects with a
  bounded retry. `--peer protocol` spawns no peer process: the harness drives
  `a6700_link.Peer` as the CP role in its own process.
- **Ownership [A]**: kills are `os.killpg` on the harness's own children only;
  QEMU belongs to the runner, which kills it at its own timeout; a stale peer
  is killed 10 s after the runner exits; the socket path is unlinked before
  and after the run. No process is ever signalled by name or pattern.
- **Fail-closed [A]**: `--side cp|both` is a clean refusal (the
  `sony-a6700-cp` machine has no `cp-link` endpoint; E9225 section 9
  next-boundary 1, map frontier F17) that starts nothing. Pre-flight refusals
  (missing QEMU/eMMC/peer script, existing directory, `cp-link=` inside
  `--machine-opts`, non-positive timeouts) exit 2; validation failures exit 1;
  the receipt is written on every path, including interrupts.
- **No observers [A]**: the harness passes only runner flags; the expanded
  QEMU command (recorded in each receipt, asserted by the tests) carries
  `-monitor none`, no `-s`, no `-gdb`, and the runner's `-icount
  shift=1,sleep=off`.
- **Validation [A]**: ten checks in fake mode, eleven in protocol mode
  (section 6 of the usage document): runner summary, handshake, HELLO
  identity, sequence, first-publish geometry, ack applied, bell raised, no
  link ERROR, no `PCIeDMAC transfer fail`, the peer receipt (fake) or the
  session summary (protocol, plus a peer-side frame check). Everything else -
  the decoded descriptor, the golden-frame byte comparison, frame counts - is
  recorded, never gated.

## 3. Receipt 1 - `run-ap-fake-1` (AP only, fake peer, the proof run)

```
python3 -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/run-ap-fake-1
```

Defaults: machine opts `gpe-execute=on,gpe-draw=on,hwtimer-irq=on,
sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,cp-stub=on,
pcie-ep=on,pciedma=on,crypt-window-wait=on` (the E9225 5.2 set), qemu timeout
35 s, connect timeout 40 s, peer timeout 70 s. Result: **pass, 10 of 10
checks, wall 35.6 s, exit 0.** The runner exited 0 with QEMU
`timeout after 35.0 s (killed)`, last UART guest time `11.502022`, gate
`dma-copy` reached; the peer exited 1 with the documented disconnect tail
`refused/closed: peer disconnected` ([O], E9225 4.3 classifies this ending).

| Observation | Value (**[O]** unless labelled) |
| --- | --- |
| Handshake | `chardev opened; sending HELLO (AP role, max payload 4096)`; `handshake open (CP role, max payload 4096)` |
| First bank-A publish | parts `0x3f82020/32`, `0x3f82004/4`, `0x3f83ce8/4`: geometry ok (CP page 0, ch 0, mode 0, HIGH window, slot 0); the applied ack echo carries the request descriptor `payload_pa 0x4081FF8C0, len 0x60, dst 0x92A208FC, src 0xA5A5A5A5` with `+0x14` zeroed by the ack |
| Ack applied + bell | `WRITE #1 space AP parts 3: [PA 0x403f80020 len 32] [PA 0x403f80004 len 4] [PA 0x403f81ce8 len 4]`; `BELL ch 0 kind 1 level 1 -> P17.4 (bell 1)` |
| CP->AP message applied | the peer's HIGH-window publish `0x403f82020/32, 0x403f82004/4, 0x403f83ce8/4`, then a second bell |
| **Bank-B pull (new)** | the full deferred chain in `ap/model.log`: `issue bank B <- q=0 (count 15)` → `READ_REQ id 1 space 2 PA 0x600000000 len 8 -> peer` → `link bank B pull id 1 q=0 len 0x8 awaiting READ_RESP` → `READ_RESP id 1 status 0 len 8 (read 1)` → **`READ_RESP id 1 -> AP DRAM 0x4081fd140 len 8; bank B done bit 0; first 8 bytes: 01 00 70 a6 00 00 00 00`** |
| Pull identity | peer `read_reqs: [{id 1, space 2 (CP_POOL), pa 0x600000000, len 8, matched: true}]`, `reads_served 1`, `bad_reads_served 0`; message bytes `010070a600000000` (SHA-256 `81ce8855179ee2c48c31d43f697a9c857190ec33e45e27974a1af5282141427c`), `dst 0x90A67001`, `src 0x8A670002` |
| Receive-ack | after the pull the AP published one 3-part WRITE into the CP page LOW window slot 0 (`0x3f80020/32, 0x3f80004/4, 0x3f81ce8/4`); the peer counted `receive_acks_seen: 1`. The "receive-ack" naming follows the peer workstream's counter and the E9215 ack shape; its window semantics are the CP-page contract's business, not this record's. **[I]** for the naming, **[O]** for the bytes |
| Wire census | 27 WRITE frames reached the peer: **26 bank-A HIGH-window publishes + the 1 LOW-window receive-ack**; `frames 34` in the peer receipt counts both directions (27 WRITE + 1 AP HELLO received, plus its HELLO, ack WRITE, message WRITE, two BELLs and READ_RESP sent) |
| `model.log` counts | 16 publishes recorded (15 HIGH + the LOW receive-ack), 2 applied, 2 bells, 0 `a6700-cp-link: ERROR:` lines; sequences contiguous from 1 |
| UART | 0 `PCIeDMAC transfer fail` in `uart0.log` |
| Peer receipt | `hellos 1`, `acked_first_publish true`, `bad_writes 0`, `error_received null`, `bells_sent 2`, `frames 34`, `reads_served 1`, `status 1` |
| Processes | runner exit 0 (not killed), peer exit 1 on its own (not killed); both pids gone after the run; socket removed |

The bank-B row is the substantive addition: E9225 6.2 recorded
`reads_served 0` and "no QEMU run has yet exercised a bank-B pull end to end".
Here the AP issued the pull, the frames crossed the link, the machine wrote
the answered bytes into AP DRAM (`0x4081FD140`, matching the peer's message
bytes) **and latched the bank-B done bit** before the wall timeout. What
remains **[U]** is the same class as E9225 8.4 for the bell: no dump proves
the guest's own handler consumed the done bit and INTID 198.

## 4. Receipt 2 - `run-ap-protocol-1` (AP only, the reference protocol peer)

```
python3 -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/run-ap-protocol-1 \
  --peer protocol
```

Same machine and defaults; no peer subprocess - the harness connected to the
QEMU server socket and drove `tools.research.a6700_link.Peer` (CP role)
against the C endpoint. Result: **pass, 11 of 11 checks, wall 35.6 s, exit 0.**
Runner: QEMU `timeout after 35.0 s (killed)`, last UART `11.863876`, gate
`dma-copy` reached.

| Observation | Value (**[O]**) |
| --- | --- |
| Handshake | AP HELLO role `AP`, max payload 4096 received first (the C endpoint sends on chardev open); CP HELLO sent; link open |
| Frames | 27 received (1 HELLO + 26 WRITE), **every one sequence-validated by the reference `Peer` state machine** (`expected == received`, terminal on any violation); 3 sent (HELLO, ack WRITE, BELL); no session error; clean close at a frame boundary at the QEMU kill |
| First WRITE | **byte-identical to the golden 112-byte frame** of E9225 4.1 / 9241-a6700-cp-link-ap.md 5.5 (`matches_golden: true`; re-encoded with the module's codec and compared): parts `0x3f82020/32, 0x3f82004/4, 0x3f83ce8/4`, descriptor `payload_pa 0x4081FF8C0, len 0x60, dst 0x92A208FC, src 0xA5A5A5A5, status 1, waiter 0`, sequence 1 |
| Ack + bell | the session's ack (`0x403f80020/32` descriptor echo with `+0x14` zeroed, `0x403f80004/4 = 1`, `0x403f81ce8/4 = 1`) was applied by the AP (`WRITE #1 space AP parts 3: [PA 0x403f80020 len 32] …`), and one `BELL ch 0 … (bell 1)` raised P17.4 |
| `model.log` | 16 publishes recorded, 1 applied, 1 bell, 0 errors; 0 `PCIeDMAC transfer fail` |
| READ_REQ | none received (`read_reqs_received 0`); the session never answers one - serving reads needs a CP-side model, and fabricating one would hide the missing endpoint. **[A]** fail-closed choice |

This closes the **[U]** of E9225 8.1: "its `Peer` state machine has not been
driven against the C endpoint, so sequence/ownership agreement beyond the
codec is [U]". Agreement is now demonstrated end to end - handshake, strict
per-direction sequence across 27 frames, 26 publish geometries, the ack
applied by the AP, the bell - not just as a codec round-trip on one captured
frame.

## 5. Receipt 3 - `run-ap-fail-1` (the fail-closed mode)

```
python3 -m tools.research.a6700_link_harness \
  artifacts/a6700-boot/analysis/a6700-link-harness/run-ap-fail-1 \
  --machine-opts gpio-model=on,cp-stub=off,pcie-ep=on,pciedma=on
```

QEMU refused the machine at init (**[O]**, `ap/run.out`):
`cp-link requires cp-stub=on: the P17.4 doorbell (INTID 92) and the AP-page
allow-list belong to the GPIO-backed CP stub`. The runner exited 1 and the
harness failed closed: **fail, 7 of 10 checks, wall 10.7 s, exit 1.** The
failed checks are `handshake`, `hello`, `sequence`, `first-publish`,
`ack-applied`, `bell-raised`, `peer-receipt`, each with its `None`/empty
evidence recorded. The never-connected peer was killed by the harness 10 s
after the runner exit - the receipt's process row records
`{name: peer, killed: true, returncode: -9}` and
`peer_exit: killed after the runner exit (receipt may be incomplete)`; no
`peer.json` exists because the peer never completed a connection. The socket
was removed, the receipt was still written, and no process the harness did not
start was touched.

## 6. Tests

```
python3 -m unittest tests.test_a6700_link_harness -q     # Ran 37 tests ... OK
~/qemu-a6700-build/venv/bin/python -m unittest \
  tests.test_a6700_link_harness tests.test_a6700_link \
  tests.test_a6700_link_backend tests.test_a6700_run \
  tests.test_a6700_cp_run -q                             # Ran 188 tests ... OK
```

The 37 new tests are offline (no QEMU): plan/command building and the
observer-free expanded QEMU argv; the CP-absent refusal; socket preparation
and the bounded connect; process cleanup (own groups, targeted-kill receipt
honesty); `model.log` parsing against the recorded E9225 line formats,
including the real `run-cp-link-5/model.log` when present; the publish
geometry accept/refuse table; the protocol session driven against an
in-process `a6700_link.Peer` AP endpoint (handshake, ack + bell, sequence
gap, same-role HELLO, bad geometry); the dry-run receipt; the golden-frame
decode/re-encode. The 188-test run is the focused set at the tree's current
revisions (other workstreams were editing their own test files concurrently).
No full-suite count is claimed for this record.

## 7. What this closes in E9225, and what stays open

Closes, with receipts:

1. **E9225 8.1 (limit 1)** - the Python `Peer` is now proven against the C
   endpoint end to end (`run-ap-protocol-1`, section 4).
2. **E9225 8.2 and 9241-a6700-cp-link-ap.md 6 item 2** - a bank-B pull is exercised
   end to end in QEMU: issue, `READ_REQ`, matching `READ_RESP`, bytes in AP
   DRAM, done bit latched (`run-ap-fake-1`, section 3). The enabling peer.py
   revision is another workstream's; this record proves the exchange, not
   that script.

Still open (unchanged from E9225):

- **8.3** steady-state acking, the 61-outstanding bound and the guest's ack
  consumption (both peers ack only the first publish; the AP ring fills).
- **8.4** the guest-side consumption proofs: no dump shows the INTID 92
  handler consuming the bell's ack, or the bank-B done bit and INTID 198
  being consumed. Both stay **[U]** here too.
- **8.7 / section 9** the CP-side endpoint; every CP boot claim stays absent.

## 8. Limits

1. **Host-only.** The peers are host test doubles; nothing here boots the CP
   or claims `cpapp-b.bin` would answer these frames.
2. **CP endpoint absent.** `--side cp|both` fails closed by design
   (`CP_ENDPOINT_IMPLEMENTED = False`; the planned `both` topology is one
   server socket per machine with the host peer in the middle - two shadows,
   two pages, the E9215-8 single-buffer loopback stays forbidden).
3. **`model.log` lags the wire.** The gate watcher polls every 0.5 s and QEMU
   is SIGKILLed at the wall timeout: 16 publishes recorded vs 26+1 on the
   wire in `run-ap-fake-1`. The harness gates only on shape and order
   (first publish, first applied ack, bells, errors), never on model.log
   totals.
4. **`peer.py` is a moving input.** Its workstream edited it twice during this
   task (run-time `aaa55a81…`, record-time `6f7e86cc…`); per-run hashes in
   `harness.json` are the provenance. The machine source `sony-a6700.c` also
   changed after E9225 (`aa21cf3c…` vs `0be8a39a…`); the receipts pin the
   binary and the harness is indifferent to the difference.
5. **Run-dependent guest bytes.** The first publish's descriptor payload PA is
   the AP's own request pointer (E9214 measured boot-to-boot placement
   differences); the harness gates geometry and ack shape only, and records
   the descriptor plus the golden comparison per run. Both passing runs
   happened to carry the golden placement `0x4081FF8C0`.
6. **A wedged runner is a named leak risk.** If the runner never exits before
   the harness deadline, the harness kills the runner's group and records that
   QEMU may still be running with the directory named; it will not
   pattern-kill a process it did not start.
7. **Protocol session receive steps are 2 s.** A timeout inside a frame would
   drop partial bytes; the next read fails closed on the header check and
   the refusal is recorded. It did not occur in either receipt.
8. **Concurrent QEMU from other workstreams.** While this record was written,
   two `qemu-system-aarch64` processes from another workstream's
   `a6700-link-badread-1` probes were running on this host; they were not
   this harness's, were not touched (session rule: kill only your own), and
   are why the harness uses fresh socket paths and run directories per run.

## 9. Next boundary

1. **CP-side endpoint on the same harness.** Implement the `cp-link` endpoint
   in the `sony-a6700-cp` machine (and a `--cp-link` flag in
   `a6700_cp_run.py`), flip `CP_ENDPOINT_IMPLEMENTED`, add one `SidePlan` per
   side, and let `--side both` run the two machines with one host peer
   holding both roles - the receipt then proves the AP's request is answered
   by CP code rather than a host double.
2. **Guest-side consumption proofs.** A bounded HMP `pmemsave` of the AP page
   (`0x403F80000:0x20`, `+0x1CE8`) after the ack+BELL, and of the bank-B done
   word / status block, to turn the [U]s of section 7 into [O]s - without
   gdbstub or stepping.
3. **Steady-state acking.** Ack the publishes in order to the 61-slot bound,
   record the ring-full behaviour, then retire the host acker when the CP
   side exists.

## 10. Files

Added by this work: `tools/research/a6700_link_harness.py`,
`tests/test_a6700_link_harness.py`, `docs/evidence/9243-a6700-link-harness.md`,
`docs/evidence/9229-a6700-link-harness-and-read-request.md` (this record),
and the git-ignored receipts under
`artifacts/a6700-boot/analysis/a6700-link-harness/` (`run-ap-fake-1`,
`run-ap-protocol-1`, `run-ap-fail-1`). Not edited by this work:
`emulators/qemu-a6700/hw/arm/sony-a6700.c`, `tools/research/a6700_run.py`,
`tools/research/a6700_cp_run.py`, `tools/research/a6700_link.py`,
`artifacts/a6700-boot/analysis/a6700-link/peer.py`, and any other document.
