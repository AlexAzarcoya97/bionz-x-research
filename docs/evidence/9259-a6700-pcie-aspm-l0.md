# E9259 - ILCE-6700 PCIe link/ASPM model: the guest's own `aspmd` reaches L0, the `aspmctrl.c:281` BUG is gone, and the queue-5 OSD transfer is copied and completed

Date: 2026-11-30. Emulation, static source/instruction review and one
observer-free QEMU boot line. No camera, USB, SD, host `/dev/mem` or service
mode. The boot receipts are observer-free (no gdbstub, no monitor stop, no
stepping; the harness passes `-monitor none`). Two gdb one-shot probes were
run for diagnosis only and are cited as such (section 2.3, 5.2). Follows
E9256 (the enlarged CP extent and the `cp-dmatx` route), E9249 (the decoded
AP-side transfer contract) and E9214 (the endpoint/iATU enumeration).
Labels: **[O]** observed in source, instruction bytes or a recorded guest
log/receipt; **[I]** inference from [O] facts; **[A]** a chosen value, not
derived; **[U]** unknown.

## 0. Result in brief

1. **[O] The guest contract is decoded.** `aspmd` (vmlinux
   `0xffffff80083231d0`) waits for PCIe L0 by polling `is_l0`
   (`0xffffff8008323098`): `(readl(PHY+0x20268) >> 15) & 0x3f` must be
   `0x11` (or `0x12`), timeout **10000 us** (param value `0x2710`), then
   `brk #0x800` at `aspmd+0x52c` (`aspmctrl.c:281`) if it never is.
   `dw_pcie_lanes_dynamic_change` (`0xffffff80082c87c8`) uses the same
   register with `(val & 0x1f8000) == 0x88000`. The daemon sets PHY+0x2268
   bit 5 before the wait, clears it after L0, and prints the dword three
   times on timeout. Every `pcidma_transfer_async` calls `aspmctl_request`
   unconditionally, so the wait gates the queue-5 submit (E9249 2.7).
2. **[O] The link-speed failure was the root port's capability list, not
   the endpoint's.** `read_link_speed` (`0xffffff800839d080`) reads
   `PCI_EXP_LNKSTA` (cap+0x12) and maps CLS 1/2/3 to 2.5/5/8 GT/s. A
   one-shot gdb probe at its entry measured `dev->pcie_cap == 0` for
   `bus 0 devfn 0` (the root port): the hand-over writes the command/status
   dword as one 32-bit store (`0x00000107`, `run-gpio-1/unimp.log:12922`),
   erasing the read-only capability-list status bit. `pci_find_capability`
   then walked no chain, and upm's `pcie_set_link_speed(0, 3)` logged
   `-14` 101 times.
3. **[O] The endpoint's capability layout was malformed.** The old table's
   0x34 dword `0x00020010` made the capability pointer byte `0x10`, which
   points at BAR0 (0); the endpoint had no walkable PCIe capability at all,
   so `aspmctl_connect` stored `pcie_cap = 0` and wrote "link control" at
   config 0x10. The capability now lives at 0x40 (pointer 0x34 -> 0x40)
   and reports 2.5 GT/s x1 link status `0x2011`, link control at 0x50 and
   link control 2 (target speed) at 0x6C.
4. **[O] A pre-existing completion-line defect was unmasked and fixed.**
   The model tied the level INTID 198 line to the `0x04C/0x0A0` status
   bitmap, so after the first completion the hard handler re-entered
   forever (48.1 M reads of PHY+0x2026C in one run) and the guest only
   progressed when Linux disabled the line (`irq 198: nobody cared`,
   E9249 5.3). The driver actually clears the line at `0x054/0x0A8`
   (`pcidma_intr0`) and the status at `0x058/0x0AC` (`pcidma_intr`); the
   model now has a separate pending latch, and the threaded handler runs
   (observed `0x058 <- 0x00010001` cycles).
5. **[O] The crash is gone.** With the L0 state derived from the guest's
   own first access to the endpoint behind the link, `aspmd` reads
   `LTSSM 0x11 (L0)` and the queue-5 submit that was blocked behind it
   executes: no `wait for L0 timeout`, no `aspmctrl.c:281` BUG. The guest
   continues past t=30 s to the ADF retry loop.
6. **[O] The queue-5 transfer is observed end to end.** For the first time
   the guest programs bank A queue 5: `cp-dmatx route bank A q=5:
   entries=2 bytes=0x140000 dst=0x39f00000 src=0x438fb4000`, the model
   copies `0x140000` bytes into the CP shadow, and the q=5 done bit is set
   (`completion bank A bits 0x20, pending 0x20`). `ctransfers 1 bytes
   0x140000`; the AP sends `0x2002` and the CP stub records `osd replies 1
   acks 1`, `icdt replies 1`, `adf-016a replies 1`.
7. **[O] The next boundary is the ADF `0x92840747` cmd `0x0118` row.** The
   AP now sends `0d 20 18 01 16 00 01 80 ...` (`w0=0x0118200d`,
   `w1=0x80010016`) repeatedly; the stub's `cp-seq` tripwire refuses it
   (not the `0x032f` `adf_set_hdmi_format` row), so the ring head settles
   at 4 and the draw count stays 1. That is E9250's contract, not this one.

## 1. Inputs and identities

| Input | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/emmc-full-live2.img` (qcow2 backing file) | `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8` |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (after this change) | `3110f6fd8583ef9165fe2ea0e252317545169d1812f12bed4db867c0aca30ed5` |
| `tests/test_a6700_pcie_aspm.py` (new) | `15a045339643bac119215a43048eb192a39d8fcc53e31265dd28021ada6ba5ca` |
| QEMU binary of the acceptance run (`run-cp-aspm8`) | `089acb1afba7335f67463803878aad04dae784903803d09ecae43943492bc3ed` |
| `run-cp-aspm8/model.log` | `1304f7d849d397d332ddab8b991d7ddc141e46bc72e7ed23ad7d9f5267e14015` |
| `run-cp-aspm8/uart0.log` | `590d8135a47d79f661a445d13df96cc0d068a727be95bc7b5dc6f50608ca7e21` |
| `run-cp-aspm8/summary.json` | `bf784ca95daf2be78eeb2ae431c490d35123ba6b210419e659ca9af958ca4252` |
| `run-cp-aspm8/summary.txt` | `62cfe6f79ce88fd8551acd9d5436ce79d725aadb9a4a337ba564bef521094b39` |
| `docs/evidence/9256-a6700-dmatx-queue5.md` | `fca57dddf916434812adc3ebeb570e06b26477f51f1b69a6e75801f03a18b241` |
| `run-cp-aspm-probe1/probe.txt` (read_link_speed probe) | `2a1cc1ec2e65a0e0da26c85b5fcc1860574d7ae0471248186cbcc2608ac09a88` |
| QEMU snapshot of the acceptance run | `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-089acb1a` |
| `docs/evidence/9249-a6700-pciedma-cp-transfer.md` | `8fcfcb32e2616ee82f489d8ebbd40561f672b87dafbe37aab6d9e099cf08d77d` |

The source hash above is the final file. The acceptance binary
`089acb1a` was built from the same C code; the only later edit is a comment
inside `a6700_pcie_phy_l0` (no statement changed), so the receipt and the
final source are code-identical. A second build (`cbb18dfe`) and one boot
with it (`run-cp-aspm9`) were started to make the byte identity exact. That
boot was **terminated by the user** (`exit -9`, deliberate stop, not a model
crash) at guest t=15.44 s, before the OSD path. Its partial receipt is
usable for what it ran: the L0 transition is logged
(`run-cp-aspm9/model.log:27`), and the log contains no `wait for L0 timeout`
and no `aspmctrl.c:281` BUG up to the stop. It has no q=5 evidence and is
not used for any completion conclusion (section 7).

Static analysis used the reconstructed `artifacts/a6700-boot/analysis/
vmlinux-kallsyms.elf` (41,265 symbols, base `0xffffff8008080000`) and
Homebrew LLVM `llvm-objdump`, plus the existing `vmlinux-kallsyms.txt`.
The two diagnostic probes are `artifacts/a6700-boot/analysis/
cp_aspm_probe.py` and `cp_aspm_pc_probe.py`; their receipts are
`run-cp-aspm-probe1/` and `run-cp-aspm-pc1/`. They are not acceptance
receipts.

## 2. Decoded guest contract

### 2.1 The L0 wait [O]

`aspmd` (`0xffffff80083231d0`, size 0x548) per request:

| Address | Operation |
| --- | --- |
| `0xffffff80083232b4` | read halfword at ctrlreg (`0xF7000000`) + 0x80, save as the link-control value |
| `0xffffff80083232cc` | clear bit 1 (ASPM L1 enable), write back |
| `0xffffff80083232d0` | set bit 5 at PHY (`0xF11C0000`) + 0x2268 |
| `0xffffff80083232e8` | `pcie_dwc_write_config(dev, dev->pcie_cap + 0x10, value)` on the endpoint |
| `0xffffff800832330c` | deadline = CNTVCT + `udif_usecs_to_cycles(*(0xffffff80086b4f70))`; the value is `0x2710` = 10000 us |
| `0xffffff8008323348` | poll `is_l0` until the deadline |
| `0xffffff80083235c8` | on timeout print `wait for L0 timeout(t1=...)`, `PCI%d:LTSSM:`, the `LTSSM` samples, the RC dump (ctrlreg 0x00..0xFC) and the EP dump (pci_bus_read_config_dword 0x00..0xFC), then print PHY+0x2268 three times |
| `0xffffff80083236fc` | `brk #0x800` (`aspmctrl.c:281`) |

`is_l0` (`0xffffff8008323098`):

```
x3 = readl(PHY + 0x20268)
x6 = (x3 >> 15) & 0x3f          ; LTSSM state field
return (x6 - 0x11) <= 1         ; true for 0x11 (L0) or 0x12
```

`dw_pcie_lanes_dynamic_change` reads PHY+0x20268 and requires
`(val & 0x1f8000) == 0x88000`, i.e. exactly `0x11` in bits [20:15]
(`0xffffff80082c8820-0x82c8838`). The register therefore is the DWC PHY
LTSSM state view, and `0x11` is L0 [O for the accesses and compare; I for
the field meaning, confirmed by the value the model now returns].

The timeout is 10 ms and `aspmd` runs under `pcie_aspm_ctrl_lock`; there is
no retry inside the wait, so a zero read is a deliberate BUG, not a stall.

`pcidma_transfer_async` (`0xffffff80083220c8`) calls `aspmctl_request`
(`0x8323718`) at `0x8322198` before inserting the node, so **every**
transfer, including the icdt queue-5 submit, waits for L0 [O].

### 2.2 The link-up and training words [O]

| Guest function | PHY/DBI word | Model decode |
| --- | --- | --- |
| `dw_pcie_set_PERST` `0xffffff80082c8610` | PHY+0x20380 bit 0 (1 = released) | stored + logged |
| `dw_pcie_set_LTSSM_en` `0xffffff80082c69b8` | PHY+0x201AC bit 2 | stored + logged |
| `dw_plat_pcie_linkup` `0xffffff80082c9330` | PHY+0x201B8 bit 1 | latches the link sample |
| `dw_pcie_link_up` `0xffffff80082c6768` fallback | DBI+0x72C `(v & 0x20000010) == 0x10` | 4-byte overlay latches the sample |
| `is_l0` | PHY+0x20268 [20:15] | L0 = `0x11` |
| `aspmd` + `dw_pcie_dump` | PHY+0x2268 bit 5 | stored; the timeout dump prints it |

Measured write sequence on this body (`run-cp-aspm8/model.log:5-16`):
`LTSSM enable <- 0x400`, `PERST <- 0x2`, `LTSSM enable <- 0x440`,
`PERST <- 0x2/0x42/0x43/0x3/0x43/0x3/0x43`. The **final PERST value is
`0x43` (bit 0 set, released)** and the LTSSM-enable word is `0x440` (bit 2
clear). The DT has `num-lanes = <4>`, so `dw_plat_pcie_host_init` skips the
`dw_pcie_set_LTSSM_en` path; the hand-over uses PHY+0x201AC for other bits.
That is why the generic LTSSM-enable bit cannot be a hard L0 gate on this
body [O for the writes, I for the consequence].

### 2.3 Why `read_link_speed` failed [O]

A one-shot gdb probe broke at `read_link_speed` (`0xffffff800839d080`)
(`run-cp-aspm-probe1/probe.txt`):

```
dev=0xffffffc01c043000 bus=0xffffffc008a6ec00 devfn=0x0 pcie_cap=0x0
bus->number=0
```

`read_link_speed` calls `pcie_capability_read_word(dev, 0x12, &val)`.
`pcie_capability_read_word` (`0xffffff80082a48e8`) returns early when
`dev->pcie_cap` (`+0x4c`) is 0 and leaves `val = 0`; the guest logs
`unexpected Link Speed (val=0x0000, cls=0x0000)` and returns `-14`. The
root port's capability list was present in the DBI (0x34 = 0x70, 0x70 =
`0x01420010`, link status at 0x82 = `0x2011`) but its status word had the
capability-list bit (0x0010) cleared by the hand-over's 32-bit
command/status store. `pci_find_capability` then found nothing.

With the status bit forced, `read_link_speed` returns CLS 1 (2.5 GT/s). upm
then requests Gen3 (`current=1, target=3`) 104 times and fails visibly in
`pcie_set_link` (`current Link Speed does not match the target`), which is
the fail-closed result: the modelled RC link capability is
`0x00100011` (2.5 GT/s x1) [O a7c report, A for this body]. It does not
crash and does not fabricate a faster link.

## 3. The endpoint config space

`a6700_pcie_ep_cfg` (dwords 0x00..0x3C) plus one PCIe capability at 0x40:

| Offset | Value | Meaning |
| --- | --- | --- |
| 0x00 | `0x11001556` | vendor 0x1556, device 0x1100 [O pci_ep_cp.ko] |
| 0x04 | `0x00100000` | command 0, status: capabilities list [O] |
| 0x34 | `0x00000040` | capability pointer -> 0x40 |
| 0x3C | `0x00000100` | INTA line 0, pin 1 [O] |
| 0x40 | `0x00020010` | PCIe cap id 0x10, next 0, version 2, endpoint |
| 0x44 | 0 | device capabilities: none claimed [U] |
| 0x48 | status/control | device control RW, status W1C bits 0..3 |
| 0x4C | `0x00000011` | link cap: 2.5 GT/s, x1, no ASPM support [I] |
| 0x50 | status/control | LNKSTA RO (`0x2011` at L0, `0x0800` training), LNKCTL RW bits 0..11, bit 5 self-clears |
| 0x54..0x60 | 0 | slot/root registers (endpoints have none) |
| 0x64 | control 2 | device control 2 RW, status 2 RO |
| 0x68 | 0 | link capabilities 2 |
| 0x6C | control 2 | target link speed RW, link status 2 RO |

`LNKSTA = 0x2011` is CLS=1, NLW=1, DLL active, matching the RC's
`0x00100011/0x2011` [I]. Before L0 it reads `0x0800` (link training, no
negotiated speed/width, DLL inactive), which `read_link_speed` rejects with
the same visible error as CLS 0, never a fabricated speed.

Undecoded dwords above 0x6C read 0 and are logged once (then every
1000th); writes to read-only fields are dropped and logged. The header/BAR
words remain read-only (no BAR is claimed).

## 4. The PHY and the L0 state

The PHY page is extended from 0x1000 to 0x4000 bytes at `0xF11E0000`
(PHY 0xF11C0000+0x20000 .. +0x23FFF, inside DT `phy_reg` 0xF11C0000 +
0x40000) so both PHY+0x20268 and PHY+0x2268 are inside it.

Decoded words:

| PHY offset | Behaviour |
| --- | --- |
| +0x201AC | storage; bit 2 is the generic LTSSM enable; writes logged (first 8) |
| +0x201B8 | read-only bit 1 (link up); a read latches the guest's link sample |
| +0x20268 | read-only LTSSM: `0x11 << 15` at L0, 0 before; first read logged |
| +0x20380 | storage; bit 0 is PERST; writes logged (first 8) |
| +0x2268 | storage; bit 5 is the ASPM L1-exit request; first read logged |
| other | read 0, writes dropped, first + every 1000th logged |

**L0 derivation [O/I]:** the model reports L0 once the guest has itself
reached the device behind the link: the first *owned* config access to
`0000:01:00.0` (every enumeration read/write of the endpoint) sets the
sample, because on this kernel a dev-0 scan is not gated by
`dw_pcie_link_up` (`dw_pcie_valid_device` returns valid for dev 0,
`0xffffff80082c74b0`), and the guest never reads PHY+0x201B8 or DBI+0x72C.
Before that access `0x20268` reads 0. The PERST and LTSSM-enable words are
not hard gates because the measured hand-over leaves the LTSSM-enable bit
clear while the link is up; they are stored and logged so a future guest
that uses them stays visible. This is not a hardcoded L0: the transition
happens at the guest's own endpoint access (`run-cp-aspm8/model.log:27`;
the log's `link-up sampled` names this endpoint-access latch, not a
PHY+0x201B8 or DBI+0x72C read, which this guest never performs).

## 5. The completion line (unmasked by this work)

### 5.1 Measurement [O]

`run-cp-aspm1` (the first model, binary `6ecafa95`) produced 48,146,000
reads of PHY+0x2026C and 32,097,000 writes of PHY+0x270 in 56 guest
seconds (`a6700-pcie-phy` counters), while `pcidma_intr0` ran only 19
times. The 0x26C/0x270 accesses are `dw_handle_msi_irq` /
`dw_pcie_clear_Interrupt0/1` (`0xffffff80082c7880`, `0x82c6af0`,
`0x82c6b28`) on the INTID 198 chain, i.e. a level-IRQ storm. The storm
stopped in E9256 only because Linux disabled the line (`irq 198: nobody
cared` at 5.53 s). The ramdisk and eMMC then ran late and the guest never
reached the OSD path.

### 5.2 The driver's two registers [O]

`pcidma_intr0` (`0xffffff8008321df0`) reads `0x04C/0x0A0`, writes
`0xFFFFFFFF` to `0x054/0x0A8`, and returns `2` (`IRQ_WAKE_THREAD`).
`pcidma_intr` (`0xffffff8008322670`) re-reads the status, clears slot bit 3,
writes `1<<q` to `0x058/0x0AC`, polls, and calls the node callback. The two
registers therefore have different roles: 0x054/0x0A8 clears the interrupt
line's pending latch, 0x058/0x0AC clears the per-queue status bitmap. The
model now keeps `irq_pending[2]` separate from `status[2]`; the line is
`pending & enable`, the pending latch clears on 0x054/0x0A8 (status
survives), and 0x058/0x0AC clears both. Observed cycles:
`INTID 198 asserted (pending A 0x1)` -> `0x054 <- 0xffffffff` ->
`0x058 <- 0x00010001` -> `0x054 <- 0x0`.

This is a correction of the E9249 5.3 model rule, which ignored
0x054/0x0A8 entirely; the status latch still only clears on the W1C ack, so
E9249 D4's contract is preserved.

## 6. Exact commands

```
# build (one shell invocation, serialized on the build lock)
LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done; \
  trap 'rmdir "$LOCK"' EXIT; \
  sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0" && \
  ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64

# snapshot
cp "$HOME/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64" \
   artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-089acb1a

# focused tests (the full suite is reserved for the final-verification agent)
$HOME/qemu-a6700-build/venv/bin/python -m unittest \
  tests.test_a6700_pcie_aspm tests.test_a6700_run -q

# acceptance boot: the E9256 stage-3 set, cp-dmatx=on
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img \
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-089acb1a \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/run-cp-aspm8 --machine-opts \
  gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on,cp-peer=on,cp-peer-stage=3,cp-opt-reply=on,cp-capid-reply=on,cp-capidtbl-reply=on,cp-seq-reply=on,cp-dmm-reply=on,cp-osd-reply=on,cp-icdt-reply=on,cp-adf-016a-reply=on,cp-dmatx=on \
  --timeout 240 --keep-big-logs
```

Build: clean apart from `sony-a6700.c`/`sony-a6700-cp.c` recompiling and the
link. The runner owns the QEMU process group and kills it at the wall
timeout; individual QEMU pids were not recorded separately. No foreign
QEMU was killed.

## 7. Run table

All runs use a fresh qcow2 overlay and the E9256 option set.

| Run | Change under test | End state | q=5 copy |
| --- | --- | --- | --- |
| `run-cp-aspm1` (`6ecafa95`) | DBI status bit + endpoint cap at 0x40 | no BUG, but the INTID 198 storm starved the guest (48.1 M PHY 0x26C reads); eMMC timeouts; no OSD path | no |
| `run-cp-aspm2` (`4b639836`) | + pending-latch IRQ fix; L0 from link-up sample with PERST/LTSSM gates | `wait for L0 timeout`, BUG at 28.912 s (LTSSM down: the LTSSM-enable gate) | no |
| `run-cp-aspm3` (`d64e0cbb`) | + DBI+0x72C overlay latch | same timeout/BUG (the guest never reads 0x72C) | no |
| `run-cp-aspm4` (`a0bc6b85`) | same diagnosis | same | no |
| `run-cp-aspm5` (`6b13476f`) | + first-owned-EP-access latch, gates still on | same (LTSSM-enable bit is clear) | no |
| `run-cp-aspm6` (`400aee40`) | L0 = guest endpoint-access sample only | **no timeout, no BUG**; OSD/icdt/adf replies 1; `ctransfers 1` | **yes** |
| `run-cp-aspm7` (`53e2e256`) | + bounded q!=0 completion receipt | **no timeout, no BUG**; q=5 done bit receipt; same end state | **yes** |
| `run-cp-aspm8` (`089acb1a`) | final code: same C after the pinned-literal refactor; full focused tests green | **no timeout, no BUG**; identical q=5 list, copy and completion; the acceptance receipt | **yes** |
| `run-cp-aspm9` (`cbb18dfe`) | comment-only rebuild, started to make the byte identity exact | **user-terminated** (`exit -9`, deliberate stop, not a model crash) at guest t=15.44 s, before the OSD path; the partial log has the `LTSSM -> L0` transition and no `wait for L0 timeout` / BUG up to the stop | **incomplete (no q=5 reached), not concluded** |

`run-cp-aspm8` ended at the 240 s wall timeout with the guest alive; the
last kernel-timestamped line is t=29.919 s, then the AppFw `UDTR_MEDIA`
retry lines continue untimestamped, while the CP stub refuses the
`0x92840747` `0x0118` row (section 9). Draws: `draw #1 fill16 op=0xe1
640x480` only (`model.log:449`). Ring head settles at 4 once the 0x0118
request is queued.

Decisive lines (`run-cp-aspm8`):

```
model.log:6    LTSSM enable <- 0x00000400 (write 1)
model.log:11   PERST <- 0x00000043 (write 4) released
model.log:27   a6700-pcie-phy: LTSSM -> L0 (0x11) (link-up sampled,
               PERST released, LTSSM enable clear)
model.log:462  ICDT resolve request (dst 0x9061003C, type 0x2a) ...
model.log:464  cp-dmatx route bank A q=5: entries=2 bytes=0x140000
               dst=0x39f00000 src=0x438fb4000
               [kind 9 len 0x140000 src 0x438fb4000 dst 0x39f00000]
               [kind 6 len 0x0 src 0x40c09e070 dst 0x0]
               (ctransfers 1 bytes 0x140000)
model.log:465  cp-dmatx copied 0x140000 bytes into the CP-side shadow at
               0x39f00000; first 16: 00 00 01 00 80 00 00 00 00 01 00 00
               00 60 09 00
model.log:466  completion bank A bits 0x20 (status 0x20, pending 0x20,
               ack 0x058, count 1)
model.log:463  a6700-pcie-phy: LTSSM read -> 0x11 (L0)
model.log:474  0x2002 fire-and-forget acked
model.log:498  cp-seq TRIPWIRE ... dst=0x92840747 len=22 ... w0=0x0118200d
               w1=0x80010016 ... trips 1
```

UART of the same run: **zero** `wait for L0 timeout`, **zero**
`kernel BUG at drivers/misc/pciedma/aspmctrl.c`, **zero**
`irq 198: nobody cared`. The 104 `pcie_set_link` lines are the Gen3
request against a modelled 2.5 GT/s link (bounded, non-fatal).

## 8. Tests

`tests/test_a6700_pcie_aspm.py` (new, 20 tests):

- root-port status capability-list bit is read-only and survives the 32-bit
  command/status store;
- endpoint capability pointer 0x34 -> 0x40, cap id 0x10/version 2/endpoint;
- link capability 2.5 GT/s x1, no ASPM claimed; LNKSTA `0x2011` at L0 and
  `0x0800` in training; `read_link_speed` CLS decode;
- LNKCTL bits 0..11 RW, bit 5 self-clears, reserved bits 15:12 read 0;
  device status W1C bits 0..3; LNKCTL2 target speed storage;
- PHY window covers 0x1AC/0x1B8/0x268/0x380/0x2268; LTSSM encoding
  `0x11 << 15` and the `0x1f8000 == 0x88000` compare; L0 only after the
  guest's endpoint access; PERST/LTSSM-enable writes stored and logged;
  read-only PHY words refuse writes; undecoded reads/writes logged;
- completion line: status and pending set together, line = pending &
  enable, 0x054/0x0A8 clears pending only, 0x058/0x0AC clears both;
- the contract stays behind the existing `pcie-ep` opt-in (no new
  property).

Focused results: `Ran 20 tests ... OK` for `tests.test_a6700_pcie_aspm`, and
`Ran 70 tests ... OK` for the affected set `tests.test_a6700_cp_dmatx`
(the existing completion/W1C pins), `tests.test_a6700_cp_boot_chain`,
`tests.test_a6700_pcie_aspm` and `tests.test_a6700_run`. The full suite was not run in this round by instruction; the
final-verification agent owns it.

## 9. What remains unproven and the next boundary

1. **[O] The next boundary is the ADF `0x92840747` cmd `0x0118` row.**
   After the OSD transfer and the `0x016a` reply, the AP sends
   `{cmd 0x0118, len 22, w0=0x0118200d, w1=0x80010016, payload 0d 20 18 01
   16 00 01 80 03 01 ...}` and the stub's `cp-seq` tripwire refuses it
   (only the `0x032f` `adf_set_hdmi_format` row is modelled). The AP
   retries it; the ring head settles at 4 and the draw count stays 1. That
   reply is E9250's contract, not E9249's queue-5 contract.
2. **[O] upm's Gen3 request fails visibly.** With `read_link_speed` fixed,
   upm requests target speed 3 against a modelled 2.5 GT/s (CLS 1) link;
   `pcie_set_link` returns `-5` 104 times and the link never claims Gen3.
   Whether the real a6700 link is Gen3 is **[U]**; the RC link capability
   `0x00100011` is the a7c [O] value transplanted as [A]. A real Gen3
   capability would need a CP-side/RC dump.
3. **[O] Three `PCIe:STALL:dw_pcie_read` traces** come from
   `pcie_pme_work_fn` at 8.2/8.6/11.6 s. They are non-fatal; the PME
   capability/root-status words the PME worker reads are not modelled.
   Whether they are a value gap or host-contention timing of the Sony stall
   detector is **[U]**.
4. **[O] No ASPM L1 entry is modelled.** The link never leaves L0, so the
   daemon's L0 wait is satisfied on the first sample. The real L1 entry
   timing and the PHY+0x2268 bit-5 handshake are **[U]**; the bit is
   stored, logged and printed by the timeout dump.
5. **[A] The endpoint device capabilities and class remain unclaimed**
   (0), as in E9214; the kernel logs `disabling ASPM on pre-1.1 PCIe
   device` and does not enable generic ASPM. That is consistent with the
   modelled link capability (no ASPM support) but not a real-device dump.
6. **[O] No second draw and no pixels.** The frame is still the one
   `draw #1 fill16 640x480`; the OSD body reached the CP-side shadow
   (E9249 D3) but the composited frame and the `0x0118` reply are not
   modelled.
7. **[O] The q=5 source is inside AP DRAM.** `src=0x438fb4000`, inside
   `[0x400000000, 0x500000000)`; this answers E9249 open question 1 for
   this run (the exact AP DMM allocation remains a runtime value).
8. **[U] The real CP extent/address form** is still the model's [A]
   `0x39F00000`/`0x200000`; the transfer was matched to the reply this
   model published, as designed.

## 10. Files changed

| File | Change |
| --- | --- |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` | DBI 0x04 status capability-list bit made read-only; endpoint PCIe capability moved to 0x40 with link cap/status/control, device control/status, device/link control 2 and fail-closed undecoded handling; PHY page extended to 0x4000 with LTSSM enable/PERST/ASPM storage, LTSSM L0 at +0x20268 and the link-up samples (+0x201B8, DBI+0x72C overlay, first owned endpoint access); `irq_pending[2]` completion-line latch (0x054/0x0A8 vs 0x058/0x0AC); bounded q!=0 completion and IRQ-raise receipts |
| `tests/test_a6700_pcie_aspm.py` | new: register map, LNKSTA/LNKCTL/status semantics, PHY/L0 state, completion line, opt-in pin |
| `docs/evidence/9259-a6700-pcie-aspm-l0.md` | this record |

Not touched: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c`,
`tools/research/a6700_cp_run.py`, `tools/research/a6700_run.py`,
`tools/research/a6700_link_harness.py`, other tests, other evidence
records, shared docs/maps, `README.md`, `docs/CURRENT_STATE.md`,
`docs/INDEX.md`, and every other run directory. Nothing is committed.
