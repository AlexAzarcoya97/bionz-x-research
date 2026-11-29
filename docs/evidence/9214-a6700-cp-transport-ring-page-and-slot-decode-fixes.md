# E9214 ILCE-6700 CP transport reaches the ring page in the opt-in QEMU machine: the endpoint enumerates, the pciedma engine executes the send command list, and the cp-stub consumes the request; four model decoding defects were measured and fixed; the descriptor decode is the open boundary

Date: 2026-11-29. Emulation and static analysis only (QEMU 10.0.0 `sony-a6700`, full opt-in set
`gpe-execute,gpe-draw,hwtimer-irq,sfifo-complete,sysv-clock,adc-complete,gpio-model,crypt-window-wait,cp-stub,pcie-ep,pciedma=on`,
`-smp 4 -m 4G -icount shift=1,sleep=off`, fresh qcow2 overlay per boot). No camera, USB, SD or host
`/dev/mem` access. Follows E9213. Labels: [O] observed in guest memory, bytes or logs; [I] inference;
[A] assumption. Section 5's boot receipts are **observer-free** (no gdbstub, no monitor; E9211 rule
satisfied for the transport claim); section 6's register measurements are gdbstub one-stops and are
"what the guest computed", not stop claims.

## 1. Scope and result

1. [O, observer-free, 5/5 runs] With the opt-in PCIe endpoint and DMA engine, the guest enumerates
   the root port and runs `pci_ep_cp_probe` at 4.404 s (the kernel prints no `pci 0000:01:00.0`
   device line; the probe line is the marker), arms both DMA IRQ-enable latches by itself, and the
   first pcie-if send executes end to end through the model: the engine copies the 32-byte request
   descriptor into the ring page at `0x403F82020` (`first copy len=32 src=4081ff880
   dst=403f82020`), publishes the index and the request-available flag, and the cp-stub reads and
   consumes the request.
2. The machine commits carrying the model: `a11a4a2b` (pcie-ep + pciedma + cp-stub send-ack),
   `d1c2b2ee` (gate watchdog), `5bc85df9` (the four slot-decoding fixes of section 4).
3. E9213's standing boundary (AppFw waits in `udtr_ufp_exit` for the reply) is unchanged: the
   stub's descriptor decode of the first request reads `len=0 dst=0` (section 7), so no reply is
   delivered yet. This record does not claim the AppFw wait is passed.
4. Refuted by measurement: "Sony's `arch_va_to_phys` fails silently in QEMU for module memory"
   (section 6.3) and "the loaded `pcie-if.ko` differs from the analyzed file" (byte-identical
   SHA-256; the apparent difference was a code-layout offset, section 6.1).

## 2. Inputs and identities

| Input | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/vmlinux.bin` | `bf878384f09ac2fc7ca5cd673e7ededb803a214f3fb410e19102ce575d6b16da` |
| `artifacts/a6700-boot/av-cam.bin` | `d31bdf03e736da47a1195170e8a72a00a3559ee594ac99799e070d5fa30080ad` |
| `artifacts/a6700-boot/initrd.img` | `76e56da1585c60b3addede9e6180f869a8aca7ab4077d3253300472df9a5a19` |
| `artifacts/a6700-boot/cxd90057.dtb` | `c5735ad9c6da8c48fb24eeee0bb743d07c486a47d5db19bef13b5eaea24ad280` |
| `artifacts/a6700-boot/emmc-full-live2.img` | `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8` |
| `artifacts/a6700-boot/run/fat/Backup.bin` (stock, `AppConfig.so`) | `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| `analysis/usr_full/kmod/pcie-if.ko` = `images/nflasha15.bin:/kmod/pcie-if.ko` (byte-identical) | `26f376a9025f0b56b5ede7ebabdbf5dd8a5235d6627abe2abfd1430e2af578bc` |
| `analysis/vmlinux-kallsyms.elf` (41,265 symbols, base `0xffffff8008080000`) | `384631de6753a6dae5c2324852a4b9b9dd912a679f67c20add765ae006188b24` |
| QEMU `~/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64` at `5bc85df9` | `3b72d0d99a88db9834510fc263397c14c81ee68c7a51fe9131f9944285a887c1` |

Static decodes: Homebrew LLVM `llvm-objdump` and the shared Ghidra headless programs
(`/vmlinux-kallsyms.elf`, `/pcie-if.ko`; base `+0x100000` for the module; no re-analysis, no
renames). The eMMC `/usr` extraction comparison used the full-indirect ext2 reader
(`analysis/ext2_read2.py`, the fixed reader; the old `ext2_read.py` silently truncates files
> 268 KiB).

### 2.1 Working receipts (git-ignored, hash-pinned)

`/artifacts` is git-ignored; these receipts are local-only provenance. Boot receipts
`analysis/run-cp-ep-1..12/` (each: `command.txt`, `uart0.log`, `model.log`, `gates.json`,
`summary.txt`, fresh overlay); gdb register receipts `analysis/run-arg-9..12/probe.txt`; the
contract reports `analysis/pciedma-contract.md`, `analysis/a7c-pcie-port-reuse.md`,
`analysis/pcieif-ring-protocol.md`, `analysis/pcieif-runtime-layout.md`,
`analysis/pciedma-hostcb-nullnode.md`, `analysis/kmod-inventory.md` and the one-stop probe
`analysis/cp_argprobe.py`.

## 3. New decoded contracts ([O] unless labelled)

1. **DBI `+0x104` is write-1-to-clear, not storage.** `dw_plat_pcie_err_clr`
   (`0xffffff80082ca6d0`) writes `0xFFFFFFFF` before every below-root config access and
   `dw_plat_pcie_err_stat` (`0xffffff80082ca6f8`) fails the read while the register is non-zero;
   storing the clear value verbatim made every endpoint read report "no device" (`run-cp-ep-2`).
   The model implements the W1C latch for the pcie_i DBI instance only.
2. **The config path is the iATU, not the address.** `dw_pcie_rd_conf` (`0xffffff80082c76a8`)
   programs outbound region 1 (`0x900`=1, `0x90C/0x910`=cfg base, `0x918`=target
   `bus<<24|devfn<<16`, `0x904`=type 4/5, `0x908` enable) and reads `cfg_va+where`. The endpoint is
   "owned" only for bus 1 dev 0 fn 0 with the exact viewport state; the observed `config read +0x0
   is no modelled device` line was the dev-1 empty-slot probe, not the endpoint.
3. **The DMA IRQ enables are armed at RC host init.** `pcidma_init` registers `pcidma_host_cb`
   via `pcie_host_register_cb` and `pcie_dwc_host_notify` (`0xffffff800839de10`, called from
   `dw_plat_pcie_host_init`) fires it; both banks show `<- 0x1` before the first kick
   (`run-cp-ep-8`). This resolves the contract's open "who fires host_cb" for this boot.
4. **The third list entry is kind 9.** `pcieif_start_dma_multi` writes `mov w1,#9; str w1,[x5]`
   over the last segment's kind after the loop (`0x104128`); the live list dump shows
   `{kind 9, len 4, ring+0x1CE0 -> ring+0x3CE8}` - the request-publish copy of
   `pcieif-ring-protocol.md` section 2. Kind semantics beyond the copy effect are [U]; the model
   performs the copy (fail-closed for any other kind).
5. **Slot arithmetic.** `queue_get_direct` (`0x1005b0`): slot byte offset = window +
   `0x20 * ((((i+1)&7)-1) + ((i+1)>>3)*32 + 1)`; off(0)=0x20, off(7)=0x400, off(61)=0x1CC0, and
   the slots end exactly at the const/index/flag words (`+0x1CE0`). Slots are addressed from the
   window base (`+0x2000`); the protocol report's "+0x2020+off(i)" shorthand double-counts the
   `+0x20` base (measured: the first descriptor DMA landed at `0x403f82020` with idx=1).
6. **`arch_va_to_phys` works in QEMU.** It translates via `at s1e1r` + `PAR_EL1` and accepts DRAM
   `[0x400000000,0x5FFFFFFFF]` or the low window `[0xE000000,0xEFFFFFF]`; every failure printk's
   (`"\x01""3ERROR:%s:va=0x"`). Measured input `0xffffff80005ea980` -> PA `0x408497980` on the
   SUCCESS path, no printk (`run-arg-11`).

## 4. The four fixed model defects (receipts in section 5)

1. **Slot fields read with the wrong reader.** `a6700_pciedma_ld64/ld32` are guest-DRAM
   (physical-address) readers for the command list; the issue handler used them on the model's own
   register file, reading list/src/dst as 0 from guest PA 0x21C. New `reg64` reads the register
   file (`run-cp-ep-8` slot dump vs the write journal proved store and load disagreed).
2. **Kind 9 rejected** (section 3.4): the engine set the error bit for the request-publish copy and
   `+0x3CE8` was never set, so the stub never saw a request (`run-cp-ep-9/10`).
3. **The stub's slot base double-added `+0x20`** (section 3.5): it read the const/index/flag area
   as a descriptor (`dst=0 len=1`, `head/tail` from `run-cp-ep-11`).
4. **The stub never consumed `+0x3CE8`**: the same stale request was re-logged 50,000 times per
   run. The stub now clears the flag after reading a request, as the real CP does [I], and the
   reply path re-sets it as the reply-available flag per the decoded contract.

## 5. Observer-free receipts

Boot command (one line, fresh overlay per run):
`A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img python3 -m tools.research.a6700_run
<new-rundir> --machine-opts gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,cp-stub=on,pcie-ep=on,pciedma=on,crypt-window-wait=on --timeout 90`.
Expected `model.log` sequence with `5bc85df9`: enable banks A/B `<- 0x1`; write journal
`+0x128 <- 1` (kick first), `+0x21c/+0x220` (list PA `0x408356980`), `+0x200 <- 0x300` (cmd last),
`+0x010 <- 0` (issue last, per the driver's `kick -> slot -> issue` order); `issue bank A <- q=0`;
`first copy q=0 len=32 src=4081ff880 dst=403f82020`; the list dump `{1,1,9,6}` kinds; the stub's
consume + `unmodelled request dst=0x00000000 len=0 (head=0 tail=1)` (section 7). The gate watchdog
reports `gate_reached: dma-copy`. `run-cp-ep-8..12` are the repeating receipts; `run-cp-ep-11`
preserves the pre-fix 50k-poll flood and `run-cp-ep-9/10` the pre-fix kind-9 refusal as failure
receipts.

## 6. gdb one-stop receipts (perturbing; "what", not "blocks")

1. `run-arg-9/12`: the loaded module's late `.text` sits **0x28 below the ELF/Ghidra layout**
   (the real `arch_va_to_phys` call is at `base+0x4078`, the analyzed `0x40a0`); a breakpoint at
   the ELF-derived address hit the segment loop and read a loop index as the argument. The
   runtime layout of `pcieif-runtime-layout.md` holds for early `.text`, `.rodata`,
   `this_module` and `.bss` (all re-validated in `run-cp-hs-6`: send_request bytes, the trigger
   string, `this_module`, flag=1) but must be re-derived per section for functions past
   ~0x4000. The loaded file is byte-identical to the analyzed `.ko` (SHA above), so this is
   placement, not a different build.
2. `run-arg-12`: slot ground truth via the guest's PA-as-VA window
   (`0xfffffffff7380200`): `cmd=0x300`, list `0x408497908`, `node+8` the same - the guest
   programmed the slot correctly while the model read zeros (defect 4.1).
3. `run-arg-10/11`: `arch_va_to_phys` SUCCESS-path stop with the returned PA in x1
   (`0x41c016980` / `0x408497980`); refutes the silent-null theory (no `ERROR:arch_va_to_phys`
   line exists in any run log).

## 7. Open boundary and next step

The stub reads the first request's slot at the correct address (`page+0x2020`, `head=0 tail=1`,
`run-cp-ep-12`) but decodes `len=0 dst=0`: the 32 bytes the DMA copied from
`0x4081ff880` (= the OSAL message minus `0x40`) do not match the descriptor field offsets of
`pcieif-ring-protocol.md` section 1 as implemented. Next: dump the 32 bytes at the slot (a
prepared log line exists in the working tree) and compare against the loaded `FUN_001034e8`
field writes; then service the cmd-4 reply contract (`{4,0}` to the caller's reply qid with the
`+0x1CE8` send-ack) and re-run section 5's receipt expecting the `cp-reply` gate. Downstream of
the reply, the local UI-gate enumeration (`analysis/appfw-ui-gate-enumeration.md`, git-ignored)
identifies one further proven CP contract before the frame loop (DMM pool `0x9061003C`,
infinite timeout, sent twice) plus five `IM_open` unknowns; the frame loop itself has no CP gate
and draws after ~25 ms of utimer time. A prior local report's "appFw blocks in the DMM helper"
attribution remains refuted as in E9213.

## 8. Assumptions and unknowns

- [I] The stub's consume-clear of `+0x3CE8` models the real CP; the direction reuse of the flag
  (request-available vs reply-available) follows the decoded receive path but the CP firmware was
  not checked (no `cpapp-b.bin` decode).
- [U] Kind 9 semantics beyond the copy effect; kind values other than 1/6/9; slot and list
  behaviour of the second and later sends (61 index advances were observed in `run-cp-ep-11`,
  consistent with retry or many queued CP-bound messages, not decoded).
- [A] The 0x28 late-`.text` placement difference is attributed to kernel 4.9 `layout_sections`
  pass boundaries; only the measured offsets are relied on.
