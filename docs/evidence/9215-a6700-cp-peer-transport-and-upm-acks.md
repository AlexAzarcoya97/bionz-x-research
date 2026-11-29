# E9215 ILCE-6700 opt-in cp-peer transport: the AP's ring DMA lands in a CP-side shadow, the stock upm requests are acked fire-and-forget, and the loopback artifact is gone; a refused second 0x928708F7 request (idx 18 or 19 by run interleaving) now blocks the updater cmd-4 at idx 38

Date: 2026-11-29. Emulation and static analysis only (QEMU 10.0.0 `sony-a6700`, opt-in set
`gpe-execute,gpe-draw,hwtimer-irq,sfifo-complete,sysv-clock,adc-complete,gpio-model,crypt-window-wait,cp-stub,pcie-ep,pciedma=on`
plus `cp-peer=on` for the peer runs, `-smp 4 -m 4G -icount shift=1,sleep=off`, fresh qcow2 overlay
per boot over `emmc-full-live2.img`). No camera, USB, SD or host `/dev/mem` access. Follows E9214.
Labels: [O] observed in guest memory, bytes, disassembly or logs; [I] inference; [U] unknown;
[A] assumption (a chosen value, not derived). All boot receipts below are **observer-free** (no
gdbstub, no monitor, no stepping), so the E9211 rule is met for the transport claims. Nothing in this
record claims a UI frame, a CP reply delivered to the AP, or that the AppFw wait is passed.

## 1. Scope and result

1. [O, observer-free] With the opt-in `cp-peer=on`, the pciedma model routes the AP's bank-A ring
   writes into a stub-private **shadow** of the CP-side ring page instead of the AP's own DRAM page.
   The AP's HIGH head/tail/flag words stay `0` for the whole run (`ap-page ... HIGH head=0 tail=0
   flag=0`), which removes the loopback artifact of E9214/`run-cp-ro-1` (section 8).
2. [O] At the peer stage that acks (stage 2 and 3 builds, section 7) the stub consumes the stock
   upm requests in order with its own consumer index and writes **only** the documented
   producer-side words into the AP's real page (ack descriptor, LOW tail, LOW flag, doorbell):
   `peer ack ... status 0 (acks 19, head 18->19)`, `LOW head=19 tail=19` in the AP page
   (the AP's own dequeue caught up) and 12 doorbell pulses in `run-cp-peer-2`/`-3`/`-s2`.
   The number of requests acked before the ring freezes is **run-dependent**: 19 in
   `run-cp-peer-s2` (and the superseded `-2`/`-3`), 18 in `run-cp-peer-s2b` (9 bells) —
   whether one extra `0x92A208FC` notify is sent before the second `0x928708F7` depends on the
   run's vCPU interleaving (`-smp 4`). Everything after that message keeps its ring position.
   The AP's async sender frees the acked messages (section 3.6).
3. [O] The **first** CP-bound message of the stock boot is `0x92A208FC` len 96 with sub-command
   `w1=3` (not 4), src poison `0xA5A5A5A5`; the updater cmd-4 `0x912503D0` is **not absent**: it is
   the request at ring **idx 38** (`cmd-4 request (dst 0x912503D0) queued: ... pending slot 38
   (idx 38, head=0 tail=39) len=8 src=0x811d619b`, stage 1) and `... pending slot 19 (idx 38,
   head=19 tail=39)` at the acking stage.
4. [O] With acks the ring still fills: the AP stops sending at 61 outstanding requests (shadow
   `head=19 tail=18` mod 62 in `run-cp-peer-2`/`-s2`'s trajectory, `head=18 tail=17` in
   `run-cp-peer-s2b`; `1 slot` reserved, heartbeat constant from virtual t=70 s to 350 s in the
   superseded stage-2 run, from t=65 s to t=1210 s in `-s2b`) because a **second** `0x928708F7` request at
   idx 19 (`run-cp-peer-s2` trajectory) or idx 18 (`-s2b`) is refused (section 7) and the acks
   stop at that head. cmd-4 at idx 38 is therefore never reached.
5. [O] UART progress is unchanged against the matching control (`run-cp-peer-ctl-2`, no cp-peer,
   `exit uipc_stat_kernel.txt Created.` at guest ~334 s, 484 lines; the sorted lines of
   `run-cp-peer-3` differ only by run-specific pointers). Acks did not move the userspace boot.
6. [O, static] Decoded contracts for the next boundary (sections 3.6-3.10): the three upm
   destinations are unanswered async sends; the DMM pool-1 alloc `0x9061003C` reply layout and its
   tripwires; the five IM_open re-opens need no CP stub; gates 20-22 of the frame loop are
   predicted ready. All static, none exercised at run time.
7. [O] Added in the same change set: `tools/research/a6700_fbdump.py` (stage-0 framebuffer dump
   tool, not exercised against a live frame because none exists yet; section 9) and its unit tests.
8. Superseded or refuted by measurement: section 4.

## 2. Inputs and identities

| Input | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/vmlinux.bin` | `bf878384f09ac2fc7ca5cd673e7ededb803a214f3fb410e19102ce575d6b16da` |
| `artifacts/a6700-boot/av-cam.bin` | `d31bdf03e736da47a1195170e8a72a00a3559ee594ac99799e070d5fa30080ad` |
| `artifacts/a6700-boot/initrd.img` | `76e56da1585c60b3addede9e6180f8695a8aca7ab4077d3253300472df9a5a19` |
| `artifacts/a6700-boot/cxd90057.dtb` | `c5735ad9c6da8c48fb24eeee0bb743d07c486a47d5db19bef13b5eaea24ad280` |
| `artifacts/a6700-boot/emmc-full-live2.img` (qcow2 backing file of every run below) | `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8` |
| `artifacts/a6700-boot/run/fat/Backup.bin` (stock, `AppConfig.so`) | `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| `analysis/usr_full/kmod/pcie-if.ko` | `26f376a9025f0b56b5ede7ebabdbf5dd8a5235d6627abe2abfd1430e2af578bc` |
| `analysis/usr_full/kmod/upm.ko` | `df575dbfe8d553336a4855ce1f306b4a15f3fcdddeee5c0bdba4235f9995311a` |
| `analysis/usr_full/kmod/utimer.ko` | `4274003013e03caf83bd1e6108209566a97d417d09812daebc31519c01c18d5c` |
| `analysis/usr_full/kmod/dmm.ko` | `cf4a2fd966832ced14c06e7d256bc9ccb16d24bc5dc5b0cea367e3cf7cadc0ce` |
| `analysis/usr_full/bin/im.elf` | `5171f576d8b76cfbf15581389183b390c445bd6ff9dd97fd6668c5f64e77dc91` |
| `analysis/usr_full/lib/libupdaterufp.so` | `f2e7d27602e3f7b236fc41dd93fccf53ba24f0793fd454e7fec171ae378beca7` |
| `analysis/usr_full/lib/appFw.so` | `e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3` |
| `analysis/usr_full/lib/libObj.so` | `a8103e850d638df2939536fb1a2fcc041320920aa3c024f7db48bc4b5b07b8a9` |
| `analysis/vmlinux-kallsyms.elf` | `384631de6753a6dae5c2324852a4b9b9dd912a679f67c20add765ae406188b24` |

**Erratum to E9214 section 2 (E9214 is left unchanged, the correction is recorded here).** Recomputed
on 2026-11-29 with `shasum -a 256`: `initrd.img` is `76e56da1...f8695a8aca7a...` (E9214 lists a 63-digit
string, a dropped digit) and `vmlinux-kallsyms.elf` ends `...add765ae406188b24` (E9214 prints
`ae006`). The other E9214 input hashes reproduce.

### 2.1 QEMU binaries (one row per receipt group)

| Group | Receipts | QEMU binary SHA-256 |
| --- | --- | --- |
| desc decode (loopback baseline, read-only stub predecessor) | `run-cp-desc-1` | `44885bdd904a6a91defe03957b86b344bea5b8fb5550ca76543060009c04fbaf` |
| desc decode + pending summary | `run-cp-desc-2` | `91b75c5138f238c04f6af6856408df9847509f4ebb4040787c12b625701cff49` |
| read-only stub, default `emmc-full.img` (wrong image, section 10) | `run-cp-ro-1` | `17a7e947b6eb278fb242656fc10acea241760d931bb2864f77b0c7e8d502a217` |
| read-only stub, matching image (commit `6646dea2`) | `run-cp-ro-3` | `92c710fa34bd9b3c866cd43b3c9a9220e96fb9e78d88c6003aa5711d1746fc59` |
| build-tree, compile-time stage 1 (**superseded**) | `run-cp-peer-1` | `4c10c845b4bc1e4db46848c4b4d4a85baa6852ffe3b1dd5d4a79840f6ea618bf` |
| build-tree, earlier stage-1 build (**superseded**) | `run-cp-peer-1-pre` | `24228c016e3f515ed77a280aa47d4c0afc3c4424cbfd8195da191d18a462f531` |
| build-tree, compile-time stage 2 (**superseded**) | `run-cp-peer-2` | `c01dfac7ad8e31f190b6db7fc2dc5eaa567c457ba1b64587032f173b7f2c9202` |
| build-tree, earlier stage-2 build (**superseded**) | `run-cp-peer-2-pre` | `327901cf9a976bed5a6a0702a1d8ff598e23bff3b9e8b35168065cb0d3fab34a` |
| build-tree, compile-time stage 3 (**superseded**) and its controls (peer off) | `run-cp-peer-3`, `run-cp-peer-ctl-1`, `run-cp-peer-ctl-2` | `b065195ac5473d91e3f94ce79518a842c513cbfdd6ff7a8c00fc7676a8eedc9d` |
| committed-source binary with the runtime `cp-peer-stage` property | `run-cp-peer-s1`, `run-cp-peer-s2`, `run-cp-peer-s2b`, `run-cp-peer-ctl-3` | `f533d3010076811a1052eb24fb213a9e8cd086ab62a386c8c39a19478460ddd5` |

Each hash above was read from the receipt's `summary.json` (`qemu_sha256`) and the three
compile-time builds were also hashed from the binary on disk (`b065195a...` is the binary that was on
disk when this record was written). `run-cp-peer-1/-2/-3` and the two `-pre` directories were produced
by **build-tree-only** binaries (a compile-time `A6700_CP_PEER_STAGE` define) that do not correspond to
a committed source; they are kept as superseded receipts. The receipts that carry the claims of this
record for the committed source are `run-cp-peer-s1`, `run-cp-peer-s2`, `run-cp-peer-s2b` and
`run-cp-peer-ctl-3`
(binary `f533d3010076811a1052eb24fb213a9e8cd086ab62a386c8c39a19478460ddd5`), see section 7.3.

Static decodes: Homebrew LLVM `llvm-objdump -d -r` over the module files above (module addresses are
ELF `.text` offsets; the shared Ghidra program shows `+0x100000` for `pcie-if.ko` and `+0x100028` for
`upm.ko`/`utimer.ko`/`dmm.ko`; the late-`.text` 0x28 runtime offset of E9214 section 6.1 applies to
the running guest only), and the shared Ghidra programs `im.elf`, `upm.ko`, `libObj.so`, `appFw.so`
(full-analysis server, read-only queries, no re-analysis, no renames).

### 2.2 Working receipts (git-ignored, hash-pinned)

`/artifacts` is git-ignored; these are local-only provenance. Boot receipts under
`artifacts/a6700-boot/analysis/`: `run-cp-desc-1/-2`, `run-cp-ro-1/-3` (each has `summary.json`
with the full command line, `model.log`, `uart0.log`, `gates.json`, `summary.txt`, `emmc.qcow2`),
`run-cp-peer-1`, `-1-pre`, `-2`, `-2-pre`, `-3`, `-ctl-1`, `-ctl-2`, and the new `run-cp-peer-s1`,
`-s2`, `-s2b`, `-ctl-3`. Note: the `a6700_run` harness stores the command in `summary.json`, not in a
separate `command.txt`. Working notes (static, git-ignored): `cp-stub-desc-decode.md`,
`cp-peer-copy-design.md`, `pciedma-direction-decode.md`, `upm-cp-messages-contract.md`,
`udtr-ufp-exit-contract.md`, `appfw-gates-1-17-servers.md`, `imopen-reopen-hooks.md`,
`cp-dmm-9061003c-contract.md` (section 10), `frame-loop-readiness.md`.

## 3. Decoded contracts

### 3.1 Ring head/tail semantics and the slot actually consumed [O]

`pcieif_queue_*` core (ELF `0x428`; peek `pcieif_queue_get_direct` `0x5b0`): per window `W`, the head
word at `W+0x00` is the **consumer** index and the tail word at `W+0x04` the **producer** index
(0-based, mod 62). A request is consumed at `slot(head)` and the head advances to `(head+1)%62` only
in dequeue mode; the peek never advances. `slot(i) = W + 32*((((i+1)&7)-1) + ((i+1)>>3)*32 + 1)`
(`slot(0)=W+0x20`). The send thread (`0x2480`) writes the descriptor at `slot(idx-1)`, stores the
index in the AP-local word `+0x1CE4`, and publishes it with the 3-segment list (E9214 section 3.4).

**Consequence:** E9214 section 7 read `slot(tail)` and got the next *free* slot (`len=0 dst=0`). The
request sits at `slot(head)`. The descriptor field offsets of `pcieif-ring-protocol.md` were right
([O] writer `0x34e8`, consumers `0xca8/0xcac/0xd48/0xdf8`).

### 3.2 Descriptor layout (32 B, little endian) [O]

| off | field | writer / reader |
| --- | --- | --- |
| 0x00 | u64 payload PA | `*(msg-0x40) = arch_va_to_phys(msg)`; read by `0xd48` and by the ack consumer `0x2260-0x2264` |
| 0x08 | u32 len | `osal_msg_size`, 1..0x100000 |
| 0x0c | u32 dst qid | `param_1` |
| 0x10 | u32 src qid | `osal_get_msg_src` (poison `0xA5A5A5A5` when the sender never calls `osal_set_msg_src`) |
| 0x14 | u32 status | 1 on request; the AP overwrites it with the ack status (`0x227c`) |
| 0x18 | u64 waiter | `pcieif_send_request`, sync only; 0 for async |

First request, raw (all runs): `c0 f8 1f 08 04 00 00 00 | 60 00 00 00 | fc 08 a2 92 | a5 a5 a5 a5 |
01 00 00 00 | 00*8`, i.e. PA `0x4081ff8c0` (varies per run: `run-cp-peer-2` has `00 fc 1f 08`), len 96, dst
`0x92A208FC`, src poison, status 1, waiter 0.

### 3.3 The page names two memories: peer-copy reading [O]/[I]

The page PA `(0x201FC + 2*ch + mode) << 17` (= `0x403F80000 + ch*0x40000 + mode*0x20000`) is used
both as the AP's local VA view and as the **destination** of the AP's DMA segments. [I] On hardware
these are two memories (AP DRAM page and CP-side page). Reviewer disassembly evidence, all
`pcie-if.ko` ELF offsets, [O] bytes:

- send index word `+0x1CE4` is written only at `0x2010` (init 0), `0x2560` (read) and `0x2584`
  (store); it is the AP-local *source* of the segment that publishes the producer index into the
  CP-side tail (`0x25a4`: `PA(page+0x1CE4) -> PA+0x2004`);
- send segment 2 (`0x2604-0x2614`) sends the const-1 word `page+0x1CE0` to `PA+0x3CE8`, the CP-side
  request flag; `pcieif_rcv_int` (`0xa18-0xa3c`) tests and clears the AP-local `+0x3CE8`;
- the receive index word `+0x3CE4` is written only at `0x818` and `0xca0` and is the source of the
  receive-ack segment 1 (`0xe78-0xe9c`: `PA(page+0x3CE4) -> page+4`);
- the receive-ack list (`0xe10-0xeb8`) targets the low window (`ctx+0x10/+0x18/+0x20`) that the AP's
  send-ack queue consumes (`queue_init` `0x2024`);
- `pcieif_queue_is_full` (`0x550`) has **no call site** in `pcie-if.ko` (relocation scan): the AP's
  send path never reads a CP-written head.

[I] The transport is symmetric: each side produces into the other side's copy and consumes from its
own. Therefore a CP model must never write `+0x1CE4`, `+0x3CE4`, `+0x1CE0`, `+0x3CE0` or any AP head
word. Page ownership table (AP page vs CP shadow) is in `cp-peer-copy-design.md` section 2.

### 3.4 Bank and direction routing in pciedma [O]/[I]

- Request byte `+2` selects only the register bank: `pcidma_start` (kernel `0xffffff8008321ff0`,
  `0x...2074-0x...20a0`) `cmp w0,#1`: equal -> bank A (`sub+0x1a8`: kick `R+0x128+4q`, slot
  `R+0x200+0x200q`, issue `R+0x010`), otherwise bank B (`sub+0x1c0`: `R+0x168+4q`, `R+0x300+0x200q`,
  `R+0x030`). `dma_start` (`0xffffff8008321e80`) copies src/dst verbatim: pcidma does no direction
  swap and no address translation.
- The swap is in pcie-if: `pcieif_dma_execute(a, b, len, dir)` (`0x4228`): `dir != 0` stores
  `{src=a, dst=b}` and bank byte 1; `dir == 0` stores `{src=b, dst=a}` and bank 0. Always channel 0,
  queue 0, command-list mode (`pcieif_start_dma_multi` `0x4050`: kinds `1` data, last data kind
  overwritten with `9`, link element kind `6`, at most 3 data entries; node bank byte `0x4148/0x4188`).
- Call sites (objdump offsets): send `0x261c` (dir 1, bank A, 3 segments to the HIGH window);
  receive-ack `0xea8` (dir 1, bank A, 3 segments to the LOW window); receive payload pull `0xd54`
  (dir 0, bank B, `desc+0x00 -> PA(msg)`); receive sync write-back `0xf60` (dir 1, bank A,
  `PA(msg) -> desc+0x00`).
- [I] The register layout is the Synopsys DesignWare eDMA v0 unrolled map (cross-checked with
  upstream `dw-edma-v0-regs.h` v5.10): bank A = write engine (local -> link), bank B = read engine
  (link -> local). Kind `9` = data + local interrupt, kind `6` = link back to the list start; kinds
  carry no direction (the control-bit meanings are from memory of `dw-edma-v0-core.c`, [U]).
- The only direction signal is the **bank** (the issue register that fired). The peer operand is
  `dst` for bank A and `src` for bank B; the other operand must be AP DRAM. The model therefore
  routes by bank, not by address: the shadow addresses numerically lie inside AP DRAM.
- Peer address space [I]: the list carries raw 64-bit values (no iATU call, no window base in the
  pcie-if path), so the peer operand is a PCIe bus address, not an AP memory-map lookup. The model
  keeps the CP payload pool at `0x600000000 + (2*ch+mode)*0x400000` (16 MiB, above AP DRAM) [A]; the
  number is not load-bearing because the shadow is a separate buffer.
- Other `pcidma` users exist and are refused visibly by the model (`pci_ep_cp` connect, `icdt.ko`
  queues 2/3/4/6, `backup.ko` queue 4 with `0x404300000`, `osal_ulogio`, `upm` `k_psave_api`,
  `/dev/pcidma`, the LIRO image through its function table); only (ch 0, q 0) is pcie-if.

### 3.5 Sync vs async discriminator [O]

`osal_snd_msg` reaches pcie-if through `.text+0x3c70` (`w2=0`), `osal_snd_sync_msg` through
`.text+0x3c58` (`w2=1`). `pcieif_send_request` stores `desc+0x18 = handle` (sleep-handle address
for sync, 0 for async). The send thread loops both modes (`+0x68` per mode), so **sync requests use
the mode-1 pages** `0x403FA0000`/`0x403FE0000` and async the mode-0 pages. The model treats a request
as sync only if mode 1 **and** `desc+0x18 != 0`, refuses when they disagree and refuses all sync
requests (not modelled). `desc+0x18` is an AP stack address and is never dereferenced. All observed
requests are mode 0, channel 0; the mode-1 and channel-1 pages stay silent in every receipt.

### 3.6 The upm messages are unanswered async sends; the ack status is ignored [O]

`0x92A208FC` (96 B), `0x9092083F` (8..132 B) and `0x928708F7` (16 B) are all sent with
`osal_snd_msg`, no waiter, and no `osal_rcv_msg*` follows in any sender (`upm-cp-messages-contract.md`).
End-send, `pcie-if.ko` `0x2238-0x23e8`: `arch_phys_to_va(ack+0x00)` (`0x2264`), `msg-0x40`; the
status `ack+0x14` is **stored** into the AP's own header (`0x227c: str w3,[x2,#0x14]`, never
compared); the waiter is loaded at `0x2278` (`ldr x1,[x2,#0x18]`) and tested at `0x2284`
(`cbz x1 -> 0x23e0`); for async the path reaches `bl osal_free_msg` at `0x23e8`
(relocation `R_AARCH64_CALL26 osal_free_msg`), for sync `pcieif_sleep_wakeup` (`0x2290`). So the one
thing an async sender needs is the **send-ack** that frees the message, and the ack consumer reads
only `ack+0x00` and `ack+0x14`. The model's ack is therefore a verbatim copy of the request
descriptor with `+0x14 = 0` (status 0 is the convention and the only value a sync sender treats as
success), so `ack+0x00` still names the AP's original message. The `0x92A208FC` poison source is the
uninitialised `osal_valloc_msg_wait` header (that sender never calls `osal_set_msg_src`); the
`0x80920021` source on the other two is stamped by `upm_notify_wrapper_async` and is not a reply
request. Sender layout: `0x92A208FC` is `{0, sub, 3 words from a local sync reply}` with 76 unwritten
bytes; `0x9092083F` payload word0 is a `0x92xxxx` command (`0x920253..0x92025f`); `0x928708F7` as
first sent is `{0x0092015A, 1, 0, 0}` (framework core up).

[I] Without acks the AP's per-channel outstanding count saturates at 61 (`pcieif_send_request` only
wakes the sender while `< 0x3d`), which is the stall that the loopback-free runs show (section 7).

### 3.7 Stage policy implemented in the model [O: source; behaviour per section 7]

Stage 1: redirect + absorb, nothing acked (every request is refused visibly and stays queued).
Stage 2: acks (status 0, no reply) for exact-match upm requests only: `0x92A208FC` (len 96, `w0==0`,
`w1<=0xff`), `0x9092083F` (len 8..0x84, multiple of 4, `w0>>16 == 0x92`), `0x928708F7`
(`{0x0092015A, 1, 0, 0}`, len 16). Stage 3: additionally the cmd-4 reply (below). Everything else,
including sync requests, channel 1, DMM `0x9061003C` and unknown destinations, is refused with a log
line, no ack, request left queued. The stage is selected by the runtime machine property
`cp-peer-stage=1|2|3` (default 2; requires `cp-peer=on` and `pcie-ep=on`).

**cmd-4 reply (stage 3, compiled, not exercised) [O: contract; I: model]:** `libupdaterufp 0x1928`
posts one 8-byte async message to `0x912503D0` (word0 = 4, word1 unspecified, src = the dynamic
reply qid, live `0x811d619b`) and then `osal_rcv_msg_tmo(reply, -1)` with no retry; the reply is one
8-byte message `{0x00000004, 0x00000000}` to that qid (the receiver checks only word0 == cmd and
reads word1 as status; word0 mismatch returns silent success). `udtr_ufp_exit` ignores the result,
so without a reply AppFw waits forever; if `udtr_ufp_init` never ran the id is 0 and `0x1928` returns
-1024 without waiting (do not synthesise a reply then). The reply is a CP->AP message published in
the AP's real HIGH window (descriptor at `slot(cp_tail)`, tail word `+0x2004`, flag `+0x3CE8`,
doorbell P17.4) with its payload served from the stub pool through the AP's bank-B pull.

### 3.8 DMM pool-1 alloc `0x9061003C` (the next proven CP contract) [O]/[I]/[A]

Static, from `cp-dmm-9061003c-contract.md` section 10; **not implemented**. appFw `alloc_core` (ELF
`0x350d2d8`) sends two identical CP-bound allocations (unit type `0x63a`, `u32[0xc] = 0xFFFFFFFF`,
infinite timeout, record tags `0x13`, `0x14`) and stores the reply's handle/size/phys into the
`DAT_055f84b8` record (`+0x18/+0x1c/+0x20`) at `0x1a449e8..0x1a44a4c`. The AP never maps or
dereferences the CP phys (the only `/dev/mem` mmap uses the pool-0 phys); the CP half is *consumed*
only by voice-guidance playback (ADF message `0x92840747`, `icdt.ko` extent resolve `0x2a`) and by
teardown `free_core` (type `0x23`). Reply layout (`dmm.ko .text 0x5488`, buffer is zeroed): `+0x00`
u16 type `0x8020`, `+0x02` s16 result 0, `+0x06` tag echo, `+0x08` **u16** extent count 1, `+0x0a`
**u16** raw status 0, `+0x0c` u32 handle (bit 15 set marks the CP pool; `0x8001`/`0x8002` [A]),
`+0x10` unit echo `0x63a`, `+0x18` u64 extent address (DmmCfg extent `0x22` base `0x39F00000`, carve
`0x80000` each [A]), `+0x20` u32 extent size `0x80000` [A]; length `0x28 + 0x10*(count-1)`. The
earlier sketch that stored `u32` words at `+8/+0xa` was wrong (it zeroed the handle's low half).
The dedupe key is the ring slot, not the src qid (`scoped_qid` releases its id after each call).
Tripwires (must refuse visibly, never ack): any `0x9061003C` request that is not byte-exactly the
decoded alloc (types `0x23`, `0x21/0x24/0x25/0x2b/0x18`, `0x2a`), and any `0x92840747` ADF message.
A planned `cp-dmm-reply=on` would require `cp-peer=on`; the model currently refuses `0x9061003C`
with `DMM 0x9061003C: reply is a separate opt-in, not modelled`.

### 3.9 IM_open re-opens before the frame loop need no CP stub [O static]

`imopen-reopen-hooks.md`: the five re-opens (libInfraCertificate, libInfraFtpClient, libInfraRemote,
libInfraCCPF, libInfraBluetoothClassic; class (a)) are the **first** open of each library, so `im.elf`
`dlopen`s it and runs its `*_Init` inline on the AppFw thread; the Init allocates dynamic queue ids,
registers AP-local sync callbacks and creates worker threads. None needs a CP-bound message, a `/dev`
node, a socket or an external process. Classic Bluetooth does one AP-local sync send to
`0x819e0580` (libInfraBluetooth, loaded at boot), not to `bsa_server`. Open risks are unproven
runtime behaviour (`FUN_031df274` = feature `0x283` predicate for gates 11/12, `Backup_write` of item
`0x16a0007`, static constructors, worker-thread bodies). Corrections to
`appfw-gates-1-17-servers.md`: these libraries are **not** bulk-opened at boot (the IMDB marker
records `0x8000005..0x8000009` bound the loops; mode-`0xff` libraries open on demand through the
`0x940021` handler) and the `rec+0xe` rule was inverted. These are static predictions; no run reaches
them yet.

### 3.10 Frame-loop readiness (gates 20-22) [I, static]

`frame-loop-readiness.md`: with the current opt-in set the utimer.ko services (`0x910040/41/42`, fixed
sync queues, no direct MMIO) ride the modelled PBL hwtimer (INTID 232..235, 4,253 compare matches in
`run-draw-2`), the draw gate returns "draw" while the tick backlog is <= 2, and `App::draw`'s
pre-draw callees contain no OSAL wait or CP send. The one first-frame hazard is the synchronous GPE
completion wait in `drawFramebuffer`: a translucent, `0xE3` or async-without-callback first draw is
refused by the fail-closed `gpe-draw` model and would hang the draw thread. The loop is predicted
ready; it is unreachable only because of the upstream gates (cmd-4 and DMM pool 1). A prediction, not
an observation.

## 4. Superseded and refuted claims

1. **"Both directions produce into the same HIGH window; the CP must advance `+0x1CE4`"**
   (`cp-stub-desc-decode.md` section 6 as first written, reviewer REJECT): withdrawn. It rested on the
   pciedma model copying the AP's own descriptors into the AP's own page (loopback) and would write
   AP-owned words. Replaced by section 3.3.
2. **"The stub reads `slot(tail)`"** (E9214 section 7 and the first stub): refuted; the request is at
   `slot(head)` (section 3.1). The E9214 suspicion that the descriptor field offsets were wrong is
   refuted as well.
3. **"The updater cmd-4 is absent from the first 32 CP-bound sends / not in the stock boot"**
   (`cp-stub-desc-decode.md` section 9 as first written): the first-32 observation stands, but cmd-4
   is present at **idx 38** (stage 1 `run-cp-peer-1`, tail 39; acking stage `pending slot 19 (idx 38)`).
4. **"The first `0x92A208FC` is `k_upm_off_seq_enter_active`"** (`upm-cp-messages-contract.md` section
   5): the first request has `w1=3` (exit-active / inacting_cp / dfs_resume family); the `w1=4`
   enter-active sender appears later (idx 3 in `run-cp-peer-3`, idx 4 in `run-cp-peer-2`: the
   interleaving of the two upm threads is not deterministic between runs).
5. **"Progress with `cp-stub=on,pciedma=on` is CP progress"**: refuted (section 8).
6. **A shared high window for requests and replies** and **replies written into the request's own
   slot**: replaced by producer-only writes (section 3.3, 3.7).
7. **Process claim retracted:** a note that `run-cp-ro-1` showed nondeterministic early boot (two missing
   `FAT-fs` lines) is closed: it was an image difference (section 10).

## 5. The model (what changed in the machine)

Commit `6646dea2` (already committed): the cp-stub is a **read-only ring observer** (reads `slot(head)`,
logs only on a change of the (flag, head, tail) triple, dumps the first descriptor raw, summarises
the pending entries, writes nothing after the handshake windows). The uncommitted change (+965/-8 in
`emulators/qemu-a6700/hw/arm/sony-a6700.c`) adds the opt-in `cp-peer` transport:

- `cp-peer=on` requires `cp-stub=on` and `pciedma=on` (hard error otherwise); `cp-peer-stage=1|2|3`
  (default 2) selects what the stub does (section 3.7). Without `cp-peer` the pciedma model and the
  stub are **byte-for-byte the previous behaviour** (`run-cp-peer-ctl-1/-2/-3` reproduce the
  `run-cp-ro-3` loopback pattern exactly: 123 `a6700-cp` lines, `pciedma` 69 lines).
- Routing: `a6700_pciedma_segment` takes the issuing bank; bank-A segments whose destination lies in
  a ring page are copied into a stub-owned shadow (never mapped into guest memory), bank-B payload
  pulls are served from the stub pool, anything else is refused with the error bit (`16+q`), never
  falling back to a copy inside AP DRAM; the first routed lists are journalled
  (`pciedma: peer route bank A q=0 cmd=0x300: A1 AP send -> shadow HIGH window (routed #N) ...`).
- The stub polls the shadow with its own indices, validates the request fail-closed
  (`a6700_cp_classify`), acks accepted requests (verbatim descriptor, status 0, LOW tail, LOW flag)
  and rings the P17.4 doorbell; snapshots of the AP page are taken read-only. Heartbeat line every 5
  s of virtual time.
- The gate watchdog and `a6700_run` are unchanged. There is no C unit test for the model; its
  checks are the receipts of section 7 (a limitation, see section 12).

## 6. Exact commands

Boot (one line, fresh overlay per run; `a6700_run` writes the full QEMU command into `summary.json`):

```
A6700_EMMC=$PWD/artifacts/a6700-boot/emmc-full-live2.img python3 -m tools.research.a6700_run \
  artifacts/a6700-boot/analysis/<rundir> --machine-opts \
  gpe-execute=on,gpe-draw=on,hwtimer-irq=on,sfifo-complete=on,sysv-clock=on,adc-complete=on,gpio-model=on,crypt-window-wait=on,cp-stub=on,pcie-ep=on,pciedma=on<PEER> --timeout 90
```

`<PEER>` per receipt: empty for the loopback controls (`run-cp-ro-3`, `run-cp-peer-ctl-*`);
`,cp-peer=on,cp-peer-stage=1` for `run-cp-peer-s1`; `,cp-peer=on,cp-peer-stage=2` for
`run-cp-peer-s2` and, with `--timeout 240`, `run-cp-peer-s2b`; plain `,cp-peer=on` for the
superseded compile-time-stage receipts. Resulting QEMU
arguments (from `run-cp-peer-3/summary.json`): `-M sony-a6700,<opts> -smp 4 -m 4G -display none
-no-reboot -serial file:<rundir>/uart0.log -monitor none -kernel vmlinux.bin -dtb cxd90057.dtb
-device loader,file=<rundir>/kemco.emu.txt,addr=0x400001000,force-raw=on -device
loader,file=initrd.img,addr=0x408000000,force-raw=on -drive if=sd,format=qcow2,file=<rundir>/emmc.qcow2
-device loader,file=run/fat/Backup.bin,addr=0x404000000,force-raw=on -device
loader,file=av-cam.bin,addr=0x401000000,force-raw=on -icount shift=1,sleep=off`.

Control (peer off, same binary): `run-cp-peer-ctl-3` with `<PEER>` empty.

Static: `llvm-objdump -d -r usr_full/kmod/pcie-if.ko` (and `upm.ko`, `utimer.ko`, `dmm.ko`), e.g.
`llvm-objdump -d -r pcie-if.ko --start-address=0x2238 --stop-address=0x2300` for the end-send path.

## 7. Receipts and decisive log lines

All receipts: 90 s wall timeout (killed, as expected; the guest runs ~335-350 virtual seconds), image
`emmc-full-live2.img` (qcow2 backing file confirmed with `qemu-img info`), gate verdict
`gate_reached: dma-copy`, stalled at `pcieif-send` (the watchdog's verdict, not CP progress).

### 7.1 Superseded build-tree receipts (compile-time stages)

- `run-cp-peer-1` (binary `4c10c845...`, stage 1): `a6700-cp: peer transport enabled (cp-peer=on, stage
  1)`; `peer refuse ch 0 mode 0 head=0 tail=1 dst=0x92a208fc len=96 src=0xa5a5a5a5 w0=0x00000000
  w1=0x00000003: stage 1: acks disabled (refused 1); no ack, request stays queued`; `ap-page snapshot
  at shadow change 1 ... HIGH head=0 tail=0 flag=0 ... (AP-local idx +0x1CE4=1 +0x3CE4=0)`; the ring
  grows to `tail=61` with `head=0`; `cmd-4 request (dst 0x912503D0) queued: ch 0 mode 0 pending slot 38
  (idx 38, head=0 tail=39) len=8 src=0x811d619b`. Pending slots 0-15 are the upm traffic of E9214/
  section 4 of `cp-stub-desc-decode.md` (`0x92A208FC` x2, `0x9092083F` x12, `0x928708F7` x1).
- `run-cp-peer-2` (binary `c01dfac7...`, stage 2): eight acks in the first batch then one per
  doorbell: `peer ack ch 0 mode 0: dst=0x92a208fc len=96 src=0xa5a5a5a5 w0=0x00000000 w1=0x00000003
  status 0 (acks 1, head 0->1) [A] CP-side effect not modelled; message dropped after ack` ...
  `(acks 19, head 18->19)`, `doorbell P17.4 raised (bell 12)`, `ap-page ... HIGH head=0 tail=0 flag=0
  LOW head=19 tail=19 flag=0 (AP-local idx +0x1CE4=19 +0x3CE4=0)`; `cmd-4 request (dst 0x912503D0)
  queued: ch 0 mode 0 pending slot 19 (idx 38, head=19 tail=39) len=8 src=0x811d619b`; heartbeat
  `peer heartbeat virtual t=350.0 s: acks 19 msgs 0 absorbed 0 refused 61 shadow head=19 tail=18 bells
  12 pulls 0` (constant from t=70 s).
- `run-cp-peer-3` (binary `b065195a...`, stage 3 compiled): the same as stage 2 for the first 19
  requests (acks 1..19), identical refusal at idx 19 and identical heartbeat; the cmd-4 reply path
  is **not exercised** (cmd-4 never reaches `slot(head)`). The ack order of the first eight upm
  requests differs between `run-cp-peer-2` and `-3` (section 4.4).
- `run-cp-peer-1-pre`, `run-cp-peer-2-pre`: the same scenario from two earlier builds (`24228c01...`,
  `327901cf...`); kept as failure/lineage receipts (their `summary.json` points at the `-1`/`-2`
  rundir names that were later reused).

### 7.2 The refusal that blocks cmd-4 [O]

`run-cp-peer-3/model.log` line 162 (also `run-cp-peer-2`, `-2-pre`):

```
a6700-cp: peer refuse ch 0 mode 0 head=19 tail=20 dst=0x928708f7 len=16 src=0x82c408ae
w0=0x0092015a w1=0x00000001: 0x928708F7: not {0x0092015A, 1, 0, 0} (16 B) (refused 1); no ack,
request stays queued; payload PA 0x4081fec40 first 16 bytes: 5a 01 92 00 01 00 00 00 01 00 00 00 00
00 00 00
```

The entry at idx 19 is the **second** `0x928708F7`: payload `{0x0092015A, 1, 1, 0}` with src
`0x82c408ae` (the first one, idx 2, has `w2 = 0` and src `0x80920021`). It is a different sender (src
is not the upm notify wrapper's `0x80920021`) and `w2 = 1`, so the exact-match allow-list refuses it,
by design, and `head` stays at 19. The pending summary behind it (idx 19..34) is: `0x928708f7` len 16
`0x82c408ae`; `0x902808ad` len 36 `0xa5a5a5a5`; `0x9101085c` len 16 and 8 `0x807b002b`;
`0x9092083f` len 16; `0x916c0738` len 16 `0x807c0038`; `0x92a007ec` len 56 `0xa5a5a5a5`;
`0x90280964` len 16 `0xa5a5a5a5`; `0x92f00962` len 4 `0x830a097d`; `0x92b4086f` len 1504 x7 (the
libObj GPS/geo sends of E9212); then, at idx 38, the cmd-4. The AP stops at 61 outstanding requests
(`tail=18 head=19` is the full ring, 1 slot reserved; `run-cp-peer-s2b` freezes one slot earlier at
`tail=17 head=18`, same 61 outstanding), after which nothing changes for the rest of the
run. [U] who sends `0x928708F7 {0x0092015A,1,1,0}` from src `0x82c408ae` and what the CP is expected
to do with it; the destinations behind it are all undecoded except where noted.

### 7.3 Committed-source receipts (runtime stage property)

These carry the claims of this record for the committed source. Binary
`f533d3010076811a1052eb24fb213a9e8cd086ab62a386c8c39a19478460ddd5` (same binary for all
three runs; the build tree at `/Users/simon/qemu-a6700-build/qemu-10.0.0` is byte-identical to
the committed `hw/arm/sony-a6700.c` and the binary postdates the last source edit).

- `run-cp-peer-s1` (`cp-peer=on,cp-peer-stage=1`): observed, matching section 7.1 —
  banner `peer transport enabled (cp-peer=on, stage 1)`; every request refused with
  `stage 1: acks disabled (refused N); no ack, request stays queued`; all four
  `ap-page snapshot` lines show the AP page `HIGH head=0 tail=0 flag=0 LOW head=0 tail=0
  flag=0` with only the AP-local send index moving (last: `+0x1CE4=48 +0x3CE4=0` at
  shadow change 48); `cmd-4 request (dst 0x912503D0) queued: ch 0 mode 0 pending slot 38
  (idx 38, head=0 tail=39) len=8 src=0x811d619b`; heartbeat settles at
  `acks 0 msgs 0 absorbed 0 refused 61 shadow head=0 tail=61 bells 0 pulls 0`
  (t=55.0 s through t=110.0 s). Exit `timeout after 90.0 s (killed)`, gate `dma-copy`,
  stall verdict `running`.
- `run-cp-peer-s2` (`cp-peer=on,cp-peer-stage=2`): observed, matching section 7.1/7.2 exactly —
  banner `peer transport enabled (cp-peer=on, stage 2)`; 19 acks, the last
  `peer ack ch 0 mode 0: dst=0x92a208fc len=96 src=0xa5a5a5a5 w0=0x00000000 w1=0x00000004
  status 0 (acks 19, head 18->19) [A] CP-side effect not modelled; message dropped after ack`;
  the section 7.2 refusal line byte-identical at `head=19 tail=20 ... (refused 1)`; the AP page
  `LOW head=19 tail=19 flag=0 (AP-local idx +0x1CE4=19 ... change 12)`, HIGH words `0` throughout;
  heartbeat `acks 19 ... refused 8 shadow head=19 tail=27 bells 12 pulls 0` at virtual t=15 s.
  This run was killed by its 90 s wall budget at virtual t=20 s — the same command and binary
  cover ~17x more guest time on an idle host (`-s2b` below), so this run's pace was host-load
  contaminated [I]; it carries the 19-ack trajectory, not the saturation claim.
- `run-cp-peer-s2b` (`cp-peer=on,cp-peer-stage=2`, 240 s wall budget, same binary): the complete
  stage-2 receipt. The freeze lands one slot earlier in this run's interleaving: 18 acks (last
  `dst=0x9092083f len=36 ... (acks 18, head 17->18)`), the identical refused message at
  `head=18 tail=19 ... (refused 1)`, `cmd-4 request (dst 0x912503D0) queued: ch 0 mode 0
  pending slot 20 (idx 38, head=18 tail=39) len=8 src=0x811d619b`, and the saturated heartbeat
  `acks 18 msgs 0 absorbed 0 refused 61 shadow head=18 tail=17 bells 9 pulls 0` (constant from
  virtual t=65 s to t=1210 s; UART last line at guest 340.13 s). Exit
  `timeout after 240.0 s (killed)`, gate `dma-copy`, stall verdict `running`.
  `run-cp-peer-s2` and `-s2b` are the same binary and command line with two outcomes
  (head 19 vs 18), which is the run-dependence of summary item 2.
- `run-cp-peer-ctl-3` (peer off, same binary): observed, the full `run-cp-ro-3` loopback
  pattern of section 8 — flag drop `flag=0 head=0 tail=6 (change 7)`, the run's only
  `pciedma: issue bank B` landing between `tail=14` and `head=1` (`flag=1 head=1 tail=14`
  at change 16), `head` walking to 14 and `undecoded ring state ch 0 mode 0 flag=1
  head=14 tail=14 (count 1); no reply`. Exit `timeout after 90.0 s (killed)`, gate
  `dma-copy`, stall verdict `running`.

## 8. The loopback caveat

With `cp-stub=on,pciedma=on` and **without** `cp-peer`, the single-memory pciedma model copies the
AP's send segments into the AP's own page, so the AP's receive path consumes its own sends and its
receive-ack self-acks them: `run-cp-ro-3/model.log` and `run-cp-peer-ctl-1/-2`: the HIGH flag drops
(`flag=0 head=0 tail=6`, change 7), `flag=1 head=1 tail=14` (change 16), the only `pciedma: issue
bank B` of the run lands between `tail=14` and `head=1` (the payload pull of the self-consumed
request), `head` walks to 14 with the stub writing nothing, and `undecoded ring state flag=1 head=14
tail=14` follows. **UART or gate progress with `cp-stub=on,pciedma=on` and no `cp-peer` is not CP
progress**: the AP is answering itself, and a gate such as `dma-copy` or `cp-handshake` only says that
the AP sent and the model copied. Even with `cp-peer=on` the stage that acks is a model decision per
exact-match allow-list entry, not CP firmware behaviour ([A] section 3.6); no run here proves a real
CP reply.

## 9. The framebuffer dump tool

`tools/research/a6700_fbdump.py` (+ `tests/test_a6700_fbdump.py`) implements stage 0 of
`display-output-path.md`: convert a raw RGBA4444/RGBA8888 dump to PNG (`convert`), or `capture` regions
with the HMP `pmemsave` command only (no `stop`/`cont`/`savevm`; refuses to run before guest 6 s unless
told; the a6400 hardware presets are cross-body references and are refused). No a6700 framebuffer PA is
known statically (the UI surface is a DMM MA unit `0x403` whose address comes from `dmm.ko`'s run-time
unit table), so the a6700 presets require an explicit `:PA`. Not exercised against a live frame: no
frame exists yet (section 10).

## 10. Failures kept

- **`run-cp-ro-1` ran on the wrong image.** It used the default `emmc-full.img`
  (`tools/research/a6700_run.py:46`) while `run-cp-desc-1/-2` used `emmc-full-live2.img`; two
  `FAT-fs (cnflasha3/cnflasha8)` "not properly unmounted" lines were therefore missing from its UART
  log, which looked like early-boot nondeterminism and was first reported as unexplained. Corrected
  with `run-cp-ro-3` on the matching image (484 lines, all 8 `FAT-fs` lines, sorted differences are only
  run-specific pointers). The `run-cp-ro-ctl-*` controls ran on the default image as well and are only
  comparable with each other.
- **A build-tree copy of `sony-a6700.c` was overwritten once** before it could be diffed against the
  repository file (the source of the binary behind `run-cp-desc-1/-2`; two snapshots survive as
  `build-tree-sony-a6700.c.prev`/`.prev2`). Receipts produced by build-tree-only binaries are listed
  as superseded in section 2.1; only receipts from a committed-source binary are cited as proof.
- `run-cp-peer-ctl-2` ran with a 150 s timeout and its `run.out` was deleted by the harness
  (92 MB console flood); its `model.log`/`uart0.log`/`summary.json` are intact.
- `run-cp-desc-1/-2`, `run-cp-ro-1/-3` and the peer runs carry a gate verdict `stalled ... pcieif-send`
  after the 240 s deadline; that is the watchdog's output, not a defect.

## 11. Open boundary and next boundaries

**Open boundary:** the refused second `0x928708F7 {0x0092015A, 1, 1, 0}` from src `0x82c408ae` at idx
19 (`run-cp-peer-s2`'s trajectory) or idx 18 (`run-cp-peer-s2b`'s; the ring position of that message
is the run's `-smp 4` interleaving) holds `head` frozen at that idx, the AP stalls at 61 outstanding
requests, and the updater cmd-4 at idx 38 never
reaches `slot(head)`. The stage-3 reply path is compiled but unexercised; the DMM reply is not
implemented; there is no UI frame.

Next boundaries, in order:

1. Decode the sender of `0x928708F7 {0x0092015A,1,1,0}` (src `0x82c408ae`) and decide, by decode, whether
   it is a fire-and-forget notify that may be acked (extend the exact-match allow-list) or needs a
   reply. Dump the payload words of every refused entry (the log already prints the first 16 bytes
   of the refused head only).
2. Repeat for the next refused heads in order (`0x902808ad`, `0x9101085c`, `0x916c0738`, `0x92a007ec`,
   `0x90280964`, `0x92f00962`, `0x92b4086f`); each acked class must be justified by its sender (async,
   no waiter, no `osal_rcv_msg*` follows).
3. Once cmd-4 reaches `slot(head)`, run an observer-free receipt at stage 3 expecting the `cp-reply`
   gate and the AppFw leaving `udtr_ufp_exit`; first check at the reply that the AP's HIGH words stay
   AP-written only (`ap-page` snapshots).
4. Implement `cp-dmm-reply=on` (requires `cp-peer=on`) from section 3.8 with the tripwires, and run
   the frame-loop checks of section 3.10 with the first-draw diagnostic line proposed in
   `frame-loop-readiness.md` section 7.
5. Resolve the IM_open open items of section 3.9 at run time (gate 11 predicate, `Backup_write`).
6. Add a unit test for the pciedma routing hook (feed constructed lists, assert AP DRAM unchanged and
   shadow changed, and that a copy outside the ring pages still reaches AP DRAM).
7. First UI frame: `a6700_fbdump capture` with the DMM unit `0x403` surface address once it is known.

## 12. Assumptions and unknowns

- [A] The ack status 0 and the verbatim descriptor copy follow the AP consumer (`0x2260-0x2284`); the
  CP firmware (`cpapp-b.bin`) was not decoded, so the real CP's behaviour for these messages is [U].
- [A] The stub pool base `0x600000000`, the DMM handle values `0x8001`/`0x8002`, the extent carve
  (`0x80000` each) and the `0x28`-byte reply are chosen values, not derived (section 3.8).
- [I] The DW eDMA bank-A/bank-B direction semantics match every firmware call site; no hardware trace
  exists.
- [U] Kind-9 semantics beyond the copy effect; the control-bit meanings; payload-length bound on the
  receive path; whether the AP uses any part of its page beyond `+0x3CEC`; the doorbell pin of
  `pcieif_set_interrupt`; the contents of the single bank-B list in `run-cp-ro-1`; whether the CP
  boots with indices at 0 (shadow zero is assumed).
- [U] Whether the real CP acks all of these and in which order (order differs between runs because
  the upm threads interleave).
- [U] Channel 1 and the mode-1 (sync) pages are silent in every receipt; their contracts are only
  decoded statically (section 3.5).
- The model has no C unit tests; refusal paths (sync, channel 1, DMM, unknown destination) are decoded
  in the source but only the `0x928708F7` refusal and the stage-1 refusals are exercised by a receipt.
