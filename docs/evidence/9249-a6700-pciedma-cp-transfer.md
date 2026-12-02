# E9249 - ILCE-6700 AP-side `interchip_transfer_async` contract: the icdt.ko handle resolve is answered but the OSD transfer never reaches the pciedma engine because the resolved CP extent (`0x80000`) is smaller than the requested transfer (`0x140000`); the next UI frame is gated by the ADF `0x016a` reply, not by pciedma

Date: 2026-11-30. Static analysis and receipt reading only. **No QEMU run, no
camera, USB, SD or host `/dev/mem` access was made for this document**, and no
machine/runner/test file was edited. Labels: **[O]** observed in instruction
bytes, data words or a recorded guest measurement/log; **[I]** inference from
[O] facts; **[A]** assumption (a chosen value, not derived); **[U]** unknown.

Purpose: decode the AP-side contract of the transfer that follows the icdt
`0x9061003C` type `0x2a` handle resolve on the av-cam OSD swap path, state
where the OSD body must land, explain why the transfer did **not** happen in
the E9248 receipt, and specify the minimal fail-closed AP-machine model
contract for the next implementation round (not implemented here).

Governing documents: `artifacts/a6700-boot/analysis/cp-9281074e-decode.md`
sections 3-5 (the av-cam sender), `pciedma-contract.md` (register/request/node
layout), `pciedma-direction-decode.md` (bank/direction routing),
`cp-peer-copy-design.md` (peer transport), `cp-dmm-9061003c-contract.md`
sections 10.1-10.2 (the icdt resolver and the `0x8020` reply layout),
`docs/evidence/9214-a6700-cp-transport-ring-page-and-slot-decode-fixes.md`,
`docs/evidence/9215-a6700-cp-peer-transport-and-upm-acks.md`,
`docs/evidence/9216-a6700-cp-reply-chain-first-draw-and-framebuffer-capture.md`,
`docs/evidence/9240-a6700-cp-ap-link.md` (the CP-side link), and
`artifacts/a6700-boot/analysis/a6700-simulator-gap-survey.md` items 1.1-1.5,
2.4 and 3.4.

---

## 0. Result in brief

1. **[O] The AP-side sender contract is fully decoded.** av-cam stages the OSD
   record in an AP DMM buffer (handle from the `0x1003` message, address and
   size from the AP DMM `0x24` get-address reply), asks the CP for a destination
   handle (`0x2001`), and calls the liro OS-API `interchip_transfer_async` with
   a 0x28-byte request `{&src_pair, &dst_pair, len, type=1, cb, ctx}`. icdt.ko
   resolves both handles through DMM type `0x2a`, size-checks both extents,
   builds a 0x18-byte-entry scatter-gather command list and submits
   `pcidma_transfer_async`: **channel 0, bank A, queue 5, len 0 (command list)**.
   This is the same dw-edma v0 list format pcie-if already uses
   (kind 1 data, last data kind 9, kind-6 link with llp = list PA).
2. **[O] Why the transfer did not reach the modelled engine** (E9248 receipt
   `run-cp-icdt1`): icdt's own `interchip_dmm_size_check` fails on the
   **destination**: the guest printed
   `[Icdt](987)interchip_dmm_size_check Err size(140000) dma_size(80000)` and
   `[Icdt](1017)interchip_dmm_size_check dst`. The requested transfer is
   `0x140000` bytes (the AP DMM extent size), the modelled CP extent reply is
   `0x80000` (the `A6700_CP_DMM_EXT_SIZE` [A] value). The core returns error 6
   **before** the node allocation and **before** `pcidma_transfer_async`, so no
   q=5 issue was ever programmed (`run-cp-icdt1/model.log`: every `issue bank`
   line is the early q=0 ring traffic). av-cam's wrapper returned non-zero
   without waiting, and av-cam's caller still sent the `0x2002` notify, which
   the stub acked.
3. **[O] Even with the size fixed, today's model refuses the transfer**: the
   `cp-peer` routing hook refuses every queue other than 0
   (`a6700_pciedma_peer_issue`: `q != 0: not pcie-if (A5/B3)`), so the copy
   would still not happen (it would set error bit 16+q, status -1, and av-cam
   would still proceed because its completion callback discards the status).
4. **[O] The transfer is not the next measured blocker.** `run-cp-icdt1`'s ring
   freezes at idx 1 on `dst=0x92840747`, `cmd 0x016a` (`len 8`,
   payload `0d 20 6a 01 08 00 01 80`, `w0=0x016a200d`, `w1=0x80010008`), a
   reply-waiting data-returning ADF command; `0x0118` (len 0x16) is queued
   behind it. The second draw is behind that reply (E9248 section 8), not
   behind pciedma. The pciedma contract must nevertheless be ready: the AP
   re-issues `0x2001` -> resolve -> transfer -> `0x2002` once per OSD frame.
5. **[O] Where the OSD body must land.** Source: the AP-side DMM extent (AP
   physical address, the guest already wrote the staged record there). The
   destination is a **CP-side** address from the `0x2a` resolve reply (the
   model's [A]/[I] `0x39F00000`-based extent inside CP DMM extent id `0x22`).
   It must land in CP memory (in the CP machine that range is inside
   `cp.memcfg2` `[0x1B800000, 0x40000000)`, **not** `cp.dram[0]`
   `[0, 0x10000000)`), and must never be copied into AP DRAM.
6. Proposed contract (section 7): one opt-in property `cp-dmatx=on`, requiring
   `cp-icdt-reply=on` (and `cp-peer=on`, stage 3); the 0x2a resolve must return
   an extent **>= the measured transfer size** (`0x140000`; proposed
   `0x200000`); accept only the decoded OSD list shape (bank A, q=5, ch 0,
   kind 1/9 data entries, kind-6 link) whose destination lies exactly in the
   extent this model issued; copy into a CP-side data shadow, complete with
   done bit 5 / INTID 198, and refuse everything else visibly.

---

## 1. Inputs and identities

| Input | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/analysis/usr_full/kmod/icdt.ko` | `8784a3ec17fac03339f912fa1eb8f3d969970220dcb9c8ea05b3b96a3e9aab22` |
| `artifacts/a6700-boot/av-cam.bin` | `d31bdf03e736da47a1195170e8a72a00a3559ee594ac99799e070d5fa30080ad` |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (model read, not edited) | `bdc04d0edeeb16ef0dc67ec60882e80766eda740573d6c64a3293c78446b1f94` |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (CP map read, not edited) | per E9245/E9246 owners |
| `artifacts/a6700-boot/vmlinux.bin` | `bf878384f09ac2fc7ca5cd673e7ededb803a214f3fb410e19102ce575d6b16da` |
| `artifacts/a6700-boot/cxd90057.dtb` | `c5735ad9c6da8c48fb24eeee0bb743d07c486a47d5db19bef13b5eaea24ad280` |
| `run-cp-icdt1/model.log` (E9248 receipt, read-only) | `a51e563ffd7416bb16eae3145d19bf711081ed91ae6fa33fbc6f61858adbc559` |
| `run-cp-icdt1/uart0.log` (E9248 receipt, read-only) | `496943562f9b529c6f4e5dbc5dc543292b7dd643bda58a93d911f2181c45b1d4` |
| `run-cp-icdt1/summary.json` | `8781bf738662da4702ab9b65e4edfd8b6f073a1153be1a4d41b0f3a488db44c6` |
| QEMU binary of the receipt | `1e337ebb63912533f9ac333300e76a13c0c18d53af6dca4c2fb93f8a9e18437f` |

Tools: Homebrew LLVM `llvm-nm`/`llvm-readelf`/`llvm-objdump -d -r` on
`icdt.ko`; the shared read-only Ghidra HTTP instance at `127.0.0.1:8089`
(program `/icdt.ko`, image base `0x100000`; **Ghidra address = `.text` offset +
`0x100028`**, verified against `interchip_transfer_async` (`.text 0xf18` ->
`0x100f40`), `icdt_proc_init` (`.text 0x1288` -> `0x1012b0`) and
`init_module` (`.init.text 0xd8` -> `0x101a98`); no re-analysis, no rename);
capstone 5.0.7 from `~/qemu-a6700-build/venv` for the flat `av-cam.bin`; and
the read-only receipt logs of E9248.

`.text`-offset convention: `llvm-objdump`/`llvm-nm` section-relative offsets,
which are the `.text` offsets quoted below; `icdt.ko` `.text` file offset
`0x68`, size `0x1880`, `sh_addr = 0`.

---

## 2. The decoded AP-side contract

### 2.1 Trigger: the `0x1003` `MpOsdTransSetMpOsdData` message (0x24 bytes) [O]

libObj sends cmd `0x1003` from queue `0x8288076C` to av-cam queue `0x8280084D`
(display-path-static.md O3). av-cam's dispatcher reads `u16[msg+0]` as the type
and `FUN_ffffffc0012eca28` consumes the body (`av-cam.bin` VA
`0xffffffc0012eca28`, file offset = VA - `0xffffffc001000000`):

| message offset | width | av-cam field |
| --- | --- | --- |
| `+0x00` | u16 | cmd `0x1003` (dispatcher) |
| `+0x04` | u16 | `obj+0x08` |
| `+0x08` | u32 | **AP DMM handle -> `obj+0x90`** |
| `+0x10` | u16 | `obj+0x98` (pixel-format selector: `1` => 4 bytes/pixel, else 2) |
| `+0x14` | u16 | `obj+0x9c` (height multiplier) |
| `+0x16` | u16 | `obj+0x9e` (width multiplier) |
| `+0x18/+0x1a/+0x1c/+0x1e` | u16 | `obj+0xa0..0xa6` |
| `+0x20` | u32 | `obj+0xec` |

The highest access is the u32 at `+0x20`, so the payload is at least `0x24`
bytes (the "0x24-byte body"); the exact libObj message size is [I] `0x24`.
`FUN_ffffffc0012ecb40` then computes the staged record size as
`(4 if obj+0x98 == 1 else 2) * obj+0x9c * obj+0x9e + 0x100 + 0x58*count`
(`count` from a 0x100-entry table at `0xffffffc0011bbaf7c`, stride 0x58),
checks it against the AP DMM extent, and copies the record into the AP DMM
buffer. The `0x24`-byte message is the **trigger/selector**; the bytes the
interchip DMA moves are the whole staged AP DMM extent (section 2.4), not these
0x24 bytes.

### 2.2 AP DMM get-address `0x24`: the transfer source [O]

`FUN_ffffffc0012ec564` (called by the record builder):

```
osal_dynamic_id(0x2a, 0x280) -> reply id
builder(src=reply id, dst=0x0061003C)          ; AP DMM qid, bit 31 clear
valloc 0x28, zero, set src=reply id
msg: u16[0x00] = 0x24                          ; op: handle -> addr/size
     u32[0x08] = handle                        ; obj+0x90
     u32[0x10] = reply id
     u16[0x14] = tag (0), u16[0x16] = mode (0)
osal_snd_msg(0x0061003C, msg)
osal_rcv_msg_tmo(reply id, -1)                 ; infinite
reply: x8 = u64[+0x18] -> obj+0x150 (address)
       w8 = u32[+0x20] -> obj+0x158 (size)
```

So the transfer **source address** is `obj+0x150` (AP DMM extent PA) and the
**transfer length** is `obj+0x158` (AP DMM extent size). The measured length is
`0x140000` (section 3), so the AP DMM extent for the OSD buffer is
`0x140000` bytes. The AP DMM is the real in-kernel dmm.ko (`0x0061003C`,
bit 31 clear), not a modelled stub.

### 2.3 The `0x2001` reply: the destination handle [O]/[A]

av-cam's `FUN_ffffffc0012ed4d4` asks the CP (`dst 0x9281074E`, payload
`{u16 0x2001, 6 zero bytes}`, src = `osal_dynamic_id(0x2a,0x280)`), waits
forever, and reads only reply `u32[+0x08]`; that word is the CP-side
destination handle (`cp-9281074e-decode.md` sections 4-5). The model answers
`0x8001` ([A], `A6700_CP_DMM_HANDLE`; bit 15 = CP pool [O]). The request/byte
layout is unchanged from E9216/E9248.

### 2.4 `interchip_transfer_async`: the request struct [O]

The exported symbol is `.text 0xf18` (36 bytes):
`ldp w2,w3,[x0,#0x10]` (size, type), `ldr x1,[x0,#8]` (dst pair pointer),
`ldp x4,x5,[x0,#0x18]` (callback, context), `ldr x0,[x0]` (src pair pointer),
`bl .text 0xa50`; it returns the core's result directly. The request struct is
`0x28` bytes:

| offset | width | field |
| --- | --- | --- |
| `+0x00` | u64 | pointer to `{u32 handle, u32 extra}` (src) |
| `+0x08` | u64 | pointer to `{u32 handle, u32 extra}` (dst) |
| `+0x10` | u32 | length (bytes) |
| `+0x14` | u32 | type `1..4` |
| `+0x18` | u64 | completion callback |
| `+0x20` | u64 | callback context |

av-cam builds exactly this in `FUN_ffffffc0012ec730` (`0xffffffc0012ec730`):
`src pair = {w22 = obj+0x90 AP DMM handle, 0}`, `dst pair = {w23 = CP handle,
0}`, `len = obj+0x158`, `type = 1`, `cb = FUN_ffffffc0012ec7e4`, `ctx = obj+8`
(where `u16[obj+8]` is the wait-flag id `0x27`). The callback sets flag bit
`0x8000000` on `ctx` and **ignores the status argument** (`mov w1,#0x8000000;
b osal_set_flg`), i.e. av-cam proceeds whether the transfer succeeded or
failed.

### 2.5 The icdt core: chip/direction, resolver, queue table [O]

Core `.text 0xa50` (= Ghidra `FUN_00100a78`):

1. chip type = bit 15 of each handle (`ubfx #15,#1`); equal types -> error 2
   (`ChipType Error`); `len == 0` -> error 1.
2. resolve the src handle, then the dst handle, through `FUN .text 0x2c8`:
   - handle `0xFFFFFFFF` -> error 1;
   - `bit15 == 1` -> qid `0x9061003C` (CP DMM pool), else `0x8061003C`
     (AP-side kernel DMM, bit 31);
   - request: 0x28 bytes `{u16[0]=0x2a, u32[8]=handle, u32[0x10]=reply id, rest
     0}`, src = `osal_dynamic_id(0x2a,0x282)`; wait `-1` (forever);
   - reply: `u16[0] == 0x802a`, `s16[+2] == 0`, `u16[+8] = count`, per entry
     `{u64 addr at +0x18+0x10*i, u32 size at +0x20+0x10*i}`; it copies
     `u32 list[0] = count` and per entry `{u64 addr at +8+0x10*i, u32 size at
     +0x10+0x10*i}` into the caller's extent list.
3. direction `cVar9`: src AP (bit15 clear) + dst CP (bit15 set) -> **1**;
   src CP + dst AP -> **0**; any other combination -> error `0x27f`.
4. size checks (`FUN .text 0x00`): for each side, `sum(extent sizes) - offset
   >= len`, else error 6 with the `interchip_dmm_size_check` printk.
5. node: a 0x1000-byte kmalloc page; `node+0 = 0` (channel 0); `node+2 =
   cVar9` (bank byte, 1 = AP->CP); `node+1 = queue` from the type/direction
   switch; `node+4 = 0` (length 0 => command-list mode); `node+8 =
   arch_va_to_phys(node+0x70)` (the list); `node+0x10 = 0`; `node+0x18 =
   .text 0xd0` (icdt completion callback); `node+0x20 = node`; `node+0x40 =
   caller callback`; `node+0x48 = caller context`; then a 0x10-byte OSAL
   message at `node+0x50` on qid `0x2820772`; `pcidma_transfer_async(node)`.

Queue table (jump table in `.rodata` bytes `35 31 00 3b`, targets `0xcec +
sxtb(byte)*4`):

| type | dir 0 (src CP -> dst AP) | dir 1 (src AP -> dst CP) |
| --- | --- | --- |
| 1 | queue 4 | **queue 5** |
| 2 | refused (printk `0x449`) | queue 6 |
| 3 | queue 2 | queue 2 |
| 4 | queue 3 | queue 7 |

The OSD path is `type 1`, `dir 1` (src = AP DMM handle, dst = CP handle):
**bank A (0x010 issue), queue 5**. `pciedma-direction-decode.md` section 4
listed only `{2,6,4,3}` because it read four jump-table cases; queues 5 and 7
are the dir-1 variants produced by the `csel` inside cases 1 and 4.

### 2.6 The scatter-gather command list [O]

`FUN .text 0x5d0` builds the list at `node+0x70` from `(len, direction, src
extents, dst extents)`. The entry layout is the dw-edma v0 one already assumed
by the model (`pciedma-contract.md` section 4): 0x18 bytes
`{u32 kind, u32 len, u32 src_lo, u32 src_hi, u32 dst_lo, u32 dst_hi}`. The
builder:

- emits one entry per chunk `min(len left, src-extent left, dst-extent left)`;
- writes kind `1` for every data entry (`mov w4,#1; str w4,[entry]`), length at
  `entry+0x04`, src at `+0x08/+0x0C`, dst at `+0x10/+0x14` (operand order is
  always src -> dst; the bank byte selects the hardware direction);
- patches the last data entry's kind to `1|8 = 9` (`orr w0,w0,#8`);
- appends a link entry: `kind 6`, `+0x04 = 0`, `+0x08/+0x0C =
  arch_va_to_phys(list)`, `+0x10/+0x14 = 0`;
- cache-cleans `(data entries + link) * 0x18` bytes.

With one src extent and one dst extent both >= the transfer length, the OSD
transfer is a **single data entry + link** (2 entries, 0x30 bytes), e.g.
`{kind 9, len 0x140000, src AP_PA, dst CP_PA}` then
`{kind 6, 0, llp = list PA, 0, 0, 0}` [I: chunk count follows from the extent
sizes; the format is [O]]. With a dst extent of only `0x80000` the builder
emits three entries that all rewind to the same dst base (a quirk of the "last
extent never advances" loop), which the model must not accept as a valid
transfer shape.

### 2.7 Completion and the `0x2002` notify [O]

The model's completion callback `.text 0xd0` (node+0x18) is called with
`(status, node)`: it logs `[Icdt](%d)pcidma_transfer_async_cb err(%d)` on a
non-zero status, calls the caller's callback `(status, node+0x48)`, then sends
`{node, 0}` to qid `0x2820772`; the module's waitable thread (`FUN .text
0x138`) frees the node. The sync/ioctl entry is `.text 0xf40`, registered with
`osal_reg_sync_msg_queue_cb(0x2820746, ...)` by `.init.text 0x00`; it saves the
caller's callback/context, substitutes its own `FUN .text 0x288` +
0x18-byte message, calls the same core, and stores the result at `req+0x28`
(the reply message goes to qid `0x282078f`).

av-cam's `FUN_ffffffc0012ec730` returns 1 without waiting if the core returns
non-zero, and otherwise waits on flag `0x27` (`osal_twai_flg(..., 0x8000000,
0, -1)`). Either way `FUN_ffffffc0012ed23c` then sends the fire-and-forget
`0x2002` notify to `0x9281074E` from the fixed src `0x8280074D` and the
AP-local `0x6003/0x6005` status ack. **`0x2002` is therefore not evidence that
the transfer happened**; the receipt below sends it with no transfer at all.

---

## 3. The current AP model and the measured gap

### 3.1 Today's `pciedma` model [O: source]

`emulators/qemu-a6700/hw/arm/sony-a6700.c`: one channel-0 engine at
`0xF7380000` (`A6700_PCIEDMA_*`), INTID 198. It implements the enable latches
`0x00C/0x02C`, the issue triggers `0x010/0x030`, the latched status
`0x04C/0x0A0` (done bits 0..7, error 16..23), per-bit W1C acks
`0x058/0x0AC`, slot RAM `0x200+0x200q` / `0x300+0x200q`, and read-as-zero for
the rest. `a6700_pciedma_issue(bank, q)` reads the slot and dispatches:

- `s->peer` (cp-peer): `a6700_pciedma_peer_issue` accepts only **q == 0** and
  three shapes: bank A `{1,1,9}x{0x20,4,4}` into a ring HIGH/LOW window (A1/A2)
  and bank B `{9,6}` pulling a stub pool payload into AP DRAM (B1). Everything
  else is refused with error bit 16+q.
- else `s->link` (cp-link chardev): `a6700_pciedma_link_issue`, same q==0 gate,
  same shapes over the typed frames.
- else the legacy engine: cmd 8 copy / cmd 0x300 list, both operands must be in
  AP DRAM.

Completion is one synchronous copy in the write handler; `status[bank] |=
BIT(q)` (or `BIT(16+q)` on refusal) and `INTID 198` is raised while
`status & enable` is non-zero. There is no model for a queue other than 0, no
model for a destination outside the ring-page shadow / stub pool, and no model
for an AP-DMM-issued source extent.

### 3.2 The measured gap (E9248 receipt `run-cp-icdt1`) [O]

The receipt's icdt/OSD lines:

```
470/471: 0x2001 answered with handle 0x8001
473-475: ICDT resolve request (dst 0x9061003C, type 0x2a) src 0x828261cd,
         len 40, payload 2a 00 00 00 00 00 00 00 01 80 00 00 ...
476:     replied ICDT resolve (handle 0x00008001): ... extent PA 0x39f00000
         size 0x80000
478/479: 0x2002 (dst 0x9281074E, len 8, src 0x8280074D) acked
uart 492: [Icdt](987)interchip_dmm_size_check Err size(140000) dma_size(80000)
uart 493: [Icdt](1017)interchip_dmm_size_check dst
```

and no `issue bank ... q=5` line anywhere in `model.log` (the 133 pciedma
lines are the q=0 ring traffic; `run-cp-icdt1` heartbeat: `icdt replies 1 trips
0`, `osd replies 1 acks 1`, still `draw #1` only).

Interpretation [O]: the resolver succeeded (both handles), then the dst size
check failed: requested `0x140000` > extent `0x80000`. The core returns 6
before allocating the node, so `pcidma_transfer_async` is never called and the
engine never sees a q=5 issue. The `0x2002` still went out because av-cam's
wrapper returns 1 on a synchronous error without waiting, and the caller sends
`0x2002` unconditionally after the wrapper.

The src size check (`[Icdt](1011)interchip_dmm_size_check src`) did **not**
fire, so the AP DMM extent already satisfies `size - offset >= 0x140000`.

This corrects E9248 section 8 item 2 ("whether the transfer goes through a
path pciedma does not serve"): the transfer never leaves icdt because of the
extent size; it is not a pciedma-path question. E9248's [A] `0x80000` extent
size is the cause. E9248's open boundary (ADF `0x016a`) is unchanged and
remains the next data-returning reply.

### 3.3 Why the engine is the next gate after the size fix [O]

With an extent >= `0x140000`, the core proceeds to allocate the node, build the
list and call `pcidma_transfer_async(node)` with `ch 0, q 5, bank byte 1`. The
kernel's `pcidma_start` (`pciedma-contract.md` section 1.1) maps bank byte 1 to
bank A (`sub+0x1a8`) and programs kick `0xF7380000+0x128+4*5 = 0x13C`, slot
`0xF7380000+0x200+0x200*5 = 0xC00`, then issue `0x010 = 5`. Today's
`a6700_pciedma_peer_issue` then refuses `q != 0` and sets error bit `16+5`, the
kernel delivers status -1 to icdt, icdt logs `pcidma_transfer_async_cb err(-1)`
and calls av-cam's callback with -1, av-cam sets flag `0x27` anyway and sends
`0x2002`. A refused transfer is therefore **silent to av-cam**: no retry, no
error path, just missing CP data. That is why the model must treat the copy
(or its explicit refusal log) as the acceptance evidence, never the AP's
`0x2002`.

---

## 4. Where the OSD body must land ([O]/[I]/[A]/[U])

- **Source** [O for the mechanism, U for the exact PA]: the AP DMM extent
  address from the `0x24` reply (`obj+0x150`), length `obj+0x158` (`0x140000`
  measured). It is an AP physical address; the guest already wrote the staged
  record there (the record build and the `0x2001` query follow it). Whether
  that PA is inside the modelled AP DRAM `[0x400000000, 0x500000000)` is [U]:
  the AP DmmCfg in `nflasha2` lists sub-4 GB extents (`0x24000000`,
  `0xF9700000`), but the runtime `/setting/...` DmmConfig and the actual
  allocation are not decoded. The model must log the src entries and refuse
  any src it cannot read rather than copy zeros.
- **Destination** [O for the value the model emits, I for the real CP]:
  exactly the address in the `0x2a` resolve reply, the model's
  `A6700_CP_DMM_EXTENT` (`0x39F00000`, CP DMM extent id `0x22` base
  `[0x39F00000, +0x6000000)` per `DmmCfg.bin`). It is a **CP-side physical
  address**, not an AP address. It must land in CP memory: in the CP machine
  (`sony-a6700-cp.c`) that range is inside `cp.memcfg2`
  `[0x1B800000, 0x40000000)`, which the CP machine maps but the current CP
  DMAC model does not accept (`cp_dmac_local_ok` is `[0, 0x10000000)` only).
  In the AP machine's `cp-peer` model it must be a stub-owned CP-side data
  buffer; it must never be written to AP `sysmem` at `0x39F00000` (unmapped in
  the AP machine, so an AP-DRAM fallback would be a visible loss).
- **[U]** whether the real CP's `0x2a` reply uses the CP-local PA (`0x39F...`)
  or the peer-alias form (`0x8_39F...`) that the CP ring contexts use for ring
  pages. The model should accept only the exact value it itself replied (a
  reply -> transfer coupling) and refuse the alias until a run shows which
  form icdt passes through.
- **The 0x24-byte body** is the libObj `0x1003` message (section 2.1); it is a
  trigger and handle carrier. It does not travel over the DMA. The DMA moves
  the staged AP DMM extent (surface + header), `0x140000` bytes.

---

## 5. Proposed contract for the next implementation round (not implemented)

Name: **`cp-dmatx=on`** (CP DMA transfer; "dmatx" matches the module's own
`udif_interchip_datatrans` driver name, which is cleaner than
`pciedma-cp-transfer`). Requires `cp-icdt-reply=on`, `cp-peer=on` and
`cp-peer-stage=3`; default off; without it every behaviour stays byte-identical
to `run-cp-icdt1`.

### 5.1 The extent reply (prerequisite, [A] value change)

- The `0x2a` resolve for the OSD handle must return an extent whose **size >=
  the transfer length**. Measured minimum `0x140000`; proposed
  `A6700_CP_OSD_EXT_SIZE = 0x200000` (2 MiB, one power-of-two step above the
  transfer) with the same base `0x39F00000` [A]/[I].
- Either (a) enlarge the shared `A6700_CP_DMM_EXT_SIZE` used by the alloc and
  resolve replies (appFw never checks the size; minimal diff), or (b) give the
  OSD handle a dedicated extent and keep the sound alloc at `0x80000` (more
  faithful, larger diff). (a) is recommended for the next round with a comment
  that the 0x63a alloc size is now an over-estimate; (b) is the follow-up when
  the real per-unit carve is decoded.
- Keep the reply's handle set `{0x8001, 0x8002}` and record, on every reply,
  the exact `(handle, addr, size)` triple so the transfer can be matched
  against it.

### 5.2 The transfer rule (fail-closed)

Accept only the exact decoded OSD shape; everything else is a visible refusal
(error bit `16+q`, nothing copied, one log line per why-class):

| property | accepted value | source |
| --- | --- | --- |
| channel | 0 | [O] `strb wzr,[node]` |
| bank | A (issue `0x010`; node+2 == 1) | [O] core `strb w27,[node+2]` |
| queue | **5** | [O] type 1 + dir 1 |
| slot cmd | `0x300` (list) with len 0 | [O] `str wzr,[node+4]` |
| list | 0x18-byte dw-edma v0 entries; kind 1 data, last data kind 9, final kind 6; 2..4 entries (<= 0x60 bytes); terminator llp == the kick list PA | [O] builder `.text 0x5d0` |
| dst | every data entry's dst inside `[osd_extent, osd_extent + osd_size)` where `osd_extent/osd_size` is the **exact triple this model just replied** for that handle | [I]; prevents fabricated destinations |
| src | every data entry's src inside the modelled AP RAM (`in_ram`), i.e. readable | [I]; a non-DRAM src is refused and logged, never read as zeros |
| total length | sum of data lengths <= `osd_size` and <= `A6700_PCIEDMA_MAX_COPY` (0x100000 is the pcie-if bound; the OSD transfer is 0x140000, so this bound must be raised for this route or replaced by the extent-size bound) | [O]/[I] |

Refuse (no copy): q in {2,3,4,6,7} until their callers are decoded, ch != 0,
plain-copy cmd 8, kind other than 1/9/6, list with no kind-6 terminator,
terminator llp != list PA, src outside AP RAM, dst outside the replied extent,
sum length > extent size, more than 4 entries.

Copy each data entry `src -> CP-side data shadow` (a stub-owned buffer keyed by
the extent, never `sysmem`), and record `bytes_moved`.

### 5.3 Completion and IRQ path

- On success set `status[0] |= BIT(5)` (bank A done bit 5) and raise INTID 198
  only while `status[bank] & enable[bank]` is non-zero (today's rule); on
  refusal set `BIT(16+5)` instead. Clear only on the guest's W1C `0x058`; the
  `0x054` writes are ignored (today's rule). Do not modify the slot cmd word
  (the driver clears bit 3 itself).
- **INTID 198 issue (gap survey 3.4):** `run-cp-icdt1/uart0.log:200` still has
  `irq 198: nobody cared ... Disabling IRQ #198` at 5.532 s (one event, shared
  with `dw_plat_pcie_msi_irq_handler`); the q=0 ring path nonetheless completes
  all 63 transfers. This is pre-existing and unrelated to q=5. Acceptance must
  assert the line count stays at that single pre-existing event and that the
  q=5 completion is consumed (no stuck status bit, no new
  `pcidma_transfer_async_cb err` for status 0). If the q=5 completion ever
  lands while the line is disabled, the model still performs the copy and logs
  the done bit; the AP-side callback will not run, which is a visible stall,
  not a fabricated success.
- Log: the first q=5 list verbatim (all entries, bounded), `cp-dmatx route bank
  A q=5: entries=N bytes=0x... dst=0x...` and a heartbeat counter
  `ctransfers/ctransfer_bytes`; refusals with the same fields plus the why.

### 5.4 Acceptance rows (observer-free; no gdbstub, no monitor stop)

| # | Condition | Expected observation |
| --- | --- | --- |
| D0 | property off | `run-cp-icdt1` receipt reproduces byte-for-byte: no q=5 issue, the two `[Icdt]` size-check lines, `0x2002` acked, `draw #1` only |
| D1 | property on + `cp-dmatx` | no `interchip_dmm_size_check` line in `uart0.log`; the icdt resolve reply's extent size >= `0x140000` |
| D2 | first OSD frame | `a6700-pciedma: issue bank A <- q=5 (count N)` and one `cp-dmatx route ... q=5` line with the entry list; heartbeat `ctransfers 1 bytes 0x140000` (or the list sum) |
| D3 | the copy really happened | the stub's CP-side data shadow at the replied extent holds the first 16 bytes of the AP staged record (model.log hex receipt), i.e. bytes, not just acceptance |
| D4 | completion | the guest's `pcidma_intr` acks the done bit; no stuck `0x04C` bit 5, no new `nobody cared`, no `pcidma_transfer_async_cb err` with status 0 |
| D5 | per-frame repeat | a second OSD frame yields a second `0x2001`/resolve/transfer/`0x2002`; `ctransfers` grows; the same extent triple is used |
| D6 | regressions | all q=0 ring routes (A1/A2/B1) and the existing reply counters byte-identical; the `0x92840747` `0x016a` freeze is unchanged (E9250 owns it) |
| D7 | draw #2 | **out of scope for this property**: needs the E9250 ADF `0x016a` reply. After both, `a6700-gpe0: draw #2` appears and the CP-side OSD body is present for the composited frame |

The acceptance rows deliberately separate "the AP drew frame 2" (ADF gate) from
"the CP received the OSD plane" (this property): the measured receipt shows the
former is behind `0x016a`, while the latter is behind the extent size and the
q=5 route.

---

## 6. Exact commands run

```
# module identities and section layout
shasum -a 256 artifacts/a6700-boot/analysis/usr_full/kmod/icdt.ko
/opt/homebrew/opt/llvm/bin/llvm-readelf -S icdt.ko
/opt/homebrew/opt/llvm/bin/llvm-readelf -s icdt.ko | grep -E 'interchip_transfer|init_module|cleanup'
/opt/homebrew/opt/llvm/bin/llvm-nm icdt.ko | sort

# disassembly (read-only; /tmp copy for grepping)
/opt/homebrew/opt/llvm/bin/llvm-objdump -d -r icdt.ko > /tmp/icdt-dis.txt
/opt/homebrew/opt/llvm/bin/llvm-objdump -s -j .data icdt.ko
/opt/homebrew/opt/llvm/bin/llvm-objdump -s -j .rodata icdt.ko

# shared read-only Ghidra (program /icdt.ko; image base 0x100000;
# Ghidra addr = .text offset + 0x100028)
curl -s 'http://127.0.0.1:8089/force_decompile?function=interchip_transfer_async&program=/icdt.ko'
curl -s 'http://127.0.0.1:8089/force_decompile?function=0x100a78&program=/icdt.ko'   # core
curl -s 'http://127.0.0.1:8089/force_decompile?function=0x1002f0&program=/icdt.ko'   # resolver
curl -s 'http://127.0.0.1:8089/force_decompile?function=0x1005f8&program=/icdt.ko'   # list builder
curl -s 'http://127.0.0.1:8089/force_decompile?function=0x1000f8&program=/icdt.ko'   # completion cb
curl -s 'http://127.0.0.1:8089/force_decompile?function=0x100028&program=/icdt.ko'   # size check
curl -s 'http://127.0.0.1:8089/force_decompile?function=0x1018a8&program=/icdt.ko'   # exit
curl -s 'http://127.0.0.1:8089/force_decompile?function=0x1019c0&program=/icdt.ko'   # init
curl -s 'http://127.0.0.1:8089/list_open_programs'

# av-cam (flat AArch64, load VA 0xffffffc001000000) with capstone from the venv:
#   FUN_12eca28 (0x1003 body), FUN_12ecb40 (record build),
#   FUN_12ec564 (DMM 0x24), FUN_12ec730 (transfer wrapper),
#   FUN_12ec7e4 (completion callback)

# receipt facts (read-only)
grep -n 'Icdt|size_check' run-cp-icdt1/uart0.log
grep -n 'ICDT|OSD 0x2001|0x2002|issue bank|016a200d' run-cp-icdt1/model.log

# contract check (this repository's instruction bytes; all PASS)
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/icdt_transfer_contract_check.py
```

---

## 7. Open questions and next boundary

Open questions:

1. **[U] The AP DMM extent PA for the OSD buffer.** The measured length is
   `0x140000`, but the address (obj+0x150) is AP-local and not in any receipt.
   The next run must log the first q=5 list verbatim; if the src is outside
   `[0x400000000, 0x500000000)`, the model must refuse and the address becomes
   the next decode target (runtime DmmConfig / dmm.ko allocator).
2. **[U] The real CP's `0x2a` reply address form** (`0x39F...` vs `0x8_39F...`) and
   its carve size per unit. The model couples the transfer to its own reply to
   stay fail-closed either way.
3. **[U] The real CP OSD handle** for `0x2001` (fixed vs rotating) and whether
   it is the same buffer as the 0x63a sound allocation (the model aliases
   `0x8001` today; a dedicated OSD handle is the faithful follow-up).
4. **[U] The AP DMM extent's memory type** (DRAM vs a device window the machine
   does not map). E9214 measured only `arch_va_to_phys` acceptance for DRAM and
   the `0x0E000000..0x0EFFFFFF` low window; the DMM `0x24` reply bypasses
   `arch_va_to_phys`.
5. **[U] What the CP does with the OSD body** (which unit reads the extent,
   when it composites). No CP firmware path reading the OSD extent is decoded;
   E9240 section 3.3 shows the CP serves `0x9281074E` but the consumer of the
   DMM buffer is not mapped yet.
6. **[U] The relationship between the transfer and the AP's visible frame.**
   `run-cp-icdt1` proves the AP sends `0x2002` without a transfer, so the AP's
   own state machine does not wait on it; whether a CP-composited frame ever
   reaches the AP is a separate (unmodelled) CP->AP path.
7. **[U] Whether a dst extent of `0x80000` ever appears on real hardware**
   (the three-entry rewind shape) or whether the real CP always carves a
   contiguous extent >= the requested size. The model should refuse the
   rewind shape explicitly.

Next boundary: **ADF `0x92840747` cmd `0x016a`** (E9250 owner) is the measured
gate before draw #2 (`run-cp-icdt1/model.log:482-483`, `uart0.log` after 31.4
s). This record's contract (`cp-dmatx`) is the prerequisite for the OSD plane
reaching the CP on the next frame; it is not the gate the AP is currently
waiting on.
