# E9285 - ILCE-6700 kernel `aspmd` L0 wait: decoded from the open Ghidra kernel program, with corrections to E9259

Date: 2026-11-30. **Static analysis only.** Read-only Ghidra use on the open
`/vmlinux-kallsyms.elf` (no import, no auto-analysis, no rename, retype, save or
re-analyze), read-only raw-image reads, and a read-only review of the emulator
source and one existing receipt. No QEMU run, no camera, USB, SD, host `/dev/mem`,
no service mode, no code or document edit other than this record.

Follows E9259 (the endpoint/PHY L0 model and its `[I]` labels), E9272 (the
`aspmd`/`brk` bound that could not reach `aspmctrl.c`) and E9256 (the crash receipt).

Labels: **[O]** observed in instruction bytes, a decompile, a data word or a
recorded log line; **[I]** inference from [O] facts; **[A]** a chosen value;
**[U]** unknown.

Address convention: every address is a **kernel VA** (Ghidra address = linked VA,
slide 0, `vmlinux-kallsyms.elf` base `0xffffff8008080000`). File offsets are
`tools/research/a6700_address_map.py convert --program vmlinux-kallsyms.elf --from ghidra`.

## 0. Result in brief

1. **[O] The wait is decoded from instruction bytes.** `is_l0` (`0xffffff8008323098`)
   reads **PHY+0x20268** and returns `(LTSSM - 0x11) <= 1`, so L0 (`0x11`) and
   `0x12` are accepted. `aspmd` (`0xffffff80083231d0`) polls it against a deadline
   of **10000 us** (`0xffffff80086b4f70` = `0x2710`) and falls through to the
   `brk #0x800` at **`0xffffff80083236fc`** (`aspmd+0x52c`) on timeout.
2. **[O] The source line is now bounded from the kernel itself, not from the guest
   print.** The raw `vmlinux.bin` carries an arm64 `__bug_table`
   (`0xffffff80085e9b20`..`0xffffff80085f3cb4`). The entry at
   `0xffffff80085f0a8c` has `bug_addr = 0xffffff80083236fc` and `line = 281`,
   `flags = 0`. The file string is `drivers/misc/pciedma/aspmctrl.c` (section 4.4).
3. **[O] E9259 has the wrong PHY offset for the ASPM bit.** The driver's bit-5 word
   is **PHY+0x20264**, not PHY+0x2268, and the timeout dump prints **PHY+0x20268**
   (the LTSSM word) three times, not PHY+0x2268. The model's ASPM define
   (`A6700_PCIE_I_PHY_ASPM 0x2268`, relative to the `0xF11E0000` PHY base) therefore
   addresses **PHY+0x22268**, which the driver never touches (section 5).
4. **[O] The L0 gate is satisfied by the model as built.** The model's PHY word at
   `0x268` (PHY+0x20268) returns `0x11 << 15` once the guest's first endpoint access
   sets `linkup_seen` (`run-cp-aspm8/model.log:27`), so the first `is_l0` call returns
   true and the bit-5 RMW never affects the wait.
5. **Bound:** the ASPM bit-5 effect, the endpoint struct's field initialisers, and the
   `dw_pcie_bus_write_config` size argument are not decoded here (section 7).

## 1. Inputs and identities

| Input | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/analysis/vmlinux-kallsyms.elf` (open as `/vmlinux-kallsyms.elf`, 20,863 functions, base `ffffff8008080000`) | `384631de6753a6dae5c2324852a4b9b9dd912a679f67c20add765ae406188b24` |
| `artifacts/a6700-boot/vmlinux.bin` (open as `/vmlinux.bin`; raw image, the `__bug_table` source) | not hashed here (raw, read-only) |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` (read only) | `ace66cfab4866ef89477cb0e9598acdbd9c5a809ffc8603e22d24574f415ad2a` |
| `docs/evidence/9259-a6700-pcie-aspm-l0.md` | `e9158f3dbb4d3872779038c56f12b7cb128b69fb4939d027905156fd607aeddc` |
| `docs/evidence/9272-a6700-ghidra-crosscheck.md` | `4bcdff2ff918111d5737e087184788dbaccd02f5a6491ab743260d61373f8dce` |
| `docs/evidence/9256-a6700-dmatx-queue5.md` | `fca57dddf916434812adc3ebeb570e06b26477f51f1b69a6e75801f03a18b241` |
| `artifacts/a6700-boot/analysis/run-cp-aspm8/model.log` (receipt, read only) | `1304f7d849d397d332ddab8b991d7ddc141e46bc72e7ed23ad7d9f5267e14015` |

Programs open in the shared instance (read only): `icdt.ko`, `backup.ko`, `dmm.ko`,
`vmlinux-kallsyms.elf`, `vmlinux.bin`, `appFw.so`, `cpapp-b.bin`, `utimer.ko`.

**Limits of the kernel program.** `vmlinux-kallsyms.elf` is an ET_EXEC rebuilt from the
raw image with kallsyms names; it has **no DWARF and no line table**, so no
`aspmctrl.c` line attribution comes from debug info. Ghidra's `search_strings`
returned **0** matches for `aspmctrl` and `wait for L0` in both kernel programs,
although `grep -a` finds both in `vmlinux.bin` (section 7). The Ghidra
`force_decompile` output is labelled "variant guess" (v8A vs AppleSilicon); section
2.4 shows the critical bytes decode identically under both.

## 2. The decoded `aspmd` and `is_l0`

### 2.1 Pre-wait sequence (`aspmd`, decompile + bytes)

`x19` is the `aspmd` context (`param_1`). `[x19+0x1240]` is the RC control base
(`0xF7000000`, E9259 section 3) and `[x19+0x1250]` is the PHY base; `[x19+0x28]` is the
device whose bus/devfn `pcie_dwc_write_config` uses (section 6).

| Address (kernel VA) | Instruction(s) | Meaning |
| --- | --- | --- |
| `0xffffff80083231e8` / `0xffffff8008323208` | `mov x23,#0x264` / `movk x23,#0x2,LSL#16` | **x23 = 0x20264**, the PHY offset of the ASPM word |
| `0xffffff80083232b0` | `bl 0xffffff8008323b98` | pre-step (not decoded) |
| `0xffffff80083232b4`-`0xffffff80083232b8` | `ldr x0,[x19,#0x1240]; add x0,x0,#0x80` | RC control +0x80 (RC LNKCTL: the RC capability at 0x70, per E9259 section 2.2) |
| `0xffffff80083232bc` | `ldrh w3,[x0]` | read RC LNKCTL |
| `0xffffff80083232c8` | `strh w3,[x19,#0x24]` | save the original value (`param_1[9]`) |
| `0xffffff80083232cc` | `and w3,w3,w2` with `w2=0xfffd` | **clear bit 1 (ASPM L1 enable)** |
| `0xffffff80083232d0`-`0xffffff80083232dc` | `add x1,x1,x23; ldr w2,[x1]; orr w2,w2,#0x20; str w2,[x1]` | **PHY+0x20264 |= 0x20** (ASPM L1-exit request, bit 5) |
| `0xffffff80083232e0` | `strh w3,[x0]` | write the masked RC LNKCTL back |
| `0xffffff80083232e8`-`0xffffff80083232f4` | `ldr w1,[x19,#0x30]; mov w2,#1; ldr x0,[x19,#0x28]; bl 0xffffff800839c950` | `pcie_dwc_write_config(dev, where=[dev+0x30], w2=1, w3=masked RC LNKCTL)` (section 6) |
| `0xffffff80083232fc`-`0xffffff8008323300` | `add x25,x19,#0x70; str wzr,[x25,#0x300]; str wzr,[x25,#0x304]` | reset the `is_l0` sample history (ctx+0x70) |
| `0xffffff800832330c` | `mrs x26,cntvct_el0` | deadline base |
| `0xffffff8008323310`-`0xffffff8008323318` | `adrp x0; ldrsw x0,[x0,#0xf70]; bl udif_usecs_to_cycles` | `udif_usecs_to_cycles(_polling_timeout)` with `_polling_timeout` at **`0xffffff80086b4f70` = `0x2710` (10000 us)** [O: data bytes `10 27 00 00`] |
| `0xffffff8008323320`-`0xffffff8008323328` | `mov x0,#0x4f8c; movk x0,#1,LSL#16; bl __const_udelay` | initial 0x14f8c-unit delay before the first sample |
| `0xffffff8008323330`-`0xffffff8008323350` | `mov x0,#0x10c7; bl __const_udelay; isb; mrs x0,cntvct_el0; cmp x20,x0; b.ls <exit>` ... `mov x0,x19; bl is_l0; cbz w0,<loop>` | **poll loop**: sample `is_l0` until it is true or CNTVCT reaches the deadline |
| `0xffffff8008323354`-`0xffffff8008323364` | `ldr x0,[x19,#0x1250]; add x0,x0,x23; ldr w1,[x0]; and w1,w1,#0xffffffdf; str w1,[x0]` | on L0: **PHY+0x20264 &= ~0x20** (bit 5 cleared) |
| `0xffffff80083234c8`-`0xffffff80083234d4` | `mov x0,x19; bl is_l0; mov w20,w0; cbnz w0,0xffffff8008323354` | re-check after the deadline; a zero result leaves the loop (the timeout path) |

### 2.2 `is_l0` (`0xffffff8008323098`)

| Address | Instruction(s) | Meaning |
| --- | --- | --- |
| `0xffffff8008323098`-`0xffffff800832309c` | `mrs x1,daif; msr daifset,#2` | IRQ masked around the sample |
| `0xffffff80083230a0`-`0xffffff80083230ac` | `ldr x3,[x0,#0x1250]; add x3,x3,#0x20,LSL#12; add x3,x3,#0x268; ldr w3,[x3]` | **reads PHY+0x20268** |
| `0xffffff80083230c4` | `ubfx x6,x3,#15,#6` | LTSSM field = bits [20:15] |
| `0xffffff8008323114`-`0xffffff8008323124` | `sub w0,w6,#0x11; cmp w0,#1; cset w0,ls` | returns **1 for 0x11 (L0) or 0x12**, else 0 |
| `0xffffff80083230c0`-`0xffffff80083230d4`, `0xffffff80083230d8`-`0xffffff8008323110` | history read/write at `ctx+0x70`, `ctx+0x300` (index 0x20, 24-byte entries) | side effect: the sample is logged into a 32-entry history (not a register) |

The IRQ-disable pair and the history update are [O]; their use by the dump is
[O] in the decompile (section 2.3).

### 2.3 Timeout path (decompile + bytes)

`0xffffff80083235c8`-`0xffffff8008323627` (bytes) and the decompile give the failure
path. After the loop, `aspmd` breaks out to `boot_time_add`, prints
`wait for L0 timeout`, then:

- the RC control dump (`0x40` dwords at `[x19+0x490]`, offsets `0x00..0xFC`);
- the endpoint dump (`pci_bus_read_config_dword` on `dev` (`+0x28`), `0x40` dwords, offsets `0x00..0xFC`);
- **three** prints of the PHY word at **`0xffffff80083236b8`-`0xffffff80083236d0`**:
  `mov x22,#0x268; movk x22,#0x2,LSL#16; ldr x2,[x19,#0x1250]; add x2,x2,x22; ldr w2,[x2]`,
  i.e. **PHY+0x20268** (the LTSSM), not the ASPM bit (`w21=3`, `0xffffff80083236c0`).

Then `bl 0xffffff8008323b88` (`0xffffff80083236f0`), `bl 0xffffff80083225f8`
(`0xffffff80083236f8`) and **`brk #0x800` at `0xffffff80083236fc`** (bytes
`00 00 21 d4`, file offset `0x2a38bc`). The continuation `0xffffff8008323700` is
`mov x0,x21; bl 0xffffff800849c23c`.

### 2.4 Variant check

The critical ranges (`0xffffff80083231e8`, `0xffffff8008323098`,
`0xffffff80083232b0`, `0xffffff8008323340`, `0xffffff80083235c8`,
`0xffffff8008323628`, `0xffffff80083236e8`; 70 instructions) disassemble
**identically under `v8A` and `AppleSilicon`**. The decode does not depend on the
variant guess.

## 3. What the L0 loop checks (contract, corrected)

- Condition: `((readl(PHY+0x20268) >> 15) & 0x3f) - 0x11 <= 1` [O].
- Deadline: `CNTVCT + udif(0x2710 us)` [O]; the poll is `cbz`-looped with `__const_udelay(0x10c7)`
  between samples [O].
- No retry inside the wait: a zero LTSSM at the deadline reaches the BUG [O].
- The bit-5 request at PHY+0x20264 is set **before** the endpoint write and cleared
  **only on success** [O]; on timeout it stays set and is not printed (the dump prints
  0x20268). The guest therefore never reads 0x20264 back on any path decoded here [O].

## 4. Corrections to E9259 and E9272

### 4.1 E9259 label corrections

| E9259 claim | Status | Corrected statement (instruction addresses) |
| --- | --- | --- |
| §0.1, §2.1: L0 is `is_l0` at PHY+0x20268, `0x11` or `0x12` | **[O]** | `is_l0` `0xffffff8008323098`: read `0xffffff80083230ac`, ubfx `0xffffff80083230c4`, compare `0xffffff8008323114`-`0xffffff8008323124`. |
| §2.1: timeout 10000 us | **[O]** | `_polling_timeout` `0xffffff80086b4f70` = `0x2710`; deadline `0xffffff800832330c`-`0xffffff800832331c`. |
| §2.1: BUG at `aspmd+0x52c`, `aspmctrl.c:281` | **[O]** brk; **[O]** line (section 4.4) | brk `0xffffff80083236fc`; the bug-table entry `0xffffff80085f0a8c` gives `line 281`. |
| §0.2 item 4, §2.2 row `0xffffff80083232d0`: "set bit 5 at PHY+0x2268" | **CORRECTED** | **PHY+0x20264** bit 5, RMW at `0xffffff80083232d0`-`0xffffff80083232dc`; offset from `mov x23,#0x264`/`movk #2` at `0xffffff80083231e8`/`0xffffff8008323208`. |
| §2.2: "clears it after L0" | **[O] at 0x20264** | `0xffffff8008323354`-`0xffffff8008323364`. |
| §2.1 row `0xffffff80083232e8`: `pcie_dwc_write_config(dev, dev->pcie_cap + 0x10, value)` | **PARTLY CORRECTED** | call at `0xffffff80083232f4`: args `dev=[x19+0x28]`, `where=[x19+0x30]`, `w2=1`, `w3=` **masked RC LNKCTL** (bit 1 cleared), not an endpoint value. `where` as `cap+0x10` is [I] (section 6). |
| §2.1 row `0xffffff80083232b4`: "read halfword at ctrlreg+0x80" | **[O], address refined** | base at `0xffffff80083232b4`-`0xffffff80083232b8`; the `ldrh` is `0xffffff80083232bc`; the save `strh` is `0xffffff80083232c8`; the write-back `strh` is `0xffffff80083232e0`. |
| §2.2: "prints PHY+0x2268 three times" | **CORRECTED** | the three prints read **PHY+0x20268** (LTSSM), `0xffffff80083236b8`-`0xffffff80083236d0`. |
| §2.2: `dw_pcie_lanes_dynamic_change` `(val & 0x1f8000) == 0x88000` | **not re-decoded** | stays [E9259]; not in this round's decode. |
| §2.1: `pcidma_transfer_async` calls `aspmctl_request` at `0x8322198` | **not re-verified** | stays [E9259]; out of scope for this round. |
| §3, §4: the PHY `+0x2268` storage and its tests | **CORRECTED** | see section 5. |

### 4.2 E9272 correction

E9272 section 5.2 records `aspmd+0x52c` (`0xffffff80083236fc`, `brk #0x800`) as the
bound and says "`:281` stays guest-reported". **Superseded:** the line is now
bounded by the kernel's own bug table (section 4.4). The instruction bound is
unchanged, and E9272's `aspmd` (`0xffffff80083231d0`) and `brk` addresses are
confirmed by bytes (section 2).

### 4.3 The `search_strings` gap

E9272 said `search_strings` found no `aspmctrl` or `wait for L0`. Re-checked here
with `search_term`: 0 matches in `/vmlinux-kallsyms.elf`. The raw image does contain
both strings (`grep -a -c`: `aspmctrl` 1, `wait for L0` 1; the file-name string at raw
offset `0x541910`, `drivers/misc/pciedma/aspmctrl.c`). The Ghidra string index does not
see them; the cause is **[U]** (not investigated further, no Ghidra write allowed).

### 4.4 The source line from the kernel's own `__bug_table` [O]

arm64 `BUG()` emits a 12-byte `bug_entry` `{s32 bug_addr_disp; s32 file_disp;
u16 line; u16 flags}` in `__bug_table` (`__start___bug_table` `0xffffff80085e9b20`,
`__stop___bug_table` `0xffffff80085f3cb4`, from `vmlinux-kallsyms.txt`). A read-only
scan of the raw image (command in section 8) matched exactly one entry:

| Field | Value | Label |
| --- | --- | --- |
| entry VA | `0xffffff80085f0a8c` (raw offset `0x570a8c`) | [O] |
| `bug_addr` = entry + `bug_addr_disp` | `0xffffff80083236fc` | [O] (equals the `brk`) |
| `line` | **281** | [O] |
| `flags` | `0x0` | [O] |
| file string | `drivers/misc/pciedma/aspmctrl.c` (raw `0x541910`) | [O] string; the pointer convention is [U] (below) |

The file pointer `entry + file_disp` resolves to the full path. My first reading
(`entry + 4 + file_disp`, the usual `&file_disp + disp` form) resolves four bytes
into the string (`ers/misc/...`), so the convention in this image is **[U]**. The
line number does not use the pointer and is **not affected**. This matches the
guest's own print (`kernel BUG at drivers/misc/pciedma/aspmctrl.c:281!`, E9256).

## 5. Model cross-check (`emulators/qemu-a6700/hw/arm/sony-a6700.c`, read only)

PHY window: `A6700_PCIE_I_PHY_BASE = 0xF11E0000` (= PHY 0xF11C0000 + 0x20000), size
`0x4000` (`sony-a6700.c:7794-7795`). Model offsets are therefore relative to
**PHY+0x20000**.

| Driver access | Driver address | Model offset | Model word | Verdict |
| --- | --- | --- | --- | --- |
| `is_l0` read (`0xffffff80083230ac`) and dump (`0xffffff80083236d0`) | PHY+0x20268 | `0x268` (`A6700_PCIE_I_PHY_LTSSM`) | `0x11<<15` at L0, else 0 | **matches** |
| aspmd RMW (`0xffffff80083232d4`-`0xffffff80083232dc`) and clear (`0xffffff8008323354`-`0xffffff8008323364`) | PHY+0x20264 | `0x264` | none (default branch) | **mismatch**: the model's ASPM word is at `0x2268` = PHY+0x22268 |
| (none) | PERST `0x380`, LTSSM-enable `0x1AC`, link-up `0x1B8` | `0x380`, `0x1AC`, `0x1B8` | | **matches** the E9259 offsets; **not read by `aspmd`** |

Consequences:

1. **The wait is satisfied.** The model returns `0x11<<15` after the guest's first
   endpoint access (`sony-a6700.c` `a6700_pcie_phy_l0` returns `linkup_seen`). The
   receipt orders this correctly: `model.log:27` (`LTSSM -> L0`), then the endpoint
   write at `model.log:29`, so the first `is_l0` returns true with no timeout
   (`run-cp-aspm8`: no `wait for L0`, no BUG).
2. **The ASPM word is dead for this guest.** The driver's RMW at `0x264` falls to the
   default branch: the read returns 0 and the write is dropped. The count-gated log
   (first undecoded read, then every 1000th) cannot show individual `0x264` accesses in
   the receipt; `model.log:5` is the first undecoded read (`+0x18`) and no
   `+0x264` line is expected. This is **[I]** from the code path, not an observed
   log line.
3. **Candidate for correction (not done here):** change
   `A6700_PCIE_I_PHY_ASPM` from `0x2268` to `0x264` (and its two comments, which
   say PHY+0x2268). The storage, the once-logged read, and the `aspm_ctrl` field
   then address the bit the driver sets and clears. Removing the `0x2268` storage
   is the candidate only if the define is not corrected.
4. **EP config (writes):** the success path writes EP LNKCTL (`cap+0x10` = `0x50`) with
   the masked RC value and never reads the endpoint. The receipt's first EP LNKCTL
   write is `model.log:29`: `a6700-pcie-ep: LNKCTL <- 0x0000 (ASPM L0s 0, L1 0)`. That
   is the masked value of an RC LNKCTL of `0x0000` **if** that write is aspmd's
   (`change_link_speed` also writes LNKCTL, E9259 section 3) **[I]**.
5. **EP config (reads on the failure path only):** the timeout dump reads EP
   `0x00..0xFC`. The model answers `0x00..0x6C` (E9259 section 3) and returns 0 above,
   with the count-gated log (`model.log:28`: `undecoded config read +0x100`). That read
   is on the timeout path only and never gates the success path.
6. **RC control (`0xF7000080`):** the model's DBI is storage (`sony-a6700.c:7306`
   comment; the RC DBI is not decoded per-register), so the halfword save and
   write-back are self-consistent. The value read at run time is **[I]** 0 (item 4).
7. **Registers the model answers that `aspmd` never reads:** PERST `0x380`,
   LTSSM-enable `0x1AC` and link-up `0x1B8`. They are used by other guest paths
   (E9259 section 4), not by this wait. **Keep**; they are not removal candidates.
8. **Registers `aspmd` reads that the model does not answer:** PHY+0x20264 (item 2).
   That is the one gap for the next contract. Its only effect here is that the bit-5
   state is not stored and is never read back.

## 6. The endpoint device and the write helper

- `aspmd`'s `dev` is `[x19+0x28]`. Its bus and devfn are read from `dev+0x10` and
  `dev+0x38` by `dw_pcie_bus_write_config` (decompile of `pcie_dwc_write_config`,
  `0xffffff800839c950`: `dw_pcie_bus_write_config(dev->bus, dev->devfn, where, size, value)`)
  **[O for the field offsets as decompiled]**. The timeout endpoint dump uses the same
  fields (`0xffffff8008323664`-`0xffffff8008323668` in the dump block) **[O]**.
- That `dev` is the **endpoint** (`bus 1 devfn 0`) is **[I]**: the endpoint dump is the
  one that prints the endpoint's config, and E9259 places the link-control write there.
  The struct initialiser that stores `dev` at `+0x28` is not decoded.
- `where = [dev+0x30]` (`ldr w1,[x19,#0x30]` at `0xffffff80083232e8`) is **[U]**: the
  value is written by code outside `aspmd` (not decoded). E9259's `cap+0x10` (LNKCTL
  `0x50`) is **[I]** only.
- The third argument `1` (`w2`) is passed to `dw_pcie_bus_write_config` as its
  `size`-like parameter; its meaning (byte width or flag) is **[U]**; the decompile has
  no signature for the callee. The fourth argument carries the 16-bit value (`w3`).

## 7. Open questions and bound

1. **[U] ASPM bit-5 effect.** The driver sets and clears PHY+0x20264 bit 5 around the
   wait; no decoded path reads it back, and the model does not store it (section 5).
   Whether the real link uses it to request L1 exit is **[U]**.
2. **[U] Endpoint struct initialisers.** `dev` (`+0x28`), `where` (`+0x30`) and the
   `pci_dev` link are stored outside `aspmd`. The aspmctl connect path is not decoded.
3. **[U] Write-helper width.** The `1` argument to `pcie_dwc_write_config` and the
   callee's size semantics are not decoded.
4. **[U] `search_strings` gap.** The Ghidra string index does not return
   `aspmctrl`/`wait for L0` although the raw image has them (section 4.3). Cause not
   investigated.
5. **[U] The `__bug_table` pointer convention** (section 4.4): the file string resolves
   at `entry + file_disp`, not `entry + 4 + file_disp`. Line 281 is unaffected.
6. **[U] L1 entry.** Not modelled (E9259 section 9); the real L1 timing is unknown.
7. **[I] The restore call.** The decompile shows a post-success
   `pcie_dwc_write_config(dev, [+0x30], 1, saved16)` and an RC write-back; their bytes
   were not disassembled in this round (decompile only).

### 7.1 What a proper kernel import would need (not performed)

- A kernel ELF that keeps `.rodata`/`.data` strings and `__bug_table` as defined data,
  so `search_strings` sees `aspmctrl.c` and `wait for L0`. The current
  `vmlinux-kallsyms.elf` (kallsyms names, no analysis) plus the raw `vmlinux.bin`
  (string-only) is the limit.
- A decompile of `dw_pcie_bus_write_config` (its size argument) and the connect path
  that writes `aspmd`'s `+0x28`/`+0x30` fields.
- For a line table, a kernel built with `CONFIG_DEBUG_INFO`; none is present, so the
  `__bug_table` is the only source-line source.

## 8. Exact commands (read-only)

```text
# Ghidra (shared instance; read-only; no rename/retype/save/reanalyze)
tools.ghidra.list_open_programs
tools.ghidra.force_decompile   program=/vmlinux-kallsyms.elf address=0xffffff80083231d0
tools.ghidra.disassemble_bytes program=/vmlinux-kallsyms.elf start_address=<A> length=<N> variant=<v8A|AppleSilicon>
    ranges: 0xffffff80083231e8/8, 0xffffff8008323098/0x40, 0xffffff80083232b0/0x50,
            0xffffff8008323340/0x20, 0xffffff80083235c8/0x20, 0xffffff8008323628/0x20,
            0xffffff80083236e8/0x20, 0xffffff80083230d8/0x60, 0xffffff80083234c8/0x40,
            0xffffff8008323627/0xc0 (bytes), 0xffffff80083231d0/0xe0
tools.ghidra.read_memory       program=/vmlinux-kallsyms.elf address=0xffffff80086b4f70 length=8   -> 10 27 00 00 94 00 00 00
tools.ghidra.force_decompile   program=/vmlinux-kallsyms.elf address=0xffffff800839c950
tools.ghidra.search_strings    program=/vmlinux-kallsyms.elf search_term=aspmctrl   -> 0 matches
tools.ghidra.search_strings    program=/vmlinux-kallsyms.elf search_term="wait for L0" -> 0 matches

# address conversions and byte checks (read-only)
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_address_map convert \
  --program vmlinux-kallsyms.elf --from ghidra --value 0xffffff80083236fc   # file-offset 0x2a38bc
xxd -s 0x2a38bc -l 4 artifacts/a6700-boot/analysis/vmlinux-kallsyms.elf        # 000021d4 (brk #0x800)
xxd -s 0x2a33a8 -l 4 artifacts/a6700-boot/analysis/vmlinux-kallsyms.elf        # 974c80d2 (movz x23,#0x264)
xxd -s 0x635130 -l 4 artifacts/a6700-boot/analysis/vmlinux-kallsyms.elf        # 10270000 (0x2710)

# __bug_table lookup (script outside the repo; read-only; stdin-free)
$HOME/qemu-a6700-build/venv/bin/python -I <scratchpad>/bugtable.py
#   scans the 12-byte entries in [0xffffff80085e9b20, 0xffffff80085f3cb4) of artifacts/a6700-boot/vmlinux.bin
#   (raw offset = VA - 0xffffff8008080000) for bug_addr == 0xffffff80083236fc
#   -> entry 0xffffff80085f0a8c, line 281, flags 0, file string at entry+file_disp (see 4.4)

# raw string check (read-only)
grep -a -c "aspmctrl" artifacts/a6700-boot/vmlinux.bin        # 1
grep -a -c "wait for L0" artifacts/a6700-boot/vmlinux.bin     # 1
xxd -s 0x541910 -l 32 artifacts/a6700-boot/vmlinux.bin       # drivers/misc/pciedma/aspmctrl.c

# model (read only)
sed -n 7366,7485p emulators/qemu-a6700/hw/arm/sony-a6700.c     # use the Read tool in practice
sed -n 7780,7914p emulators/qemu-a6700/hw/arm/sony-a6700.c
```

## 9. Files changed

| File | Change |
| --- | --- |
| `docs/evidence/9285-a6700-kernel-aspm-decode.md` | this record (new) |

No code, test, shared doc, map, generated file, run directory or Ghidra program was
changed. Nothing is committed.
