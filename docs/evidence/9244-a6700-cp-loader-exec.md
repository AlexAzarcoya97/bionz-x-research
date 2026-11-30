# E9244 - A6700 CP loader-exec stage: opt-in AArch64 mode, declared fixtures and the observer-free run to the eret

Date: 2026-11-30. Offline QEMU 10.0.0 (`sony-a6700-cp`) only: no camera, USB, SD
or host `/dev/mem` access. Follows
[9230-a6700-cp-loader-stage.md](9230-a6700-cp-loader-stage.md) §2-§7 (container bases, the
`0xFE040050` record shapes and the `eret` hand-off) and
[E9218](9218-a6700-cp-unit-config-stream-and-init1-progress.md) /
[E9219](9219-a6700-cp-device-decode-and-backup-placement.md). Labels:
**[O]** observed in bytes, disassembly, machine source or a recorded guest
measurement; **[I]** inference; **[A]** assumption (a chosen value, not derived);
**[U]** unknown.

## 1. What this change adds

`hw/arm/sony-a6700-cp.c` gains two opt-in machine properties (`cp-loader-exec`,
`cp-pcie-ep`) and `tools/research/a6700_cp_run.py` gains the matching flags. The
default Cortex-A15/AArch32 path is unchanged: `cp-loader-exec` is `false` in
`instance_init`, the reset PC is still `CP_ENTRY`, the CPU type is still the class
default, `has_el3`/`has_el2` stay `false`, and no new region is mapped.

| Item | Default | `cp-loader-exec=on` |
| --- | --- | --- |
| CPU type | `mc->default_cpu_type` = `cortex-a15` | `cortex-a53` (set in `sony_a6700_cp_init`) |
| `has_el3` / `has_el2` | `false` / `false` | `true` / `true` |
| Cores | `cp-cores` 1..4 (`-smp` must match) | `cp-cores` 1..4; every core resets at `0xFE049000` and the loader releases cores 2..4 itself |
| Reset PC | `0x00108000` (AArch32 SVC) | `0xFE049000` (EL3, AArch64) |
| `cp-loader` windows | optional | **required** (`0xFE000000`/`0xFE800000`, 5 MiB each) |
| `0x8_00000000` alias | absent | first 256 MiB of `cp_ram[0]` (`0x800000000..0x8_0FFFFFFF`) |
| PCIe controller pages | absent | `0xF6400000` and `0xF6500000`, 4 KiB plain storage each |
| AP handshake cell | absent | `cp-pcie-ep=respond`: PA `0x00107F00` answers JUMP while it holds STBY |
| `CPUECTLR` stand-in (`cp_ectlr`) | defined (a15 workaround) | not defined (the a53 model has `CPUECTLR_EL1`) |

Refusals happen at machine init, before any guest instruction:

```
sony-a6700-cp: cp-loader-exec=on requires cp-loader=on
sony-a6700-cp: cp-pcie-ep=respond requires cp-loader-exec=on
```

The mode sets `machine->cpu_type` itself, so an explicit `-cpu` is overridden
(the runner never passes one; the a53 is part of the loader-stage contract).

**Core count.** `cp-loader-exec` accepts `cp-cores` 1..4. Every core resets at
`0xFE049000`; the loader itself decides each core's role from MPIDR (`x19 = core
id`):

* core 0 builds the EL3 tables, enables its MMU, then writes the release mailbox
  at `0xFE005000` (`+0x1c+cpu = 0` ready byte, `+0xc+4*cpu` = entry word) and runs
  the boot sequence;
* cores 1..3 run the same prologue, mark byte `0xFE00501C+cpu = 0xFF`, and wait in
  the poll stub `0xFE0494C0` for that byte to read 0;
* the loader releases twice: `0xFE049000` from the core-0 prologue (the secondaries
  re-enter and park again) and `0xFE0494F8` at the cpapp hand-off (they mark the
  byte and eret to `0x00108000`).

`--cores 1` is still accepted and still reaches the eret, but cpapp's four-slot
boot-step barrier at `0x019E9614` can then never complete (§7). No new device is
needed for the release: it is the loader's own mailbox and stub [O instructions,
I for the stage semantics].

The two PCIe controller pages are plain stored values (`cp_create_regs`, no PCIe
core, link, timer or interrupt behaviour) and exist only in `cp-loader-exec` mode,
so the default AArch32 map is untouched. `cp-pcie-ep=respond` is a separate opt-in
string property (values `respond`/`on`/`true` enable, empty/`off`/`none`/`false`
disable); any other value is refused. It also requires `cp-loader-exec=on`.

The handshake cell is four bytes at PA `0x00107F00`, mapped twice: once at the PA
and once as an alias at `0x8_00107F00`, so the loader's 64-bit view and the 32-bit
view share one word. It stores the last written word, returns `0x504D554A` while
that word is `0x59425453` (STBY), and a write of 0 clears it. Nothing else is
modelled. The constants are [O] from the loader bytes:

| value | where | meaning |
| --- | --- | --- |
| `0x59425453` | `mov w9,#0x5453` / `movk w9,#0x5942,lsl16`, loader file `0x3FF8..0x4000` | STBY, written by `CM:EP Set STBY` to `0x8_00107F00` |
| `0x504D554A` | `mov w9,#0x554a` / `movk w9,#0x504d,lsl16`, loader file `0x4048..0x404c` | the word `CM:wait com fin` compares against (`cmp w8,w9` at `0x4054`) |

Note: the request for this change quoted the expected read as `0x554A504D`
("MPJU"). The instruction bytes compare against **`0x504D554A`** (little-endian
bytes `4A 55 4D 50` = "JUMP"); `0x554A504D` would fail the loader's `cmp` and
leave the retry loop. The cell implements the observed constant, and `cp-run-069`
confirms it empirically: the loader logs `LDR:PCIe matched` and proceeds to the
eret, which it would not do for `0x554A504D`. A raw 32-bit scan finds neither value
as a literal, because both are built with `mov`/`movk` [O].

The alias is a `memory_region_init_alias` of `cp_ram[0]`'s head, not a catch-all:
an access above `0x8_0FFFFFFF` stays outside every region. The mapping exists
because the loader's own EL3 stage-1 descriptor list (image file `0x230..0x3D8`,
read as `{start, end, flags}` triples) identity-maps `0x800000000` and the sequence
touches `0x8_00107F00` (PCIe mailbox word) and `0x8_03E210FC` (TRNG copy) [O
instructions, I for the intended semantics].

The runner flags:

```
--loader-exec        passes cp-loader=on,cp-loader-exec=on (core count from --cores)
--pcie-ep-respond    passes cp-pcie-ep=respond (needs --loader-exec)
```

`summary.json` records `loader_exec`, the effective `cores`, the preload list with
SHA-256 per file, `qemu_sha256` and the full command. In AArch64 state the
fail-closed `UNMAPPED` line prints the 64-bit PC and `el=` (the AArch32 line is
unchanged, because `regs[15]` is not the PC in AArch64).

The GIC remains non-security-extended in both modes: no loader-stage access to
`0xF13A1000` is measured, so enabling the GICv2 security extensions together with
EL3 would add an unmeasured contract [A].

## 2. Declared fixtures [A] and the one verified pointer [O]

The loader reads a six-entry record table at `0xFE040050` (`FUN_005470(i)` →
`u32[0xFE040050 + (i-1)*0x40]`, `FUN_0054B4()` → `u32[0xFE040110]`). The stage
that produces those records is not on the CP volume
([9230-a6700-cp-loader-stage.md](9230-a6700-cp-loader-stage.md) §4.1), so the first run
declares them:

| PA | bytes | content | grade |
| --- | --- | --- | --- |
| `0xFE040050` | `0x180` | six `0x40` records: rec1 `0`, rec2 `0xFE04CF20`, rec3 `0xFE080000`, rec4 `0xFE048800`, rec5 `0`, rec6 `0` | **[A]** declared shape |
| `0xFE048800` | `8` | `{0x42534B42, 0}` = `"BKSB"`, LBK count 0 | **[A]** declared shape |
| `0xFE049000` | `0x9910` | `loader_spi.bin` whole file | **[O]** base proof, §2 of the stage report |
| `0xFE080000` | `0x1D200` | `MIS.bin` whole file (`MIS_HEAD`, its own `+0x0c` base) | **[O]** header field |

rec2 must be the original file bytes, not authored code: `0xFE04CF20` is
`loader_spi.bin` file `0x3F20` and holds `mov w0,#0; ret`
(`e0 03 1f 2a c0 03 5f d6`). It is the MIS copy callback that `FUN_004280` calls
once per `MIS_HEAD` sub-image; returning 0 is success, and because it copies
nothing the MIS sub-images are **not** placed at `0xFE080A00/0xFE08C200/0xFE093200`
in this run. That is a declared limit of the fixture set, not loader behaviour.

The LBK stub is declared but not read in these runs: `FUN_0056D8` is gated by the
mode word at `0xFE26C300`, which starts 0, and the loader logs
`LBK_E:no entry:<id>` / `LBK_E:Read Bkup:<id>` for every id it asks for (see
§5 receipts). rec3/rec4 are therefore exercised for their addresses only through
`FUN_004588` and the LBK mode check.

Fixture files (git-ignored, `artifacts/a6700-boot/analysis/cp-loader-exec/`):

```sh
python3 artifacts/a6700-boot/analysis/cp-loader-exec/make_fixtures.py
# rec2 callback verified at loader_spi.bin 0x3F20: e0031f2ac0035fd6 (mov w0,#0; ret)
# rec-table.bin 384 B sha256=752c323149fa7259a9a00c2251f68d313164c645000108f72d78e9ca89d857c8
# bksb.bin        8 B sha256=933093817ce63fc153225392cd4945cf5abf60be955e612b2bfb22eecae0a534
```

The generator re-checks rec2's bytes against `cp-fw/loader_spi.bin` and refuses a
mismatch, so the declared pointer can never drift into authored code.

Input identities used by the receipts:

| input | size | SHA-256 |
| --- | --- | --- |
| `cp-fw/loader_spi.bin` | 39,184 | `314d372d0d2b9883c3b9dc04b40389edb3100e6d5ef529633cc427c3d0cab72e` |
| `cp-fw/MIS.bin` | 119,296 | `4cd3e9bc3a0a4aec4793bff77e7ca4dccdba8637212cd632cdc5ecbe550daf98` |
| `cp-fw/cpapp-b.bin` (`--image`) | 17,892,024 | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `cp-fw/DmmCfg.bin` (constructed-input run only) | 43,972 | `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `analysis/cp-preload-smoke/Backup-mapB.bin` (constructed-input run only) | 2,351,065 | `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `qemu-system-aarch64` after this change | 33,915,728 | `153f6f04da674289d133dd6abe4d8b96e18857f983e028babe656bfa9ca9acd5` |

The `--image` is loaded at `0x00108000` in every run because it is the loader's
`eret` target; in loader-exec mode the guest reaches it only through the loader.

## 3. Exact commands

Build (repository root; `install_machine.sh` copies the machine source and
`ninja` relinks):

```sh
sh emulators/qemu-a6700/build_qemu.sh ~/qemu-a6700-build/qemu-10.0.0
shasum -a 256 ~/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64
# 153f6f04da674289d133dd6abe4d8b96e18857f983e028babe656bfa9ca9acd5
```

First loader run (fail-closed, observer-free: no gdbstub, no sampling; the only
probe is the final HMP `pmemsave`):

```sh
FIX=artifacts/a6700-boot/analysis/cp-loader-exec
FW=artifacts/a6700-boot/cp-fw
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-064-loader-exec \
    --timeout 20 --no-hmp-sample --loader-exec --tomco none --backup none \
    --preload 0xFE040050=$FIX/rec-table.bin \
    --preload 0xFE048800=$FIX/bksb.bin \
    --preload 0xFE049000=$FW/loader_spi.bin \
    --preload 0xFE080000=$FW/MIS.bin \
    --dump-klog --dump-mem 0xFE005000:0x20:mailbox \
    --dump-mem 0xFE20C028:0x1000:logring --dump-after 12
```

Diagnostic continuation (`mmio-stop=off`, the existing diagnostic mode: it logs
the first 64 distinct unmapped addresses and answers 0; it is never a success
claim). `cp-run-067` repeats `cp-run-066` and adds the two alias-proof windows:

```sh
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-067-loader-exec-alias \
    --timeout 20 --no-hmp-sample --mmio-stop off --loader-exec --tomco none --backup none \
    --preload 0xFE040050=$FIX/rec-table.bin --preload 0xFE048800=$FIX/bksb.bin \
    --preload 0xFE049000=$FW/loader_spi.bin --preload 0xFE080000=$FW/MIS.bin \
    --dump-klog --dump-mem 0xFE005000:0x20:mailbox \
    --dump-mem 0xFE20C028:0x1000:logring \
    --dump-mem 0x03E21000:0x800:trng --dump-mem 0x00107F00:0x10:pcie-mailbox \
    --dump-after 12
```

`--tomco none --backup none` keeps the receipt about the loader stage alone; the
loader reads neither region (no literal for `0x00100000`/`0x04000000` in
`loader_spi.bin`).

With the PCIe pages mapped (same preloads, same alias), the same command becomes
`cp-run-068`, and adding the handshake stand-in gives `cp-run-069`:

```sh
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-068-loader-exec-pcie \
    --timeout 20 --no-hmp-sample --loader-exec --tomco none --backup none \
    --preload 0xFE040050=$FIX/rec-table.bin --preload 0xFE048800=$FIX/bksb.bin \
    --preload 0xFE049000=$FW/loader_spi.bin --preload 0xFE080000=$FW/MIS.bin \
    --dump-klog --dump-mem 0xFE005000:0x20:mailbox \
    --dump-mem 0xFE20C028:0x1000:logring --dump-after 12

python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-069-loader-exec-eret \
    --timeout 20 --no-hmp-sample --loader-exec --pcie-ep-respond \
    --tomco none --backup none \
    --preload 0xFE040050=$FIX/rec-table.bin --preload 0xFE048800=$FIX/bksb.bin \
    --preload 0xFE049000=$FW/loader_spi.bin --preload 0xFE080000=$FW/MIS.bin \
    --dump-klog --dump-mem 0xFE005000:0x20:mailbox \
    --dump-mem 0xFE20C028:0x1000:logring --dump-mem 0x00107F00:4:pcie-ep \
    --dump-after 12
```

Post-eret probes (observer-free: HMP register sampling and a QEMU `-d int` trace,
no gdbstub, no stepping):

```sh
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-070-loader-exec-pcs \
    --timeout 20 --loader-exec --pcie-ep-respond --tomco none --backup none \
    --preload 0xFE040050=$FIX/rec-table.bin --preload 0xFE048800=$FIX/bksb.bin \
    --preload 0xFE049000=$FW/loader_spi.bin --preload 0xFE080000=$FW/MIS.bin

python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-071-loader-exec-exc \
    --timeout 6 --no-hmp-sample --trace-int --loader-exec --pcie-ep-respond \
    --tomco none --backup none \
    --preload 0xFE040050=$FIX/rec-table.bin --preload 0xFE048800=$FIX/bksb.bin \
    --preload 0xFE049000=$FW/loader_spi.bin --preload 0xFE080000=$FW/MIS.bin
```

Multi-core receipts (same `$FIX`/`$FW` preload set; `--cores` now selects the
count, `--loader-exec` no longer forces 1):

```sh
# 1-core barrier control (cp-run-079; cp-run-072 is the same on the previous build)
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-079-loader-1core-control \
    --timeout 20 --cores 1 --no-hmp-sample --loader-exec --pcie-ep-respond \
    --tomco none --backup none \
    --preload 0xFE040050=$FIX/rec-table.bin --preload 0xFE048800=$FIX/bksb.bin \
    --preload 0xFE049000=$FW/loader_spi.bin --preload 0xFE080000=$FW/MIS.bin \
    --dump-klog --dump-after 10 --dump-mem 0x019E9614:0x30:steps \
    --dump-mem 0x019E9584:0x10:mutex0 --dump-mem 0x011C7314:4:stage \
    --dump-mem 0x011DA014:4:handoff --dump-mem 0x00108D94:4:relflag \
    --dump-mem 0xFE005000:0x20:mailbox

# 4-core loader run (cp-run-073; 074 is the same with HMP PC samples)
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-073-loader-4core \
    --timeout 20 --cores 4 --no-hmp-sample --loader-exec --pcie-ep-respond \
    --tomco none --backup none \
    --preload 0xFE040050=$FIX/rec-table.bin --preload 0xFE048800=$FIX/bksb.bin \
    --preload 0xFE049000=$FW/loader_spi.bin --preload 0xFE080000=$FW/MIS.bin \
    --dump-klog --dump-after 15 --dump-mem 0x019E9614:0x30:steps \
    --dump-mem 0x019E9584:0x40:mutex --dump-mem 0x011C7314:4:stage \
    --dump-mem 0x011DA014:4:handoff --dump-mem 0x00108D94:4:relflag \
    --dump-mem 0xFE005000:0x20:mailbox

# 4-core + constructed cpapp config (cp-run-075; 076 is the stock-Backup control,
# 077 the same with HMP samples, 078 the same with the ADC windows)
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-075-loader-4core-config \
    --timeout 30 --cores 4 --no-hmp-sample --loader-exec --pcie-ep-respond \
    --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
    --preload 0x09A08E00=$FW/DmmCfg.bin \
    --preload 0xFE040050=$FIX/rec-table.bin --preload 0xFE048800=$FIX/bksb.bin \
    --preload 0xFE049000=$FW/loader_spi.bin --preload 0xFE080000=$FW/MIS.bin \
    --dump-klog --dump-after 20 --dump-mem 0x019D8070:4:registry \
    --dump-mem 0x019D8074:8:cfg --dump-mem 0x019E9614:0x30:steps \
    --dump-mem 0x011C7314:4:stage --dump-mem 0xFE005000:0x20:mailbox
```

## 4. First-run receipt (fail-closed, `cp-run-064`)

QEMU `0adfaeeb…`, `-M sony-a6700-cp,cp-image=…/cpapp-b.bin,mmio-stop=on,cp-cores=1,
cp-loader=on,cp-loader-exec=on,cp-preload=0xfe040050=…;0xfe048800=…;0xfe049000=…;0xfe080000=…`,
`-smp 1`. Result: exit status **2**, verdict `exited`, one line on stderr:

```
a6700-cp: UNMAPPED read addr=0xf64008bc size=4 val=0x0 pc=0x00000000fe04c2dc el=3
```

* The stop is a **read of `0xF64008BC`, 4 bytes, at `PC=0xFE04C2DC`, EL3, AArch64**.
  No exception was taken; the board's fail-closed unmapped handler ends the run
  (ESR/ELR are therefore not applicable to this stop). `el=3` is QEMU's own
  `extract32(pstate, 2, 2)`, so the loader really is executing at EL3.
* `0xFE04C2DC` is `loader_spi.bin` file `0x32DC`, inside `PCIe_EP_PERST_Switch`
  (entry `0xFE04C1B8`, file `0x31B8`; its own log string is
  `PCIe_EP_PERST_Switch` at `0xFE051ECA`). The address is built two instructions
  earlier: `add w20, w21, #0x8bc` with `w21 = u32[0xFE0528F4] = 0xF6400000`
  (tail table at `0xFE0528E8` = `{0xFE051E8B, 4, 0xF6400000, 0xF11C0000, 0}`),
  i.e. **`0xF6400000 + 0x8BC` = the PCIe controller register block, which that
  build does not map** (the two pages are added in §6). The same function already
  read and wrote `0xF11C2380` (mapped as `cp-pcie-phy`) without complaint.
* Call chain [O disassembly]: `FUN_005A28` (boot sequence `0xFE04EA28`) →
  `FUN_00621C` (sequence runner `0xFE04F21C`) → its per-step PCIe state machine
  `0xFE04EB04` (called at `0xFE04F244` and after every entry at `0xFE04F378`) →
  state `5` at `ctx+0xF4` → `0xFE04C028` → `0xFE04C1B8`
  (`PCIe_EP_PERST_Switch`) → `0xFE04C2DC`.
* Nothing was dumped: the process exited at the stop, before `--dump-after 12`.
  The run directory holds `stderr.log`, `stdout.log` (empty), `summary.json`,
  `cp-uart.log` and the unused `hmp.sock` path.
* The `eret` was **not** reached: `FUN_005A28` writes `0xFE0494F8` into the
  `0xFE005010..0xFE005018` mailbox and then calls the `eret` helper `0xFE04D1BC`
  only after `FUN_00621C` returns non-negative, and the stop is inside
  `FUN_00621C`.

This is a stop receipt, not a success: the loader ran its EL3 prologue, built its
identity tables, released the absent cores 1..3 and entered the sequence runner,
then hit an unmapped PCIe controller register.

## 5. Diagnostic receipts: what the same boot does past the stop

`cp-run-066` / `cp-run-067` are identical except `mmio-stop=off`. Their **first**
unmapped line is byte-identical to §4 (`read 0xf64008bc … pc=0x…fe04c2dc el=3`), so
the two runs are the same execution up to that point. Because the stop is
deterministic, the diagnostic's log ring also fixes the ordering of the
fail-closed run's prefix [O for the log, I for the ordering].

Log ring (`0xFE20C028`, printable strings, guest time in µs):

```
LD3:CM:ldr_common_  done:1235 us
LD3:Load LBkup      done:2090 us
LD3:Init DbgLv      done:2161 us
SPI Loader Ver.00.16 (May 21 2020 21:28:44)
LD3:Disp Ldr ver    done:2180 us
LD3:CM:PCIe Setup   done:2203 us
PCI:PERST4 p:12 b:1
LD3:PCIe Pre-Init   done:2756 us
DGU:MIS Ver:600019
DGU:Jump DGU[TRNG]
DGU:Jump DGU[TRNG]
DGU:Jump DGU[TRNG]
DGU:Done DGU, MIS 3files.
LDR:Wake DDR Done. time = 3178[us]
LD3:CM:ddr_wake     done:3193 us
LD3:PCIe load patch  done:3199 us
LD3:PCIe apply patch done:3211 us
LDR:ldr_nor_init skip. time = 3243[us]
LD3:CM:NOR Init     done:3255 us
LD3:PCIe Clear Sig  done:3280 us
LD3:PCIE sns state  cont:3319 us
LD3:PCIe Post-Init  done:23451 us
LD3:PCIe LinkUp     done:23620 us
LD3:PCIe Init-Dev   done:23915 us
LDR:pcie_stm_comm_ready. time = 23930[us]
LD3:PCIE sns state  done:23945 us
LDR:PCIe send stand-by. time = 23971[us]
LD3:CM:EP Set STBY  done:23990 us
LDR:COPY MIS TRNG DATA @0x00000000fe080200 -> @0x0000000803e210fc
LD3:Cpy TRNG data   done:24056 us
LDR:PCIe unmatched. time = 24074[us]
LD3:CM:wait com fin cont:24085 us
```

Findings:

1. **The sequence completes through "Cpy TRNG data"** and the declared fixtures are
   exercised as declared: `DGU:MIS Ver:600019` followed by three
   `DGU:Jump DGU[TRNG]` lines and `DGU:Done DGU, MIS 3files.` show `FUN_004280`
   iterating the preloaded `MIS_HEAD` (`count = 3`) and calling rec2
   (`0xFE04CF20`, `mov w0,#0`) three times with success.
2. **The 64-bit alias is exercised [O]**:
   * `LDR:COPY MIS TRNG DATA @0xfe080200 -> @0x0803e210fc` copies
     `MIS.bin[0x200..0x800]` (1536 bytes, all `0xFF`) to `0x8_03E210FC`;
   * the dump of PA `0x03E21000..0x03E21800` shows `0x03E21000..0x03E210FB` all
     zero (untouched RAM) and `0x03E210FC..0x03E216FB` **all `0xFF`** — the copy
     arrived through the alias at PA `0x03E210FC`;
   * PA `0x00107F00` holds `53 54 42 59` = `"STBY"`, written by
     `LD3:CM:EP Set STBY` through `0x8_00107F00`; the earlier
     `LD3:PCIe Clear Sig` wrote 0 there.
3. **The `eret` is still not reached**: the last line is
   `LD3:CM:wait com fin cont:` and there is no
   `LDR:ldr_jump_to_kernel addr=0x108000`. `CM:wait com fin`
   (`0xFE04D034`) reads `u32[0x8_00107F00]` and compares it with `0x504D554A`
   (`"JUMP"`); it returns 1, the entry's arg has bit 0 set, and the runner retries
   the entry without advancing. Nothing in this single-core configuration writes
   `"JUMP"`, so the loop is a wait on an external/companion producer [O loop,
   U producer].
4. The mailbox dump at `0xFE005000` shows the **core-release** values only:
   `0xFE005010/+0x14/+0x18 = 0xFE049000` (the releases written for cores 1..3 by
   `0xFE0494A4`) and byte `0xFE00501C = 0xFF` (core 0's own `0xFE04947C` mark).
   The cpapp hand-off value `0xFE0494F8` (written by `FUN_005A28` only after the
   sequence returns) is absent, independently confirming "no eret".
5. Further unmapped accesses, in order (diagnostic only; each answered with 0):
   `0xF6400000`, `0xF6400008`, `0xF640000C`, `0xF640002C`, `0xF640003C`,
   `0xF6500010`, `0xF6500014`, `0xF6500018`, `0xF650001C`, `0xF6500020`,
   `0xF6500024`, `0xF6400710`, `0xF640080C`, `0xF6400034`, `0xF6400890`,
   `0xF6400018`, `0xF640001C`. They are PCIe controller/PHY-adjacent blocks
   (`0xF6400000`, `0xF6500000`); `0xF1020000` is **not** reached and no literal
   for it exists in `loader_spi.bin`.

No receipt in this section establishes a PCIe link, a "JUMP" producer, or an `eret`.

## 6. PCIe controller windows and the eret (`cp-run-068`..`071`)

All four runs use the QEMU below and the §3 preload set; `cp-run-069`..`071` add
`--pcie-ep-respond`.

### 6.1 The two plain windows remove the stop and leave only the handshake (`cp-run-068`)

QEMU `2c7d3dba…`, no `UNMAPPED` line, verdict `exited` because the `--dump-after 12`
HMP `pmemsave` ended the run (harness end, not guest success). The log ring repeats
the §5 sequence and ends:

```
LDR:PCIe send stand-by. time = 24260[us]
LD3:CM:EP Set STBY  done:24274 us
LDR:COPY MIS TRNG DATA @0x00000000fe080200 -> @0x0000000803e210fc
LD3:Cpy TRNG data   done:24345 us
LDR:PCIe unmatched. time = 24363[us]
LD3:CM:wait com fin cont:24374 us
```

The mailbox is still the core-release set (`0xFE005010/+0x14/+0x18 = 0xFE049000`),
so the hand-off (`0xFE0494F8`) has not happened. The two 4 KiB controller pages
therefore cover every PCIe controller access the loader makes; the remaining
blocker is the absent `"JUMP"` producer.

### 6.2 The declared handshake unblocks the sequence and the loader erets (`cp-run-069`)

Log ring tail:

```
LDR:PCIe send stand-by. time = 23833[us]
LD3:CM:EP Set STBY  done:23845 us
LDR:COPY MIS TRNG DATA @0x00000000fe080200 -> @0x0000000803e210fc
LD3:Cpy TRNG data   done:23914 us
LDR:PCIe matched. time = 24252[us]
LD3:CM:wait com fin done:24266 us
LDR:ldr_jump_to_kernel addr=0x108000
```

Mailbox dump at `0xFE005000` (`0x20` bytes, xxd layout):

```
00000000: 0000 0000 0000 0000 0000 0000 0000 0000
00000010: f894 04fe f894 04fe f894 04fe ff00 0000
```

i.e. `0xFE005000..0xFE00500F` zero (including the `+0xd..+0xf` clears),
`0xFE005010/+0x14/+0x18 = 0xFE0494F8`, byte `0xFE00501C = 0xFF`.

`0xFE0494F8` is exactly the value `FUN_005A28` writes at `0xFE04EA7C..0xFE04EA94`
before calling the eret helper, and it replaces the core-release `0xFE049000`, so
the hand-off ran. The cell dump at PA `0x00107F00` reads `4a 55 4d 50` = "JUMP",
i.e. the read-side answer while the cell holds STBY. This run also ended by the
12 s HMP quit; on its own it shows the loader *decided* to eret, not that cpapp ran
(§4's rule against success from an HMP quit applies).

### 6.3 cpapp executes after the eret (`cp-run-070`, `cp-run-071`)

`cp-run-070` samples `info registers -a` every 3 s over the private HMP socket (no
gdbstub, no stepping). Three identical samples, verdict `stalled`:

```
samples: pc {'0': '00607978'} lr {'0': '019e9584'}   (x3)
```

* `0x00607978` is inside `cpapp-b.bin` (base `0x00108000`, size `0x11102B8`), not
  in the loader (`0xFE049000..0xFE052910`), so the CPU left the loader.
* The sample is printed as `R14`/`R15`, the AArch32 register view; QEMU prints
  `X0..X30`/`PC` in AArch64 state. The eret left the CPU in AArch32.

`cp-run-071` runs 6 s with `-d int,guest_errors,cpu_reset`. `qemu.log` (555 bytes,
no exceptions anywhere) starts:

```
CPU Reset (CPU 0)
...
PSR=40000000 -Z-- A S usr26
Exception return from AArch64 EL3 to AArch32 EL1 PC 0x108000
AArch32 mode switch from svc to irq PC 0x60dafc
AArch32 mode switch from fiq to und PC 0x60db1c
AArch32 mode switch from und to abt PC 0x60db2c
AArch32 mode switch from abt to sys PC 0x60db3c
```

`Exception return from AArch64 EL3 to AArch32 EL1 PC 0x108000` is QEMU's own
record of the `eret` at loader file `0x4CD8` (`elr_el3 = x0 = 0x00108000`,
`spsr_el3 = 0x13`, `scr_el3 = 0x30`); the `AArch32 mode switch` lines are cpapp's
own per-mode stack setup at `0x60DAFC..0x60DB3C`. There is no `Taking exception`
line, so cpapp is not stuck in an exception loop.

The parked PC is the instruction after a `wfe` (`0x607974`) in a
spinlock/critical-section routine: `0x6079C0..0x6079D4` is an
`ldrex`/`strex` ticket lock with `0xFF` as the unlocked sentinel,
`0x6079DC..0x6079E4` is `clrex; wfe; b 0x6079C0`, and five ARM branches target
`0x607974` [O instructions]. On one core with no event or interrupt source the
guest parks in that wait; naming it a spinlock is [I].

Limits of this receipt: cpapp's own log windows (`0xC0000` boottime, `0xE0000`
klog) stay zero in `cp-run-069`, so this measures "the CPU executes cpapp", not
cpapp's init progress. The eret target is confirmed; no cpapp subsystem is.

## 7. Multi-core release and cpapp's boot-step barrier (`cp-run-072`..`080`)

### 7.1 The one-core state: the 0x607978 park is a four-slot barrier

`cp-run-072` (build `2c7d3dba…`) and `cp-run-079` (build `153f6f04…`, after the
core-count lift) are the same 1-core run with the §6 handshake. Both end with the
12 s HMP `pmemsave` (exit 0, harness end) and no `UNMAPPED`, and both dump:

| window | value | reading |
| --- | --- | --- |
| `0x019E9614` | `steps[0] = 1`, `steps[1..3] = 0` | core 0 published step 1 of the four-slot barrier and waits |
| `0x019E9584` | `{0xFF, 0, 0x200000DF, 0}` | mutex 0 free (`0xFF` owner) with its saved APSR |
| `0x011C7314` | `0` | cpapp boot stage, still 0 |
| `0x011DA014` | `0x00108D94` | pointer to cpapp's secondary release flag |
| `0x00108D94` | `1` | that flag, set by core 0 |
| `0xFE005010..` | `0xFE0494F8` ×3 | the loader hand-off ran |

So with one core cpapp starts, releases its absent secondaries, publishes step 1 in
the barrier at `0x019E9614` and waits: slots 1..3 stay 0 forever. That is the
`0x607978` park of E9222 — a boot-step barrier, not a lock or IRQ wait. The
observed step is 1 (not 3/5): the primary path publishes step 1 before it reaches
the stage-3 publish (stage stays 0). The four direct `bl 0x607930` sites in
`cpapp-b.bin` are `0x601068` (step 5, primary) and `0x60844C`/`0x608454`/`0x608474`
(steps 1/2/5, the secondary routine `0x60843C` entered from `0x60DB80`), so the
primary path's step-1 publish is an indirect call [I; the pointer is U].

### 7.2 Four cores: the loader's own release, and cpapp past the barrier

`cp-loader-exec` now accepts `cp-cores` 1..4; every core resets at `0xFE049000`
and `--loader-exec` keeps the runner's `--cores`. `cp-run-073` (no cpapp config)
dumps:

| window | value | reading |
| --- | --- | --- |
| `0x019E9614` | `5, 5, 5, 5` | all four cores reached step 5; the barrier passed |
| `0x019E9584`..`0x019E95C4` | `0xFF` owner ×4 | all four per-CPU mutexes free |
| `0x011C7314` | `0x0D` | core 0 advanced the boot stage to 13 |
| `0x011DA014` / `0x00108D94` | `0x00108D94` / `1` | secondaries released |
| `0xFE005000` | `0xFE0494F8` ×3, bytes `+0x1C..+0x1F = 0xFF` ×4 | the hand-off; every core marked its byte |

No `UNMAPPED` line. That is the full multi-core loader contract working without a
new device: cores 1..3 entered the loader at reset, waited in `0xFE0494C0`, were
released by the core-0 mailbox at the hand-off, marked `0xFE00501C+ cpu` and ereted
to `0x00108000`; cpapp then passed its barrier and ran to its idle loop.

`cp-run-074` (HMP samples, no config): core 0 executed `0x128268`, `0x5E94FC`,
`0x602424`, `0x5F7CE0`, then all four cores sat in the idle loop
`0x005E94F8`/LR `0x005E94F4` (verdict `stalled`): with no `tomco`/`Backup` there is
nothing further to do.

`cp-run-075` adds the cpapp environment (`tomco.txt`, `Backup-mapB.bin`,
`DmmCfg.bin` at `0x09A08E00`):

| window | value |
| --- | --- |
| `0x019D8070` | `0x025B6A68` (unit-config registry installed) |
| `0x019D8074/78` | `0x09A08E00` / `0x0000ABC4` (whole stream consumed) |
| `0x019E9614` / `0x011C7314` | `5,5,5,5` / `0x0D` |

The boottime log lists every `UIN B`/`UIN E` init section from `TOPPERS_KERNEL`
through `USER_TSK_INIT1`, `PCIDMA_INIT`, …, `USER_TSK_DRV_INIT`, then
`USER_TSK_INIT2`, `tsk_init begin`, `upm_cp:Task Initialize` and `tsk_init call
0x0010..0x0094`; klog shows `FirmVer: 32001_06.2025052401`, four `start_task>`
lines, `2: pcieif_blog_ready` and the known `boot_init_dsp_drv_uart : BACKUP READ
ERROR` BK4 line. No `UNMAPPED`.

`cp-run-076` is the control: same 4 cores and `tomco.txt` but the stock
`Backup.bin` and no `DmmCfg.bin` preload. Registry and cfg stay 0 — the unit-config
parse still fails on the stock map through the loader path, exactly as `cp-run-046`
did on the AArch32 machine. So the registry result is still driven by the
constructed input, not by the loader path.

`cp-run-077` (HMP samples, config): cores 1..3 idle at `0x005E94F8` while core 0
keeps executing (`0x1281F0`, `0x602388`, `0x6251F4`, `0x5F8214`, `0x6252D8`) for
the full 30 s; no `UNMAPPED`, no stall. `cp-run-078` dumps the ADC state:
`0x019CC650 = 0x00BD8ED9` (ch0 handler), `+4 = 0` (ch1 handler never installed),
`0x019CC658/65C = 1/1`, `0x01A68C20 = 1`, and no `0xF1041xxx` access — identical
to the AArch32 receipt `cp-run-065`.

### 7.3 The AP handshake is still the gate (`cp-run-080`)

Four cores without `cp-pcie-ep=respond`: the loader plateaus at
`CM:wait com fin` (`LDR:PCIe unmatched` → `LD3:CM:wait com fin cont`), the mailbox
keeps `0xFE049000` at `+0x10/+0x14/+0x18` with bytes `+0x1C..+0x1F = 0xFF` (all four
cores marked), and `0x019E9614` stays all zero (cpapp never ran). The multi-core
release gets the cores to the cpapp entry; the handshake remains the loader-stage
gate.

## 8. `pbl_adc` channel 1 at `0xF1041000` and the constructed-input receipt

A separate correction landed in the same file: the `pbl_adc` channel-1 page is
`0xF1041000`, not `0xF1050000`. The helpers compute
`0xF1040000 + (ch << 12) + off` (`0xBD8A78: lsls r0,r0,#0xc`), the ch1 helpers
`0x56E708`/`0x56EB78` use `0xF1041048`/`0xF1041000`, and no `0xF1050xxx`
reference exists in `cpapp-b.bin`
([9234-a6700-cp-stream-link.md](9234-a6700-cp-stream-link.md) §1/§4.1). The machine now maps
`cp-adc1` at `0xF1041000`, 4 KiB, contiguous below the PBL timer at `0xF1042000`;
`cp-adc0` (`0xF1040000`) and `cp-hs` (`0xF4800000`) are unchanged. The test that
pins the window list asserts the new base and that `0xF1050000` no longer appears.

One observer-free constructed-input run (E9218 §3 input: `Backup-mapB.bin` and
`DmmCfg.bin` at PA `0x09A08E00`; default AArch32 machine, 4 cores, `mmio-stop=on`)
re-checks the E9219 result on the rebuilt binary, which also carries the
`cp-adc1` correction:

```sh
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-065-adc1-ch1-page \
    --timeout 20 --cores 4 --no-hmp-sample \
    --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
    --preload 0x09A08E00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
    --dump-klog --dump-after 12 \
    --dump-mem 0x019CC650:0x18:adcshadows --dump-mem 0x01A68C20:4:adcgate \
    --dump-mem 0x019D8070:4:registry --dump-mem 0x019D8074:8:cfg
```

Result: exit status 0 with verdict `exited` (the HMP `pmemsave` ends the run —
harness end, not guest success), **no `UNMAPPED` line**, and:

| window | value | reading |
| --- | --- | --- |
| `0x019D8070` | `0x025B6A68` | unit-config registry installed, **unchanged** |
| `0x019D8074` / `0x019D8078` | `0x09A08E00` / `0x0000ABC4` | whole `DmmCfg.bin` stream consumed |
| `0x019CC650` | `0x00BD8ED9`, `+4 = 0` | ch0 handler table entry set, **ch1 entry still 0** |
| `0x019CC658` / `0x019CC65C` | `1` / `1` | BK4 enables: both channels enabled |
| `0x01A68C20` | `0x00000001` | ADC open flag set; both completion bytes still 0 |

`0xF1041000` was **not touched**: `grep f1041 stderr.log` finds no line, in line
with the channel-0 wait loop never returning (§4.6 of the stream-link report).
Ch1 is enabled (`0x019CC65C = 1`) but `FUN_0057255C(1)` was never called, which is
why its handler slot `0x019CC654` is still 0. The registry staying
`0x025B6A68` reproduces E9218/E9219 on the rebuilt binary.

## 9. Tests

`tests/test_a6700_cp_run.py` (42 tests, `~/qemu-a6700-build/venv/bin/python -m
unittest tests.test_a6700_cp_run -v` → `Ran 42 tests … OK`) adds:

* `test_loader_exec_option_keeps_cores_and_adds_loader` — `--loader-exec` passes
  `cp-cores` from the runner (4 by default, 1 still selectable), `-smp` matches,
  and the option string is `,cp-loader=on,cp-loader-exec=on`; the default command
  carries neither flag.
* `test_pcie_ep_respond_option` — the default command has no `cp-pcie-ep`, and
  `--pcie-ep-respond` appends `,cp-loader-exec=on,cp-pcie-ep=respond`.
* `test_pcie_ep_respond_requires_loader_exec` — the runner refuses the flag alone.
* `test_default_timeout_is_short_and_sampling_on` — also checks the parsed
  `loader_exec` flag (default `False`, set with `--loader-exec`).
* `test_loader_exec_mode_is_opt_in_and_a53` — the source pins `loader_exec = false`,
  the `cp-loader` refusal, the absence of a `cp-cores` refusal, the `cortex-a53`
  override, `has_el3`/`has_el2` from `s->loader_exec`,
  `CP_LOADER_ENTRY`/`CP_DRAM_ALIAS`/`CP_DRAM_ALIAS_SIZE`, the DRAM alias, the
  property and the unchanged default `mc->default_cpu_type = cortex-a15` plus
  `rctx->pc = s->loader_exec ? CP_LOADER_ENTRY : CP_ENTRY`.
* `test_loader_exec_pcie_windows_and_ep_cell` — `cp-loader-pcie0`/`1` at
  `0xF6400000`/`0xF6500000`, `CP_PCIE_EP_ADDR`/`ALIAS`/`STBY`/`JUMP`, the IO region
  plus its alias, the `cp-pcie-ep` property, its `requires cp-loader-exec=on`
  refusal and `pcie_ep = false`.
* `test_unmapped_a64_pc_is_printed_in_full` — the AArch64 branch of `cp_unmapped`.
* `test_loader_exec_contract_is_refused_at_init` (real QEMU) — the `cp-loader`
  refusals (1 and 4 cores) and the `cp-pcie-ep` refusal exit non-zero with the
  expected message.
* `test_post_unit_config_device_windows` — `cp-adc1` at `0xF1041000`, and
  `assertNotIn("0xF1050000", src)`.

The three pre-existing real runs (default idle, tomco stall, Backup INIT1 abort)
still pass, so the default Cortex-A15 path is not regressed.

## 10. Limits and the next boundary

* **The AP handshake is declared and still required.** With the two PCIe
  controller pages mapped the loader plateaus at `CM:wait com fin` because nothing
  writes `"JUMP"` (`cp-run-068`, `cp-run-080`); only `cp-pcie-ep=respond` lets it
  log `LDR:ldr_jump_to_kernel addr=0x108000` and eret (`cp-run-069`, and the
  4-core runs). The cell is [A] and off by default.
* **cpapp now progresses to its own INIT2 boundary.** With four cores and the
  constructed input (`cp-run-075`), cpapp completes every `UIN B`/`UIN E` init
  section through `USER_TSK_DRV_INIT`, enters `USER_TSK_INIT2` and reaches
  `tsk_init call 0x0094` — the `pbl_adc` init that is the AArch32 frontier
  (`cp-run-042`/`cp-run-065`). The frontier is cpapp's ADC wait, not the loader.
  The stream-link/ADC details are unchanged from
  [9234-a6700-cp-stream-link.md](9234-a6700-cp-stream-link.md).
* **Two and three cores are untested.** The barrier has four slots; only 1 and 4
  were run. With one core cpapp parks at step 1 (§7.1); whether cpapp tolerates
  two or three cores is [U].
* **The loader release is the loader's own code.** No release device was added:
  cores 1..3 reset at `0xFE049000`, park in `0xFE0494C0` and are released by the
  core-0 mailbox write at `0xFE0494F8`. The stage semantics ("re-enter at
  `0xFE049000`, then eret at the hand-off") are [I] from the instructions and the
  `cp-run-073` mailbox/step dumps.
* **The PCIe pages are plain storage.** `0xF6400000`/`0xF6500000` store what is
  written and nothing else: no link training, no status bits, no interrupt. The
  diagnostic steps `PCIE sns state`, `PCIe Post-Init`, `PCIe LinkUp` and
  `PCIe Init-Dev` complete on stored values and time, which is why they are not
  evidence of a link.
* **One core cannot finish cpapp's boot.** The barrier is four-slot; with one core
  core 0 publishes step 1 and waits forever (§7.1). The one-core mode is retained
  because it isolates the loader from cpapp's barrier, not as a cpapp boot.
* **The eret runs secure.** The helper sets `scr_el3 = 0x30` (NS = 0) and
  `spsr_el3 = 0x13`, so cpapp starts at secure AArch32 SVC EL1; QEMU's GIC has no
  security extensions, so any later secure/non-secure distinction is unmodelled
  [O for the values, U for the consequences].
* **The record table, the BKSB stub and the callback are declared.** rec2's code is
  the loader's own `mov w0,#0; ret`, but the table entries that point at it,
  `0xFE080000` and `0xFE048800` are [A]; the real producer of the six records is
  still [U] (stage report §4.1). The callback copies nothing, so the MIS
  sub-images at `0xFE080A00/0xFE08C200/0xFE093200` stay unloaded.
* **Timer/PLL behaviour under EL3** is unmeasured; the loader's only
  timer/core-count register traffic is `CNTFRQ_EL0 = 0x1E8480` and a
  read-or-write of `L2CTLR_EL1` (`s3_1_c11_c0_2`, bits 0 and 5), whose write the
  a53 model ignores.
* **Next boundary, in order:** (1) the `tsk_init call 0x0094` handler
  (`pbl_adc` init) and its ch0 completion wait — the same frontier as the AArch32
  machine, now reached through the loader on four cores; (2) find the real
  `"JUMP"` producer (AP or companion core) so the handshake cell can be retired;
  (3) run the 2- and 3-core variants to learn whether cpapp tolerates missing
  barrier slots; (4) replace the two plain PCIe pages with a measured register
  contract if a later run depends on a status bit they now answer 0 to.

Run directories (git-ignored, preserved): `cp-run-060-a15-smoke` (default AArch32
path, 6 s timeout, no `UNMAPPED` — the no-regression smoke), `cp-run-061-loader-exec-first`,
`cp-run-062-loader-exec-pc`, `cp-run-063-loader-exec` (the first three used
intermediate builds `cfa9639c`, `a0c7db75`, `11090964`; 063 also printed a wrong
`el=0` because the EL extraction read `uncached_cpsr`),
`cp-run-064-loader-exec`..`cp-run-067-loader-exec-alias` (build `0adfaeeb…`: stop,
adc1 receipt, diagnostic, alias proof), `cp-run-068-loader-exec-pcie`..
`cp-run-071-loader-exec-exc` (build `2c7d3dba…`: PCIe pages, eret, PCs, `-d int`),
and the multi-core receipts `cp-run-072-loader-barrier-1core`,
`cp-run-073-loader-4core`, `cp-run-074-loader-4core-pcs`,
`cp-run-075-loader-4core-config`, `cp-run-076-loader-4core-stock`,
`cp-run-077-loader-4core-config-pcs`, `cp-run-078-loader-4core-adc`,
`cp-run-079-loader-1core-control`, `cp-run-080-loader-4core-noep` (all QEMU
`153f6f04da674289d133dd6abe4d8b96e18857f983e028babe656bfa9ca9acd5` except 072,
which used `2c7d3dba…`).
