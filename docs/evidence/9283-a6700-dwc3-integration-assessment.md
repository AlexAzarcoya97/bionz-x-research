# E9283: ILCE-6700 DWC3 integration assessment (static)

Date: 2026-11-30. Branch: `feat/a6700-cp-sim-e9245` (HEAD `3598a2c8`, uncommitted work only).
Scope: static analysis and planning. No QEMU run, no guest run, no test run, no implementation,
no camera, USB, SD, `/dev/mem` or service-mode access. Gap-survey item 3.1 (P1) is the subject.

Legend: **[O]** observed in a repository file or captured artifact. **[I]** inference from [O].
**[A]** assumption (upstream Linux DWC3 knowledge or unverified), must be checked. **[U]** unknown.

## 1. Inputs

| Input | sha256 |
|---|---|
| `emulators/qemu-a6400/qemu-overlay/hw/usb/cxd90045_dwc3.c` (1600 lines) | `0d17cee8a5130e918e3f4c38be52c934bac909f75fd58b5c55619e6f607c3103` |
| `artifacts/a6700-boot/analysis/cxd90057.dts` (DT source of `cxd90057.dtb`) | `ae9a1c0944c834a6f7a5b867ca297d3ef74622f3c8a73e29b7bd7bd58ec47e9f` |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` | `ace66cfab4866ef89477cb0e9598acdbd9c5a809ffc8603e22d24574f415ad2a` |
| `artifacts/a6700-boot/analysis/a6700-simulator-gap-survey.md` | `0e82dbdce91737ec26e70e2c7ad53e65b8d4218de6187cc7b5ec880f81453a4a` |

Other sources:
- `artifacts/a6700-boot/run-y-a-6/uart0.log` lines 137-140: `dwc3 f10c0000.usb: Configuration mismatch. dr_mode forced to gadget` (t=3.922378), two `this is not a DesignWare USB3 DRD Core` (t=3.923916, 3.924961), `failed to initialize core: -19` (t=3.927237). Same lines in `analysis/uart-triage-clean-1.md` lines 66-69 (other run, different timestamps). Kernel cmdline in the same log (line 27) carries `dwc3.dwc3_typec_flipped=1`, `pcie.*` and `exception.reboot=1`.
- `artifacts/a6700-boot/analysis/mmio-histogram.md` row 17: page `0xf10cc000`, 10 reads at offsets `0x140, 0x144, 0x148, 0x14c` (top-4 listing), the only DWC3 page in the histogram. Rows 2-5: writes-only sweep of `0xF10B8000..0xF10BBFFF`, 1024 writes per page, labelled `usbs`. Caveat from the histogram itself: timestamps are approximate.
- `analysis/uart-triage-clean-1.md` lines 38, 46: `usbg_buspower: Calling: start_module()` and `usbcore: registered new interface driver usb-storage`. [O] the a6700 guest ships a Sony USB gadget module and the storage driver.
- Build registration of the a6400 port: `emulators/qemu-a6400/patches/qemu-v11.1.3-sony-a6400.patch` line 42 adds `../usb/cxd90045_dwc3.c` to `arm_common_ss` under `CONFIG_SONY_A6400`. Machine wiring: `emulators/qemu-a6400/qemu-overlay/hw/arm/sony_a6400.c` lines 3650, 7902-7906 (`dwc3-gadget` default true, `sysbus_mmio_map_overlap(..., 0xF020C000ULL, -500)`, IRQ `pic[229 - 32]`).
- a6700 machine: `create_unimplemented_device("a6700-soc", 0xF0000000, 0x02000000)` (line 10812) covers the whole DWC3 window as read-zero. `a6700_create_regs(sysmem, "a6700-usbphy", 0xF1080000, 0x1000, false)` (line 11042, overlap priority 1). `A6700_RAM_BASE 0x400000000ULL` (line 50). Interrupts use `qdev_get_gpio_in(gic, <SPI>)` with `A6700_*_GIC_INPUT = INTID - 32` (e.g. line 7990).
- Build: `emulators/qemu-a6700/install_machine.sh` copies the machine into a QEMU 10.0.0 tree and registers it in `hw/arm/meson.build` (lines 7-33). The a6400 port targets the QEMU v11.1.3 patch series.
- Ghidra MCP `127.0.0.1:8089`: `GET /` returns HTTP 404 (`No context found for request`). It is an MCP endpoint, so no program query was run this round. Ghidra checks are open (section 6).

## 2. What the DT says the controller is

| Node | Compatible | Registers | Interrupt / IDs |
|---|---|---|---|
| `usbs` (glue) | `cxdchip,dwc3` | `ss_usb` `0xF1080000+0x1000`, `phy_cr` `0xF10A0000+0x1C000` | clocks `<02 13> <02 12> <02 11> <02 10>` (names `usb_sus_clk, usb_axi_clk, usb_apb_clk, usb_refclk`), resets `<03 0b> <03 0a> <03 09> <03 08>` (`rst_u31, rst_u2, rst_apb, rst_axi`) |
| `usb@0` (controller) | `snps,dwc3` | `0xF10C0000+0x11000` | `interrupts <0 0xb8 4>` = SPI 184 = INTID 216, level-high; `dr_mode = "otg"`, `maximum-speed = "super-speed"`, `phy_type = "utmi"`, `extcon = <0x0a>`, `snps,host-force-u3-gen1-quirk` |
| `fusb_dwc3regs` (legacy alias) | `snps,fusb_dwc3regs` | `0xF10C0000+0x11000` | none |
| `fusb_otg` (extcon) | `linux,extcon-fusb_otg` | none (`dtc.err` line 42) | phandle `0x0a` |

Clock phandle `0x02` is `clock-controller@0` (`reg 0x0+0x300`, `cxd,900xx-clock`) under the SCU at `0xF1388000`. Reset phandle `0x03` is `rst@300` (`reg 0x300+0x80`, `cxd900xx,reset`) under the same SCU. [O] `dtc.err` warns that the controller node's unit address does not match its `reg` (`expected "f10c0000"`), which is benign for the kernel.

Log mechanics, [I]: `dr_mode=otg` plus GHWPARAMS0 MODE = 0 (gadget) prints `Configuration mismatch ... forced to gadget`. GSNPSID or the core-identity check then fails, which prints `this is not a DesignWare USB3 DRD Core` and returns `-ENODEV` (-19). This matches the captured lines, with GSNPSID and GHWPARAMS both reading zero (the gap survey says the same). The identity rule (upper half 0x5533 = `U3`, `0x3331`/`0x3332` for DWC3.1/3.2) and the MODE encoding (0 gadget, 1 host, 2 DRD) are [A] from upstream Linux `dwc3` and have not been checked against Sony's kernel source.

## 3. Comparison: a6400 port vs a6700 requirements

Each mismatch is labelled with its evidence class.

| ID | Item | a6400 port (E0590/E0595 baseline) | a6700 requirement | Class | Resolution |
|---|---|---|---|---|---|
| M1 | MMIO size | `DWC3_MMIO_SIZE 0x4000` (16 KiB) | DT `reg` size `0x11000` | [O] | Map the 16 KiB window at `0xF10CC000`. The part `0xF10C0000..0xF10CBFFF` (xHCI host registers, `0x0000..0x7FFF`) and `0xF10D0000..0xF10D0FFF` stay catch-all. Host mode is out of contract (see R1). |
| M2 | Window base and offset bias | Offsets are relative to `0xF020C000`; upstream globals are at controller `+0xC100`, so the window is controller `+0xC000` | Controller `0xF10C0000`, so the window goes at `0xF10CC000` | [O] for the bias (`REG_GCTL 0x110`, `REG_DCTL 0x704`, `REG_EP_BASE 0x800`), [A] for the upstream layout | No port code change: map at `0xF10CC000`. The derived check computes `controller = map + REG_GCTL - 0xC110 = 0xF10C0000`. |
| M3 | GHWPARAMS profile (default) | `captured-hwparams=off` returns `0x20204008` for GHWPARAMS0, MODE 0 = gadget | MODE must be DRD (2) or host-capable, else the gadget-forced path repeats | [O] (port line 432), [I] (reproduces the log) | Do not use the default profile. |
| M4 | GHWPARAMS profile (captured) | E0595 a6400 values `0x4020404a`, MODE 2 | a6700 values unmeasured | [O] values are a6400 measurements; [U] for a6700 | Must not be used as a6700 evidence. Only an explicitly labelled hypothesis profile, or a measured one. See R4. |
| M5 | GSNPSID | constant `0x5533290A` (`U3`, 2.90a) | `U3` identity, version unknown | [O] constant; [U] a6700 value (not in the histogram) | Accept `0x5533290A` as the hypothesis; measure the real value (open Q1). |
| M6 | Strict-mode RAM windows | `strict_ram_range` accepts only `<0x40000000` and `0x80000000..0xBF800000` (a6400 RAM) | a6700 RAM base `0x400000000` | [O] | Every strict DMA check (event ring, TRB, payload) would fail on a6700 (`ERROR event-ring-unavailable`). Parameterise the window per machine (R9). |
| M7 | IRQ | `sysbus_connect_irq(0, pic[229-32])`, SPI 197 | SPI 184 = INTID 216, level-high | [O] | Connect `qdev_get_gpio_in(gic, 184)`. The port's level model (`dwc3_update_irq`: `gevntcount > 0` and not masked) matches level-high [A]. |
| M8 | Overlap with catch-all | `-500` priority (a6400 catch-all) | a6700 catch-all `[0xF0000000, 0xF2000000)` read-zero | [O] | Use priority `1` (the `a6700_create_regs` precedent). Verify with `info mtree`. |
| M9 | Clock and reset glue | none (a6400 has its own glue, not in the port) | `usbs` clocks `0x10..0x13` from phandle `0x02`; resets `0x08..0x0B` from phandle `0x03` | [O] IDs; [U] mapping | ID-to-register rule not derived. Clock IDs `0x10..0x13` times 16 land on `0x100..0x130`, which the SCU comment says is the PLL group. Reset IDs `0x08..0x0B` times 16 land outside `rst@300` (`0x80` bytes). Model the glue as read-ok or derive the rule. Open Q3. |
| M10 | PHY `ss_usb` `0xF1080000` | `a6700-usbphy` regs model exists | matches DT | [O] | No explicit reset value for CFGR0 bit 18 `SRAM_INIT_DONE` (`0xF1080020`). If the glue polls it, it times out. [U] (Q2). |
| M11 | PHY `phy_cr` `0xF10A0000+0x1C000` | not modelled | glue indirect PHY access | [O] GAP | `0xF10B8000..0xF10BBFFF` receives 4096 writes at boot (histogram rows 2-5, dropped). The guest does not block on them, so the model can stay write-dropped for M1-M2. |
| M12 | extcon / role | `dr_mode` gadget forced by MODE | `dr_mode=otg` with `extcon=<0x0a>` (`fusb_otg`) | [U] | If extcon reports host, the driver takes the xHCI host path at offset 0, which reads zero. Pin the role to peripheral (R8). |
| M13 | Event buffer | one ring (`GEVNTADR/SIZ/COUNT0`) | default one buffer | [A] | Confirm the kernel's `num-event-buffers` (open Q4). |
| M14 | Captured start gate | `captured-start-gate` maps `0xF0200024` (a6400-specific) | not applicable | [O] | Must stay off on a6700. Enabling it would put a fabricated read into the a6700 catch-all. |
| M15 | Build target | a6400 tree, QEMU v11.1.3 patch | a6700 tree, QEMU 10.0.0 (`install_machine.sh`) | [O] | Compile check against the 10.0.0 tree before any reuse (Q5). |

Reset behaviour (port lines 314-322, 544-546, 544-560): `DCTL.CSFTRST` triggers a device reset and is not stored, so the driver's CSFTRST poll clears at once. `GUSB2PHYCFG`, `GUSB3PIPECTL` and `GCTL` are stored as written, so the driver's own clear is honoured. [I] no reset-poll deadlock is expected from the port. [A] upstream does not poll anything else in the probe path.

## 4. Required machine contract (what a6700 must provide)

- **R1 Controller window:** `cxd90045-dwc3` MMIO at `0xF10CC000` (size `0x4000`, overlap priority `1`). The xHCI region `0xF10C0000..0xF10CBFFF` is unmodelled (read-zero, logged). Host mode is not a contract; the kernel must stay in peripheral mode (R8).
- **R2 Interrupt:** GIC SPI 184 (INTID 216), level-high, via `qdev_get_gpio_in(gic, 184)`.
- **R3 Identity:** `GSNPSID` upper half `0x5533` (`U3`). Hypothesis value `0x5533290A`, not a6700 evidence.
- **R4 HWPARAMS:** `GHWPARAMS0..8` with MODE = DRD (2). Values are either measured on a6700 or an explicitly labelled hypothesis profile with a property name that says so. Never a silent default, and never the a6400 captured set presented as a6700 fact.
- **R5 Reset:** keep the port's CSFTRST and PHY-reset semantics. No new reset model is needed for probe.
- **R6 PHY:** `ss_usb` as today (`a6700-usbphy`). CFGR0 bit 18 `SRAM_INIT_DONE` set if the glue polls it. `phy_cr` stays catch-all unless a poll needs it.
- **R7 Clock and reset glue:** resolvable phandles `0x02`/`0x03` in the SCU model, or a documented read-ok stub for the probe. No fabricated clock state.
- **R8 Role:** peripheral only. Either extcon `fusb_otg` reports ID high and VBUS per the port-17 decode (gap item 3.3), or the machine pins the role with a labelled property. Not both silently.
- **R9 DMA:** strict-mode RAM windows come from machine properties (`ram-base`, `ram-size`), not the a6400 constants.

## 5. Plan

### 5.1 Integration (implementation round, not this one)

1. **Source placement.** Two options:
   - (a) Derived copy at `emulators/qemu-a6700/hw/usb/cxd90045_dwc3.c`, edited for R9 and the hwparams profile property. Chosen because the a6400 file is a patched overlay for a different QEMU tree and must not change for a6700.
   - (b) Shared file referenced from both trees. Rejected: it couples two build trees on different QEMU versions.
   Keep the SPDX and header comment; update the header to the a6700 window and IRQ.
2. **Build registration.** Extend `install_machine.sh` the same way it registers the machine: copy into `$SRC/hw/usb/`, and add `arm_ss.add(when: ['CONFIG_SONY_A6700', 'TARGET_AARCH64'], if_true: files('../usb/cxd90045_dwc3.c'))` to `hw/arm/meson.build` (the a6400 patch uses the same `../usb/` form). Idempotent edit as in the existing installer.
3. **Machine wiring (`sony-a6700.c`).** Next to the `usbphy` mapping (line 11042), add:
   - `static bool sony_a6700_dwc3_gadget;` default **false** (fail-closed).
   - Startup-only class property `dwc3-gadget` (get/set pattern of the a6400 `sony_set_dwc3_gadget`, with `phase_check(PHASE_MACHINE_INITIALIZED)`).
   - Property `dwc3-hwparams` with values `legacy` (port default, diagnostic only), `hypothesis` (labelled) and `measured` (rejected until measurements exist).
   - When enabled: `qdev_new("cxd90045-dwc3")`, set `ram-base = A6700_RAM_BASE` and `ram-size = machine->ram_size`, realize, `sysbus_mmio_map_overlap(sbd, 0, 0xF10CC000ULL, 1)`, `sysbus_connect_irq(sbd, 0, qdev_get_gpio_in(gic, 184))`.
   - Keep `captured-start-gate` unset on a6700.
4. **Device changes (`cxd90045_dwc3.c`).** Add `ram-base` and `ram-size` properties and use them in `strict_ram_range`. Add `hwparams-profile` (enum) in place of the boolean `captured-hwparams` for a6700 use, with the a6400 path left as it is. No other behaviour change.
5. **Diff discipline.** Keep the port diff small and mechanical. The implementer must compare the diff with this plan.

### 5.2 Milestones and acceptance rows (observer-free)

Observer-free means a plain run through `tools.research.a6700_run`, with no gdbstub and no single-stepping (AGENTS E9211). Monitor queries (`info mtree`, `info qtree`) are static reads and are allowed.

| Row | Milestone | Check | Pass condition | Note |
|---|---|---|---|---|
| A-00 | regression | run default `sony-a6700` (no opt-in), compare uart0 with the pre-change baseline | no new `cxd90045-dwc3` line; identical stop point | must hold before anything else |
| A-01 | fail-closed | `info qtree` on default machine | no `cxd90045-dwc3` device | default off |
| A-02 | opt-in map | `-machine sony-a6700,dwc3-gadget=on`, `info mtree` | region `0xf10cc000` size `0x4000`, priority 1, owner `cxd90045-dwc3` | overlap wins over `a6700-soc` |
| A-03 | no unimp at window | same run, `-d unimp` | no `a6700-soc` unimp lines for `0xF10CC000..0xF10CFFFF` | proves the window is served |
| A-04 | probe success (M1) | uart0 | contains `dwc3 f10c0000.usb`; contains neither `failed to initialize core` nor `this is not a DesignWare`; contains no `Configuration mismatch` under `hwparams=hypothesis` | exact probe-success string to be captured from the first passing run [U] |
| A-05 | IRQ routed | uart0 and `info qtree` | SPI 184 connected; no interrupt storm (`/proc/interrupts` growth bounded) | [A] level model |
| A-06 | gadget bind (M2) | guest shell via the sim console | `/sys/class/udc` non-empty; `usbg` start line present | uses the existing `usbg_buspower` path |
| A-07 | descriptor over chardev (M3) | host-line protocol over the chardev: `SETUP 8006000100001200` | reply begins `12 01` and is 18 bytes (bLength 0x12, bDescriptorType 1) | requires `strict-ep0=on` and `chardev`; VID/PID check is a separate row once the gadget mode is known |
| A-08 | liveness | `/proc/uptime` twice; no `exception.reboot` line | monotonic; no reboot | a reboot is a failure, not a pass |

Milestone order: M0 (A-00..A-03, machine wiring only) -> M1 probe (A-04, A-05) -> M2 gadget bind (A-06) -> M3 descriptor (A-07, A-08). Each milestone needs its own evidence file and receipt; none is claimed from a host monitoring window alone.

### 5.3 Risks

- **R-a:** a6400 constants (GHWPARAMS, GSNPSID, the captured start gate, RAM windows) leaking into a6700 results. Mitigation: explicit labelled profiles, M6 fix, M14 off.
- **R-b:** the guest's clock/reset/PHY glue polls a state we do not model (M9, M10), so the probe stalls rather than failing. Mitigation: the probe row is pass/fail on exact strings, and any stall is reported with PC and address.
- **R-c:** role resolves to host through extcon (M12), so the xHCI path reads zero. Mitigation: R8 pin, plus a row that checks no xHCI offsets are touched.
- **R-d:** QEMU 10.0.0 API drift (M15). Mitigation: a compile check first.
- **R-e:** the port's strict mode accepts only a bounded DMA set; a legitimate ring outside it fails silently. Mitigation: `ERROR` replies are part of the acceptance output, not suppressed.
- **R-f:** measuring GHWPARAMS or GSNPSID on the real camera touches a device-map page. Under `tools/devmem_policy.py` that needs per-address go-ahead. It is not standing-allowed and this round does not do it.

## 6. Open questions

- **Q1 (measurement):** the real a6700 `GSNPSID` and `GHWPARAMS0..8`. Reading them needs a single-page read of the device-map page containing `0xF10CC000`, which needs per-address user go-ahead under the devmem policy. Ask the user before doing anything.
- **Q2:** does the Sony `cxdchip,dwc3` glue poll CFGR0 bit 18 (`SRAM_INIT_DONE`) or any `phy_cr` status? Needs the Sony glue source or a Ghidra pass over the kernel image. Ghidra MCP needs the MCP protocol, not plain HTTP.
- **Q3:** the clock and reset ID-to-register rules for the SCU (`0x10..0x13`, `0x08..0x0B`). Source: Sony `cxd,900xx-clock` and `cxd900xx,reset` drivers.
- **Q4:** the kernel's `num-event-buffers` and the exact dwc3 build version (for `GSNPSID` and feature gates).
- **Q5:** compile-check the port against the QEMU 10.0.0 tree that `install_machine.sh` uses.
- **Q6:** the xHCI region and `0xF10D0000` page behaviour; no histogram evidence either way.
- **Q7:** which gadget mode the a6700 guest selects for the descriptor row (VID/PID; Track B lists `054C:0322` for PTP).
- **Q8:** the extcon `fusb_otg` answer (ID and VBUS) on a6700; depends on the port-17 decode (gap item 3.3).

## 7. Commands

Static check (read-only, run this round):

```
$HOME/qemu-a6700-build/venv/bin/python -I artifacts/a6700-boot/analysis/dwc3_integration_static_check.py
```

Output summary this round: `GAP=1, MISMATCH=3, PASS=9, UNKNOWN=5`. Mismatches: M1 window size, M3 default GHWPARAMS MODE, M6 strict RAM windows. Gap: M11 `phy_cr`.

Implementation-round checks (not run here):

```
$HOME/qemu-a6700-build/venv/bin/python -m unittest discover -s tests -q        # focused a6700 tests only at that round
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_preflight
# A-02/A-03 through the monitor: info mtree, then -d unimp filter on 0xF10CC000..0xF10CFFFF
```

Address conversions were not needed: `0xF10CC000` is a memory-mapped I/O address, and `tools/research/a6700_address_map.py` covers ELF VA and file-offset translation for images, not MMIO. `--help` was checked to confirm its scope.

## 8. Status and next boundary

- Nothing was implemented, built, run or committed. The only new tracked file is this record. The static check is in `artifacts/` (git-ignored).
- **Next boundary:** Q1 needs user go-ahead (device-map read). Everything else in M0 can proceed without it: the derived port file, the installer change and the fail-closed machine property, verified by A-00..A-03 only.
- Not claimed: a booted DWC3, a gadget bind, a descriptor, or any PTP/UVC behaviour. All remain open until the rows above pass.
