# E0795 — ILCE-7M3 4.04 live-view prerequisites in QEMU `sony-a7m3`: DFE DDR low-power handshake, `IDT_CAM`, imager thermistor, assumed DFE DRAM id; the YUV layer still does not start

Date: 2026-11-29. Offline only: QEMU on a macOS host, boot inputs built from the public 4.04
updater package. No camera, USB device, SD card or service mode was involved. Follows
[E0794](0794-ilce-7m3-first-boot-wizard-to-shooting-screen.md).

Labels: [C] confirmed by a run receipt, disassembly or test, [I] inference, [A] assumption.

## 0. Short answer

On the E0794 shooting screen the VPH YUV layer (channel 51) is never programmed. Four errors in
the ulogio `LOGB` were traced to their av-cam code and three of them are now removed by
explicit opt-in contracts. The fourth is the next boundary. The YUV layer still stays off in
every run.

| LOGB message (E0794 run34) | cause [C] | change | after |
| --- | --- | --- | --- |
| `pollingWait_Denali_060 : polling timeout. ID=1` | low-power handshake on the DFE Denali controller, unanswered | new `dfe-ddr-lp=on` (`DFE_DDR_LP=1`) | gone (run36–run41) |
| `[IDT]: IDT : Init NG : address = 20152000` | `sabin/idt_cam.bin` not at PA `0x20152000` | `run.sh` `IDT_CAM` admits the ILCE-7M3 4.04 av-cam + kernel | gone (run37–run41) |
| `HS_Root#3 wait timeout` | not traced | existing a6400 options of the F01 media-flow profile (§3) | gone (run38, run39, run41) |
| `Error : GetImagerTemperature` (×8–11) | NTC divider on ADC unit 0 channel 1 reads full scale | new `imager-thermistor=on` (`IMAGER_THERMISTOR=1`) | gone (run41) |
| `DFE DDR Initialize : CS0/1 combination not found` | DFE DRAM ID read returns 0; appears once the low-power handshake completes | `dfe-dram-mr8=0x1F` (`DFE_DRAM_MR8=0x1F`), **assumed** MR8 = the firmware's compiled default (§5) | gone (run44); the camera's real part stays open |

## 1. DFE Denali low-power handshake (`dfe-ddr-lp`)

[C] av-cam `0x637A75B8` writes Denali `0xFC01C044 = 0`, `0xFC01C05C = 0x20203`, then one of:

- flag set: `+0x070 = 0x30000`, `+0x060 = 0x16E`, `pollingWait_Denali_060` id 0 for
  `(+0x060 & 0x3F0000) == 0x330000`;
- flag clear: `+0x060 = 0x066`, id 1 for `== 0x240000` (the branch this boot takes).

`pollingWait_Denali_060` is `0x637A68C4`: it reads `+0x060` through the polled FE-DMAC helper
`0x637A67B8` (E0790) until the masked value matches or `0x1E8481` ticks of the
`0xF3C30000 +0xE0` counter pass, then logs the timeout with the id. `0x637A75B8` is reached only
through function pointers: from `0x63CE60D8`, which first runs DFE DDR3 Init `0x637A7544`, and
from `0x63CE557A` (pointer words at `0x6475B254`, `0x646EE934`, `0x646EE940`).

Model (`sony_a6400.c`, opt-in, requires `dfe-ddr-ready`): a write to `+0x060` is stored and,
for the two commands above only, bits 21:16 report the awaited state at once. Other values are
plain storage. [A] The transition completes instantly; the reading as Cadence LP_CMD/LP_STATE
comes only from the firmware's own pairs.

## 2. `IDT_CAM` on the ILCE-7M3

[C] The package's `sabin/idt_cam.bin` (176,528 B) has SHA-256
`d21e2c0b6b87f49f70ccf451781093037db8093b5a378587ec0029a16dcaef92`, byte-identical to the
ILCE-6400 file `run.sh` already pins. av-cam logs `IDT : Init NG : address = 20152000` when it
is absent; `run.sh` loads it there with `-device loader`. The gate now also admits the
ILCE-7M3 4.04 pair: av-cam `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7`
with kernel `175df4fc47ddf51c1677cb71066e76552c62cfbe0df1ea5fe752589098a06f4d`. No other check
changed.

## 3. Imager temperature (`imager-thermistor`)

Found with the TCG observer (`emulators/qemu-a6400/tools/tcg_trace.c`, probes only, no
single-step) on run40: `C_Imager::GetImagerTemperature(ushort*)` (`0x637B2620`) calls vtable
`+0x98` of the imager object at `0x641FE888` (vtable `0x646BB138`). The slots resolve, by HMP
`xp` on the live guest, to `+0x98 = 0x63CECC1A`, `+0x9C = 0x635C9F30`, `+0xA0 = 0x637B28DC`.

[C] `0x63CECC1A` only converts the float from `+0x9C` to `ushort`. `0x635C9F30` reads ADC
unit 0 channel 1 through `0x63D7FCAA` → `0x63A82340` (`0xF2406010 + ((unit << 10) + ch) * 4
+ 4` = `0xF2406018`, 10 bit) and applies constants from its own literal pool: `3.1 * adc /
1023`, divider `4700`, NTC `10000` at `298.15 K`, beta `3380`, `273.15`. When the voltage
equals 3.1 (adc 1023) the denominator is zero and it returns **5**. The trace caught the
`Error : GetImagerTemperature` site `0x63BEDC94` with `r0 = 5` (12 hits). The machine's ADC
model reads 1023 on every unmodelled channel.

Model: `cxd90014-adc` gains `fixed-channel` / `fixed-level` properties, applied by its own
reset; `imager-thermistor=on` sets unit 0 channel 1 to **696**, which the firmware formula
converts to 25.0 °C. [A] 25 °C is a chosen operating point, not a camera measurement; other
users of that channel are not traced.

## 4. Runs

All runs: E0794 base (`CRCDC_MODEL PCIE_LINKUP PCIE_ROOTPORT PCIE_CARD_READER FE_DMAC_POLL
DFE_DDR_READY REAR_CONTROLS`, powered frames), then the scripted first-boot wizard to the
shooting screen, `pmemsave` of `LOGB` (PA `0x03085000`, `0x478000`) about 30 s later.
"F01" = the existing a6400 options of `tools/research/qemu_wbi_media_flows.py`
(`SUBMICRO_LENS_POWER=1 EMOUNT_LENS=none LIVEVIEW_SOURCE=bars SHUTTER_EDGE_IRQ=1
EVSEL_LATE_US=500 CAMPIG_ENABLE_READBACK=1 SGC1_EVENT_A=1 WORK_DMA=1 DDRB_CONTROL=1
DFS_CONTROL=1 PERIPHERALS=1 CLKRST_MODEL=1 HDMI_PLUGGED=0 AUDIO_IO=1 P2S_CH1=1 PL330_DMA=1`)
without the options that need other inputs or overlap `fe-dmac-poll` (`STILL_CAPTURE`,
`MOVIE_CODEC_HLE`, `ZMA1_*`, `SD_*`).

Counts of LOGB lines (one dump per run; LOGB is a ring, so counts are a lower bound):

| run | options beyond the base | Denali_060 | IDT NG | HS_Root | GetImagerTemp | CS0/1 not found | ImageParam_Sync FATAL / VD_Post timeout | ch51 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| run34 | — | 1 | 1 | 2 | 8 | 0 | 0 / 0 | 0 |
| run35 | `LIVEVIEW_SOURCE=bars DFE_SENSOR=1 SGC1_EVENT_A=1 CAMPIG_ENABLE_READBACK=1` | 1 | 1 | 1 | 10 | 0 | 0 / 0 | 0 |
| run36 | `DFE_DDR_LP=1` | 0 | 1 | 1 | 8 | 1 | 0 / 0 | 0 |
| run37 | + `IDT_CAM` | 0 | 0 | 1 | 9 | 1 | 0 / 0 | 0 |
| run38 | + F01 | 0 | 0 | 0 | 10 | 1 | 93 / 93 | 0 |
| run39 | + F01 + `DFE_SENSOR=1` | 0 | 0 | 0 | 11 | 1 | 43 / 43 (+ 43 `ERR_DMM_RET_CODE`) | 0 |
| run41 | + F01 + `IMAGER_THERMISTOR=1` | 0 | 0 | 0 | **0** | 1 | 0 / 0 | 0 |
| run44 | + F01 + `IMAGER_THERMISTOR=1 DFE_DRAM_MR8=0x1F` | 0 | 0 | 0 | 0 | **0** | 42 / 42 (+ 43 `ERR_DMM_RET_CODE`) | 0 |

In every run `[VPH] YUV layer still off at vsync 3600 … ch51=0x00000000`; `liveview-source=bars`
reached QEMU (run35, run38, run39, run41) but the firmware never programs channel 51, so no
bar frame is scanned out. One run per configuration; no repeats.

## 5. Next boundary: DFE DRAM identification

[C] `0x637A73B4` identifies the DFE DRAM: Denali `+0x0EC = 0x3FFFFFFF`, `+0x080 = 0x1000800`,
wait `INT_STATUS` (id 2, `0x10000`), read `+0x084` into a global byte (CS0), and if the
configured rank count is 2 repeat with `+0x080 = 0x1010800` (id 3) for CS1. It then searches a
14-entry table at `0x63E14E04` (12 bytes: CS0 id, CS1 id or `0xFF`, five parameter bytes, a
word written to `0xFC02CF40`). The CS0 ids are `0x10`, `0x14`, `0x18`, `0x1B`, `0x1F`, `0x58`,
`0x5B`, `0x5F`; the pairs look like LPDDR3 MR8 values (density, type, x16 width) [I]. With
`+0x084` reading 0 nothing matches and `0xFC02CF40` is not written.

The message appears only once the low-power handshake completes (run36 onwards), so it was
hidden behind the 2 s timeout before [I].

### 5.1 What the firmware itself narrows down (run42, run43)

- [C] The commands are LPDDR mode-register reads: `0x1000800` = MR8 of CS0, `0x1010800` = MR8 of
  CS1, and a second pass at `0x637A7234` sends `0x1000500` = MR5 (manufacturer) and stores it at
  `0x646EE9DF`. The global block is VA `0x646EE9C4` (rank count at `+0`, parameters `+1..+5`,
  ids `+0x19..+0x1B`, low-power flag `+0x18`).
- [C] The rank count is detected, not configured: `0x637A72AA` first trains the PHY for two chip
  selects (`0xFC02C0B8 = 3`, `+0 = 2`) and falls back to one (`+0 = 1`) when `0xFC02CF20` bit 1
  reports an error. In the model that bit reads 0, so the live value `2` (run42, HMP `xp`;
  writer `0x637A72B8` caught by a TCG `vmem` watch in run43) is a model artefact.
- [C] The parameter bytes compiled into the image before detection (`+1..+5` = `03 08 08 00 00`)
  equal the parameters of table entry 7 (CS0 = CS1 = `0x1F`, word `0x301`). Read as LPDDR MR8,
  `0x1F` is x32, 8 Gb, S8 (LPDDR3) [I].
- [C] A 15-pair MR5 table at `0x63EFE829` sets `+0x18`: `0x01` and `0x06` give 0 (the
  `0x066` / state `0x24` branch seen in every run), all other listed ids (`0x02..0x05`,
  `0x07..0x09`, `0x0B..0x0E`, `0xFE`, `0xFF`) give 1 (`0x16E` / `0x33`). With MR5 unread the
  default 0 stays.

### 5.2 Assumed MR8 (`dfe-dram-mr8`, run44)

Model (opt-in, requires `dfe-ddr-ready`): after a write of `0x01xx08xx` to `+0x080`, `+0x084`
holds the configured byte on both ranks; any other mode-register read gives 0. [A] `0x1F` is the
firmware's compiled default, not a camera reading; the real part, rank count and manufacturer
remain unknown.

[C] With `DFE_DRAM_MR8=0x1F` the ids read `1F 1F`, entry 7 matches, `0xFC02CF40 = 0x301`, and
the `CS0/1 combination not found` line is gone. The frame sequence then logs, once per frame
with an increasing counter (`VD_Post wait timeout 8249V0` … `8268V0`):
`AllocNew: ERR_DMM_RET_CODE!: -1, 0xe0b00, 0x1, 0` → `Can't get sds face mem` →
`FATAL! ImageParam_Sync.cpp:203`. The same loop appeared in run38 and run39 but not in run41,
so with one run per configuration it is not attributed to the assumed MR8 [I]. The YUV layer
stays off.

## 6. Tests and checks

- `tests/test_qemu_a7m3_liveview_prereqs.py` (new, 11 tests, qtest against the built machine):
  `0x066 → 0x24` and `0x16E → 0x33` in bits 21:16, other values plain, no change without the
  option, refusal without `dfe-ddr-ready`; ADC unit 0 channel 1 reads 696 (25.0 °C by the
  firmware formula) only with `imager-thermistor`, 1023 otherwise; MR8 `0x1F` on both ranks and
  0 for MR5 only with `dfe-dram-mr8`, refusals without `dfe-ddr-ready` or with a non-byte; the
  `run.sh` gate and option mapping.

## 7. Assumptions and limits

- [A] Instant low-power transition; 25 °C thermistor; MR8 `0x1F` on both ranks; F01 options are a6400 models used here as
  an experiment, not qualified for this body.
- `HS_Root#3` and the ImageParam_Sync / VD_Post lines were not traced; their disappearance is
  an observation from single runs.
- The observer (TCG probes, HMP `xp`/`pmemsave`) does not stop the guest; no stop or block
  claim is made from it.
