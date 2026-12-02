# E9312 - A6700 CP `CAM_INIT`: the derived 6C+7B Backup overlay removes the `0x002F95A6` NULL read, but `0x09139000` is zero, so the `0x003D` SA-version check cannot pass

Date: 2026-11-30. Static checks plus one previously produced run receipt; no new QEMU run was
made in this round. Tools: `tools/research/a6700_cp_backup_overlay.py`
(`make`/`check`, SHA-256 `8dfa92b4a20297a412984fd3d2dd7b04dfd44b0b7260bfc73f4692d2a2a5d8d1`),
`tests/test_a6700_cp_backup_overlay.py` (SHA-256 `58497164def19ed72e37c42074d4ae6539ec30f14b5d64c0820d32ccca177b87`,
34 tests OK), the git-ignored check script
`artifacts/a6700-boot/analysis/caminit-overlay/bk4_retail_values_check.py` (429 `[PASS]`,
`ALL PASS`, exit 0), and read-only Ghidra per-port HTTP on `127.0.0.1:8089`
(`program=/cp/cpapp-b.bin`: `get_metadata`, `get_change_token`, `read_memory`). The run receipt
`artifacts/a6700-boot/analysis/run-caminit-7b-01/` was produced by the previous agent (E9300
flag set, snapshot `226a2520`); this record reads it, it does not re-run it. No camera, USB,
SD, `/dev/mem`, service mode, firmware write, or Ghidra write. No `git add`, commit or push.

Labels: **[O]** observed (a file byte, a check line, a receipt line, a Ghidra read, a test);
**[O-neg]** negative observation; **[I]** inference from [O]; **[A]** assumption or chosen
value; **[U]** unknown.

Builds on [E9297](9297-a6700-caminit-fault.md) (the `0x6C` NULL store),
[E9300](9300-a6700-caminit-overlay.md) (the `0x6C` overlay and the `0x7B` NULL read at
`0x002F95A6`), [E9291](9291-a6700-cp-f341-block.md)/[E9299](9299-a6700-cp-rdcl0-groups.md)
(the `0xF3410158` RdcL0 group stop) and [E9311](9311-a6700-bk4-retail-7b-values.md) (the
measured map-B value `0x8_09139000` for `0x7B`).

## 0. Scope, tool attribution, and what was not run

| Question | Answered by | Result |
| --- | --- | --- |
| Does the overlay change only the two payloads? | `a6700_cp_backup_overlay.py` `check` + `cmp -l` [O] | yes, 16 bytes |
| Does the unmodified helper/test still pass? | `unittest` [O] | 34 tests OK |
| Do the retail-volume pins still hold? | `bk4_retail_values_check.py` [O] | 429 PASS, exit 0 |
| Is `0x09139000` present in the CP image / at the window table? | Ghidra `read_memory` [O] | image read fails; `0xCD0960` rows decoded |
| Did the run reach the `0x7B` fault? | `run-caminit-7b-01` `klog.bin`, `boottime.strings.txt`, `stderr.log` [O] | no fault observed |

Not run: no QEMU (the receipt is E9300-configuration and was made before this record), no
`knowledge_map build`, no Ghidra function creation, rename, retype or save. The Ghidra program
`/cp/cpapp-b.bin` is at the E9309 saved state (function count 48724, change token
`1796058712823:83c207be:577`, `unsaved_changes: false`); this round read only.

## 1. Inputs and identities (SHA-256)

| Input / output | SHA-256 | Role |
| --- | --- | --- |
| `artifacts/a6700-boot/run/fat/Backup.bin` | `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` | measured stock base |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` | mapB base (E9218) |
| `artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay-6c7b-mapB.bin` | `3b6c1c4dcc8ddb91b30df25462bed182bd17bc2eb7bec3aa2cf50944b77d729e` | **the 6C+7B overlay** |
| `artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay-mapB.bin` | `ccb63c7bca11770f044934ccb52692bdc3df49598b6d62ba2d052933e867144e` | E9300 6C-only overlay |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` | CP image |
| `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-226a2520` | `226a2520c8f78dfb1d9dc206b1678d217a29d25f9a6b2ea60ad6510e1983b9b1` | QEMU binary of the receipt |
| `tools/research/a6700_cp_backup_overlay.py` | `8dfa92b4a20297a412984fd3d2dd7b04dfd44b0b7260bfc73f4692d2a2a5d8d1` | helper under test |
| `tests/test_a6700_cp_backup_overlay.py` | `58497164def19ed72e37c42074d4ae6539ec30f14b5d64c0820d32ccca177b87` | 34 tests |
| `.../caminit-overlay/bk4_retail_values_check.py` | `a08a63fd5b807ac09685d8ed64f1b05bae2a9179528b97d9e5c2f8447bf2491b` | retail-volume check |

Run receipt `artifacts/a6700-boot/analysis/run-caminit-7b-01/`:

| File | SHA-256 |
| --- | --- |
| `summary.json` | `e1054e5eb3addf0a4f3d935baf555e0343407243be33a8e4332354df566bff5f` |
| `stderr.log` | `eea830d82fc30c5d2be34b50b77631e484a047d3d9951eaf01d0ce40c3dea64d` |
| `klog.bin` | `ad460d4a7c81722bc357d67eb8ad9d76a8b853f0f32c102bcfe70c86c3265214` |
| `klog.strings.txt` | `0c00f5ba3eaff4bde500dd53a886d83f733e0270c9dce7263354b36e21e29e98` |
| `p09139000.bin` | `ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7` |
| `boottime.bin` | `bffa5d66c6d60d6d3846dc63d77a27d719114ad6d3bccd0b6cadf4ba77392cbf` |
| `boottime.strings.txt` | `206f366ae9fdf30fb80a69cd75cf0edee526aefd64489629d436c9a870062498` |
| `cp-uart.log` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (empty) |

`summary.json` records the run inputs: `image_sha256 61b7fe5c...`, `qemu_sha256 226a2520...`,
`backup_sha256 3b6c1c4d...`, `cp_backup_overlay .../Backup-caminit-overlay-6c7b-mapB.bin`,
`cp_rdcl0_groups 0`, the five `preload` entries, `dump_mem p09139000 @ 0x9139000 size 4096`,
`exit_status 0`, `verdict "exited"` [O].

## 2. Overlay construction and static checks

The `make --items 6c,7b` path derives from a measured base only, refuses an unexpected payload,
and checks that exactly the union of the two 8-byte payload ranges changed [O]. `cmp -l` of the
mapB base against the receipt overlay lists exactly 16 bytes (1-based `448725..448732` =
`0x6D8D4..0x6D8DB`, item `0x6C`; `448845..448852` = `0x6D94C..0x6D953`, item `0x7B`) [O].

Static `check` on the receipt overlay (exact output) [O]:

```text
item 0xFA6C record 00 00 d4 d8 06 08 off24 0x6d8d4 type 8 payload 00 00 00 00 05 00 00 00 V=0x0000000500000000
window: 0 -> 0x80000000; NULL path not taken by this resolver
item 0xFA7B record 00 00 4c d9 06 08 off24 0x6d94c type 8 payload 00 90 13 09 08 00 00 00 V=0x0000000809139000
window: 1 -> 0x9139000; IdtTopCheckSaVersion calls FUN_005F278C, then reads u16[P] and requires 0x003D
```

The same `check` on the mapB base (still the sentinel for both items) [O]:

```text
item 0xFA6C ... payload ff ff ff ff ff ff ff ff V=0xffffffffffffffff
window: none -> FUN_0044C4D0 takes the NULL path (str r1,[r0]) at 0x0044C536
item 0xFA7B ... payload ff ff ff ff ff ff ff ff V=0xffffffffffffffff
window: none -> IdtTopCheckSaVersion (0x002F9550) takes the NULL path (ldr r1,[r0]) at 0x002F95A6
```

So the receipt overlay is exactly the E9300 `0x6C` fix plus the E9311 measured `0x7B` map-B
payload `0x0000000809139000`; the static check maps the second value to `P = 0x09139000`
through window row 1 (`src 0x8_00000000`, `dst 0`, `len 0x80000000`) [O]. The check says
nothing about the `FUN_005F278C` gate or the content at `P`; both are runtime questions [O,
the CLI's own docstring].

## 3. The run receipt and its first UNMAPPED access

`summary.json` `stop` = `{"kind":"write","addr":"0xf3410158","size":4,"pc":"0x0076ca86"}` -
byte-identical to the `stop` of `run-caminit-03-ovl-mapb`, `run-caminit-05-ovl-obj`,
`run-7b-dumpmem-01` and `run-7b-storetrace-full-01` [O]. This field is **the first UNMAPPED
access, not the run's end** (the runner continues under `--mmio-stop off`); E9300 section 3
records the same line for every CP run of this flag set.

The first UNMAPPED access is the CAM0 `RdcL0` group: `write 0xF3410158 = 0x1` at PC
`0x0076CA86`, the `FUN_0076CA60` store of E9291 section 4.1 (entry 1 of the 11-entry CAM0
sequence). With `cp-rdcl0-groups 0` (the default used here) that page stays unmapped and the
line stays the stop; E9299 measured that `cp-rdcl0-groups=1` moves the stop to
`write 0xF3820158 = 0x1` at PC `0x0076C0EC` [O, E9291/E9299]. So the `0xF3410158` line carries
no information about the `0x7B` overlay: the overlay changes a BK4 payload, not the RdcL0
window. `stderr.log` holds 64 `UNMAPPED` lines in this run (the baseline `run-caminit-03`
also holds 64) [O].

## 4. The E9300 NULL read at `0x002F95A6`: not observed

The E9300 6C-only baselines report the abort in the guest klog [O, E9300 section 3;
re-read here]:

```text
Snapshot Debug Image Saved
[register dump] ... pc: 0x002f95a6 ... lr: 0x002f9591 ...
Running Task: CAM_INIT (tid:0x0000009a)
cause: 4(data abort); translation fault, page (DFSR: 0x00000007, DFAR: 0x00000000)
```

The 6C+7B receipt does **not** contain it [O-neg]:

- `klog.bin` is 131,072 B with 481 non-zero bytes (last non-zero at offset 486) and holds only
  the early boot lines (`Initialize kprint log`, `FirmVer`, four `start_task>`, the
  `BACKUP READ ERROR`, `uipc_*` and four `[ADC_DEBUG]` lines). There is **no** `Snapshot Debug
  Image Saved`, no `[register dump]`, no `pc: 0x002f95a6`, no `[current task]` and no
  `[Exception Syndrome]` (the baseline `klog.bin` holds 2,150 non-zero bytes and ends with the
  register dump) [O].
- `boottime.strings.txt` ends at `2: 3 M LC start.`; it lacks the baseline's
  `2: Snapshot Debug Image Saved`, `2: Entering Exception Monitor` and the three
  `Exception detected from other core` lines [O].
- `stderr.log` has no `0x002f95a6`, no `0x2F95a6`, no `IDT` and no `CAM_INIT` line [O-neg].

So within this run's captured window the E9300 NULL read at `0x002F95A6` does **not** recur.
That is the intended effect of the overlay: with `V = 0x8_09139000` the resolver matches window
row 1 and computes `P = 0x09139000` instead of falling through to the `movs r0,#0` /
`ldr r1,[r0]` NULL read (E9301 section 2) [I]. The absence of the fault is the positive evidence
that the resolver took the match branch; it is [I] because no PC trace of the check exists in
the receipt.

## 5. The `0x003D` block at `0x09139000`: absent in the model

`p09139000.bin` is exactly 4,096 zero bytes (`xxd` shows `0000...`; `strings` finds nothing); in
particular there is no `u16 0x003D` at `P` [O-neg]. `klog.strings.txt` has no `[IDT]` line [O-neg].
Ghidra `read_memory 0x09139000` returns
`{"error":"read memory failed: Unable to read bytes at ram:09139000"}` (the address is outside
the one CP-image memory block) [O, E9311 section 7].

Consequence [I]: even with the window match, the resolver's functional requirement
`ldrh [P] == 0x003D` (E9301 section 2, E9309 sections 3.2/6) cannot be met by the model. The
caller `IdtTopSaVersionInitCaller` (`0x002F946C`) would therefore take its logged fail-closed
path `[IDT]: IDT : Init NG : address = %llx` and the IDT TOP mode gate `0x17AF0D8` stays 0
(E9309 section 3.1) [I]. The `[IDT]` log is not in the klog buffer at `0x000E0000`; where that
log lands is [U] (the receipt did not dump it) - so its absence is **not** evidence the check
was not reached.

## 6. Predictions met and not met

| Prediction | Source | Status in this run |
| --- | --- | --- |
| The next `0x7B` fault is a NULL read at `0x002F95A6` | E9300 section 5/6 | Met for the 6C-only baselines; **not observed** once `0x7B` is overlaid (section 4) |
| Window row 1 maps `V = 0x8_09139000` to `P = 0x09139000` | E9311 sections 6/9 | **Met** (static `check`, section 2; Ghidra `0xCD0960`) |
| The overlay "removes the NULL read and leaves only the runtime producer of the `0x3D`-headed block" | E9311 sections 6/9 | Met in one half: the NULL read is gone; the block is absent (section 5). The "runtime producer" reading is refined by [E9313](9313-a6700-bk4-0x3d-producer.md): the block is a *preload* (`sabin/idt_cam.bin`) the model does not supply, not a CP store |
| `CAM_INIT` completes | the acceptance row of E9297/E9300 | **Not met** |

## 7. Verdict

**The measured `0x7B` overlay removes/replaces the NULL-read consumer but does not complete
`CAM_INIT`.** [O] The derived 6C+7B overlay changes exactly the two measured payloads and
statically maps `0x7B` to `P = 0x09139000`. [O] The run reaches the same first UNMAPPED access
(`0xF3410158`, RdcL0) as every baseline, but the E9300 `0x002F95A6` NULL read is not observed
and the `0x09139000` page is all-zero, so the `0x003D` requirement cannot be satisfied and the
IDT TOP gate stays 0. The overlay is necessary (the NULL read is gone) but not sufficient (the
block is missing). The missing input is named by the file-first route of E9313.

## 8. Checks

```text
$P -m unittest tests.test_a6700_cp_backup_overlay -q
----------------------------------------------------------------------
Ran 34 tests in 1.365s

OK
```

```text
$P -I .../caminit-overlay/bk4_retail_values_check.py
... 429 [PASS] lines ...
[INFO] verdict: item 0x7B is all-ones in the map-A block of every copy (9 map-A copies) and 0x0000000809139000 in the chained block of every copy (6 full copies); P = 0x09139000 under window row 1.
static checks: ALL PASS
exit 0
```

## 9. Commands

```sh
P=$HOME/qemu-a6700-build/venv/bin/python
$P -m unittest tests.test_a6700_cp_backup_overlay -q
$P -m tools.research.a6700_cp_backup_overlay check artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin --item 6c
$P -m tools.research.a6700_cp_backup_overlay check artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin --item 7b
$P -m tools.research.a6700_cp_backup_overlay check artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay-6c7b-mapB.bin --item 6c
$P -m tools.research.a6700_cp_backup_overlay check artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay-6c7b-mapB.bin --item 7b
$P -I artifacts/a6700-boot/analysis/caminit-overlay/bk4_retail_values_check.py
cmp -l artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
      artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay-6c7b-mapB.bin
xxd artifacts/a6700-boot/analysis/run-caminit-7b-01/p09139000.bin | head
shasum -a 256 artifacts/a6700-boot/analysis/run-caminit-7b-01/*
curl -s "http://127.0.0.1:8089/get_metadata?program=/cp/cpapp-b.bin"
curl -s "http://127.0.0.1:8089/get_change_token?program=/cp/cpapp-b.bin"
curl -s "http://127.0.0.1:8089/read_memory?program=/cp/cpapp-b.bin&address=0x09139000&length=16"
curl -s "http://127.0.0.1:8089/read_memory?program=/cp/cpapp-b.bin&address=0x00CD0960&length=128"
```

## 10. Limits

- The run receipt is a single 6C+7B run made by the previous agent; it was **not** repeated here
  and no control run was made with this exact overlay. The E9300 6C-only runs are the controls
  (same base, same first UNMAPPED, but they carry the `0x7B` sentinel) [O].
- The "check reached" statement is [I] from the absent fault plus the overlay; no PC trace of
  `0x002F946C`/`0x002F9550` exists in this receipt. The fail-closed `[IDT]` log location is [U].
- The `FUN_005F278C` gate for `0x09139000` was not directly observed; the model never read a
  non-zero `P`. Whether it would accept the address is open (E9300 section 4, E9311 Q3).
- The `klog`/`boottime` dump is a fixed window; a fault after the dump instant is not excluded,
  but the baseline fault time (~8 s) is well inside the window [O, E9306 section 12.1].
- The QEMU binary carries the E9299 build caveat (an uncommitted AP-side edit owned by another
  agent); the CP-side claims depend only on `sony-a6700-cp.c` (E9299 section 2).
- `0x09139000` is a model fact, not a hardware fact; no claim is made that the retail unit's
  page holds `0x003D` at check time.

## 11. Next boundary

The overlay alone is exhausted for `0x7B`: the NULL read is gone and the only remaining need is
the object at `P = 0x09139000`. E9313 answers where that object comes from (the firmware file
`sabin/idt_cam.bin`, placed at `0x8_09139000` by the volume's own manifest), so the next run is
a **preload** experiment - supply `sabin/idt_cam.bin` at `0x09139000` (CP DRAM) together with
the 6C+7B overlay, and observe whether the `FUN_005F278C` gate accepts `P` and the check reads
`0x003D`. That run is not made here and needs its own go-ahead. No new overlay value is chosen.
