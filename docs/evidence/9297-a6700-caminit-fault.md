# E9297 - A6700 CP `CAM_INIT` NULL-store fault: static diagnosis

Date: 2026-11-30. Static analysis only: input files, read-only Ghidra queries
(`cpapp-b.bin`, `127.0.0.1:8089`), and one git-ignored check script. No QEMU run, no camera,
USB, SD, `/dev/mem`, or service mode. No Ghidra rename, retype, save, or re-analysis. No
shared doc, generated file, or test was changed.

Labels: **[O]** observed in an input file, disassembly, decompilation, or a recorded guest
measurement; **[I]** inference from [O]; **[A]** assumption or chosen value; **[U]** unknown.

Builds on [E9280](9280-a6700-cp-boot-window-roadmap.md) §2.3 and §11.3 (the abort is recorded
there, not diagnosed), [E9281](9281-a6700-cp-tdlaif-family.md) §12 (the klog tail), and
[E9231](9231-a6700-cp-resource-contract.md) §2-§3 (the resolver and window table).

## Summary

- The task is **`CAM_INIT` (tid `0x9a`)**, confirmed by the name table [O].
- The abort is **a store, not a load**: DFSR `0x807` has WnR (bit 11) set, so it is a write to
  address 0 with a translation fault on the page [O]. The stored value is `r1 = 0x400`.
- The faulting instruction is **`str r1,[r0,#0]` at `0x0044C536`** in `FUN_0044C4D0`
  (Thumb `0x6001`) [O]. The preceding `movs r0,#0` at `0x0044C52C` is the NULL path [O].
- The NULL path is taken when the resource `0x00FA006C` resolves to a value that matches none of
  the four window records at `0x00CD0960` [O]. The resolved value is `0xFFFFFFFF_FFFFFFFF`, the
  all-ones sentinel, in the BK4 map-A item that both the stock `Backup.bin` and the patched
  `Backup-mapB.bin` carry [O].
- So the pointer is NULL because of an **input (BK4 resource content)**, not a missing window
  or an AIF ordering dependency [I, from the code path in §4].
- Fix class: **config-blob input** for `0x00FA006C`, with a second gate that any fix must also
  pass (§6). Not another MMIO window and not an AIF-chain ordering change.

## 1. Inputs and identities

| Input | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559`, 17,892,024 B, flat, load base `0x00108000` |
| `artifacts/a6700-boot/run/fat/Backup.bin` (stock) | SHA-256 `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823`, 2,351,065 B |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` (patched, used by cp-run-251) | SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `artifacts/a6700-boot/cp-run-251-maxwindows-diag/klog.strings.txt` | SHA-256 `60408677160a72d124e5fcf55e628f2995858085d5dde47a3513184fa7345f98` |
| `artifacts/a6700-boot/cp-run-251-maxwindows-diag/boottime.strings.txt` | SHA-256 `00193a913cab862954dd92a580563fc438fc24b6ff2ef979c0442dea0c2fbd26` |
| Ghidra program `cpapp-b.bin` (live, read-only) | ARM:LE:32:v7 variant as loaded (`v7`, flagged ambiguous by Ghidra; the disassembly used matches the bytes checked in §3) |

Address convention: Ghidra address = file offset + `0x108000` = guest VA (the klog PC and the
Ghidra function addresses agree, e.g. the `0x44C536` store reads back the same bytes) [O]. Checked
with `tools/research/a6700_address_map.py list` (`cpapp-b.bin` flat slide `0x108000`).

## 2. Task identification [O]

Klog (cp-run-251, lines 45-49): `Running Task: CAM_INIT (tid:0x0000009a)`, `cpu: 3`, `Stack:
0x00002000 @ 0x02c48000`, `cause: 4(data abort)`, `translation fault, page (DFSR: 0x00000807,
DFAR: 0x00000000)`.

- The string is printed by `FUN_0062758C` (`Running Task: %s (tid:0x%08x)`), which indexes the
  name table as `(&DAT_00E91114)[tid]`. The name table base `0x00E91114` has two code references,
  from `FUN_0062758C` (DATA, `0x006276BC`) and `FUN_005F8038` (READ, `0x005F8274`).
- `0x00E91114 + 0x9a*4 = 0x00E9137C`, and that word is `0x00FD0013` = the string `CAM_INIT`.
  The file-level check in `caminit_fault_check.py` reads the same entry.
- `tsk_init call 0x009a` (boottime lines 58 and in the 251 list) is the init-call for the same tid.
  The init function is not directly pointer-referenced (§7, U2).

## 3. Fault decode and the store [O]

DFSR `0x00000807`: FS bits `[3:0] = 0111` = translation fault, page level; bit 11 (WnR) = 1 =
**write** [O, ARMv7 short-descriptor DFSR]. DFAR `0` is the target address, so the fault is
`*(VA 0) = <value>`.

Register dump (klog lines 2-24, the monitor's dump; treated as the faulting context [I], and
every field below is consistent with it [O]):

| Reg | Value | Meaning at `0x0044C536` |
| --- | --- | --- |
| `pc` | `0x0044C536` | `str r1,[r0,#0]` (§ below) |
| `r0` | `0x00000000` | the NULL pointer (`movs r0,#0` at `0x44C52C`) |
| `r1` | `0x00000400` | the stored value (`mov.w r1,#0x400` at `0x44C52E`) |
| `r2` | `0x0044C544` | the string `"Initialize"` (`adr r2` at `0x44C514`) |
| `r3` | `3` | the log argument (`movs r3,#3` at `0x44C516`) |
| `r5` | `0xFE800000` | window-3 base (the last loop step) |
| `r8` | `0x0196F0E0` | `param_1` = `0x0196EE34 + 0x2AC` |
| `lr` | `0x0044C51D` | return of `bl 0x1531A0` at `0x44C518` |

Disassembly of the failing tail of `FUN_0044C4D0` (Ghidra `disassemble_function`):

```
0044c514  adr r2,[0x44c544]        ; "Initialize"
0044c516  movs r3,#0x3
0044c518  bl   0x001531a0          ; log, lr = 0x44C51D
0044c51c  b    0x0044c52c
0044c51e  ... (match path: r0:r1 = V - base + dst, then FUN_005F278C)
0044c52c  movs r0,#0x0             ; NULL
0044c52e  mov.w r1,#0x400
0044c532  str.w r0,[r8,#0x4]       ; param_1->ptr = NULL
0044c536  str r1,[r0,#0x0]         ; *NULL = 0x400  <- DFAR 0, WnR
0044c538  pop.w r8
0044c53c  pop {r4,r5,r6,r7,pc}
```

## 4. The call chain and the NULL pointer [O]

Stack words in the dump (`0x02C49EE8...0x02C49F10`) match the return addresses of the chain:

| Return address | Caller (bl site) | Function |
| --- | --- | --- |
| `0x0044C51D` | `0x44C518` | `FUN_0044C4D0` (fault frame) |
| `0x00AC4E1F` | `0x00AC4E1A` | `FUN_00AC4DE0` (calls `FUN_0044C4D0(param_1+0x2AC)`) |
| `0x00AC5A43` | `0x00AC5A3E` | `FUN_00AC5A32` (calls `FUN_00AC4DE0(0x0196EE34)`) |
| `0x00AC5F61` | `0x00AC5F5C` | `FUN_00AC5F58` (first instruction is `bl FUN_00AC5A32`) |

`FUN_00AC5F58` has no direct callers (its entry is reached through the task table, §7). Its
body is the camera-side initializer: it first calls `FUN_00AC5A32` (the object constructor), then
`FUN_00AC47AA`, then reads registry ids through `FUN_00BCCE8C` / `FUN_00BCCD8A`.

**The pointer:** `FUN_0044C4D0(r0 = obj+0x2AC)` stores the mapped buffer pointer at `obj+0x2AC+4`.
Its algorithm (decompiled and disassembled):

1. `V = FUN_00BCCEDA(0x00FA006C)` returns the 64-bit resource value `(hi:lo)` (the decompiler
   shows a string symbol because `0x00FA006C` equals a string address; the instruction pair
   `movs r0,#0x6c; movt r0,#0xfa` proves the immediate [O, same correction as E9231 §2.2]).
2. Loop over four 0x20-byte records at `0x00CD0960` (`0x44C4EE..0x44C512`): match when
   `src <= V < src + len` (`len` at `+0x18`); on match, the result is `V - src + dst` (`+0x08`),
   passed to `FUN_005F278C`.
3. No match after four records: call the log, then `ptr = NULL`, then `*ptr = 0x400` → the fault.

Window table (`0x00CD0960`, file `0x00BC8960`), read from the image [O]:

| rec | src | dst | len |
| --- | --- | --- | --- |
| 0 | `0x5_00000000` | `0x80000000` | `0x7E000000` |
| 1 | `0x8_00000000` | `0x00000000` | `0x80000000` |
| 2 | `0xFE000000` | `0xFE000000` | `0x00500000` |
| 3 | `0xFE800000` | `0xFE800000` | `0x00500000` |

The resource `V`: `FUN_00BCCEDA` returns 0 unless the record type is `8`, otherwise it returns
the 8-byte payload at `BK4 + off24`, with BK4 at PA `0x04000000` = file offset `0` [O, E9231 §2.2-§2.3].
Module `0xFA` directory entry (`BK4+0x100+0xFA*6`): `n = 0x254`, `first = 0x5106`; record
table at `BK4 + 0x100 + 6*count` (`count = 0x333`, so `0x1432`); item `0x6C` record at
`0x1432 + (0x5106+0x6C)*6 = 0x1FCDE` = `00 00 d4 d8 06 08`, i.e. `off24 = 0x06D8D4`, type `8`.
Payload at file `0x6D8D4`: `ff ff ff ff ff ff ff ff` = `V = 0xFFFFFFFF_FFFFFFFF` [O, both backups].

`V` is not inside any window: window 0 covers `[0x5_00000000, 0x5_7E000000)`, window 1 covers
`[0x8_00000000, 0x8_80000000)`, window 2 covers `[0xFE000000, 0xFE500000)` and window 3 covers
`[0xFE800000, 0xFED00000)`. The all-ones value is above every range. So the loop runs to four records, the NULL path is taken, and the
store at `0x44C536` faults [O static chain; the register dump is consistent with it, §3].

Why `V` is `-1`: the module `0xFA` directory in the captured backup is sparse. Of its 394 type-8
payloads, **202 are `-1`**, 165 are other values, 27 are `0`. The same sentinel appears at
`0x179`, `0x17A`, `0x17C`, `0x17D` [O]. Items that are set point to real addresses, e.g. item
`0x6F` = `0xFE000000` (window 2 base), items `0x1D6..0x1F1` = `0xFE300000..0xFE3C0000` (window 2) [O].
So `-1` is the captured file's "absent" encoding. Whether the real unit's map A holds a value at
`0x6C` is **[U]** (§8, Q1); the captured backup is known to be incomplete (E9218: the `0x76`
group lookup is empty, "BACKUP READ ERROR").

## 5. Is the fault gated by the window chain? [I]

No, by the code path. Before the store, `FUN_00AC4DE0` writes only object fields in RAM
(`0x0196EE34` region) and `FUN_0044C4D0` reads only the BK4 copy (RAM) and the image table. No
MMIO window (`0xF3410000`, `0xF3480000`, `0xF5800000`, `0xF3830000` ...) is touched on this
path. So the fault does not depend on W7-W26 of E9280 (or on AIF units), **once CAM_INIT is
running** [I]. What the run does not show is *when* CAM_INIT starts relative to the AIF chain
(§8, Q5). The bell run and the control run show the same fault [O, E9280 §11.3], which agrees.

## 6. Fix class, second gate, and acceptance

**Fix class: config-blob input (BK4 map-A item `0x00FA006C`).** The guest's own code is complete on
this path (E9231 §6.3 reasoning); the input resource is the missing piece. Options, in order of
preference:

- **A (recommended, input):** an *overlay* Backup (new file, new SHA, stock file untouched) whose
  item `0x6C` payload is a type-8 value inside a window. Candidate `[A]`: `V = 0x0000_0005_0000_0000`,
  which window 0 translates to `0x80000000` (`cp.memcfg3`, uc RAM, mapped by the QEMU model
  [O: `sony-a6700-cp.c` `cp_ram[]`]). Payload bytes `00 00 00 00 05 00 00 00`. The record is
  unchanged (type 8, `off24 0x6D8D4`). Same method as the existing `0x182` overlay (E9218, cp-run-042).
- **B (device contract, not recommended first):** the neighbours of `0x6C` (`0x6A`, `0x6B`,
  `0x6D`, `0x6E`, `0x70`-`0x72`) point into space 4 (`0x4_03E2xxxx`, `0x4_24000000`, ...), and the
  window table has **no space-4 record** [O, E9231 §3.2]. Adding one changes constant image data
  (an overlay of `0xCD0960`) and requires a dst rule [U]. Do this only with evidence for the dst.
- **Rejected:** skipping or guarding the store in `FUN_0044C4D0` (patching the firmware). This is a
  weakened guard, not a model fix (AGENTS §4). The fail-closed guest abort is the correct
  observable for a missing input.
- **Rejected:** changing the AIF/window order. §5: the fault is not on the window path.

**Second gate (must pass for option A) [O code, U runtime]:** after the window match, the
translated address goes through `FUN_005F278C`, which walks the guest page tables
(`FUN_00605A10`) and returns **0** if the walk fails or if `local_14 & 4` is set. A 0 return
makes `ptr = NULL` again and the same store faults. Whether the guest MMU maps `0x80000000`
(or `0xFE000000`) with a clear bit-2 attribute is **[U]** and needs a runtime read of the
tables, not a static answer.

**Acceptance row for the fix (A), to run only after a go-ahead for a QEMU run:**

| Check | Pass condition |
| --- | --- |
| Static | `caminit_fault_check.py` on the overlay reports `V matches window 0 -> 0x80000000` for item `0x6C` (the script prints the diagnosis, §8 below). |
| Control | Same command with the stock/patched Backup reproduces the `CAM_INIT ... DFSR 0x00000807, DFAR 0x00000000` line (no regression of the control). |
| Run | Overlay run: no `CAM_INIT` data abort; `str.w r0,[r8,#4]` at `0x0044C532` writes `0x80000000` (or the `FUN_005F278C` result) and `str r1,[r0]` at `0x0044C536` writes `0x400` to that address (write watch on `0x80000000`, value `0x400`). |
| Next boundary | The next klog line or stop after `FUN_00B27816` is recorded (E9280 style), or the second gate's failure is recorded as a NULL write at `0x0044C536` with `FUN_005F278C` returning 0. |
| Hygiene | Overlay recorded with input SHA; no change to the stock Backup, the image, or the QEMU binary. |

## 7. Open questions

- **Q1 [U] (decisive):** is `-1` in the retail unit's map-A item `0x6C` too? If yes, the retail CAM_INIT
  would also NULL-fault, and the real map-A content (or the CAM_INIT entry condition) differs from the
  captured file. If no, the captured backup is the gap. Needs the unit's own BK4 map-A dump (not
  available; the internal flash `B:/` is excluded, AGENTS §2).
- **Q2 [U]:** the entry function of `tid 0x9a`. `FUN_00AC5F58` is the only function that leads to
  `FUN_0044C4D0`, and its body is camera-side, so it is the candidate [I]. A literal scan of
  `cpapp-b.bin` found no `0x00AC5F58`/`0x00AC5F59` words, and the stack frame 5 (`0x004AB2D7`) is
  not code. The TCB/entry table is therefore either built at run time or stored in an unscanned
  form. Not settled.
- **Q3 [U]:** the second gate (§6): the guest MMU state at `0x80000000` and `0xFE000000` (bit 2
  of `local_14`).
- **Q4 [I]:** `0x179`, `0x17A`, `0x17C`, `0x17D` are also `-1` in the captured file; their consumers
  (`0x508A74`, `0x35FF64`, `0x35E958`, per E9231 §2.2) may NULL-fault the same way. Not checked
  here.
- **Q5 [U]:** the order of CAM_INIT against the AIF chain. The klog does not carry timestamps
  (E9280 §11.5). The fix does not need the order, but the acceptance does need the next boundary.
- **Q6 [U]:** the dump's `r6 = 0xFFFFFFFF` does not reconcile with the last loop step. Minor; it does
  not change the NULL path.
- **Q7 [O]:** the earlier record's wording ("a load from ~0", E9280 row 179 and §2.3) is corrected
  here: it is a **store** (WnR = 1).

## 8. Commands

Static check (read-only, git-ignored):

```sh
$HOME/qemu-a6700-build/venv/bin/python -I artifacts/a6700-boot/analysis/caminit_fault_check.py
```

Output (exit 0, all static checks pass):

```
[PASS] cpapp-b.bin sha256 - 61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559
[PASS] name[0x9a] == CAM_INIT - ptr=0x00fd0013 'CAM_INIT'
[PASS] 0x0044C536 is `str r1,[r0,#0]` (Thumb T1 0x6001) - 0160
[PASS] 0x0044C52C is `movs r0,#0` (0x2000): NULL pointer load - 0020
[PASS] 0x0044C532 is `str.w r0,[r8,#4]` (f8c8 0004) - c8f80400
  window[0] src=0x500000000 len=0x7e000000 dst=0x80000000
  window[1] src=0x800000000 len=0x80000000 dst=0x0
  window[2] src=0xfe000000 len=0x500000 dst=0xfe000000
  window[3] src=0xfe800000 len=0x500000 dst=0xfe800000
== artifacts/a6700-boot/run/fat/Backup.bin  BK4@0x0 count=0x333 dir[0xFA].n=0x254 first=0x5106
[PASS] module 0xFA item 0x6C inside dir.n - 0x6c < 0x254
  rec raw=00 00 d4 d8 06 08 off24=0x6d8d4 type=0x8
[PASS] record type is 8 (FUN_00BCCEDA accepts only type 8)
  payload V=0xffffffffffffffff
  diagnosis: V matches no window -> FUN_0044C4D0 takes the NULL path (str r1,[0])
== artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin  BK4@0x0 count=0x333 dir[0xFA].n=0x254 first=0x5106
[PASS] module 0xFA item 0x6C inside dir.n - 0x6c < 0x254
  rec raw=00 00 d4 d8 06 08 off24=0x6d8d4 type=0x8
[PASS] record type is 8 (FUN_00BCCEDA accepts only type 8)
  payload V=0xffffffffffffffff
  diagnosis: V matches no window -> FUN_0044C4D0 takes the NULL path (str r1,[0])

static checks: ALL PASS
```

Ghidra queries (read-only; `program=cpapp-b.bin`): `get_functions` (`FUN_0044C4D0`, `FUN_00AC4DE0`,
`FUN_00AC5A32`, `FUN_00AC5F58`, `FUN_00BCCEDA`, `FUN_00BCD466`, `FUN_00BCD4FC`, `FUN_00BCD530`,
`FUN_005F278C`, `FUN_0062758C`, `FUN_005F8038`), `disassemble_function` (`0x0044C4D0`),
`disassemble_bytes` (`0x00AC5F58`), `read_memory` (`0x00E9137C`, `0x00CD0960`, `0x00FA0064`), and
`GET http://127.0.0.1:8089/get_xrefs_to?program=cpapp-b.bin&address=...` (for `0x0044C4D0`,
`0x00E91114`, `0x00FD0013`, `0x00AC5F58`).

Not run: no QEMU, no `a6700_cp_run`, no full suite, no `knowledge_map build`, no
`render_research_status --write`.

## 9. Next boundary

Q1 (retail value of map-A item `0x6C`) decides between "captured-backup gap" and "the retail unit
also faults". Until it is answered, option A is a provisional input overlay, not a claim about the
device. The first run with the overlay is only useful after the second gate (§6) is checked.
