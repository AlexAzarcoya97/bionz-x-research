# E9571 - libmpr.so M1C handle list, MprFileIf dispatch and 22-slot forwarder table

2026-12-06. Offline analysis of the packaged ILCE-6400 2.00 updater `libmpr.so`. No camera, USB, service mode or network access. No firmware byte string is reproduced below; only addresses, instruction text, structure offsets and numeric codes are recorded.

E2747's M1C section already names the `MprFileIf` slot table, the `Stat +0x2F4` dispatch and the 12/14-byte forwarders. This record adds the complete handle-list implementation, the registry walk inside `Close`, the path-to-interface resolver, and the exact 22-row forwarder map. It references E2747 rather than re-claiming the slot table.

## Inputs

| Input | Identity |
| --- | --- |
| `libmpr.so` | `.../0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so`, 12,740,352 B, SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `.text` | address `0x193560`, size `0x7CA814` |
| disassembler | Capstone 5.0.7, Thumb mode, `skipdata=True` |
| data map | pyelftools 0.33 section table for the `.bss` literal targets |

## Method

The six named functions were disassembled from their `.ARM.exidx` row starts; the 22-row export block was read from `0x882478` to `0x882576`. Each forwarder is a `push {r7,lr}` / `add r7,sp,#0` / `pop {r7,lr}` / `b.w target` stub; the target was read from the `b.w` immediate. The `.bss` literals were resolved from the Thumb `ldr` pool and matched to their section.

## Results

### 1. Registry storage

| Object | Address | Role |
| --- | --- | --- |
| registry base | `0xCEEF60` | first row of a 0xC-byte-stride table |
| registry count | `0xCEEFAC` | loop bound for `Close` and `Sub_FindMMgrIf` |
| registry lock | `0xCEEFC0` | object passed to `0x72102C`/`0x7211CC` |

All three are `.bss` words reached from literals in `.text` (`0x880B70`, `0x880B50`, `0x880B54`). A row is `{+0 object, +4 list head, +8 list tail/aux}`; the object at `+0` owns the virtual slot table.

### 2. Handle list

| Function | Decode |
| --- | --- |
| `0x880948` `AddHandleCell(list, key)` | Allocates `0xC` through `0x2CD1A6`. Node fields: `+0 key`, `+4 next`, `+8 prev` (`0x88096C-0x880970`). Empty list sets `list[0] = list[1] = node` (`0x880976-0x880978`). Otherwise appends at the tail: `node->prev = old_tail`, `old_tail->next = node`, `list[1] = node` (`0x880994-0x88099A`). Allocation failure returns `8` (`0x88099E`); a null tail with a non-null head frees the node and returns `8` (`0x88098A-0x880990`). |
| `0x8809B8` `UnlinkHandleCell(list, node)` | Reads `prev = [node+8]`, `next = [node+4]`; writes `list[0] = next` when `prev == 0`, else `[prev+4] = next`; writes `list[1] = prev` when `next == 0`, else `[next+8] = prev`; frees the node through `0x2CD1B2` and returns `0` (`0x8809D0-0x8809EC`). |
| `0x8809FC` `SearchHandleCell(first, unused, key, out_cursor)` | Walks `[node+4]`; on each step stores the node in `*out_cursor`; returns `1` when `[node] == key`, `0` at the null end (`0x880A1E-0x880A36`). The second argument is stored but not read. |

### 3. `Close 0x880A4C`

Arguments: `r0` = key/object, `r1` = close argument.

1. Null `r0` returns `5` (`0x880A68-0x880B18`).
2. `0x72102C([0xCEEFC0], 1, 0x2710)`; failure logs and returns `8` (`0x880A88-0x880A9A`).
3. Loop `i = 0 .. [0xCEEFAC)-1` over rows `0xCEEF60 + 0xC*i`:
   - `0x8809FC(row[+4], row[+8], key, &cursor)`; a miss continues the loop.
   - A hit calls the object's virtual slot `[[row[0]] + 0x2C8]` with `(row[0], key, close_arg)` (`0x880ABA-0x880AC8`).
   - Result `0`: unlink the cell and keep `r6 = 0` (`0x880ACC-0x880AD4`).
   - Result `0x3100000B`: unlink when `close_arg != 0`, then call `0x872B98(0x3100000B)` (`0x880AD6-0x880AEC`).
   - Any other result: call `0x872B98(result)` (`0x880AEC`).
4. Unlock `0x7211CC` (`0x880AF6`). A non-zero `r6` returns immediately; a zero `r6` continues to the next row.
5. After the table, log and return `5` (`0x880B0E-0x880B18`).

### 4. `Sub_FindMMgrIf 0x880B74`

Arguments: `r0` = path, `r1` = out interface pointer, `r2` = out row-tail pointer.

- Zero both out words at entry (`0x880B86-0x880B8A`).
- For each row `i` at `0xCEEF60 + 0xC*i`: call `0x799454(row[0], &name)`; a non-zero result stores the code in `r6` and skips the row. On success, `len = 0x271590(name)` (byte length), then `0x725EAE(path, name, len)`; a non-zero compare skips the row (`0x880BA2-0x880BC8`).
- On a match, the path byte at offset `len` must be `0x5C` (`\`) or `0x2F` (`/`); otherwise the function logs and returns `5` (`0x880BDA-0x880BEC`).
- A separator match writes `*out1 = row[0]` and, when `out2 != 0`, `*out2 = row + 4`; returns `0` (`0x880BF6-0x880C08`).
- After the loop, a stored `r6` is passed through `0x872B98`; a non-zero result returns it, otherwise the function logs and returns `5` (`0x880C16-0x880C2A`).

### 5. `Stat 0x880C5C`

- Null `r4` (object) or `r5` (out) returns `5` (`0x880C76-0x880C9A`).
- `0x880B74(r4, &iface, 0)`; a non-zero result returns that code.
- Otherwise `iface = [r7+4]`; calls `[[iface] + 0x2F4]` with `(iface, r4, r5)` (`0x880C86-0x880C92`), then `0x872B98` and returns its result.

### 6. MprFileIf forwarder table

All rows are 12 bytes except `0x882490` (14 bytes, because it also sets `r1 = 0`).

| Row | Target | Row | Target |
| --- | --- | --- | --- |
| `0x882478` | `0x880FDC` | `0x8824F2` | `0x880E5C` |
| `0x882484` | `0x880F88` | `0x8824FE` | `0x880E0C` |
| `0x882490` | `0x880A4C` (`r1 = 0`) | `0x88250A` | `0x880DB8` |
| `0x88249E` | `0x880A4C` | `0x882516` | `0x880D00` |
| `0x8824AA` | `0x880F0C` | `0x882522` | `0x88121C` |
| `0x8824B6` | `0x88058C` | `0x88252E` | `0x880714` |
| `0x8824C2` | `0x8812DC` | `0x88253A` | `0x880804` |
| `0x8824CE` | `0x881280` | `0x882546` | `0x880CB0` |
| `0x8824DA` | `0x880EAC` | `0x882552` | `0x8811B0` |
| `0x8824E6` | `0x88064C` | `0x88255E` | `0x880C5C` |

The final two rows are `0x88256A -> 0x88114C` and `0x882576 -> 0x8810E8`. All 22 targets are distinct except the two `0x880A4C` rows, which differ only in the pre-set `r1`.

## Spot checks

| Check | Observation |
| --- | --- |
| `0x880948` allocation | `movs r0,#0xC` / `bl 0x2CD1A6` at `0x880960-0x880962`; node stores at `0x88096C`, `0x88096E`, `0x880970`. |
| `0x8809B8` relink | `ldr r3,[r4,#8]` at `0x8809D0`, `ldr r2,[r4,#4]` at `0x8809D2`, `str r2,[r3,#4]` at `0x8809DA`, `str r3,[r2,#8]` at `0x8809E4`. |
| `0x880A4C` lock | `movs r1,#1` / `movw r2,#0x2710` / `bl 0x72102C` at `0x880A7E-0x880A88`; unlock `bl 0x7211CC` at `0x880AF8`. |
| `0x880A4C` dispatch | `ldr.w r0,[sl,r5]` at `0x880ABA`, `ldr.w r3,[r3,#0x2C8]` at `0x880AC4`, `blx r3` at `0x880AC8`. |
| `0x880B74` separator | `ldrb.w r3,[sl,fp]` at `0x880BDA`, `cmp r3,#0x5C` at `0x880BDE`, `cmp r3,#0x2F` at `0x880BE2`. |
| `0x880C5C` slot | `ldr.w r3,[r3,#0x2F4]` at `0x880C8E`, `blx r3` at `0x880C92`. |
| Forwarders | all 22 stubs have the same `push`/`pop`/`b.w` shape; `0x882490` alone has `movs r1,#0` at `0x882492`. |

## Failures and negative results

- **The ledger rows stay as they were.** `0x880948`, `0x8809B8`, `0x8809FC`, `0x880A4C`, `0x880B74`, `0x880CB0`, `0x880E5C` and `0x880F88`/`0x880FDC` are `LOCATED` with empty evidence in the E2749 ledger; `0x880C5C` is `DECOMPILED` with `["E2749"]`. This record is evidence for the map claim and the shard ABI item only; it does not change an export row's ledger evidence.
- **`0x8809FC`'s second argument is unused.** The search consumes only the first node, the key and the cursor; the `r1` value passed by `Close` is a row field that the search ignores.
- **Failed `0x799454` calls are not fatal immediately.** `Sub_FindMMgrIf` records the code in `r6` and continues scanning; it only reports the stored code after the loop, so a later match can still succeed and return `0`.
- **`0x880A4C` has two success-looking paths.** Result `0` unlinks and returns `0`; result `0x3100000B` unlinks only when the close argument is non-null and then passes `0x3100000B` through `0x872B98`. The second path is not a success code.

## Reproduce

```python
from pathlib import Path
import capstone
p = Path(".../nflasha15_unpacked/lib/libmpr.so")
d = p.read_bytes()
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.skipdata = True
for lo, hi in [(0x880948, 0x880A4C), (0x880A4C, 0x880B74),
               (0x880B74, 0x880C5C), (0x880C5C, 0x880D00)]:
    for i in md.disasm(d[lo:hi], lo):
        print(f"{i.address:08x}: {i.mnemonic:9s} {i.op_str}")
for row in range(0x882478, 0x882582, 0xC):
    for i in md.disasm(d[row:row+0xE], row):
        if i.mnemonic.startswith("b"):
            print(hex(row), "->", i.op_str)
```

The `.bss` targets were read from the literals at `0x880B70`, `0x880B50` and `0x880B54` and matched with `ELFFile.iter_sections()`.

## Not established

- Which objects fill the registry rows at `0xCEEF60` and what the row `+8` field is beyond an auxiliary word (it is the second argument to `0x8809FC`, which ignores it).
- The identities of the 22 forwarder targets' owners beyond their addresses; E2747 decodes the slot table, and this record only confirms the stub map.
- The return convention of `0x872B98` and the meaning of the `0x3100000B` error code.
- Whether the registry is initialized before the first `Close`/`Stat` call; the `.bss` count starts at zero in the file image.

## Files

- `docs/libmpr-map/shards/M1C_storage_wfs_buffers.json` - `wfs-fsys-io-contract` evidence and notes extended.
- `docs/map/sources/libmpr.toml` - MPR23.
