# E8545 — GEN_GridList layout and scrolling on ILCE-6400 v2.00

2026-12-02. Five O1C exports advance from LOCATED to SPEC_READY for the concrete base-class paths below. The observations concern object state and return values in original instructions. The fixtures do not instantiate an application, lay out a screen or observe a camera.

## Identity and reproduction

The clean upstream base was `2ed054042736695f1dce2ded0bd6491611523475`. This macOS run used CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4, Python SQLite 3.54.1 and shasum 6.02. The prepared ELF was present.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
python -m tools.research.libobj_indexer build "$LIBOBJ" --out artifacts/analysis/libobj-map
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
sqlite3 artifacts/analysis/libobj-map/libobj_map.sqlite "SELECT printf('%08x',vaddr),size,symbol,domain FROM exports WHERE vaddr IN (0x3e8430,0x3e844c,0x3e8802,0x3e8e6c,0x3e9418) ORDER BY vaddr"
```

Both hashes matched. The fresh index returned 1,853 exports, 60,213 function entries, 1,919 imports, 1,548 tags and 10 ABI items. Git status for the tracked map was empty. To inspect the normalized bounds against the ELF, run the following in the same shell.

```sh
python - <<'PY'
import os, sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Image
image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect("file:artifacts/analysis/libobj-map/libobj_map.sqlite?mode=ro", uri=True)
for va in (0x3e8430, 0x3e844c, 0x3e8802, 0x3e8e6c, 0x3e9418):
    name, size, shard = db.execute("SELECT symbol,size,domain FROM exports WHERE vaddr=?", (va,)).fetchone()
    assert image.byname[name] == (va | 1, size, "STT_FUNC") and shard == "O1C"
    body = list(image.md.disasm(image.read(va, size), va))
    assert body[-1].address + body[-1].size == va + size
    print(name, [(hex(i.address), i.mnemonic, i.op_str) for i in body])
PY
```

## Contracts

All addresses are ELF virtual addresses at load base zero. All five exports are Thumb functions. On entry r0 points to the GridList. Each object offset below is in bytes. Integer arithmetic and transfers use 32-bit words unless noted. Setter return types are absent from the mangling. No independent return value is established for them.

| Export and half-open bounds | Original behavior |
| --- | --- |
| `setScrollAreaLineNum(unsigned)` [0x3e8430, 0x3e8442) | Stores r1 at +0x31c (0x3e8436), loads virtual slot +0x148 at 0x3e843a and calls it at 0x3e843e with this in r0. Returns at 0x3e8440. Even a repeated value dispatches. |
| `setScrollAreaStepNum(unsigned)` [0x3e844c, 0x3e845e) | Stores r1 at +0x318 (0x3e8452), loads the same slot at 0x3e8456 and calls at 0x3e845a, returning at 0x3e845c. Both setters store the entire input word without clamping. |
| `getItemNoFromLineNo(int)` [0x3e8802, 0x3e8824) | Saves the signed line argument from r1 at 0x3e880a. Calls slot +0x114 at 0x3e8810, reloads the vptr at 0x3e8812, and calls +0x128 at 0x3e881c with this restored. At 0x3e881e it adds the first result to the input line, then multiplies by the second result at 0x3e8820. The low 32 bits return in r0 at 0x3e8822. The stock slot targets read first line (+0x194 at 0x3e8420) and step (+0x318 at 0x3e8446). No bounds check in this export. |
| `setOrientation(OrientationType)` [0x3e8e6c, 0x3e8e86) | Loads +0x330 at entry, compares the full word with r1 at 0x3e8e72 and branches to the return at 0x3e8e84 on equality. On change, 0x3e8e7a stores r1 at +0x330 and 0x3e8e82 calls slot +0x148. No enum range check here. |
| `getScrollAreaPixelOffset()` [0x3e9418, 0x3e9428) | Forms r1 = this+0x1d8 at 0x3e941a, restores LR, and tail-branches at 0x3e9424 to 0x3e91c8. Returns a binary32 bit pattern in r0 via 0x3e921c. |

For the first four exports, E8521's GridList vptr is 0x0133c908. The relocations at 0x0133ca1c, 0x0133ca30 and 0x0133ca50 bind slots +0x114, +0x128 and +0x148 to Thumb entries 0x3e841d, 0x3e8443 and 0x3eb28d. The last is `restartItemRequest()`. It reads the **byte** at +0x314 at 0x3eb28c and branches directly to its return when zero. For a nonzero byte the next instruction at 0x3eb29a reads +0x1d4 and may dispatch request work. The bounded setter contract ends before that active path. Subclass overrides may have different effects.

For the pixel getter, the helper reads +0x330 and makes an unsigned comparison against 3 at 0x3e91d0. Its table at 0x3e91d8 selects the following cases. Within 0–3 the receiver for virtual slot +0x1c is the embedded WidgetNode itself.

| Orientation word | Slot call | Component read | Sign and result |
| ---: | --- | --- | --- |
| 0 | 0x3e91e2 | +4 at 0x3e91e4 | negate Y at 0x3e9204 |
| 1 | 0x3e91f0 | +4 at 0x3e91f2 | Y |
| 2 | 0x3e91fe | +0 at 0x3e9200 | negate X at 0x3e9204 |
| 3 | 0x3e9210 | +0 at 0x3e9212 | X |
| above 3 | none | literal 0x3e9224 at 0x3e9218 | +0.0 |

GridList constructs its node through the WidgetNode constructor PLT at 0x3ea6ac. In the bound constructor (0x5e9e94), 0x5e9ea8–0x5e9eac load the table via GOT word 0x013700a4 and install its address point (+8). Slot +0x1c at the resulting 0x0133a768 binds to `Widget::getLocalPos` (0x5ed4e2). It adds +0x30 at 0x5ed4e4 and tail-calls the Element getter through the Thumb/ARM PLT at 0x0ff074. Its defined same-image target adds +0x1c at 0x601712. Thus the base node supplies the two words at GridList+0x224 and +0x228. Screen-axis names for the enum and any later scroll producer remain open.

## Bounded original-code replay

The example uses the repository's hash-checking E2748 loader. Heap objects are constructed fixtures. All executable instructions come from the ELF. Only the single identified PLT transfer is admitted, with its GOT slot eagerly bound to the exact defined symbol. All other PLT stops remain active. Each case checks return to the LR sentinel, restored SP, the complete sequence of non-stack writes, and the relevant output or dispatch. The bound is 64 instructions per invocation.

```sh
python - <<'PY'
import os
from pathlib import Path
from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC
from tools.research.libobj_abi_replay import Emu, Image, STACK, STACK_SIZE

class GridReplay(Emu):
    def _code(self, uc, addr, size, data):
        if addr in (0xff074, 0xff078, 0xff07c, 0xff080):
            self.trace.append(addr)
            self.count += 1
            if self.count > self.max_insns:
                raise RuntimeError("PLT instruction budget exceeded")
        else:
            super()._code(uc, addr, size, data)

image = Image(Path(os.environ["LIBOBJ"]))
emu = GridReplay(image)
emu.max_insns = 64
obj = emu.alloc(0x3ac, "GridList")
emu.w32(obj, 0x133c908)
node_table = emu.r32(0x13700a4) + 8
assert node_table == 0x133a768 and emu.r32(node_table + 0x1c) == 0x5ed4e3
emu.w32(obj + 0x1d8, node_table)
slot = image.plt[0xff074]
target, size, kind = image.byname[slot["name"]]
assert (slot["got"], target, size, kind) == (0x136aef8, 0x601711, 8, "STT_FUNC")
emu.w32(slot["got"], target)
emu.uc.reg_write(UC_ARM_REG_C1_C0_2, 0xf00000)
emu.uc.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

def check(va, arg, result, writes, pcs):
    assert emu.call(va, [obj, arg]) == ("return",)
    assert emu.sp_out == STACK + STACK_SIZE - 0x1000 and emu.r0 == result
    assert emu.count <= 64
    observed = [(a - obj, n, v) for _, a, n, v in emu.writes
                if not STACK <= a < STACK + STACK_SIZE]
    assert observed == writes and all(pc in emu.trace for pc in pcs)
    for off, width, value in writes:
        assert emu.r32(obj + off) == value
    print(hex(va), hex(arg & 0xffffffff), hex(result), emu.count)

for va, off in ((0x3e8430, 0x31c), (0x3e844c, 0x318)):
    for word in (0, 7, 7, 0xffffffff):
        check(va, word, obj, [(off, 4, word)], [0x3eb28c, 0x3eb306])
for first, line, step, expected in ((5,-2,7,21), (0,-1,3,0xfffffffd),
                                    (0xffffffff,2,7,7), (0,9,0,0)):
    emu.w32(obj + 0x194, first)
    emu.w32(obj + 0x318, step)
    check(0x3e8802, line, expected, [], [0x3e8420, 0x3e8446, 0x3e8822])
check(0x3e8e6c, 3, obj, [(0x330, 4, 3)], [0x3eb28c, 0x3eb306])
check(0x3e8e6c, 3, obj, [], [0x3e8e84])
assert 0x3e8e82 not in emu.trace
emu.w32(obj + 0x224, 0x40200000)  # X = +2.5
emu.w32(obj + 0x228, 0xc0e00000)  # Y = -7.0
for orientation, expected in ((0,0x40e00000), (1,0xc0e00000), (2,0xc0200000),
                              (3,0x40200000), (4,0), (0xffffffff,0)):
    emu.w32(obj + 0x330, orientation)
    path = [0x5ed4e2, 0xff080, 0x601712] if orientation < 4 else [0x3e9218]
    check(0x3e9418, 0, expected, [], path)
PY
```

All 20 cases returned. The line and step setters took 14 instructions each, item lookup 23, and the changed and equal orientation paths 17 and 6. Pixel orientations 0–3 took 34, 32, 33 and 32 instructions respectively. Both default cases took 13.

The earlier [linked-export replay](2749-libmpr-libobj-linked-export-replay.md) recorded faults and indirect calls for the setters and item lookup, one returning orientation case, and a VFP boundary at 0x3e9218 for the pixel getter. Its [historical receipts](../libobj-map/linked-functions.jsonl) remain intact. This run exercises concrete base-class vtables and enables VFP for ordinary single-precision reads and negation. No call is stubbed. Active item requests, subtype dispatch and pixel placement in a rendered frame still need their own evidence. The [constructor study](8521-libobj-o1c-gen-lifecycle.md) documents object provenance.
