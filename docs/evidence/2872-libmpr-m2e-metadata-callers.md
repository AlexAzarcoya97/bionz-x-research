# E2872 - M2E metadata import callers and UMID argument boundaries

2026-12-07. Offline a6400 2.00 analysis and four bounded original-code caller runs. No camera access.

Five UNMAPPED M2E imports become LOCATED. The slice identifies three playback metadata calls, one MXF external-info call and two caller wrappers for the fifth import. It adds argument/record-offset observations to the aggregate orphan-import inventory in [E2744](2744-libmpr-dead-imports-and-xavc-callers.md). It does not establish a CLIP/MEDIAPRO.XML writer or an Open Gate aspect field.

## Inputs and scope

- Baseline: `273fbc8681448de920a668c05bc9b7f528634ac6`. This change is independent of the sibling M2D PR; E2871/C8159 are reserved by that PR, hence E2872/C8160 here.
- Official updater supplied locally: `Update_ILCE6400V200.exe`, 314,230,712 B, SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`.
- Unpacked using `ma1co/fwtool.py` commit `cdba742b73eed5981480c326aeb30033aabf0223`.
- Input `firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so`: 12,740,352 B, SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`.
- Local SQLite index: `artifacts/analysis/libmpr-map/libmpr_map.sqlite`; 37,576 functions, 3,020 exports, 586 imports, 998 tags and 12 ABI items. Index-generated shards remain under artifacts.
- Tools: Windows Python 3.14.5, pyelftools 0.33, Unicorn 2.1.4; Capstone distribution 5.0.9 reports runtime version 5.0.7. Static analysis uses ARM and Thumb-2 disassembly, not Ghidra decompilation.

Map-first queries for `metaCtrlKlvPacket`, `metaRelatedToSet`, `metaTakeUmidRefGet`, `metaSetFirstPlayBackStreamNumberOfTake`, `PlaybackManager::updateMetaInfo` and `MbpAccessRecExternalInfo` found no dedicated entry. `knowledge_map query E2744` led to the L3 area and E2744, whose orphan inventory already reports the same caller counts and missing providers. This record independently reproduces those linkage facts and adds exact callers, argument flow and two wrapper field offsets. Prior aggregate results are not claimed as new discoveries.

Only five import states/evidence arrays in M2E change. Functions, exports, tags, ABI items, all denominators and every other shard remain unchanged.

## Exact linkage observations

Addresses are ELF virtual addresses with load bias zero. All five symbols are `STB_GLOBAL`, `STT_NOTYPE`, `SHN_UNDEF`, with value and size zero, and have one `.rel.plt` type 22 (`R_ARM_JUMP_SLOT`) relocation each. Undefined symbol value zero is not a function entry. The ARM PLT computes the GOT address and loads its destination from that slot.

| Symbol | dynsym index | ARM PLT | GOT slot | Thumb BLX sites |
| --- | ---: | --- | --- | --- |
| `metaTakeUmidRefGet` | 212 | `0x192378` | `0xc08a7c` | `0x61607a`, `0x6160ae` |
| `metaRelatedToSet` | 230 | `0x192454` | `0xc08ac0` | `0x60f150` |
| `metaCtrlKlvPacketCheckRecStartMark` | 236 | `0x19249c` | `0xc08ad8` | `0x5bedce` |
| `metaSetFirstPlayBackStreamNumberOfTake` | 237 | `0x1924a8` | `0xc08adc` | `0x5bf048` |
| `metaCtrlKlvPacketCheckClipTransit` | 458 | `0x192f1c` | `0xc08e40` | `0x5bede0` |

The halfword scan covers `.text` `[0x193560,0x95dd74)` and finds six direct BLX candidates. All six align when decoded forward from their indexed function starts. An exact-name scan of all 342 ELF files with `.dynsym` under the unpacked `0700_part_image/dev` tree finds no defined provider for these five imports. This bounded result does not establish what a camera's loader or other runtime load scope supplies.

## Caller-local contracts

### Playback packet checks

The calls at `0x5bedce`, `0x5bede0` and `0x5bf048` are inside the exported function:

`_ZN15PlaybackManager14updateMetaInfoEN11pub_EntryId16ContentConditionEPNS_8ClipInfoEN3MPR9PlaySpeedEbRKN7pub_Ifo7PBRangeEPP9mxfIfo_Ifb`

Its Thumb symbol value is `0x5bea89`, normalized entry `0x5bea88`, size 1,604 B, end `0x5bf0cc`. The prologue establishes r7 as a stack-frame base.

- At `0x5bedce`, `metaCtrlKlvPacketCheckRecStartMark` receives r0 = r7 + 0x20 + 0x108 * r8, and r1 = r7 + 0x408f8. The nearby record stride is 0x108; this does not establish the complete record layout.
- The word at r7+0x408f8 is compared with 1 at `0x5bedd8`. If equal, control branches to `0x5bedee` without calling the clip-transition check. Otherwise `0x5bede0` passes the same r0/r1 to `metaCtrlKlvPacketCheckClipTransit`, and the same word is tested again. The comparison consumes memory, not the import's r0 return value. The offset is independently confirmed by the literal at `0x5bef04` = `0x408f8`.
- At `0x5bf048`, `metaSetFirstPlayBackStreamNumberOfTake` receives r0 = word at r4+0x20 and r1 = word at r4+0xa0624. The latter offset is the literal at `0x5bf0bc`. These are call-time r4-relative fields; this slice does not prove the lifetime/type of that base or all paths reaching the call.

These names and the enclosing exported symbol associate the calls with playback metadata. They do not establish XAVC S recording selection or XML geometry behavior.

### MXF external-info record

The call at `0x60f150` belongs to:

`_ZN20MxfMovieWriterFilter24MbpAccessRecExternalInfoEPN3MPR15RecExternalInfoE`

Thumb symbol `0x60f119`, normalized entry `0x60f118`, size 204 B, end `0x60f1e4`. The prologue retains incoming r0 in r4 and incoming r1 in r5. The observed staging record has 0x24 bytes at frame base r7: a call to the memset PLT (`0x192e10`) uses value 0 and length 0x24, then a word 1 is stored at +0x20. If byte zero of the incoming external-info object is nonzero, a memcpy call (`0x192410`) copies 0x20 bytes from input+1 to the record's start.

`metaRelatedToSet` receives that record in r1 and the return from helper `0x609638` in r0; that helper's input is word[this+0x718]. Its result is saved in r6 and later compared with zero. The first 32 bytes are not asserted to have any particular identifier encoding, and the +0x20 word is not assigned an undocumented enum name. No full `MPR::RecExternalInfo` or metadata-provider structure is inferred.

### Two UMID-reference caller wrappers

Internal indexed ranges `[0x61606c,0x6160a0)` and `[0x6160a0,0x6160d4)` have no names in the index. Each loads the word at incoming r0+0xaea8 or r0+0xaeac, respectively, into r0 and calls `metaTakeUmidRefGet` via `0x192378`. The post-call static code branches directly to its epilogue for a zero result; a nonzero result goes through helper `0x60c4ca` and call `0x613334`. No pointer-versus-status meaning is assigned to that result.

Four Unicorn runs (two entries, fixture values zero and 0x12345678) execute the original caller instructions and stop **before** the unresolved ARM PLT entry. Each reaches PC `0x192378`, has r0 equal to the chosen field value, preserves the r1 sentinel 0xdeadbeef, and has Thumb state cleared by BLX. Runs use a 64-instruction/one-second bound, initialized ELF load segments, a 64 KiB constructed object and a 64 KiB stack. No hooks, stubbed calls, supplied import results or dynamic relocations are used. The sentinel LR is unmapped. A bound/fault/wrong PC is an assertion failure, not success.

These runs establish only the two argument loads and interworking transfer. They intentionally stop at an unsupported import; they do not execute its body or prove caller return. No SPEC_READY or DECOMPILED promotion follows.

## Open questions and limits

The actual implementations, runtime binding and reachability remain open. No CLIP/MEDIAPRO.XML field, `tkhd`/`stsd`/`avc1` box offset, aspect-ratio contract, bitrate contract or valid 3:2 output is established. The concrete next boundaries are the metadata provider and the caller-specific packet/record semantics. Names alone must not be used to select a geometry patch.

## Reproduction

From the repository root using `.\venv\Scripts\python.exe`; `<PATH_TO_INSTALLER>` denotes the local user-supplied installer:

```powershell
.\venv\Scripts\python.exe -m tools.research.unpack_firmware "<PATH_TO_INSTALLER>"
.\venv\Scripts\python.exe -m tools.research.libmpr_indexer build firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so --out artifacts/analysis/libmpr-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map query E2744
.\venv\Scripts\python.exe artifacts/analysis/libmpr-m2e-imports/inspect_imports.py
.\venv\Scripts\python.exe artifacts/analysis/libmpr-m2e-imports/inspect_callers.py
.\venv\Scripts\python.exe artifacts/analysis/libmpr-m2e-imports/replay_boundary.py
```

Save the following analysis source blocks under the named local paths. Their JSON and disassembly outputs stay under artifacts; no firmware bytes, firmware string text or raw disassembly are committed. The existing installer extraction and local index were reused after identity checks. Reproduction assumes the same extraction directory basename.

### inspect_imports.py

```python
import hashlib, io, json, sqlite3, struct
from pathlib import Path
import capstone
from capstone.arm import ARM_OP_IMM
from elftools.elf.elffile import ELFFile

root = Path('firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev')
path = root / 'nflasha15_unpacked/lib/libmpr.so'
data = path.read_bytes()
assert len(data) == 12740352
assert hashlib.sha256(data).hexdigest() == '40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12'
elf = ELFFile(io.BytesIO(data))
db = sqlite3.connect('artifacts/analysis/libmpr-map/libmpr_map.sqlite')
names = [r[0] for r in db.execute("select symbol from imports where domain='M2E'")]
assert len(names) == 5
dyn = elf.get_section_by_name('.dynsym')
plt = elf.get_section_by_name('.plt')
arm = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
thumb.detail = True
rows = []
for rel in elf.get_section_by_name('.rel.plt').iter_relocations():
    sym = dyn.get_symbol(rel['r_info_sym'])
    if sym.name not in names: continue
    got = rel['r_offset']
    matches = []
    raw = plt.data()
    for off in range(0, len(raw)-11, 4):
        ins = list(arm.disasm(raw[off:off+12], plt['sh_addr']+off))
        if len(ins)!=3: continue
        if [i.mnemonic for i in ins] != ['add','add','ldr']: continue
        # Decode the original ARM rotated immediates and final LDR offset.
        a,b,c = struct.unpack_from('<III',raw,off)
        if a & 0xfffff000 != 0xe28fc000 or b & 0xfffff000 != 0xe28cc000 or c & 0xfffff000 != 0xe5bcf000: continue
        def imm(w):
            x=w&255; r=((w>>8)&15)*2
            return ((x>>r)|(x<<(32-r))) & 0xffffffff if r else x
        slot=plt['sh_addr']+off+8+imm(a)+imm(b)+(c&4095)
        if slot==got:
            matches.append({'vaddr':hex(plt['sh_addr']+off),'instructions':[[hex(i.address),i.mnemonic,i.op_str] for i in ins]})
    rows.append({'symbol':sym.name,'dynsym_index':rel['r_info_sym'],'symbol_value':sym['st_value'],'symbol_size':sym['st_size'],'section':sym['st_shndx'],'type':sym['st_info']['type'],'bind':sym['st_info']['bind'],'relocation_type':rel['r_info_type'],'got':hex(got),'plt':matches,'branch_candidates':[],'providers':[]})
assert len(rows)==5 and all(len(r['plt'])==1 for r in rows)
targets={int(r['plt'][0]['vaddr'],16):r for r in rows}
textsec=elf.get_section_by_name('.text'); raw=textsec.data(); base=textsec['sh_addr']
# Exhaustive halfword-aligned decode avoids losing sync at embedded literal pools.
for off in range(0,len(raw)-3,2):
    half=struct.unpack_from('<H',raw,off)[0]
    if not (half & 0xf800 in (0xe000,0xf000,0xf800)): continue
    ins=next(thumb.disasm(raw[off:off+4],base+off,count=1),None)
    if ins and (ins.mnemonic.startswith('b')):
        for operand in ins.operands:
            if operand.type==ARM_OP_IMM and operand.imm in targets:
                targets[operand.imm]['branch_candidates'].append([hex(ins.address),ins.mnemonic,ins.op_str])
count=0
for p in root.rglob('*'):
    if not p.is_file(): continue
    with p.open('rb') as f:
        if f.read(4)!=b'\x7fELF': continue
        f.seek(0); other=ELFFile(f); symbols=other.get_section_by_name('.dynsym')
        if symbols is None: continue
        count+=1
        for s in symbols.iter_symbols():
            if s.name in names and s['st_shndx']!='SHN_UNDEF':
                next(r for r in rows if r['symbol']==s.name)['providers'].append({'path':p.relative_to(root).as_posix(),'vaddr':hex(s['st_value']),'size':s['st_size']})
report={'sha256':hashlib.sha256(data).hexdigest(),'capstone':capstone.__version__,'dynsym_files_scanned':count,'text_range':[hex(base),hex(base+len(raw))],'items':rows}
out=Path('artifacts/analysis/libmpr-m2e-imports/imports.json');out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
```

### inspect_callers.py

```python
import io, json, sqlite3, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
p = Path('firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so')
e = ELFFile(io.BytesIO(p.read_bytes()))
t = e.get_section_by_name('.text')
b, raw = t['sh_addr'], t.data()
d = sqlite3.connect('artifacts/analysis/libmpr-map/libmpr_map.sqlite')
c = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
report = json.loads(Path('artifacts/analysis/libmpr-m2e-imports/imports.json').read_text())
for row in report['items']:
    print(row['symbol'])
    for address, _, _ in row['branch_candidates']:
        a = int(address, 16)
        start, name = d.execute('select vaddr,name from functions where vaddr<=? order by vaddr desc limit 1', (a,)).fetchone()
        end = d.execute('select min(vaddr) from functions where vaddr>?', (start,)).fetchone()[0]
        instructions = list(c.disasm(raw[start-b:end-b], start))
        ix = next((i for i,x in enumerate(instructions) if x.address == a), None)
        assert ix is not None
        print('FUNCTION', hex(start), name, 'end', hex(end))
        for x in instructions[max(0, ix-16):ix+12]:
            print(hex(x.address), x.mnemonic, x.op_str)
for lo, hi in [(0x5bea88,0x5beab0),(0x60f118,0x60f152),(0x61606c,0x6160d4)]:
    print('RANGE',hex(lo),hex(hi))
    for x in c.disasm(raw[lo-b:hi-b],lo):
        print(hex(x.address),x.mnemonic,x.op_str)
for a in [0x5bef04,0x5bf0bc]:
    print('LITERAL',hex(a),hex(struct.unpack_from('<I',raw,a-b)[0]))
```

### replay_boundary.py

```python
import hashlib, io, json, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR

path = Path('firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so')
data = path.read_bytes()
assert hashlib.sha256(data).hexdigest() == '40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12'
elf = ELFFile(io.BytesIO(data))
segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
lo = min(s['p_vaddr'] for s in segments) & ~4095
hi = (max(s['p_vaddr'] + s['p_memsz'] for s in segments) + 4095) & ~4095
results = []
for entry, field in [(0x61606c, 0xaea8), (0x6160a0, 0xaeac)]:
    for value in [0, 0x12345678]:
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.mem_map(lo, hi-lo)
        for segment in segments:
            uc.mem_write(segment['p_vaddr'], segment.data())
        obj, stack = 0x20000000, 0x21000000
        uc.mem_map(obj, 0x10000)
        uc.mem_map(stack, 0x10000)
        uc.mem_write(obj+field, struct.pack('<I', value))
        uc.reg_write(UC_ARM_REG_R0, obj)
        uc.reg_write(UC_ARM_REG_R1, 0xdeadbeef)
        uc.reg_write(UC_ARM_REG_SP, stack+0x8000)
        uc.reg_write(UC_ARM_REG_LR, 0x22000001)
        # Execute original caller only. Stop BEFORE the unresolved PLT entry.
        # No hooks, import stubs, relocations or supplied import results.
        uc.emu_start(entry|1, 0x192378, timeout=1000000, count=64)
        row = {'entry':hex(entry), 'field_offset':hex(field), 'fixture_value':hex(value),
               'pc':hex(uc.reg_read(UC_ARM_REG_PC)), 'r0':hex(uc.reg_read(UC_ARM_REG_R0)),
               'r1':hex(uc.reg_read(UC_ARM_REG_R1)), 'thumb':bool(uc.reg_read(UC_ARM_REG_CPSR)&32)}
        assert row['pc']=='0x192378' and int(row['r0'],16)==value
        assert row['r1']=='0xdeadbeef' and row['thumb'] is False
        results.append(row)
out = Path('artifacts/analysis/libmpr-m2e-imports/boundary-replay.json')
out.write_text(json.dumps(results,indent=2)+'\n',encoding='utf-8')
print(json.dumps(results,indent=2))
```

## Verification results

- Two import scans produced identical JSON, SHA-256 `b7cbb3f31b5165e772b366743fc1f393acf74243f78dbaf2555f45cd3ada5dd8`.
- All six BLX candidates aligned under forward decoding; four of four hook-free UMID boundary runs met their PC/register assertions.
- `python -m tools.research.libmpr_dashboard --check --out docs/libmpr-map`: PASS, 12 ABI / 3,020 exports / 998 tags / 37,576 functions / 586 imports unchanged.
- `python -m tools.research.libmpr_dashboard --out docs/libmpr-map`: regenerated; overall maturity 30.91% to 30.95% against this PR's upstream baseline, independently of the sibling M2D PR.
- `python -m tools.research.render_libmpr_status --write` and `--check`: PASS.
- `python -m unittest tests.test_libmpr_phase0 -q`: PASS, 3 tests.
- `python -m tools.research.knowledge_map build` and `check`: PASS.
- `python -m tools.research.render_research_status --write`: synchronized repository-wide map counts and README image hash.
- `python -m tools.research.ci_check --summary`: PASS, 6/6 checks including 179 guardrail tests; 9,603 staged/tracked files checked for forbidden inputs. Log retained under `artifacts/analysis/libmpr-m2e-imports/ci-check.log`.
- `git diff --cached --check` and a parsed before/after shard audit: PASS, exactly five imports promoted; all other M2E data and all other shards/denominators unchanged.

The full unrelated test suite was not run for this documentation-only change. Unresolved imports were deliberately not executed. No fault, limit, missing provider or untested path is reported as completed behavior.
