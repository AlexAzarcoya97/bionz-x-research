# E2871 - Five M2D muxer input-plug imports located in the a6400 updater

2026-12-07. Offline static analysis, ILCE-6400 firmware 2.00. No firmware execution or camera access.

Five imports move from UNMAPPED to LOCATED in M2D. M2B had no UNMAPPED item at the input checkout, so the next-priority shard was selected. No function, export, tag, ABI item, denominator or other shard changes. This is a linkage map, not a validated encoder or MP4 writer contract.

## Inputs and tools

- Repository baseline: `273fbc8681448de920a668c05bc9b7f528634ac6`.
- User-supplied `Update_ILCE6400V200.exe`: 314,230,712 bytes; SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`.
- `ma1co/fwtool.py`: commit `cdba742b73eed5981480c326aeb30033aabf0223`, used only to unpack.
- Extracted `firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so`: 12,740,352 bytes; SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`.
- Windows, Python 3.14.5, pyelftools 0.33; installed Capstone distribution 5.0.9 reports `capstone.__version__ == '5.0.7'`. ARM PLT and Thumb-2 call-site disassembly used that runtime. No Ghidra decompilation is claimed.
- Extraction dependencies: pycryptodomex 3.24.2 and PyYAML 6.0.4. The updater was read as data, not launched.
- Local index: `artifacts/analysis/libmpr-map/libmpr_map.sqlite`, 37,576 functions, 3,020 exports, 586 imports, 998 tags, 12 ABI items. Index-generated shards stayed under artifacts.

Before evidence reading, `knowledge_map query MprLibCore` and `knowledge_map query ConnectVINFOInputPlug` were run. Further queries for `DvdMultiplexFilter`, `DvAviMultiplexFilter`, and `DvdIpicMultiplexFilter` returned no map entry. The imaging-pipeline area and related-repository catalog were consulted. No prior geometry claim is extended here.

## Observed linkage

All addresses below are ELF virtual addresses at load bias zero, not process addresses. Every selected dynamic symbol has `STB_GLOBAL`, `STT_NOTYPE`, `SHN_UNDEF`, value zero and size zero. Thus there is no imported function body at address zero. Each has one `.rel.plt` relocation of type 22 (`R_ARM_JUMP_SLOT`). The ARM PLT sequence computes the listed GOT slot and loads the branch destination from it.

| Exact symbol | dynsym index | ARM PLT VA | GOT slot VA | Thumb BLX site VAs |
| --- | ---: | --- | --- | --- |
| `_ZN18DvdMultiplexFilter21ConnectVINFOInputPlugEP25EncodeVideoInfoOutputPlug` | 36 | `0x191b60` | `0xc087dc` | `0x37b3d2`, `0x385dc8`, `0x387a5e`, `0x3e1bfa` |
| `_ZN18DvdMultiplexFilter21ConnectAINFOInputPlugEP25EncodeAudioInfoOutputPlug` | 341 | `0x192994` | `0xc08c74` | `0x37b3e0`, `0x385dd8`, `0x387a6c`, `0x3e1c02` |
| `_ZN20DvAviMultiplexFilter21ConnectVINFOInputPlugEP25EncodeVideoInfoOutputPlug` | 411 | `0x192cdc` | `0xc08d88` | `0x3e0f3a` |
| `_ZN22DvdIpicMultiplexFilter21ConnectVINFOInputPlugEP25EncodeVideoInfoOutputPlug` | 452 | `0x192ed4` | `0xc08e28` | `0x391214` |
| `_ZN20DvAviMultiplexFilter21ConnectAINFOInputPlugEP25EncodeAudioInfoOutputPlug` | 546 | `0x193350` | `0xc08f9c` | `0x3e0f42` |

The halfword scan covers `.text` `[0x193560, 0x95dd74)`. It produces 11 direct branch candidates; each also decodes as the same BLX when decoding forward from its nearest indexed function start. The six indexed ranges are `[0x37b2d4,0x37b468)`, `[0x385d78,0x385e64)`, `[0x38799c,0x387af4)`, `[0x3910b8,0x39129c)`, `[0x3e0bc4,0x3e0fc8)`, and `[0x3e1850,0x3e1cd8)`. They have no symbol names in the index; no names are invented for them. Linear decoding is not a reachability proof and can decode embedded data, so these remain static caller leads.

Local register flow at those sites:

| Caller range start | Video import arguments | Audio import arguments |
| --- | --- | --- |
| `0x37b2d4` | Dvd: r0=r8; r1=return from `0x37b270` | Dvd: r0=r8; r1=return from `0x37b280` |
| `0x385d78` | Dvd: r0=r6; r1=return from `0x385d04` | Dvd: r0=r6; r1=return from `0x385d1a` |
| `0x38799c` | Dvd: r0=r8; r1=return from `0x387950` | Dvd: r0=r8; r1=return from `0x387958` |
| `0x3910b8` | DvdIpic: r0=word at r4+0xa4; r1=r9 | Not one of the selected calls |
| `0x3e0bc4` | DvAvi: r0=r9; r1=word at r7+4 | DvAvi: r0=r9; r1=r4 |
| `0x3e1850` | Dvd: r0=r9; r1=word at r7 | Dvd: r0=r9; r1=r10 |

These are register-relative observations. The standard ARM C++ calling convention suggests r0 is the receiver and r1 the named output-plug pointer. Pointee layouts, ownership, return semantics and the identities of all enclosing objects remain open. In particular, r4+0xa4 is not asserted to be a general encoder parameter offset. At `0x39121a` the return from the DvdIpic video call is saved at r7+0x38, without establishing its meaning.

An exact-name dynamic-symbol scan of all 342 ELF files with `.dynsym` under the unpacked `0700_part_image/dev` tree found zero defined providers for these five symbols. This bounded absence does not prove absence on a running camera: other load scopes, captured builds, overlays and runtime binding were not inspected.

## Open Gate relevance and remaining boundary

The names identify DVD, DV AVI and DVD I-picture input connections, not an established XAVC S dimension writer. The map now distinguishes these concrete import edges from `MprLibCore::EncOpen` geometry and MP4 box writers. Do not use the names alone as width/height hook locations. No `tkhd`, `stsd` or `avc1` offset, aspect field, bitrate layout, valid 3:2 clip, or live-path selection is established by this slice.

No Unicorn replay was run, no imported calls were stubbed, and no item is DECOMPILED or SPEC_READY. Next work must establish a provider or a reachable caller path against identity-matched inputs before claiming an implementation contract.

## Reproduction

From the repository root, using the local virtual environment (the user-specific installer path is represented by `<PATH_TO_INSTALLER>`):

```powershell
.\venv\Scripts\python.exe -m tools.research.unpack_firmware "<PATH_TO_INSTALLER>"
.\venv\Scripts\python.exe -m tools.research.libmpr_indexer build firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so --out artifacts/analysis/libmpr-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map query ConnectVINFOInputPlug
.\venv\Scripts\python.exe artifacts/analysis/libmpr-m2d-imports/inspect_imports.py
```

Save the following analysis-only source at the last command's path. It reads the original ELF and SQLite inputs; it does not contain firmware bytes or string dumps. Output JSON, disassembly windows and extraction logs remain under artifacts. The final scan was repeated after extraction completed.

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
names = [r[0] for r in db.execute("select symbol from imports where domain='M2D' and symbol like '%Connect%INFOInputPlug%'")]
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
out=Path('artifacts/analysis/libmpr-m2d-imports/imports.json');out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
```

For the forward-decode cross-check, run this from the repository root with the same Python interpreter. It reproduces the saved `call-windows.txt`; keep its output local.

```python
import io, json, sqlite3
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
p = Path('firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so')
e = ELFFile(io.BytesIO(p.read_bytes()))
t = e.get_section_by_name('.text')
b, raw = t['sh_addr'], t.data()
d = sqlite3.connect('artifacts/analysis/libmpr-map/libmpr_map.sqlite')
c = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
report = json.loads(Path('artifacts/analysis/libmpr-m2d-imports/imports.json').read_text())
for row in report['items']:
    print(row['symbol'])
    for address, _, _ in row['branch_candidates']:
        a = int(address, 16)
        start, name = d.execute('select vaddr,name from functions where vaddr<=? order by vaddr desc limit 1', (a,)).fetchone()
        end = d.execute('select min(vaddr) from functions where vaddr>?', (start,)).fetchone()[0]
        instructions = list(c.disasm(raw[start-b:end-b], start))
        ix = next((i for i, x in enumerate(instructions) if x.address == a), None)
        print('FUNCTION', hex(start), name, 'end', hex(end), 'aligned', ix is not None)
        assert ix is not None
        for x in instructions[max(0, ix-12):ix+3]:
            print(hex(x.address), x.mnemonic, x.op_str)
```

Two complete import scans produced byte-identical `imports.json`: SHA-256 `40f911db14fd5fac095980bc4bc3d359fc3ecbf628d2a47f581095e4746bcb85`. A forward decode confirmed alignment for all 11 sites. The halfword scan is not a complete indirect-call or mixed ARM/Thumb reachability analysis.

Setup notes: the initial Git checkout hit Windows path-length limits and was recovered with repository-local `core.longpaths=true` and a restored index. The fwtool run emitted Python invalid-escape SyntaxWarnings, then completed successfully; the independently checked libmpr size and SHA-256 matched. Neither failure was treated as research evidence.

## Verification

All commands used `.\venv\Scripts\python.exe` from the repository root:

| Command | Result |
| --- | --- |
| `-m tools.research.libmpr_dashboard --check --out docs/libmpr-map` | PASS; all five denominator totals preserved |
| `-m tools.research.libmpr_dashboard --out docs/libmpr-map` | Regenerated; overall maturity 30.91% to 30.95%, M2D 28.88% to 29.84% |
| `-m tools.research.render_libmpr_status --write` and `--check` | PASS |
| `-m unittest tests.test_libmpr_phase0 -q` | PASS, 3 tests |
| `-m tools.research.knowledge_map build` and `check` | PASS |
| `-m tools.research.render_research_status --write` | Regenerated the map-count dashboard and README image hash |
| `-m unittest tests.test_research_status_sync tests.test_research_status_dashboard -q` | PASS, 29 tests |
| `-m tools.research.ci_check --summary` | PASS, 6/6 checks including 179 guardrail tests |
| `git diff --cached --check` and staged scope audit | PASS; one shard, only five imports changed; function accounting and denominators unchanged |

The first CI run failed status synchronization and seven guardrail assertions because the repository-wide status SVG still reflected the old map counts. Regeneration fixed those failures; both the failed and passing logs remain in `artifacts/analysis/libmpr-m2d-imports/`. The full unrelated test suite and hardware/firmware-gated execution tests were not run for this documentation-only slice. No execution/specification maturity is inferred from these checks.
