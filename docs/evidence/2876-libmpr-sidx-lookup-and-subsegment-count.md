# E2876 - Recording-side segment index lookup and subsegment count comparison

2026-12-07. Three M9R imports move to LOCATED in the ILCE-6400 2.00 updater. Five direct caller sites connect segment-index search and count operations to the local FF4 recording code. Six original-instruction runs establish how a movie-fragment setup caller compares a subsegment count against its saved r8 value.

## Inputs and method

Repository baseline `273fbc8681448de920a668c05bc9b7f528634ac6`. The user-supplied Update_ILCE6400V200.exe (SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`) was previously unpacked with ma1co/fwtool.py at `cdba742b73eed5981480c326aeb30033aabf0223`. This analysis reused the 12,740,352-byte nflasha15 libmpr.so with SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` and the local libmpr SQLite index. Windows Python 3.14.5, pyelftools 0.33, Capstone package 5.0.9 and Unicorn 2.1.4.

The map-first query for `ff4_l_vurec_search_sidx` returned no dedicated entry. The [orphan import inventory](../libmpr-map/orphan-imports.json) already records the caller counts and PLT addresses. Here the SQLite index, dynamic relocations, decoded ARM PLT and Thumb listings establish the precise sites and data flow. No defined exact-name provider appeared in the 342 ELF files with dynamic symbol tables in the unpacked dev tree.

| Imported symbol | Indexed caller start | Thumb BLX site | ARM PLT | GOT slot |
| --- | --- | --- | --- | --- |
| ff4_l_vurec_search_sidx | 0x7fd4a0 | 0x7fd502 | 0x192448 | 0xc08abc |
| ff4_l_vurec_search_sidx | 0x7fd56e | 0x7fd59c | 0x192448 | 0xc08abc |
| ff4_l_vurec_search_sidx | 0x7fd5dc | 0x7fd644 | 0x192448 | 0xc08abc |
| ff4_l_vurec_get_sidx_num | 0x7fd3e4 | 0x7fd468 | 0x192a50 | 0xc08cb0 |
| ff4_l_vurec_get_subsegment_num | 0x7fdb98 | 0x7fdbf6 | 0x192754 | 0xc08bb8 |

Addresses are ELF virtual addresses at load bias zero. All three are global undefined NOTYPE symbols with R_ARM_JUMP_SLOT relocations. Each site also decodes as BLX when decoding forward from the indexed caller start.

## Caller observations

All three searches load r0 from the word at record+4. Their r1 sources are r6, r4 and r5 respectively. They pass frame addresses r7+0, +8 and +0x18 in r2, then check the status and returned record separately. In the third caller the success and non-null path leads to the sidx setter call at 0x7fd65c. These memory offsets describe the caller's objects and frame.

At 0x7fd468 the sidx count call receives the word at record+4 and output pointer r7. A zero return makes the caller copy the word at r7 to the address in r9. A nonzero return skips that copy.

At 0x7fdbe8 a non-null record must also have a nonzero word at +0x80 to reach the subsegment count call. The caller loads the record's +0x7c word into r0 and passes r7+0x14 in r1. The following original code preserves the status in r4. A nonzero status branches to 0x7fdce6. On zero, it compares the 32-bit count at frame+0x14 with r8 using unsigned ordering.

| Staged status | Count | r8 | Observed PC |
| ---: | ---: | ---: | --- |
| 0 | 4 | 5 | 0x7fdcc2 |
| 0 | 5 | 5 | 0x7fdcc8 |
| 0 | 6 | 5 | 0x7fdc08 |
| 0 | 0xffffffff | 0 | 0x7fdc08 |
| 0 | 0 | 0xffffffff | 0x7fdcc2 |
| 3 | 6 | 5 | 0x7fdce6 |

Six hook-free Unicorn runs started at 0x7fdbfa with a constructed frame and register inputs. Each reached the stated successor within 16 instructions and one second. No call was stubbed. The tests cover only the caller's comparison after the import. The source of r8, provider semantics, serialized sidx fields and use during XAVC S capture remain open. No width or height field was identified.

## Reproduction

Use the named Python environment from the repository root. The first two commands reproduce the reused local inputs. Save the source blocks under `artifacts/analysis/libmpr-sidx/`.

```powershell
python -m tools.research.unpack_firmware "<PATH_TO_INSTALLER>"
python -m tools.research.libmpr_indexer build firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so --out artifacts/analysis/libmpr-map
python -m tools.research.knowledge_map query ff4_l_vurec_search_sidx
python artifacts/analysis/libmpr-sidx/scan.py
python artifacts/analysis/libmpr-sidx/callers.py
python artifacts/analysis/libmpr-sidx/replay.py
```

### scan.py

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
names = [r[0] for r in db.execute("select symbol from imports where domain='M9R' and symbol in ('ff4_l_vurec_get_sidx_num', 'ff4_l_vurec_get_subsegment_num', 'ff4_l_vurec_search_sidx')")]
assert len(names) == 3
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
assert len(rows)==3 and all(len(r['plt'])==1 for r in rows)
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
out=Path('artifacts/analysis/libmpr-sidx/imports.json');out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
```

### callers.py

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
report = json.loads(Path('artifacts/analysis/libmpr-sidx/imports.json').read_text())
for row in report['items']:
    print(row['symbol'])
    for address, _, _ in row['branch_candidates']:
        a = int(address, 16)
        start, name = d.execute('select vaddr,name from functions where vaddr<=? order by vaddr desc limit 1', (a,)).fetchone()
        end = d.execute('select min(vaddr) from functions where vaddr>?', (start,)).fetchone()[0]
        instructions = list(c.disasm(raw[start-b:end-b], start))
        ix = next((i for i,x in enumerate(instructions) if x.address == a), None)
        if ix is None: print("unaligned",hex(a)); continue
        print('FUNCTION', hex(start), name, 'end', hex(end))
        for x in instructions[max(0, ix-16):ix+12]:
            print(hex(x.address), x.mnemonic, x.op_str)
```

### replay.py

```python
import hashlib, io, struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn import arm_const as reg

data = next(Path("firmware").rglob("nflasha15_unpacked/lib/libmpr.so")).read_bytes()
assert hashlib.sha256(data).hexdigest() == "40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12"
section = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
page = 0x7fd000
offset = page - section["sh_addr"]
frame = 0x200100
cases = [(0,4,5,0x7fdcc2),(0,5,5,0x7fdcc8),(0,6,5,0x7fdc08),
         (0,0xffffffff,0,0x7fdc08),(0,0,0xffffffff,0x7fdcc2),
         (3,6,5,0x7fdce6)]
for status,count,index,stop in cases:
    cpu = Uc(UC_ARCH_ARM,UC_MODE_ARM)
    cpu.mem_map(page,4096)
    cpu.mem_write(page,section.data()[offset:offset+4096])
    cpu.mem_map(0x200000,4096)
    cpu.reg_write(reg.UC_ARM_REG_R0,status)
    cpu.reg_write(reg.UC_ARM_REG_R7,frame)
    cpu.reg_write(reg.UC_ARM_REG_R8,index)
    cpu.mem_write(frame+0x14,struct.pack("<I",count))
    cpu.emu_start(0x7fdbfb,stop,timeout=1000000,count=16)
    assert cpu.reg_read(reg.UC_ARM_REG_PC)==stop
    assert cpu.reg_read(reg.UC_ARM_REG_R4)==status
    print(status,count,index,hex(stop),"PASS")
```
