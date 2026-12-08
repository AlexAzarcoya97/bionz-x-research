# E2875 - MP4 subsegment index counts and range selection in libmpr

2026-12-07. Six M9R imports move to LOCATED. The FF4 recording-side subsegment index (ssix) has distinct box, subsegment and range lookup calls. This evidence follows their callers and measures how the caller handles count outputs, missing records and a range selector.

## Input and provenance

ILCE-6400 2.00 updater, Update_ILCE6400V200.exe, SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`. The nflasha15 libmpr.so is 12,740,352 bytes, SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`. The extraction used ma1co/fwtool.py at `cdba742b73eed5981480c326aeb30033aabf0223`. This run reused that ELF and its local SQLite index at repository baseline `273fbc8681448de920a668c05bc9b7f528634ac6`. Analysis used Windows Python 3.14.5, pyelftools 0.33, Capstone distribution 5.0.9 (runtime 5.0.7) and Unicorn 2.1.4.

The map-first query for `ff4_l_vurec_get_ssix_num` returned no dedicated entry. The [orphan-import inventory](../libmpr-map/orphan-imports.json) records caller counts and PLT entries. This slice adds individual call sites, enclosing ranges, argument and result handling, and bounded instruction replays.

## Linkage

Each row has one undefined global NOTYPE dynamic symbol and one R_ARM_JUMP_SLOT relocation. All addresses are load-bias-zero ELF virtual addresses. The Thumb halfword scan and forward disassembly from indexed function starts agreed at every listed site. No exact-name definition occurred in the 342 dynamic-symbol ELF files scanned under the extracted partition dev tree.

| Import symbol | PLT | GOT | Thumb BLX sites | Indexed caller starts in matching order |
| --- | --- | --- | --- | --- |
| `ff4_l_vurec_search_ssix` | 0x191ea4 | 0xc088ec | 0x7fd784, 0x7fd84a, 0x7fd928, 0x7fda20 | 0x7fd740, 0x7fd7ea, 0x7fd8d0, 0x7fd9b8 |
| `ff4_l_vurec_search_ssix_subseg` | 0x192460 | 0xc08ac4 | 0x7fd85e, 0x7fd940 | 0x7fd7ea, 0x7fd8d0 |
| `ff4_l_vurec_get_ssix_subseg_num` | 0x192ba0 | 0xc08d20 | 0x7fd7b4 | 0x7fd740 |
| `ff4_l_vurec_get_ssix_num` | 0x192e00 | 0xc08de4 | 0x7fd70a | 0x7fd6b8 |
| `ff4_l_vurec_get_ssix_range_num` | 0x192e8c | 0xc08e10 | 0x7fd898 | 0x7fd7ea |
| `ff4_l_vurec_search_ssix_range` | 0x1931c4 | 0xc08f1c | 0x7fd956 | 0x7fd8d0 |

## Caller observations

The three count calls receive a list head in r0 and a frame output address in r1. At 0x7fd70a the head is the word at record+0x0c. At 0x7fd7b4 and 0x7fd898 it is the word at record+0. In these caller windows the head and tail are stored at +0x0c/+0x10 for the ssix list, or +0/+4 for the subsegment and range lists. The append path writes the new node pointer at the old tail's +8 when a head exists. This describes in-memory linkage.

| Count | Window after BLX | Frame word | Destination on zero return | Common stop |
| --- | --- | --- | --- | --- |
| ssix | 0x7fd70e | r7+0 | word at r8 | 0x7fd728 |
| subsegment | 0x7fd7b8 | r7+4 | word at r8 | 0x7fd7d2 |
| range | 0x7fd89c | r7+0 | word at r10 | 0x7fd8b6 |

All three windows preserve the incoming status in r4. A zero status copies the count word out. A nonzero status skips the store.

The caller at 0x7fd8d0 descends through three lookup levels. It passes the address of frame slot +0x18 to ssix search, +0x14 to subsegment search, and +0x10 to range search. At 0x7fd944 it checks the subsegment search status and its output pointer. The zero-status, non-null path loads the first word of that record into r0, sets r1 to 1, passes frame+0x10 in r2 and calls the range search at 0x7fd956. A nonzero status branches to 0x7fd9ac, while a null pointer after zero status branches to 0x7fd9a2. The index value of 1 is specific to this call.

## Execution and limits

Six original-code count-window cases used a staged count of 47, an output sentinel of 99 and starting status values of 0 and 3. Each reached its stated stop with status preserved. All three zero cases wrote 47 and all three status-3 cases preserved 99. Three additional runs at 0x7fd944 exercised the two bypasses and the transfer to the ARM PLT at 0x1931c4. The positive case checked r0, r1 and r2 there. All nine cases passed.

Each run starts after an import call with constructed registers and frame contents, has a one-second and 32-instruction bound, and stops before another import or at the specified local join. No calls are stubbed. The fixtures model possible caller inputs. Provider implementations, effective load scope on a camera, serialized ssix bytes, XAVC S reachability and 3:2 geometry remain open. All six rows are graded LOCATED.

## Reproduction

From the repository root, use the environment above. The first two commands reproduce the previously extracted and indexed inputs. Place the three source blocks under `artifacts/analysis/libmpr-ssix/` and keep their JSON and instruction listings local.

```powershell
python -m tools.research.unpack_firmware "<PATH_TO_INSTALLER>"
python -m tools.research.libmpr_indexer build firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so --out artifacts/analysis/libmpr-map
python -m tools.research.knowledge_map query ff4_l_vurec_get_ssix_num
python artifacts/analysis/libmpr-ssix/scan.py
python artifacts/analysis/libmpr-ssix/callers.py
python artifacts/analysis/libmpr-ssix/replay.py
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
names = [r[0] for r in db.execute("select symbol from imports where domain='M9R' and symbol in ('ff4_l_vurec_get_ssix_num','ff4_l_vurec_get_ssix_range_num','ff4_l_vurec_get_ssix_subseg_num','ff4_l_vurec_search_ssix','ff4_l_vurec_search_ssix_range','ff4_l_vurec_search_ssix_subseg')")]
assert len(names) == 6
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
assert len(rows)==6 and all(len(r['plt'])==1 for r in rows)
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
out=Path('artifacts/analysis/libmpr-ssix/imports.json');out.write_text(json.dumps(report,indent=2)+'\n')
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
report = json.loads(Path('artifacts/analysis/libmpr-ssix/imports.json').read_text())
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
from pathlib import Path
import hashlib, io, struct
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn import arm_const as reg

path = next(Path("firmware").rglob("nflasha15_unpacked/lib/libmpr.so"))
data = path.read_bytes()
assert hashlib.sha256(data).hexdigest() == "40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12"
section = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
page = 0x7fd000
offset = page-section["sh_addr"]
frame, output, record = 0x200100,0x200300,0x200500
def fixture():
    cpu = Uc(UC_ARCH_ARM,UC_MODE_ARM)
    cpu.mem_map(page,4096)
    cpu.mem_write(page,section.data()[offset:offset+4096])
    cpu.mem_map(0x193000,4096)
    cpu.mem_map(0x200000,4096)
    cpu.reg_write(reg.UC_ARM_REG_R7,frame)
    return cpu
def run(cpu,start,stop):
    cpu.emu_start(start|1,stop,timeout=1000000,count=32)
    assert cpu.reg_read(reg.UC_ARM_REG_PC)==stop

for start,stop,slot,dest in [(0x7fd70e,0x7fd728,0,reg.UC_ARM_REG_R8),(0x7fd7b8,0x7fd7d2,4,reg.UC_ARM_REG_R8),(0x7fd89c,0x7fd8b6,0,reg.UC_ARM_REG_R10)]:
    for status in [0,3]:
        cpu=fixture()
        cpu.reg_write(reg.UC_ARM_REG_R0,status)
        cpu.reg_write(dest,output)
        cpu.mem_write(frame+slot,struct.pack("<I",47))
        cpu.mem_write(output,struct.pack("<I",99))
        run(cpu,start,stop)
        assert struct.unpack("<I",cpu.mem_read(output,4))[0]==(47 if status==0 else 99)
        assert cpu.reg_read(reg.UC_ARM_REG_R4)==status
        print(hex(start),status,"PASS")
for status,pointer,stop in [(0,record,0x1931c4),(0,0,0x7fd9a2),(3,record,0x7fd9ac)]:
    cpu=fixture()
    cpu.reg_write(reg.UC_ARM_REG_R0,status)
    cpu.mem_write(frame+0x14,struct.pack("<I",pointer))
    cpu.mem_write(record,struct.pack("<I",0x1234))
    run(cpu,0x7fd944,stop)
    if stop==0x1931c4:
        assert [cpu.reg_read(r) for r in (reg.UC_ARM_REG_R0,reg.UC_ARM_REG_R1,reg.UC_ARM_REG_R2)]==[0x1234,1,frame+0x10]
        assert not cpu.reg_read(reg.UC_ARM_REG_CPSR)&32
    print(hex(stop),status,hex(pointer),"PASS")
```
