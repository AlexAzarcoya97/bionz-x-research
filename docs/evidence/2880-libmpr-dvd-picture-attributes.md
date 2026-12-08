# E2880 - DVD I-picture aspect, menu and still-image attribute arguments

2026-12-08. Three M1C imports become LOCATED. The DVD I-picture writer has three observed calls to its aspect setter. They take their aspect argument from different sources. This evidence identifies a DVD-specific aspect candidate when investigating Open Gate. Its enum mapping and use in XAVC S remain open.

## Input and scope

Baseline `273fbc8681448de920a668c05bc9b7f528634ac6`. The local ILCE-6400 2.00 updater (SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`) was unpacked with ma1co/fwtool.py `cdba742b73eed5981480c326aeb30033aabf0223`. This run reused the index and the 12,740,352-byte nflasha15 libmpr.so with SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`. Windows Python 3.14.5, pyelftools 0.33, Capstone package 5.0.9, Unicorn 2.1.4.

The map-first query for DvdIpicWriterFilter returned no dedicated entry. The [orphan-import inventory](../libmpr-map/orphan-imports.json) already gives caller counts. This analysis identifies the actual call sites and argument sources. Exact-name lookup found no definition among 342 ELF files with dynamic symbol tables under the extracted dev tree. Each selected symbol is global, undefined and NOTYPE and has one R_ARM_JUMP_SLOT relocation. ELF virtual addresses below assume load bias zero. Independent decoding from each indexed function start agrees with every listed BLX site.

| Exact symbol | Indexed caller starts | BLX sites, same order | ARM PLT | GOT slot |
| --- | --- | --- | --- | --- |
| `_ZN19DvdIpicWriterFilter14SetAspectRatioEh` | 0x396164, 0x396340, 0x396c00 | 0x39618e, 0x396378, 0x396e16 | 0x1920e8 | 0xc089a8 |
| `_ZN19DvdIpicWriterFilter16SetMenuAttributeEmm` | 0x396c00 | 0x396d52 | 0x19221c | 0xc08a0c |
| `_ZN19DvdIpicWriterFilter17SetStillAttributeEbm` | 0x396c00 | 0x396d44 | 0x192b64 | 0xc08d0c |

## Observations and controls

Each of the three aspect call windows follows a call to the SetRecType PLT at 0x192f98. Each tests its return status before the aspect setter. The first path passes 2 to SetRecType and the other two pass 1. Those values belong to the preceding call.

| Aspect call | Receiver r0 | Aspect r1 on success | Branch on nonzero preceding status |
| --- | --- | --- | --- |
| 0x39618e | word at r6 | zero, copied from the successful return in r0 | 0x39619c |
| 0x396378 | word at r8 | r5 | 0x3963a8 |
| 0x396e16 | word at r6 | zero-extended byte at frame r7+0x2d | 0x396eec |

The two other setters occur in the third indexed caller. At 0x396d44 SetStillAttribute receives the word at r6, byte at r7+0x2f and the word at r9 plus one (32-bit arithmetic). At 0x396d52 SetMenuAttribute receives the same receiver, the full word at r7+4 and the word at r8 plus one. The still setter symbol encodes a boolean parameter. Its caller loads a byte directly in this window. No wider input object or serialized field layout was recovered.

Eight original-code fixture runs used a 20-instruction and one-second bound each. For each aspect site, a staged SetRecType return of 0 reached the aspect PLT with the expected receiver and argument. A value of 3 reached the respective local branch target. The constructed r5 and frame inputs distinguish the aspect sources (0, 0x5a and 0x9d). Those test values have no assigned aspect-ratio meaning. For the still and menu sites, the two runs verified the actual r0-r2 triples, including wraparound of the increment for a 0xffffffff still fixture. The runs start after preceding calls, use zero hooks or stubs and stop before imported bodies. Physical reachability, the provider, enum semantics and any relation to MP4 track display dimensions remain unresolved.

## Reproduction

From the repository root, use the listed Python environment. The first two commands reproduce the reused inputs. Save the three source blocks under the indicated artifacts directory.

```powershell
python -m tools.research.unpack_firmware "<PATH_TO_INSTALLER>"
python -m tools.research.libmpr_indexer build firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so --out artifacts/analysis/libmpr-map
python -m tools.research.knowledge_map query DvdIpicWriterFilter
python artifacts/analysis/libmpr-dvd-picture/scan.py
python artifacts/analysis/libmpr-dvd-picture/callers.py
python artifacts/analysis/libmpr-dvd-picture/replay.py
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
names = [r[0] for r in db.execute("select symbol from imports where domain='M1C' and symbol in ('_ZN19DvdIpicWriterFilter14SetAspectRatioEh', '_ZN19DvdIpicWriterFilter17SetStillAttributeEbm', '_ZN19DvdIpicWriterFilter16SetMenuAttributeEmm')")]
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
out=Path('artifacts/analysis/libmpr-dvd-picture/imports.json');out.write_text(json.dumps(report,indent=2)+'\n')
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
report = json.loads(Path('artifacts/analysis/libmpr-dvd-picture/imports.json').read_text())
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
import hashlib,io,struct
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM
from unicorn import arm_const as reg

data=next(Path("firmware").rglob("nflasha15_unpacked/lib/libmpr.so")).read_bytes()
assert hashlib.sha256(data).hexdigest()=="40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12"
section=ELFFile(io.BytesIO(data)).get_section_by_name(".text")
page=0x396000
code=section.data()[page-section["sh_addr"]:page-section["sh_addr"]+4096]
def fixture(status):
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    cpu.mem_map(page,4096)
    cpu.mem_write(page,code)
    cpu.mem_map(0x192000,4096)
    cpu.mem_map(0x200000,4096)
    for r,v in [(reg.UC_ARM_REG_R0,status),(reg.UC_ARM_REG_R5,0x5a),(reg.UC_ARM_REG_R6,0x200080),(reg.UC_ARM_REG_R7,0x200200),(reg.UC_ARM_REG_R8,0x200100),(reg.UC_ARM_REG_R9,0x200180)]:
        cpu.reg_write(r,v)
    for a,v in [(0x200080,0x3344),(0x200100,0x5566),(0x200180,0xffffffff),(0x200204,0x778899aa),(0x20022c,0x01cb9d11)]:
        cpu.mem_write(a,struct.pack("<I",v))
    return cpu
def run(cpu,entry,stop):
    cpu.emu_start(entry|1,stop,count=20,timeout=1000000)
    assert cpu.reg_read(reg.UC_ARM_REG_PC)==stop

for entry,bypass,receiver,value in [(0x396188,0x39619c,0x3344,0),(0x39636e,0x3963a8,0x5566,0x5a),(0x396e0a,0x396eec,0x3344,0x9d)]:
    for status in (0,3):
        cpu=fixture(status)
        run(cpu,entry,bypass if status else 0x1920e8)
        if not status:
            assert [cpu.reg_read(r) for r in (reg.UC_ARM_REG_R0,reg.UC_ARM_REG_R1)]==[receiver,value]
        print(hex(entry),status,"PASS")
for entry,stop,one,two in [(0x396d38,0x192b64,1,0),(0x396d48,0x19221c,0x778899aa,0x5567)]:
    cpu=fixture(0)
    run(cpu,entry,stop)
    assert [cpu.reg_read(r) for r in (reg.UC_ARM_REG_R0,reg.UC_ARM_REG_R1,reg.UC_ARM_REG_R2)]==[0x3344,one,two]
    print(hex(entry),"PASS")
```
