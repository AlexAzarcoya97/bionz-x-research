# E2873 - MXF sequence timestamp calls in libmpr

2026-12-07. ILCE-6400 2.00 packaged updater. Three M2D imports move to LOCATED. They identify where the MXF sequence receives timing data. Their caller windows carry no demonstrated XAVC S track dimensions. The source and units of each time component and the downstream MXF serialization remain open.

## Inputs

Repository baseline `273fbc8681448de920a668c05bc9b7f528634ac6`. The local extraction of `Update_ILCE6400V200.exe` (SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`) produced the 12,740,352-byte ELF with SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`. The previously built local libmpr SQLite index supplied the M2D symbol selection and enclosing function ranges. Python 3.14.5, pyelftools 0.33, Capstone package 5.0.9 and Unicorn 2.1.4 ran on Windows.

The knowledge-map query for `mxfIfo_CommonSequence` returned no entry before analysis. The existing [orphan-import inventory](../libmpr-map/orphan-imports.json) already counts one direct caller per symbol. The contribution here is the exact call sites, the argument sources, and the bounded execution checks.

## Import and caller observations

All addresses are ELF virtual addresses at load bias zero. Each symbol is global, undefined and untyped in dynsym and has a single R_ARM_JUMP_SLOT. Each site is a Thumb BLX to an ARM PLT entry. Forward disassembly from the indexed caller start agrees with the halfword scan.

| Exact import symbol | Indexed caller start | Call site | PLT | GOT slot |
| --- | --- | --- | --- | --- |
| `_ZN21mxfIfo_CommonSequence17setContCreateTimeEmmmmmmm` | 0x8c0818 | 0x8c085a | 0x193144 | 0xc08ef4 |
| `_ZN21mxfIfo_CommonSequence14setCurrentTimeEv` | 0x8c0894 | 0x8c08b8 | 0x192f8c | 0xc08e64 |
| `_ZN21mxfIfo_CommonSequence25setContTimeToRecAttributeEv` | 0x8c08f0 | 0x8c0914 | 0x191db8 | 0xc088a0 |

The creation-time window starts at 0x8c0842. It loads r0 from the word at r6+4. The values in r5, r8 and r9 become r1, r2 and r3. Four consecutive words at r7+0x30 through r7+0x3c become outgoing stack words at sp+0 through sp+0xc in the same order. The symbol encodes seven unsigned-long arguments. The register and stack values alone do not identify calendar units, timezone or on-disk offsets.

The other wrappers save incoming r0 in r5. Immediately before their BLX, each loads the word at r5+4 into r0. All three call local helper 0x8be01c before the selected window and 0x8be030 immediately after the import returns in the static listing. Their helper semantics and runtime reachability remain open. A dynamic-symbol scan found no exact-name definition for the three imports among 342 ELF files with dynamic symbol tables under the extracted dev tree.

## Original-code caller checks

Two constructed fixtures per caller use different receiver values and, for the creation-time call, seven distinct argument words. Each run executes original instructions from the stated window to the PLT entry, where the emulator stops before linkage. The two short windows begin at 0x8c08b6 and 0x8c0912. All six runs reached the expected PC in ARM state with the expected receiver. Both creation-time runs preserved all seven argument words in order. The experiment supplies the registers and frame slots at the beginning of each window. No call was stubbed and no import body or complete wrapper was executed. All three imports are graded LOCATED.

## Reproduction

From the repository root, use the listed Python environment. The first two commands reproduce the local inputs reused here. Save the source blocks below under `artifacts/analysis/libmpr-mxf-time/` and run the remaining commands.

```powershell
python -m tools.research.unpack_firmware "<PATH_TO_INSTALLER>"
python -m tools.research.libmpr_indexer build firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so --out artifacts/analysis/libmpr-map
python -m tools.research.knowledge_map query mxfIfo_CommonSequence
python artifacts/analysis/libmpr-mxf-time/scan.py
python artifacts/analysis/libmpr-mxf-time/callers.py
python artifacts/analysis/libmpr-mxf-time/replay.py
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
names = [r[0] for r in db.execute("select symbol from imports where domain='M2D' and symbol like '%mxfIfo_CommonSequence%'")]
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
out=Path('artifacts/analysis/libmpr-mxf-time/imports.json');out.write_text(json.dumps(report,indent=2)+'\n')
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
report = json.loads(Path('artifacts/analysis/libmpr-mxf-time/imports.json').read_text())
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
```

### replay.py

```python
from pathlib import Path
import io, struct, hashlib
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn import arm_const as reg

elf_path = next(Path("firmware").rglob("nflasha15_unpacked/lib/libmpr.so"))
data = elf_path.read_bytes()
assert hashlib.sha256(data).hexdigest() == "40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12"
section = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
page = 0x8c0000
offset = page - section["sh_addr"]
code = section.data()[offset:offset+4096]
for start, target in [(0x8c0842,0x193144), (0x8c08b6,0x192f8c), (0x8c0912,0x191db8)]:
    for seed in [0x1100,0x2200]:
        cpu = Uc(UC_ARCH_ARM,UC_MODE_ARM)
        cpu.mem_map(page,4096)
        cpu.mem_write(page,code)
        cpu.mem_map(target & ~4095,4096)
        obj, frame, stack = 0x200000,0x210100,0x210000
        cpu.mem_map(obj,4096)
        cpu.mem_map(stack,4096)
        cpu.mem_write(obj+4,struct.pack("<I",seed))
        cpu.reg_write(reg.UC_ARM_REG_SP,stack)
        cpu.reg_write(reg.UC_ARM_REG_R7,frame)
        args = list(range(seed+1,seed+8))
        if start == 0x8c0842:
            for register,value in zip([reg.UC_ARM_REG_R6,reg.UC_ARM_REG_R5,reg.UC_ARM_REG_R8,reg.UC_ARM_REG_R9],[obj,*args[:3]]):
                cpu.reg_write(register,value)
            cpu.mem_write(frame+0x30,struct.pack("<4I",*args[3:]))
        else:
            cpu.reg_write(reg.UC_ARM_REG_R5,obj)
        cpu.emu_start(start|1,target,timeout=1000000,count=32)
        assert cpu.reg_read(reg.UC_ARM_REG_PC)==target
        assert not cpu.reg_read(reg.UC_ARM_REG_CPSR)&32
        assert cpu.reg_read(reg.UC_ARM_REG_R0)==seed
        if start == 0x8c0842:
            passed=[cpu.reg_read(r) for r in [reg.UC_ARM_REG_R1,reg.UC_ARM_REG_R2,reg.UC_ARM_REG_R3]]
            passed.extend(struct.unpack("<4I",cpu.mem_read(stack,16)))
            assert passed==args
        print(hex(start),hex(target),hex(seed),"PASS")
```
