# E2878 - MP4 box write calls and their output-copy alternatives

2026-12-08. Three previously unmapped M1C recording imports become LOCATED. The moov, sidx and ssix callers each contain a branch between invoking a box writer and returning a pair of words already available in memory.

## Inputs

Baseline `273fbc8681448de920a668c05bc9b7f528634ac6`. Reused the ILCE-6400 2.00 updater (SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`) extraction from ma1co/fwtool.py `cdba742b73eed5981480c326aeb30033aabf0223` and its local SQLite index. The 12,740,352-byte nflasha15 libmpr.so matches SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`. Python 3.14.5 on Windows, pyelftools 0.33, Capstone package 5.0.9, Unicorn 2.1.4.

The map-first query for ff4_l_vurec_write_moov_box found no dedicated entry. The [orphan-import inventory](../libmpr-map/orphan-imports.json) gives caller counts and PLT stubs. This record adds the write-call arguments, branch conditions and output-copy behavior. A scan of 342 ELF files with dynamic symbol tables in the extracted dev tree found no exact-name provider for these imports.

## Located sites

Addresses are ELF virtual addresses with zero load bias. Each global undefined NOTYPE symbol has one R_ARM_JUMP_SLOT relocation. Forward Thumb decoding from the indexed start confirms each BLX site.

| Import | Caller start | BLX site | ARM PLT | GOT slot |
| --- | --- | --- | --- | --- |
| ff4_l_vurec_write_sidx_box | 0x7fd5dc | 0x7fd686 | 0x193060 | 0xc08ea8 |
| ff4_l_vurec_write_ssix_box | 0x7fd9b8 | 0x7fda62 | 0x193240 | 0xc08f44 |
| ff4_l_vurec_write_moov_box | 0x7fc6c4 | 0x7fc756 | 0x193448 | 0xc08fec |

## Caller behavior

Starting immediately after the preceding box setup call, nonzero r0 skips both the writer and the output store. With zero setup status, the moov caller tests r11 and the two index callers test r8. A nonzero tested register is forwarded in r2 of the write call. With a zero tested register the moov caller copies eight bytes from the address in r4 to the destination pointer at frame r7+0x40. The index callers copy eight bytes from r7 to r7+0x10 and then to the destination in r9. The units and meaning of the pair remain open.

| Caller window | r0, r1, r2, r3 at writer | Five outgoing stack words, in order |
| --- | --- | --- |
| moov, 0x7fc734 | word[r5], r10, r11, r7 | words at r7+0x38 and +0x3c, r4, r7, 0 |
| sidx, 0x7fd660 | word[r4], r5, r8, 0 | words at r7+0x48 and +0x4c, r7, r7+0x10, 0 |
| ssix, 0x7fda3c | word[r4], r5, r8, 0 | same layout as sidx |

Nine bounded Unicorn runs exercise all three windows with (setup status, tested register) equal to (3,1), (0,0) and (0,1). In the first case an eight-byte destination sentinel survives. In the second it becomes the staged pair (17,29). Both cases reach the local join. In the third case original instructions reach the ARM PLT, where all four registers and five outgoing stack words match the table. The runs start with constructed frame and register contents, have a 40-instruction and one-second bound, and use zero hooks or stubbed calls. They stop before provider execution. The register's runtime type, serialized FourCC offsets, physical XAVC S selection and track dimensions remain open.

## Reproduction

The first two commands reproduce the reused local inputs. From the repository root, save the source blocks in the indicated artifacts directory and run them with the environment above.

```powershell
python -m tools.research.unpack_firmware "<PATH_TO_INSTALLER>"
python -m tools.research.libmpr_indexer build firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so --out artifacts/analysis/libmpr-map
python -m tools.research.knowledge_map query ff4_l_vurec_write_moov_box
python artifacts/analysis/libmpr-m1c-write/scan.py
python artifacts/analysis/libmpr-m1c-write/callers.py
python artifacts/analysis/libmpr-m1c-write/replay.py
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
names = [r[0] for r in db.execute("select symbol from imports where domain='M1C' and symbol in ('ff4_l_vurec_write_sidx_box', 'ff4_l_vurec_write_ssix_box', 'ff4_l_vurec_write_moov_box')")]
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
out=Path('artifacts/analysis/libmpr-m1c-write/imports.json');out.write_text(json.dumps(report,indent=2)+'\n')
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
report = json.loads(Path('artifacts/analysis/libmpr-m1c-write/imports.json').read_text())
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
for entry,plt,join,movie in [(0x7fc734,0x193448,0x7fc798,True),(0x7fd660,0x193060,0x7fd6ac,False),(0x7fda3c,0x193240,0x7fda88,False)]:
    for status,gate in [(3,1),(0,0),(0,1)]:
        cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        page=entry&~4095
        off=page-section["sh_addr"]
        cpu.mem_map(page,4096)
        cpu.mem_write(page,section.data()[off:off+4096])
        cpu.mem_map(plt&~4095,4096)
        frame,block,context,output,stack=0x200100,0x200300,0x200500,0x200700,0x200900
        cpu.mem_map(0x200000,4096)
        pair=struct.pack("<II",17,29)
        cpu.mem_write(block if movie else frame,pair)
        cpu.mem_write(output,b"X"*8)
        cpu.mem_write(frame+0x40,struct.pack("<I",output))
        cpu.mem_write(context,struct.pack("<I",0x2244))
        cpu.mem_write(frame+(0x38 if movie else 0x48),struct.pack("<II",31,47))
        for r,v in [(reg.UC_ARM_REG_SP,stack),(reg.UC_ARM_REG_R7,frame),(reg.UC_ARM_REG_R0,status),(reg.UC_ARM_REG_R4,block if movie else context),(reg.UC_ARM_REG_R5,context if movie else context+4),(reg.UC_ARM_REG_R9,output),(reg.UC_ARM_REG_R10,context+4),(reg.UC_ARM_REG_R11 if movie else reg.UC_ARM_REG_R8,gate)]:
            cpu.reg_write(r,v)
        writing=status==0 and gate!=0
        stop=plt if writing else join
        cpu.emu_start(entry|1,stop,timeout=1000000,count=40)
        assert cpu.reg_read(reg.UC_ARM_REG_PC)==stop
        assert cpu.mem_read(output,8)==(pair if status==0 and gate==0 else b"X"*8)
        if writing:
            assert [cpu.reg_read(r) for r in [reg.UC_ARM_REG_R0,reg.UC_ARM_REG_R1,reg.UC_ARM_REG_R2,reg.UC_ARM_REG_R3]]==[0x2244,context+4,gate,frame if movie else 0]
            assert struct.unpack("<5I",cpu.mem_read(stack,20))==(31,47,block if movie else frame,frame if movie else frame+16,0)
        print(hex(entry),status,gate,hex(stop),"PASS")
```
