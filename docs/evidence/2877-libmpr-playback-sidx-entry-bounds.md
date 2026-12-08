# E2877 - Playback segment-index entry bounds in libmpr

2026-12-08. Three M9R imports move to LOCATED. The playback reader looks up a segment-index record and checks a 16-bit in-memory limit before passing the requested entry index to the provider.

## Inputs and method

Repository baseline `273fbc8681448de920a668c05bc9b7f528634ac6`. Reused the ILCE-6400 2.00 updater extraction (Update_ILCE6400V200.exe SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`, ma1co/fwtool.py `cdba742b73eed5981480c326aeb30033aabf0223`) and its local index. The nflasha15 libmpr.so is 12,740,352 bytes with SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`. Windows Python 3.14.5, pyelftools 0.33, Capstone package 5.0.9 and Unicorn 2.1.4.

The map-first query for `ff4_l_vuplay_get_sidx_entry` found no dedicated entry. The [orphan-import inventory](../libmpr-map/orphan-imports.json) already gives caller counts. The new observations describe the four call sites, the bounds check and the entry-call arguments. Each site decodes as Thumb BLX both in the halfword scan and when disassembled forward from its indexed caller start. No exact-name provider was defined in the 342 unpacked ELF files with dynamic symbol tables examined.

| Import | Indexed caller start | BLX site | ARM PLT | GOT |
| --- | --- | --- | --- | --- |
| ff4_l_vuplay_get_sidx_num | 0x7fb4aa | 0x7fb520 | 0x192588 | 0xc08b24 |
| ff4_l_vuplay_search_sidx | 0x7fb62e | 0x7fb672 | 0x19290c | 0xc08c48 |
| ff4_l_vuplay_search_sidx | 0x7fb70a | 0x7fb754 | 0x19290c | 0xc08c48 |
| ff4_l_vuplay_get_sidx_entry | 0x7fb70a | 0x7fb776 | 0x192824 | 0xc08bfc |

All addresses are load-bias-zero ELF virtual addresses. All three imports are global undefined NOTYPE symbols with one R_ARM_JUMP_SLOT relocation each.

## Caller data flow

The count caller loads the word at record+0x30 and skips the count call if it is zero. Otherwise it passes the word in r0 and frame+0x10 in r1. A zero return sets bit 1 of the word at frame+0. Both search callers also use record+0x30. The search result pointer is written through frame+8 or frame+0x10 respectively according to the call arguments and subsequent loads. Provider writes themselves were not executed.

The entry caller branches away for index zero at 0x7fb72c. After the search it checks status and result pointer separately, then loads an unsigned halfword at result+0x38. If the halfword is below the unsigned r8 index, it branches to 0x7fb7c2. Otherwise it reaches the entry import with the matched record in r2, the original index in r3 and a fifth argument pointing to frame+4. Equality is admitted. Earlier guards and import resolution are prerequisites to reaching the window.

## Six bounded runs

Tests start at 0x7fb764 with a constructed record, frame, context and stack. The halfword immediately following the limit is 0xbeef to distinguish a halfword load from an unintended word load. Count/index pairs (1,1), (4,3) and (65535,65535) reached PLT 0x192824 with the four argument registers and outgoing stack word checked. Pairs (4,5), (65535,65536) and (0,1) reached the out-of-range branch target. All six runs met their 16-instruction and one-second bounds. They use original caller instructions with zero hooks or stubbed calls. The pre-search zero-index guard is a static observation.

The evidence establishes a caller-side range of 1 through the stored limit for this entry path, subject to prior guards. The provider, entry decoding, serialized box offsets and use for physical XAVC S playback remain open. These are playback-side indexing results and supply no identified track-dimension field.

## Reproduction

Use the named environment from the repository root. The first two commands reproduce the reused inputs. Save the three source blocks in the indicated local directory.

```powershell
python -m tools.research.unpack_firmware "<PATH_TO_INSTALLER>"
python -m tools.research.libmpr_indexer build firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so --out artifacts/analysis/libmpr-map
python -m tools.research.knowledge_map query ff4_l_vuplay_get_sidx_entry
python artifacts/analysis/libmpr-play-sidx/scan.py
python artifacts/analysis/libmpr-play-sidx/callers.py
python artifacts/analysis/libmpr-play-sidx/replay.py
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
names = [r[0] for r in db.execute("select symbol from imports where domain='M9R' and symbol in ('ff4_l_vuplay_get_sidx_num', 'ff4_l_vuplay_get_sidx_entry', 'ff4_l_vuplay_search_sidx')")]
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
out=Path('artifacts/analysis/libmpr-play-sidx/imports.json');out.write_text(json.dumps(report,indent=2)+'\n')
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
report = json.loads(Path('artifacts/analysis/libmpr-play-sidx/imports.json').read_text())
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
page = 0x7fb000
offset = page - section["sh_addr"]
frame, record, stack = 0x200100,0x200400,0x200800
for count,index in [(1,1),(4,3),(4,5),(65535,65535),(65535,65536),(0,1)]:
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    cpu.mem_map(page,4096)
    cpu.mem_write(page,section.data()[offset:offset+4096])
    cpu.mem_map(0x192000,4096)
    cpu.mem_map(0x200000,4096)
    cpu.mem_write(record+0x38,struct.pack("<HH",count,0xbeef))
    cpu.mem_write(frame+0x14,struct.pack("<I",0x200200))
    cpu.mem_write(0x200200,struct.pack("<I",0x1122))
    cpu.mem_write(0x200300,struct.pack("<I",0x3344))
    for r,v in [(reg.UC_ARM_REG_SP,stack),(reg.UC_ARM_REG_R2,record),(reg.UC_ARM_REG_R5,0x200300),(reg.UC_ARM_REG_R7,frame),(reg.UC_ARM_REG_R8,index)]:
        cpu.reg_write(r,v)
    stop=0x7fb7c2 if count<index else 0x192824
    cpu.emu_start(0x7fb765,stop,timeout=1000000,count=16)
    assert cpu.reg_read(reg.UC_ARM_REG_PC)==stop
    if count>=index:
        assert [cpu.reg_read(r) for r in (reg.UC_ARM_REG_R0,reg.UC_ARM_REG_R1,reg.UC_ARM_REG_R2,reg.UC_ARM_REG_R3)]==[0x3344,0x1122,record,index]
        assert struct.unpack("<I",cpu.mem_read(stack,4))[0]==frame+4
    print(count,index,hex(stop),"PASS")
```
