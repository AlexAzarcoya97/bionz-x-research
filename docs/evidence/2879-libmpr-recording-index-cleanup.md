# E2879 - Recording index cleanup calls in libmpr

2026-12-08. Five M1A imports become LOCATED. Their callers share a cleanup convention across segment indexes, references, subsegment indexes, subsegments and ranges. The convention identifies where to observe cleanup following index updates.

## Inputs and scope

Repository baseline `273fbc8681448de920a668c05bc9b7f528634ac6`. Reused the local Sony ILCE-6400 2.00 updater (SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`) extraction from ma1co/fwtool.py `cdba742b73eed5981480c326aeb30033aabf0223` and its SQLite index. The 12,740,352-byte nflasha15 libmpr.so has SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`. Windows Python 3.14.5, pyelftools 0.33, Capstone package 5.0.9 and Unicorn 2.1.4.

The map-first query for ff4_l_vurec_free_ssix_range found no dedicated entry. The [orphan-import inventory](../libmpr-map/orphan-imports.json) records one direct caller per symbol. Here forward disassembly from the indexed function starts confirms the individual call sites. A dynamic-symbol scan found no exact-name provider among 342 unpacked ELF files with dynamic symbol tables. Addresses are ELF virtual addresses with load bias zero. Each import is global, undefined, NOTYPE and has one R_ARM_JUMP_SLOT relocation.

| Import | Caller start | Cleanup window start | BLX | ARM PLT | GOT slot | r0 source |
| --- | --- | --- | --- | --- | --- | --- |
| ff4_l_vurec_free_sidx_ref | 0x7fd4a0 | 0x7fd554 | 0x7fd55a | 0x191e10 | 0xc088bc | word at r8 |
| ff4_l_vurec_free_sidx | 0x7fd3e4 | 0x7fd486 | 0x7fd48c | 0x192010 | 0xc08964 | word at r8 |
| ff4_l_vurec_free_ssix_subseg | 0x7fd740 | 0x7fd7d2 | 0x7fd7d6 | 0x192198 | 0xc089e0 | word at r6 |
| ff4_l_vurec_free_ssix_range | 0x7fd7ea | 0x7fd8b6 | 0x7fd8bc | 0x192530 | 0xc08b08 | word at r8 |
| ff4_l_vurec_free_ssix | 0x7fd6b8 | 0x7fd728 | 0x7fd72c | 0x1932f8 | 0xc08f80 | word at r6 |

## Caller behavior and replay

Each selected window loads r0 from offset zero of its saved context register, sets r1 to zero, and calls its ARM PLT slot. The static continuation after each BLX branches to an epilogue that moves the saved r4 into r0. Under the ordinary ARM calling convention the callee preserves r4, so the wrapper returns its previously saved status. The imported routine's return value has no intervening use on this continuation.

Multiple predecessor paths converge on these windows. For example, at 0x7fd46c the sidx caller saves the count helper's result into r4. Nonzero skips the output store and branches to cleanup at 0x7fd486. Zero copies the count to the destination in r9 and then branches to that same cleanup. At 0x7fd89c the ssix-range caller follows the same pattern with the output destination in r10. This is caller-local evidence. Paths that branch directly to the epilogue can bypass cleanup.

Ten bounded Unicorn runs start at the five cleanup windows with two constructed context words and saved statuses per site. Each reaches its exact PLT entry in ARM state with the context word in r0, zero in r1 and the original status in r4. The fixture starts r1 at 0xdeadbeef. Every run stops before the unresolved call body, within eight instructions and one second. No hooks or calls were stubbed. This establishes the observed arguments. The meaning of the zero argument, what the provider releases, and whether stock XAVC S recording executes these paths remain open. This slice establishes no box payload offsets or track dimensions.

## Reproduction

From the repository root, the first two commands reproduce the reused local inputs. Save the three source blocks in the indicated local artifacts directory.

```powershell
python -m tools.research.unpack_firmware "<PATH_TO_INSTALLER>"
python -m tools.research.libmpr_indexer build firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so --out artifacts/analysis/libmpr-map
python -m tools.research.knowledge_map query ff4_l_vurec_free_ssix_range
python artifacts/analysis/libmpr-index-cleanup/scan.py
python artifacts/analysis/libmpr-index-cleanup/callers.py
python artifacts/analysis/libmpr-index-cleanup/replay.py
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
names = [r[0] for r in db.execute("select symbol from imports where domain='M1A' and symbol in ('ff4_l_vurec_free_sidx', 'ff4_l_vurec_free_sidx_ref', 'ff4_l_vurec_free_ssix', 'ff4_l_vurec_free_ssix_range', 'ff4_l_vurec_free_ssix_subseg')")]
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
out=Path('artifacts/analysis/libmpr-index-cleanup/imports.json');out.write_text(json.dumps(report,indent=2)+'\n')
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
report = json.loads(Path('artifacts/analysis/libmpr-index-cleanup/imports.json').read_text())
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
page=0x7fd000
offset=page-section["sh_addr"]
code=section.data()[offset:offset+4096]
cases=[(0x7fd486,0x192010,reg.UC_ARM_REG_R8),(0x7fd554,0x191e10,reg.UC_ARM_REG_R8),
       (0x7fd728,0x1932f8,reg.UC_ARM_REG_R6),(0x7fd7d2,0x192198,reg.UC_ARM_REG_R6),
       (0x7fd8b6,0x192530,reg.UC_ARM_REG_R8)]
for entry,plt,base in cases:
    for saved,word in [(0,0x12345678),(0x100,0x23456789)]:
        cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        cpu.mem_map(page,4096)
        cpu.mem_write(page,code)
        cpu.mem_map(plt&~4095,4096)
        cpu.mem_map(0x200000,4096)
        cpu.mem_write(0x200080,struct.pack("<I",word))
        cpu.reg_write(base,0x200080)
        cpu.reg_write(reg.UC_ARM_REG_R4,saved)
        cpu.reg_write(reg.UC_ARM_REG_R1,0xdeadbeef)
        cpu.emu_start(entry|1,plt,count=8,timeout=1000000)
        assert cpu.reg_read(reg.UC_ARM_REG_PC)==plt
        assert not cpu.reg_read(reg.UC_ARM_REG_CPSR)&32
        assert [cpu.reg_read(r) for r in (reg.UC_ARM_REG_R0,reg.UC_ARM_REG_R1,reg.UC_ARM_REG_R4)]==[word,0,saved]
        print(hex(entry),hex(plt),hex(saved),"PASS")
```
