# E2874 - FF4 recording track selection and MP4 box setup calls

2026-12-07. Six M9R imports in the ILCE-6400 2.00 updater move to LOCATED. One caller dispatches video and audio setup from adjacent cases. The four box setters expose candidate upstream entry points for investigating MP4 setup. Track dimensions, file offsets and selection during a physical XAVC S recording remain open.

## Input and prior work

The local extraction of Update_ILCE6400V200.exe (SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`) used ma1co/fwtool.py at `cdba742b73eed5981480c326aeb30033aabf0223`. The 12,740,352-byte nflasha15 libmpr.so has SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`. This analysis reused that extraction and its local SQLite index at repository baseline `273fbc8681448de920a668c05bc9b7f528634ac6`. Tools were Python 3.14.5, pyelftools 0.33, Capstone distribution 5.0.9 (runtime reports 5.0.7) and Unicorn 2.1.4.

Map-first queries for `ff4_l_vurec_set_video_track` and `ff4_l_vurec_set_moov_box` found no dedicated entry. [E2744](2744-libmpr-dead-imports-and-xavc-callers.md) and the [orphan import inventory](../libmpr-map/orphan-imports.json) already identify PLT stubs and direct caller counts. The new results are the caller-relative argument fields, the shared track selector and its original-instruction replay.

## ELF observations

Addresses are ELF virtual addresses at load bias zero. Each row has one undefined global NOTYPE symbol and an R_ARM_JUMP_SLOT relocation. A Thumb halfword scan of .text and forward decoding from indexed function starts agreed on all seven BLX sites. No exact-name definition was found in the 342 ELF files with dynamic symbol tables under the extracted partition dev tree.

| Imported symbol | PLT | GOT slot | Thumb call site(s) | Indexed caller start(s), same order |
| --- | --- | --- | --- | --- |
| `ff4_l_vurec_set_video_track` | 0x192290 | 0xc08a30 | 0x7fc86a | 0x7fc7b2 |
| `ff4_l_vurec_set_ssix_box` | 0x192770 | 0xc08bc0 | 0x7fda38 | 0x7fd9b8 |
| `ff4_l_vurec_set_audio_track` | 0x192b28 | 0xc08cf8 | 0x7fc890 | 0x7fc7b2 |
| `ff4_l_vurec_set_sidx_box` | 0x192d0c | 0xc08d98 | 0x7fd65c | 0x7fd5dc |
| `ff4_l_vurec_set_moov_box` | 0x1931ec | 0xc08f28 | 0x7fc730 | 0x7fc6c4 |
| `ff4_l_vurec_set_moof_box` | 0x193538 | 0xc0903c | 0x7fdc60, 0x7fe9b4 | 0x7fdb98, 0x7fe782 |

## Track record offsets and original-code controls

At 0x7fc83e the caller loads a 32-bit selector from the record addressed by r4. With selector 1 the video setter receives record+4 in r1. With selector 2 the audio setter receives record+0x5c. Both paths load r0 from the word at r5, pass record+0xfc in r2 and record+0x10c in r3, and copy four input words plus the incoming r2 to five consecutive outgoing stack words. Selector 0 branches to 0x7fc8c8. Selector 3 has a separate branch at 0x7fc896 outside the chosen import slice.

Six hook-free Unicorn runs start at that selector load, twice each with selectors 1, 2 and 0. A constructed context, record, payload and stack supply distinguishable values. Both video and audio runs for each seed reach their expected ARM PLT entry with all four registers and all five stack words matching. Both selector-zero runs reach the Thumb bypass with the 20-byte stack sentinel intact. Each run has a 40-instruction and one-second bound. Execution stops before the import, with zero stubbed calls. These results establish how the caller chooses its argument blocks. Member meanings inside the blocks, including possible coded or display dimensions, require separate evidence.

## Static box setup

- The moov caller passes the word at r5 in r0 and r5+4 in r1. Its two outgoing stack words at the call are the word at r5+0x34 and the nonzero return from helper 0x7ffb64.
- The two moof sites use different saved registers for their context base, r6 and r5 respectively. Both pass the word at that base in r0, base+0x40 in r1 and base+4 in r2. Both add 0x18 to the word at frame r7+0x18 to compute the first outgoing stack word.
- The sidx and ssix callers test the preceding helper's result for zero, then require the word loaded from r7+0x18 to be nonzero before the selected call. Each passes the word at r4, r4+4, that loaded word and r7 in r0 through r3.

The box observations come from static caller windows. The field offsets above refer to memory at call time. No serialized box layout or provider execution was observed. An investigation of 3:2 recording can now test whether an actual clip traverses the video dispatch and, if so, trace the producer of record+4.

## Reproduction

From the repository root, use the pinned local ELF and save each source block under `artifacts/analysis/libmpr-ff4-boxes/`. The first two commands reproduce the reused inputs. All generated SQL, JSON and instruction listings stay local.

```powershell
python -m tools.research.unpack_firmware "<PATH_TO_INSTALLER>"
python -m tools.research.libmpr_indexer build firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so --out artifacts/analysis/libmpr-map
python -m tools.research.knowledge_map query ff4_l_vurec_set_video_track
python artifacts/analysis/libmpr-ff4-boxes/scan.py
python artifacts/analysis/libmpr-ff4-boxes/callers.py
python artifacts/analysis/libmpr-ff4-boxes/replay.py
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
names = [r[0] for r in db.execute("select symbol from imports where domain='M9R' and symbol in ('ff4_l_vurec_set_video_track','ff4_l_vurec_set_audio_track','ff4_l_vurec_set_moov_box','ff4_l_vurec_set_moof_box','ff4_l_vurec_set_sidx_box','ff4_l_vurec_set_ssix_box')")]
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
out=Path('artifacts/analysis/libmpr-ff4-boxes/imports.json');out.write_text(json.dumps(report,indent=2)+'\n')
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
report = json.loads(Path('artifacts/analysis/libmpr-ff4-boxes/imports.json').read_text())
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

path = next(Path("firmware").rglob("nflasha15_unpacked/lib/libmpr.so"))
data = path.read_bytes()
assert hashlib.sha256(data).hexdigest() == "40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12"
section = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
page = 0x7fc000
offset = page - section["sh_addr"]
for selector, target, member in [(1,0x192290,4),(2,0x192b28,0x5c),(0,0x7fc8c8,None)]:
    for seed in [0x1100,0x2200]:
        cpu = Uc(UC_ARCH_ARM,UC_MODE_ARM)
        cpu.mem_map(page,4096)
        cpu.mem_write(page,section.data()[offset:offset+4096])
        cpu.mem_map(0x192000,4096)
        record, context, payload, stack = 0x200000,0x200200,0x200400,0x200800
        cpu.mem_map(record,4096)
        words = tuple(range(seed+1,seed+5))
        cpu.mem_write(record,struct.pack("<I",selector))
        cpu.mem_write(context,struct.pack("<I",seed))
        cpu.mem_write(payload,struct.pack("<4I",*words))
        cpu.mem_write(stack,b"X"*20)
        for register,value in [(reg.UC_ARM_REG_R4,record),(reg.UC_ARM_REG_R5,context),(reg.UC_ARM_REG_R3,payload),(reg.UC_ARM_REG_R2,seed+5),(reg.UC_ARM_REG_SP,stack)]:
            cpu.reg_write(register,value)
        cpu.emu_start(0x7fc83f,target,timeout=1000000,count=40)
        assert cpu.reg_read(reg.UC_ARM_REG_PC)==target
        if member is None:
            assert cpu.mem_read(stack,20)==b"X"*20
            assert cpu.reg_read(reg.UC_ARM_REG_CPSR)&32
        else:
            assert not cpu.reg_read(reg.UC_ARM_REG_CPSR)&32
            actual=[cpu.reg_read(r) for r in (reg.UC_ARM_REG_R0,reg.UC_ARM_REG_R1,reg.UC_ARM_REG_R2,reg.UC_ARM_REG_R3)]
            assert actual==[seed,record+member,record+0xfc,record+0x10c]
            assert struct.unpack("<5I",cpu.mem_read(stack,20))==(*words,seed+5)
        print(selector,hex(seed),hex(target),"PASS")
```
