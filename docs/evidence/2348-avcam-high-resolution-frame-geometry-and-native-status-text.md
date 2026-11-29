# E2348 — High-resolution frame geometry and native status text

The original EC high-resolution owner `0x63bb94a4` supplies its geometry calculation's actual return to the single `job_SB_ConvZpdHiResFrame` diagnostic. E2295 and E2307 establish the owner's photographic context. The previous tag note located the calls and the format, leaving their numerical and rendering behavior open.

## Original builder and local geometry

Two original windows begin at the ten-word builder BL. The window at `0x63bb9608` builds at SP+0xbc0 and invokes the calculation at `0x63bb9616` with output at SP+0xbe8. A second original caller starts at `0x63b650f2`, builds at SP+0xb4, invokes the same calculation at `0x63b650fa` with output at SP+0x8c, then stops at its native return PC `0x63b650fe`. In both windows the fixtures supply the actual builder input registers and seven stack operands at the original BL, and neither the packed record nor the calculated status is provided by the fixture.

The 38-byte entry `0x63db8530` writes r1, r2 and r3 followed by seven incoming stack words in exact order to the aligned ten-word destination. It returns the destination in r0. The two caller layouts and four direct calls verify every word, the original source stack words and the destination guards. Direct calls also verify restored SP and preserved registers. The contract covers a destination disjoint from the source stack operands. Aliasing those operands would require a separate contract.

The 504-byte entry `0x63db5ca2` computes the origin, extent, and reciprocal on both axes. Each tested record has nonnull aligned pointers, positive divisors, a positive scaled extent, nonnegative origins and deltas, and intermediate products that fit signed words. For one axis, let `s` be the positive divisor from the built record, `t` the scale word from that record, `d` the positive image dimension from the descriptor, `b` its base origin, and `j` the positive halfword reference extent. Given a crop/reference origin delta `c` and crop extent `w`, define rounded positive division `R(n,k) = floor((n + floor(k/2))/k)`. The verified fields are

```text
origin      = R(t × R(d × c, j), s) + R(b × t, s)
extent      = R(d × R(t × w, j), s)
reciprocal  = R(65536, extent)
```

The output contains two copied words followed by the two origins, two extents, two reciprocals and two halfword minimum extents converted to words with one subtracted. Original store order writes both minimum fields before calculated coordinates. Three asymmetric profiles vary descriptor dimensions independently of builder divisors on both axes. The tested positive minimum of one on either axis produces a computed zero for that field and status 8. With both minimum extents above one, each tested valid profile returns zero. The earlier status paths and broader numerical declarations remain outside the admitted replay.

## Native report decision and scope

The first window continues through the real CBZ at `0x63bb961c`. A zero result skips the report and stops at `0x63bb962a`. An actual 8 is passed in r1, and the stock formatter renders `EC: [job_SB_ConvZpdHiResFrame] ERR_SETINFO: 8` followed by NUL. The probe checks the full zero-filled 129-byte buffer and stops at `0x6393f794` before the first consumer instruction.

Each extraction verifies four native direct builder returns and 40 native geometry returns across two original caller windows. The reporting window has 12 stock formatted results and eight quiet branches. Each case checks ordered typed stores and exact geometry output against a separate arithmetic oracle.

The one-format S9R tag advances from LOCATED to DECOMPILED. The exact builder advances from UNMAPPED to SPEC_READY for the disjoint record contract. The exact geometry entry advances from UNMAPPED to LOCATED for the observed positive local calculation. Prior mentions of the two children in the tag note did not grade them. The enclosing functions receive no grade. Earlier input production, downstream operations, physical imaging and report delivery remain open.

## Reproduction

Run with Python assertions, Unicorn 2.1.4 and Capstone 5.0.7 binding (5.0.9 distribution). Save both Python fences together and run from the repository root using the corrected 58,144-entry index. Both independent ILCE-6400 v2.00 extractions contain the 16,674,456-byte stock ORIL at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 409cfb94
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 409cfb94
```

The matching receipts have SHA-256 `7ed724b454acd1c80795efcf332df8f22790870df56c2a1ad5d515f0310b84b5`.

### verify.py

```python
"""Replay two ordinary high-resolution geometry decisions through their original callsite."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START,BUILDER,GEOMETRY=0x63bb9608,0x63db8530,0x63db5ca2
QUIET,REPORT,FORMAT,READY,HANDOFF=0x63bb962a,0x6393ff0c,0x63abea24,0x6393ff30,0x6393f794
LITERAL=0x63f7a58e
EXPECT=b"EC: [job_SB_ConvZpdHiResFrame] ERR_SETINFO: 8"
STACK,OBJ=0x13000000,0x13006000
SP=STACK+0x1800
SECOND,SECOND_RETURN,DIRECT_RETURN=0x63b650f2,0x63b650fe,0x13005000
LOCALE,INIT=0x643aa2c0,0x6455e6d4
CODE=((START,QUIET),(SECOND,SECOND_RETURN),(BUILDER,0x63db8556),(GEOMETRY,0x63db5e9a),
      (0x635d9b28,0x635da022),(REPORT,0x6393ff4a))
FORMAT_PAGES=(0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,
              0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63bba000,LITERAL&~4095,LOCALE&~4095,INIT&~4095)
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))


def probe(raw, min_w, min_h, geom, route):
    assert __debug__ and sha256(raw).hexdigest()==SHA
    fmt=EXPECT[:-1]+b"%d\0"
    assert raw[LITERAL-BASE:LITERAL-BASE+len(fmt)]==fmt
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={page for lo,hi in CODE for page in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    execute=pages|set(FORMAT_PAGES)
    for page in execute|set(DATA):
        perm=u.UC_PROT_READ|(u.UC_PROT_EXEC if page in execute else 0)
        if page in (LOCALE&~4095,INIT&~4095):
            perm|=u.UC_PROT_WRITE
        vm.mem_map(page,4096,perm)
        vm.mem_write(page,raw[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,0x4000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*0x4000)
    vm.mem_map(OBJ,4096,u.UC_PROT_READ)
    vm.mem_map(DIRECT_RETURN,4096,u.UC_PROT_EXEC)
    if route=="caller":
        entry,built,output=START,SP+0xbc0,SP+0xbe8
    elif route=="sibling":
        entry,built,output=SECOND,SP+0xb4,SP+0x8c
    else:
        assert route=="direct-builder"
        entry,built,output=BUILDER,SP+0x200,SP+0x300
    assert (built+40<=output or output+40<=built) and min(built,output)>SP+28

    dx,dy,xorigin,yorigin,w,h,ref_w,ref_h,sw,sh,ux,uy,dw,dh=geom
    cw,ch=OBJ+0x20,OBJ+0x40
    ref=OBJ+0x60
    args=(OBJ,sw,sh,cw,ref,ch,11,13,ux,uy)
    vm.mem_write(OBJ,pack("<4I",xorigin,yorigin,dw,dh))
    vm.mem_write(cw,pack("<4H",0,0,min_w,min_h))
    vm.mem_write(ref,pack("<4H",1,2,ref_w,ref_h))
    vm.mem_write(ch,pack("<4H",1+dx,2+dy,w,h))
    vm.mem_write(SP,pack("<7I",*args[3:]))
    for reg,val in zip(R,(built,*args[:3]),strict=False):
        vm.reg_write(reg,val)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,DIRECT_RETURN|1)
    saved=tuple(0x7ae90100+i for i in range(4,12))
    for reg,value in zip(R[4:12],saved,strict=True):
        vm.reg_write(reg,value)
    half=lambda n:n//2
    x=(ux*((dw*dx+half(ref_w))//ref_w)+half(sw))//sw+(xorigin*ux+half(sw))//sw
    y=(uy*((dh*dy+half(ref_h))//ref_h)+half(sh))//sh+(yorigin*uy+half(sh))//sh
    out_w=(dw*((ux*w+half(ref_w))//ref_w)+half(sw))//sw
    out_h=(dh*((uy*h+half(ref_h))//ref_h)+half(sh))//sh
    reciprocal_x=(65536+half(out_w))//out_w
    reciprocal_y=(65536+half(out_h))//out_h
    expected=(11,13,x,y,out_w,out_h,reciprocal_x,reciprocal_y,min_w-1,min_h-1)
    status=8 if min_w==1 or min_h==1 else 0
    visited=[]
    stores=[]

    def instruction(cpu,pc,size,_):
        if pc in (QUIET,HANDOFF,SECOND_RETURN,DIRECT_RETURN):
            visited.append(pc)
            if pc==HANDOFF:
                fsp=vm.reg_read(arm.UC_ARM_REG_SP)
                assert [vm.reg_read(r) for r in R[:3]]==[1,fsp,len(EXPECT)]
                assert vm.mem_read(fsp,129)==(EXPECT+b"\0").ljust(129,b"\0")
            vm.emu_stop()
            return
        assert pc&~4095 in FORMAT_PAGES or any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        assert not 0x63db5e76<=pc<0x63db5e92
        if pc in (BUILDER,GEOMETRY,0x63bb961a,REPORT,FORMAT,READY):
            visited.append(pc)
        if pc==GEOMETRY:
            assert vm.mem_read(built,40)==pack("<10I",*args)
            assert [vm.reg_read(r) for r in R[:2]]==[built,output]
        if pc==0x63bb961a:
            assert vm.reg_read(R[0])==status
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        if pc==REPORT:
            assert [vm.reg_read(r) for r in R[:2]]==[LITERAL,status]
        if pc==READY:
            assert vm.reg_read(R[0])==len(EXPECT)

    def write(cpu,kind,a,n,v,_):
        if built<=a<built+40 or output<=a<output+40:
            stores.append((a,n,v&0xffffffff))
        assert any(lo<=a<a+n<=hi for lo,hi in ((SP-4096,SP),(built,built+40),(output,output+40),
                         (LOCALE,LOCALE+54),(INIT,INIT+8))),(hex(a),n)

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    vm.emu_start(entry|1,0,count=40000)
    builder_stores=[(built+4*i,4,value) for i,value in enumerate(args)]
    assert vm.mem_read(built,40)==pack("<10I",*args)
    assert vm.mem_read(SP,28)==pack("<7I",*args[3:])
    if route=="direct-builder":
        assert visited==[BUILDER,DIRECT_RETURN] and stores==builder_stores
        assert vm.reg_read(R[0])==built
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(r) for r in R[4:12])==saved
        assert vm.mem_read(built-8,8)==vm.mem_read(built+40,8)==b"\xa5"*8
        return dict(route=route,fixture=geom,words=(sw,sh,11,13,ux,uy),stop=hex(visited[-1]))
    if route=="caller":
        assert visited==[BUILDER,GEOMETRY,0x63bb961a]+([REPORT,FORMAT,READY,HANDOFF] if status else [QUIET])
    else:
        assert visited==[BUILDER,GEOMETRY,SECOND_RETURN]
        assert vm.reg_read(R[0])==status and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(r) for r in R[4:12])==saved
    assert stores==builder_stores+[(output+4*i,4,expected[i]) for i in (0,1,9,8,2,3,4,5,6,7)]
    assert unpack("<10I",vm.mem_read(output,40))==expected
    lo=min(built,output)
    hi=max(built,output)
    assert vm.mem_read(lo-8,8)==vm.mem_read(hi+40,8)==b"\xa5"*8
    return dict(route=route,minimum=(min_w,min_h),fixture=geom,status=status,output=expected,
                stop=hex(visited[-1]),text=EXPECT.decode() if status and route=="caller" else None)


if __name__=="__main__":
    raw=Path(sys.argv[1]).read_bytes()
    fixtures=((2,2,4,6,12,10,16,16,16,16,16,16,16,16),(3,5,2,7,13,12,17,19,24,28,12,18,33,41))
    fixtures+=((7,8,3,5,26,19,34,29,31,22,16,23,27,35),(1,0,0,4,15,21,23,31,12,21,11,13,19,23))
    cases=[probe(raw,w,h,g,route) for (w,h),g,route in
           product(((1,1),(1,2),(2,1),(2,2),(17,23)),fixtures,("caller","sibling"))]
    cases.extend(probe(raw,2,2,g,"direct-builder") for g in fixtures)
    print(json.dumps(dict(image_sha256=SHA,cases=cases),sort_keys=True))
```

### membership.py

```python
"""Authenticate the two exact numerical entries and the canonical S9R report."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BUILDER, EXPECT, GEOMETRY, LITERAL, REPORT, SHA

REFS=("edd7be1f","409cfb94")
TAG="job_SB_ConvZpdHiResFrame"
SHARD="docs/avcam-map/shards/S9R_residue.json"
ROWS={BUILDER:(38,(0x63b650f2,0x63bb9608)),GEOMETRY:(504,(0x63b650fa,0x63bb9616))}
OWNERS=(0x63b64d08,0x63bb94a4)


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def verify(raw,index,refs):
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    fmt=EXPECT[:-1]+b"%d\0"
    assert raw[LITERAL-BASE:LITERAL-BASE+len(fmt)]==fmt and raw.count(b"["+TAG.encode()+b"]")==1
    assert 0x63bb9626+unpack_from("<i",raw,0x63bba08c-BASE)[0]==LITERAL
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return i.mnemonic,i.op_str
    assert op(0x63bb961a)==("mov","r1, r0")
    assert op(0x63bb961c)==("cbz","r0, #0x63bb962a")
    assert op(0x63bb9622)==("add","r0, pc") and op(0x63bb9624)==("bl",f"#{REPORT:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,(size,sites) in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall()==[(site,owner,"bl") for site,owner in zip(sites,OWNERS,strict=True)]
            assert all(op(site)==("bl",f"#{va:#x}") for site in sites)
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for kind in ("leaf-functions","setting-functions"):
            rows=git("show",f"{commit}:docs/avcam-map/{kind}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in rows)
        shard=json.loads(git("show",f"{commit}:{SHARD}"))
        item,=[row for row in shard["items"]["tags"] if row["tag"]==TAG]
        assert item["state"]=="LOCATED" and item["strings"]==1
        assert "Not established: what the two callees" in item["notes"]
        for va in ROWS:
            hits=git("grep","-il",f"{va:x}",commit,"--","docs/evidence","docs/avcam-map","docs/map/sources")
            assert hits.splitlines()==[f"{commit}:{SHARD}"] and f"{va:x}" in item["notes"]
        audited.append(commit)
    return dict(image=SHA,functions={hex(va):n for va,(n,_) in ROWS.items()},tag=TAG,refs=audited)


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
