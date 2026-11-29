# E2359 — High-resolution fitting-grid table conversion

The stock 456-byte S9R entry `0x63bb8a9c` converts an ordinary rectangular region of a high-resolution ZPD fitting grid. E2295 anchors the original high-resolution photographic owner `0x63bb94a4`. It calls the table-selection owner `0x63bbe984` at `0x63bb9baa`. The indexed source names `SB_Async/SB_ZpdFittingTbl_IMX284_DMHH.cpp` and `SB_Async/SB_CalcMultiGNo.cpp` identify the table caller and numerical converter independently. The three original argument windows execute their stock pointer selection and BLs at `0x63bbe9a8`, `0x63bbe9ce` and `0x63bbe9f2`. The first and third resolve stock slot `0x645a528c` to source `0x63e7d33c`. The second resolves slot `0x645a96e4` to source `0x63e7de7c`. Each window stops immediately after the converter's original return. The earlier mode selection is established statically. Its inputs and downstream path remain outside the replay.

## Fitting-cell transformation

The aligned private fitting data use a stride of 48 cells. The admitted rectangle has positive width and height, nonnegative x and y, x+width at most 48 and y+height at most 30. The original code visits indices `i = 48r + c` for rows y through y+height−1 and columns x through x+width−1, retaining the original row origins. Out-of-range paths at the two bounds can report a diagnostic and are outside this numerical contract.

The converter resolves stock slot `0x645aae8c` to root `0x643fd704`. For each ordinary unsigned input halfword, it uses `k = min(input, 424)` to read three indexed unsigned halfwords from fitting tables at root +0x3840, +0x3b92 and +0x3ee4. The results go to three halfword planes at root +0, +0x0b40 and +0x1680 respectively. The mask plane contains one byte per cell at root +0x21c0. The comparison uses the second table result and the unsigned threshold at root +0x48da.

| Input cell | Original writes |
| --- | --- |
| Ordinary code | Write the first and second halfwords, clear the mask byte, set it to 255 if the second halfword is at or below the threshold, then write the third halfword. |
| `0xfffe` | Write 0x7fff to the first plane, 0xffff to the third and second planes in that order, and zero to the mask. |
| `0xffff` | Preserve all four destination fields. |

The full rectangular result is independent of old contents except for preserved cells. After the loop the function stores the number of ordinary threshold matches as a halfword at root +0x48f0. Its observed r0 at return is y+height, the ending row index. Only the count field is used here to characterize the match result. The fixtures stage independent coefficient tables at the verified addresses and source values at the selected original addresses. No live producer or stock runtime contents are inferred.

Each extraction verifies 24 direct native returns and 24 original caller windows from each of the three sites. Across 42,960 visited cells the original paths include 2,844 capped ordinary inputs, 11,960 preserve sentinels, 11,964 replace sentinels, 7,222 threshold matches, and seven exact threshold ties. The verifier checks allowlisted read domains, call arguments, the full ordered write sequence, complete output planes, preserved registers and restored SP. Fixtures include a shifted origin and both inclusive rectangle limits. The exact S9R entry advances from UNMAPPED to SPEC_READY for this positive fitting-rectangle contract. No caller or reporter receives a grade.

## Reproduction

Use Python assertions, Unicorn 2.1.4 and Capstone 5.0.7 binding (5.0.9 distribution). Save the two Python fences together and run from the repository root. The replay reuses the SHA-pinned E1858 numerical harness. Membership uses the refreshed 58,144-entry SQLite index and checks all four authored function ledgers. Both independent ILCE-6400 v2.00 extracts contain the 16,674,456-byte stock ORIL at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" db7386ce c40a5ba5
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" db7386ce c40a5ba5
```

The identical receipts have SHA-256 `9317f6cf9434606336ff313bfe100ae68a76601b8842921b847c143cee2c671b`.

### verify.py

```python
"""Replay the original nominal high-resolution exposure-grid conversion."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, unpack_from

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY=0x63bb8a9c
PIC,ROOT=0x645a21e4,0x643fd704
CASES=((0x63bbe99c,0x63bbe9ac,0x63bbea14,0x645a528c,0x63e7d33c),
       (0x63bbe9c2,0x63bbe9d2,0x63bbea20,0x645a96e4,0x63e7de7c),
       (0x63bbe9e6,0x63bbe9f6,0x63bbea14,0x645a528c,0x63e7d33c))
STRIDE,ROWS=48,30
CELLS=STRIDE*ROWS
PLANES=(ROOT,ROOT+0xb40,ROOT+0x1680,ROOT+0x21c0)
TABLES=(ROOT+0x3840,ROOT+0x3b92,ROOT+0x3ee4)
THRESHOLD,COUNT=ROOT+0x48da,ROOT+0x48f0


def authenticate(data):
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    def word(a):
        return unpack_from("<I",data,a-BASE)[0]
    assert 0x63bb8ab0+word(0x63bb8c10)==PIC
    slot=PIC+word(0x63bb8c24)
    assert slot==0x645aae8c and word(slot)==ROOT
    for _,_,literal,pointer,address in CASES:
        assert PIC+word(literal)==pointer and word(pointer)==address


def harness():
    path=Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    source,=re.findall(r"^### replay.py\n\n```python\n(.*?)^```",path.read_text(),re.M|re.S)
    assert sha256(source.encode()).hexdigest()=="0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    env={"__name__":"e1858_replay"}
    exec(compile(source,str(path),"exec"),env)
    return env


def verify(h):
    authenticate(h["DATA"])
    sp=h["SP"]
    scratch=tuple((p,p+CELLS*size) for p,size in zip(PLANES,(2,2,2,1),strict=True))+((COUNT-4,COUNT+6),)
    common=((0x63bb8c10,0x63bb8c28),(0x645aae8c,0x645aae90))
    digest=sha256()
    stats=Counter()
    for route,(x,y,width,height),profile in product(range(4),((0,0,1,1),(0,0,8,3),(7,5,13,11),
                              (2,0,44,30),(2,4,46,26),(47,29,1,1)),range(4)):
        assert 0<=x<x+width<=48 and 0<=y<y+height<=30
        seed=[0xffff]*CELLS
        for row,col in product(range(ROWS),range(STRIDE)):
            i=row*STRIDE+col
            ordinary=(i*7+23)%425
            seed[i]=(ordinary if profile==0 else
                (0xfffe,0xffff,424,425,65533,0,1,ordinary)[i%8] if profile==1 else
                (0xfffe if profile==2 else 0xffff))
        tables=tuple(tuple((k+s)*(a+7)+b for k in range(425))
                     for s,a,b in ((3,12,17),(1,9,780),(6,25,73)))
        threshold=(0,1080,3020,65535)[(route+profile)%4]
        expected=[bytearray(b"\xa5"*(hi-lo)) for lo,hi in scratch]
        staged=tuple((p,bytes(buf)) for (p,_),buf in zip(scratch,expected,strict=True))
        route_scratch=scratch
        code=((ENTRY,0x63bb8c0e),)
        regs={i:0x79ca0000+i for i in range(4,12)}
        original=common
        writes=[]
        if route:
            entry,stop,literal,slot,src=CASES[route-1]
            code+=((entry,stop),)
            original+=((literal,literal+4),(slot,slot+4))
            route_scratch+=((sp,sp+4),)
            expected.append(bytearray(pack("<I",src)))
            writes.append((sp,4,src))
            regs.update({1:y,4:height,5:width,6:PIC,7:x})
        else:
            entry,stop,src=ENTRY,h["RET"],h["A"]
            regs.update({0:x,1:y,2:width,3:height})
        prepared=((src,pack(f"<{CELLS}H",*seed)),(THRESHOLD,pack("<H",threshold)),
                  *((a,pack("<425H",*t)) for a,t in zip(TABLES,tables,strict=True)))
        if not route:
            prepared+=((sp,pack("<I",src)),)
        hit=0
        for row,col in product(range(y,y+height),range(x,x+width)):
            i=row*STRIDE+col
            token=seed[i]
            if token==0xffff:
                stats["preserve_sentinel"]+=1
                continue
            if token==0xfffe:
                stats["replace_sentinel"]+=1
                cells=((0,0x7fff),(2,0xffff),(1,0xffff),(3,0))
            else:
                k=min(token,424)
                values=tuple(t[k] for t in tables)
                on=values[1]<=threshold
                hit+=on
                stats["threshold_equal"]+=values[1]==threshold
                stats["capped"]+=token>424
                cells=((0,values[0]),(1,values[1]),(3,0))+(((3,255),) if on else ())+((2,values[2]),)
            for p,value in cells:
                step=1 if p==3 else 2
                offset=i*step
                writes.append((PLANES[p]+offset,step,value))
                expected[p][offset:offset+step]=value.to_bytes(step,"little")
        expected[4][4:6]=pack("<H",hit)
        writes.append((COUNT,2,hit))
        ret,seen,calls,pcs,output,saved=h["replay"](
            entry,regs,code,readonly=tuple((a,a+len(data)) for a,data in prepared),
            scratch=route_scratch,original=original,staged=(*prepared,*staged),
            stop=stop,limit=85000,stack_bytes=80,calls=(ENTRY,))
        assert calls==[(ENTRY,(x,y,width,height))]
        assert ret==y+height and saved[4:12]==tuple(regs[i] for i in range(4,12)),(ret,saved,regs,route,x,y,width,height,profile)
        assert pcs.count(0x63bb8b34)==width*height
        assert seen==writes and output==expected,(route,x,y,width,height,profile)
        stats["direct" if not route else f"caller_{route}"]+=1
        stats["cells"]+=width*height
        stats["marked"]+=hit
        digest.update(repr((route,x,y,width,height,profile,ret,hit,seen)).encode())
    return dict(image_sha256=SHA,counts=dict(stats),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(harness()),sort_keys=True))
```

### membership.py

```python
"""Authenticate the original fitting-grid entry, three callers and prior rows."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CASES, ENTRY, SHA, authenticate

REFS=("db7386ce","c40a5ba5")
OWNER=0x63bbe984
HIGH_RES=0x63bb94a4
LEDGERS=("dag-functions-1","dag-functions-2","leaf-functions","setting-functions")


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def verify(raw,index,refs):
    authenticate(raw)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return i.mnemonic,i.op_str
    edges=[(stop-4,OWNER,"bl") for _,stop,_,_,_ in CASES]
    assert all(op(site)==("bl",f"#{ENTRY:#x}") for site,_,_ in edges)
    assert op(0x63bb9baa)==("bl",f"#{OWNER:#x}")
    assert op(0x63bb8aca)==op(0x63bb8ae6)==("bl","#0x6393ff0c")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (456,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==edges
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(OWNER,)).fetchall()==[
            (0x63bb9baa,HIGH_RES,"bl")]
        for va,site,label in ((OWNER,0x63bbe9bc,"SB_Async/SB_ZpdFittingTbl_IMX284_DMHH.cpp"),
                              (ENTRY,0x63bb8ac8,"SB_Async/SB_CalcMultiGNo.cpp")):
            assert db.execute("select text from string_ref join string on string.va=string_va "
                              "where function_va=? and site_va=?",(va,site)).fetchall()==[(label,)]
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for ledger in LEDGERS:
            lines=git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in lines)
            assert all(f"{ENTRY:x}" not in line.lower() for line in lines)
        hits=subprocess.run(["git","grep","-il",f"{ENTRY:x}",commit,"--","docs/evidence",
                             "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
        assert "0x63bb94a4" in git("show",f"{commit}:docs/evidence/2295-avcam-high-resolution-exposure-ratios-and-codes.md")
        audited.append(commit)
    return dict(image=SHA,domain="9R",index_size=456,refs=audited)


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
