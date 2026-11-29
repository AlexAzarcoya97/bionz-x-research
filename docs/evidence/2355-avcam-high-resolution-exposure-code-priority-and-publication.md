# E2355 — High-resolution exposure code priority and publication

The exact 256-byte S9R entry `0x63bb862c` reads three exposure halfwords and publishes a selected code and three calibrated values. E1938 and E2129 document other exposure arithmetic in its original EC SRP caller `0x63bbd08c`. That caller writes the three input halfwords at +0x206, +0x208 and +0x20a before BL `0x63bbd5b8`. The separate replay window begins at `0x63bbd5b0`, with two halfwords already prepared, the last value in r0, the record in r4 and the companion record in sl. The original instructions publish the last halfword, assemble the two pointer arguments, call the numerical routine, and reach `0x63bbd5bc` before another call.

## Priority and fixed-point output

The packaged PIC base `0x645a21e4` resolves slots `0x645a71c0`, `0x645a3504` and `0x645a62ac` to private replay records rooted at `0x64423e08`, `0x6442feb0` and `0x643e2d98`. The first two roots hold gate bytes at +0x70 and +0x1c. The third holds the published result. The following rules apply in order and stop at the first matching row.

| Condition | Code |
| --- | ---: |
| Calibration gate byte equals zero | 9 |
| Input word +0x208 is zero | 3 |
| Companion byte +0x106 equals one | 5 |
| Companion byte +0xf1 equals one | 2 for calibration gate one, otherwise 1 |
| Companion byte +0xf2 equals one | 4 |
| Companion byte +0xf8 equals one | 6 |
| Input byte +0x2c2 equals one | 8 |
| Mode in the selected range below | 7 |
| Otherwise | 0 |

When the second root's gate byte equals one, the last test uses unsigned input byte +0xac in the inclusive range 4–17. Otherwise it uses the full unsigned input word +0x58 in range 18–23. The earlier word-zero test at +0x208 covers both upper input halfwords. Fixtures with a zero middle halfword and nonzero high halfword distinguish it from a halfword test.

The original writes the selected byte at +0x204. Each nonzero input halfword `v` takes its own original BL to the fixed-point child `0x63db5588`. For these unsigned inputs the returned value is `min(10208, 8v + 1024 + (v < 384))`. This follows from the original signed shift of `(v−384) × 256` with a bias of 47 below 384 and 16 otherwise. Each zero bypasses the child and produces zero. The three calibrated halfwords go to +0x20c, +0x20e and +0x210. The last calibrated value remains in r0 at return. The separate publication writes the selected byte at +0x122, the three raw halfwords at +0x124 through +0x128, and the middle and high calibrated halfwords at +0x12a and +0x12c.

Each stock extraction verifies 446 direct returns and 446 original caller windows. Simultaneous gate settings verify all ten priorities, the exact-one checks, and the two inclusive mode ranges with full-width boundary controls. The fixture set includes 2,036 true conversion calls, 512 saturated cases among those calls, and 128 zero-middle/nonzero-high cases. The replay checks the original child arguments, all ordered typed writes, unchanged neighboring bytes, SP restoration and preserved registers. Gate and value fields are prepared in private records. Earlier producers and later selection consequences remain outside scope.

The single exact S9R entry advances from UNMAPPED to SPEC_READY for this local numerical contract. The independently bounded child is an original BL target without an exact corrected-index row, and receives no grade. The caller receives no new grade.

## Reproduction

Run from the repository root with Python assertions, Unicorn 2.1.4 and Capstone 5.0.7 binding (5.0.9 distribution). Save the two Python fences together. Verification uses the SHA-pinned original E1858 replay fence and membership uses the refreshed 58,144-function SQLite index and all four authored function ledgers in the pinned revisions. Both independent ILCE-6400 v2.00 stock extractions contain a 16,674,456-byte ORIL at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" db7386ce ae9df95c
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" db7386ce ae9df95c
```

The matching receipts have SHA-256 `d0505422e53de4dd8c7dabbbf2642d7711d0220226227604589ba417ae06b640`.

### verify.py

```python
"""Verify the original high-resolution priority selector and three calibrated codes."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, unpack_from

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,CHILD=0x63bb862c,0x63db5588
CALLER,STOP=0x63bbd5b0,0x63bbd5bc
ROOTS=(0x64423e08,0x6442feb0,0x643e2d98)
SLOTS=(0x645a71c0,0x645a3504,0x645a62ac)


def authenticate(data):
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    def word(a):
        return unpack_from("<I",data,a-BASE)[0]
    pic=0x63bb8638+word(0x63bb871c)
    assert pic==0x645a21e4
    assert tuple(pic+word(a) for a in (0x63bb8720,0x63bb8724,0x63bb8728))==SLOTS
    assert tuple(map(word,SLOTS))==ROOTS


def harness():
    path=Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    source,=re.findall(r"^### replay.py\n\n```python\n(.*?)^```",path.read_text(),re.M|re.S)
    assert sha256(source.encode()).hexdigest()=="0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    env={"__name__":"e1858_replay"}
    exec(compile(source,str(path),"exec"),env)
    return env


def verify(h):
    authenticate(h["DATA"])
    src,flags=h["A"],h["B"]
    cal,state,out=ROOTS
    counts=Counter()
    digest=sha256()
    original=((0x63bb871c,0x63bb872c),*((slot,slot+4) for slot in SLOTS))
    local_lower,local_upper=src+0x202,src+0x212
    pub_lower,pub_upper=out+0x120,out+0x12e
    scratch=((local_lower,local_upper),(pub_lower,pub_upper))

    def trial(route,mode,bits,source_gate,byte_mode,word_mode,raw_values):
        low,mid,high=raw_values
        g106,gf1,gf2,gf8,g2c2=bits
        if mode==0:
            selection=9
        elif mid==high==0:
            selection=3
        elif g106==1:
            selection=5
        elif gf1==1:
            selection=2 if mode==1 else 1
        elif gf2==1:
            selection=4
        elif gf8==1:
            selection=6
        elif g2c2==1:
            selection=8
        else:
            selection=7 if (4<=byte_mode<=17 if source_gate==1 else 18<=word_mode<=23) else 0
        converted=tuple(min(10208,8*v+1024+(v<384)) if v else 0 for v in raw_values)
        initial=b"\xa5"*4+pack("<3H",low,mid,high if not route else 0x8c1f)+b"\xa5"*6
        writes=[]
        if route:
            writes.append((src+0x20a,2,high))
        writes.extend([(src+0x204,1,selection),*((src+0x20c+2*i,2,v) for i,v in enumerate(converted)),
                       (out+0x122,1,selection),*((out+0x124+2*i,2,v) for i,v in enumerate(raw_values)),
                       (out+0x12a,2,converted[1]),(out+0x12c,2,converted[2])])
        expected_local=(b"\xa5"*2+bytes([selection,0xa5])+pack("<6H",*raw_values,*converted))
        expected_pub=b"\xa5"*2+bytes([selection,0xa5])+pack("<5H",*raw_values,*converted[1:])
        prepared=((src+0x58,pack("<I",word_mode)),(src+0xac,bytes([byte_mode])),
                  (src+0x2c2,bytes([g2c2])),(flags+0x106,bytes([g106])),
                  (flags+0xf1,bytes([gf1,gf2])),(flags+0xf8,bytes([gf8])),
                  (cal+0x70,bytes([mode])),(state+0x1c,bytes([source_gate])))
        readonly=tuple((a,a+len(b)) for a,b in prepared)
        regs={i:0x80a57000+i for i in range(4,12)}
        regs.update({0:high if route else src,1:flags})
        code=((ENTRY,0x63bb871a),(CHILD,0x63db55ac))
        if route:
            regs.update({4:src,10:flags,1:0x149d2000})
            code+=((CALLER,STOP),)
        entry,stop=(CALLER,STOP) if route else (ENTRY,h["RET"])
        result,seen,calls,_,after,saved=h["replay"](
            entry,regs,code,readonly=readonly,original=original,scratch=scratch,
            staged=(*prepared,(local_lower,initial),(pub_lower,b"\xa5"*(pub_upper-pub_lower))),
            stop=stop,limit=200,stack_bytes=32,calls=(ENTRY,CHILD))
        assert result==converted[-1] and saved[4:12]==tuple(regs[i] for i in range(4,12)),(result,converted,saved,regs,route,mode,bits,raw_values)
        assert calls[0][0]==ENTRY and calls[0][1][:2]==(src,flags)
        assert [(pc,args[0]) for pc,args in calls[1:]]==[(CHILD,v) for v in raw_values if v]
        assert seen==writes and after==[expected_local,expected_pub],(route,selection,seen,after)
        counts["caller_windows" if route else "direct_returns"]+=1
        counts[f"selection_{selection}"]+=1
        counts["converted"]+=sum(bool(v) for v in raw_values)
        counts["positive_saturated"]+=sum(v>=1148 for v in raw_values)
        counts["mid_zero_high_positive"]+=mid==0<high
        digest.update(repr((route,mode,bits,source_gate,byte_mode,word_mode,raw_values,selection,converted)).encode())

    profiles=((0,0,0),(384,0,1),(1147,1148,1149),(383,384,385),(32768,65535,0))
    for i,(mode,bits,raw) in enumerate(product((0,1,2,255),product((0,1),repeat=5),profiles)):
        trial(i%2,mode,bits,1,8,20,raw)
    for route,g,byte_mode,word_mode in product((0,1),(0,1,2),(0,3,4,17,18,255),
                                              (0,17,18,23,24,256+18,0xffffffff)):
        trial(route,1,(2,2,255,2,255),g,byte_mode,word_mode,(3,9,45))
    assert all(counts[f"selection_{n}"] for n in range(10))
    return dict(image_sha256=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(harness()),sort_keys=True))
```

### membership.py

```python
"""Check the exact exposure selector start and prior attribution."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CALLER, CHILD, ENTRY, SHA, STOP, authenticate

REFS=("db7386ce","ae9df95c")
OWNER=0x63bbd08c
LEDGERS=("dag-functions-1","dag-functions-2","leaf-functions","setting-functions")


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def verify(raw,index,refs):
    authenticate(raw)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return i.mnemonic,i.op_str
    assert op(CALLER)==("mov","r1, sl")
    assert op(CALLER+2)==("strh.w","r0, [r4, #0x20a]")
    assert op(0x63bbd5a0)==("strh.w","r3, [r4, #0x206]")
    assert op(0x63bbd5a4)==("strh.w","r2, [r4, #0x208]")
    assert op(0x63bbd5b8)==("bl",f"#{ENTRY:#x}") and op(STOP)==("mov","r0, r4")
    assert op(0x63bb8640)==("ldr.w","r3, [r0, #0x208]")
    assert all(op(pc)==("bl",f"#{CHILD:#x}") for pc in (0x63bb86c4,0x63bb86d2,0x63bb86e0))
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (256,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (0x63bbd5b8,OWNER,"bl")]
        assert db.execute("select size from function where va=?",(CHILD,)).fetchall()==[]
        text,=db.execute("select text from string_ref join string on string.va=string_va "
                         "where function_va=? and string_va=0x63f7a737",(OWNER,)).fetchone()
        assert text=="EC: SRP InfoRam : NULL"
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
        assert "0x63bbd08c" in git("show",f"{commit}:docs/evidence/1938-avcam-reference-exposure-integer-arithmetic.md")
        audited.append(commit)
    return dict(image=SHA,domain="9R",index_size=256,refs=audited)


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
