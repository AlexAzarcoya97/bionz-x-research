# E2351 — Paired high-resolution exposure grid reductions

The original 210-byte S9R entry `0x63bb872c` reduces two exposure sample planes. Its corrected-index BL at `0x63bbb380` belongs to the original `job_SB_HiResMapDvCalc` owner `0x63bb94a4`, documented in E2295 and E2307. The caller passes its private record in r0 from r4. It captures the result in r8 at `0x63bbb384`. The replay of this caller runs from `0x63bbb37e` through that capture and stops at `0x63bbb386`. Later instructions can substitute another value before storing record +0x288. The first return is therefore an input to that selection.

## Native reduction and publication

The stock PIC base `0x645a21e4` resolves slots `0x645acbf8`, `0x645a3558` and `0x645a5510` to the sample root `0x644497a4`, the weight root `0x6444d000`, and the publication halfword `0x644496a2`. The caller also contains a conditional read of the publication slot at `0x63bbb3cc..0x63bbb3ce`. The replay verifies the actual publication store and stops before that later read.

Let x and y be the unsigned bytes at input offsets +0x260 and +0x261, and `q = 48y + x`. The window covers 17 rows and 21 columns, with `i = 48r + c` for row r and column c. Let A and B denote unsigned halfword planes at sample-root offsets +0x169c and +0x0b5c, and W the byte plane at weight-root offset +0x05a0. The original computes

```text
N = Σ W[i]
P = Σ (A[q+i] × W[i])
Q = Σ (B[q+i] × W[q+i])
```

For positive N, each of the two original unsigned divider calls gets N as the divisor. The numerators are the low 32 bits of `P + floor(N/2)` and `Q + floor(N/2)`. The first quotient returns its low halfword in r0. The second quotient's low halfword is stored through the stock publication slot. The second plane therefore uses shifted weights but shares the first weight sum as a denominator. With N equal to zero, the original calls neither divider, writes zero to the publication halfword and returns the halfword at sample-root +0x1c6a. The fixture tests its packaged initial zero and a separate staged nonzero value.

The admitted replay uses private aligned planes addressed through the stock slots, with the grid footprint fitting both planes and all prepared memory disjoint from the publication halfword. It does not assume the stock data buffers represent the live values. Both extractions reproduce 50 native direct returns and 50 native caller windows. The cases include 80 positive normalizers, 20 zero normalizers (16 with nonzero shifted weights), 72 differing weight windows, 22 half-tie cases, 10 low-word wrap cases and 12 halfword narrowing cases. Counts overlap. The harness verifies exactly 357 original cell visits per case, the complete divider arguments, the sole typed publication store, SP restoration, neighboring bytes and the preserved registers.

The exact S9R entry advances from UNMAPPED to SPEC_READY for this local numerical contract. The bounded replay does not determine earlier production of the private sample fields or final selection of the later caller result. No caller or dependency receives additional credit.

## Reproduction

Use Python assertions, Unicorn 2.1.4 and Capstone 5.0.7 binding (5.0.9 distribution). Run from the repository root with both Python fences in the same directory. Verification uses the SHA-pinned public E1858 replay fence and membership uses the corrected 58,144-entry index. With the refreshed tracker, use the index rebuilt by the E4000-aware tools from the same stock ORIL. Membership checks the historical refs and the refreshed trunk and parent, including both DAG ledgers where present. Both stock ILCE-6400 v2.00 extractions are 16,674,456-byte ORILs at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 18c2d04c db7386ce cb518d61
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 18c2d04c db7386ce cb518d61
```

The matching receipts have SHA-256 `57fee2527d4521135e3f088389c3654cecd82220bd27c7cfc9e357ee78ff412f`.

### verify.py

```python
"""Verify the stock paired 17-by-21 exposure reductions and the true caller window."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, pack_into, unpack_from

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,CALLER,STOP=0x63bb872c,0x63bbb37e,0x63bbb386
ROOT,WEIGHTS,PUBLISH=0x644497a4,0x6444d000,0x644496a2
SLOTS=(0x645acbf8,0x645a3558,0x645a5510)
A,B,W=ROOT+0x169c,ROOT+0xb5c,WEIGHTS+0x5a0
FALLBACK=ROOT+0x1c6a
STRIDE,ROWS,COLS=48,17,21
MASK=0xffffffff


def authenticate(raw):
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    def word(a):
        return unpack_from("<I",raw,a-BASE)[0]
    pic=0x63bb8740+word(0x63bb87e8)
    assert pic==0x645a21e4
    assert tuple(pic+word(a) for a in (0x63bb87ec,0x63bb87f0,0x63bb87f4))==SLOTS
    assert tuple(map(word,SLOTS))==(ROOT,WEIGHTS,PUBLISH)


def harness():
    path=Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    source,=re.findall(r"^### replay.py\n\n```python\n(.*?)^```",path.read_text(),re.M|re.S)
    assert sha256(source.encode()).hexdigest()=="0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    env={"__name__":"e1858_replay"}
    exec(compile(source,str(path),"exec"),env)
    return env


def verify(h):
    authenticate(h["DATA"])
    src=h["A"]
    bank_size=STRIDE*29
    assert B+2*bank_size<A
    original=((0x63bb87e8,0x63bb87f8),*((slot,slot+4) for slot in SLOTS))
    readonly=((src+0x260,src+0x262),(A,A+2*bank_size),(B,B+2*bank_size),(W,W+bank_size))
    scratch=((PUBLISH-4,PUBLISH+6),)
    transcript=sha256()
    counters=dict(direct=0,caller=0,zero=0,positive=0,independent=0,
                  half_tie=0,wrapped=0,narrowed=0,zero_with_second=0)
    for route,(x,y),profile in product(("direct","caller"),((0,0),(1,1),(12,5),(21,0),(27,12)),
                                       range(10)):
        assert x+COLS<=STRIDE and y+ROWS<=29
        indices=[r*STRIDE+c for r in range(ROWS) for c in range(COLS)]
        displacement=y*STRIDE+x
        first=[(i*37+13)%65536 for i in range(bank_size)]
        second=[(i*101+124)%65536 for i in range(bank_size)]
        weights=bytearray((i*29+(i//STRIDE)*11)%251 for i in range(bank_size))
        if profile in (0,9):
            for i in indices:
                weights[i]=0
        elif profile==1:
            weights[:]=bytes([255])*bank_size
            first[:]=[65535]*bank_size
            second[:]=[65534]*bank_size
        elif profile in (2,3,4,5):
            weights[:]=bytes(bank_size)
            weights[0]=1 if profile in (2,4,5) else 2
            weights[1]=1
            first[0],first[1]=1,2
            if displacement and profile in (4,5):
                weights[displacement+4]=255
                second[displacement+4]=65535 if profile==4 else 1
        elif profile==6:
            for i in indices:
                weights[i]=1
        fallback=unpack_from("<H",h["DATA"],FALLBACK-BASE)[0] if profile==9 else 0xb975
        first[(FALLBACK-A)//2]=fallback
        weights_a=[weights[i] for i in indices]
        weights_b=[weights[i+displacement] for i in indices]
        norm=sum(weights_a)
        summed_a=sum(first[i+displacement]*w for i,w in zip(indices,weights_a,strict=True))
        summed_b=sum(second[i+displacement]*w for i,w in zip(indices,weights_b,strict=True))
        numerators=(summed_a+norm//2,summed_b+norm//2)
        quotients=tuple((n&MASK)//norm for n in numerators) if norm else (fallback,0)
        ret,pub=(q&0xffff for q in quotients)
        code=((ENTRY,0x63bb87e8),h["UDIV"])
        regs={r:0x14522000+r for r in range(4,12)}
        regs[0 if route=="direct" else 4]=src
        if route=="caller":
            code+=((CALLER,STOP),)
        entry,stop=(ENTRY,h["RET"]) if route=="direct" else (CALLER,STOP)
        outcome,writes,calls,pcs,after,saved=h["replay"](
            entry,regs,code,readonly=readonly,original=original,scratch=scratch,
            staged=((src+0x260,bytes([x,y])),(A,pack(f"<{bank_size}H",*first)),
                    (B,pack(f"<{bank_size}H",*second)),(W,weights),(PUBLISH-4,b"\xa5"*10)),
            stop=stop,limit=20000,stack_bytes=64,calls=(ENTRY,h["UDIV"][0]))
        assert pcs.count(0x63bb8762)==ROWS*COLS
        assert [(pc,args[0]) for pc,args in calls[:1]]==[(ENTRY,src)]
        actual_divides=[(pc,args[:2]) for pc,args in calls[1:]]
        expected_divides=[(h["UDIV"][0],(n&MASK,norm)) for n in numerators] if norm else []
        assert actual_divides==expected_divides
        assert outcome==ret and writes==[(PUBLISH,2,pub)]
        assert after==[b"\xa5"*4+pack("<H",pub)+b"\xa5"*4]
        if route=="caller":
            regs[8]=ret
        assert saved[4:12]==tuple(regs[r] for r in range(4,12))
        counters[route]+=1
        counters["zero" if not norm else "positive"]+=1
        counters["zero_with_second"]+=not norm and any(weights_b)
        counters["independent"]+=weights_a!=weights_b
        counters["half_tie"]+=bool(norm and norm%2==0 and (summed_a%norm==norm//2 or summed_b%norm==norm//2))
        counters["wrapped"]+=max(numerators)>MASK
        counters["narrowed"]+=max(quotients)>0xffff
        transcript.update(repr((route,x,y,profile,norm,numerators,ret,pub)).encode())
    assert all(counters.values()),counters
    return dict(image_sha256=SHA,counts=counters,trace_sha256=transcript.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(harness()),sort_keys=True))
```

### membership.py

```python
"""Authenticate the indexed reduction and named original exposure caller."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CALLER, ENTRY, SHA, SLOTS, authenticate

REFS=("edd7be1f","18c2d04c","db7386ce","cb518d61")
FRESH="db7386ce78fd545f16ca8659bc651ccf6e9132a6"
DAG_LEDGERS=("dag-functions-1","dag-functions-2")
OWNER=0x63bb94a4


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def verify(raw,index,refs):
    authenticate(raw)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return i.mnemonic,i.op_str
    assert op(CALLER)==("mov","r0, r4") and op(CALLER+2)==("bl",f"#{ENTRY:#x}")
    assert op(0x63bbb384)==("mov","r8, r0")
    assert op(0x63bbb3b4)==("strh.w","r8, [r4, #0x288]")
    assert op(0x63bbb3cc)==("ldr","r3, [r6, r3]")
    assert op(0x63bbb3ce)==("ldrh.w","r8, [r3]")
    assert 0x645a21e4+unpack_from("<I",raw,0x63bbb528-BASE)[0]==SLOTS[2]
    for pc in (0x63bb87d0,0x63bb87dc):
        assert op(pc)==("bl","#0x635d9b28")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (210,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (CALLER+2,OWNER,"bl")]
        text,=db.execute("select text from string_ref join string on string.va=string_va "
                         "where function_va=? and string_va=0x63f7a5bd",(OWNER,)).fetchone()
        assert "job_SB_HiResMapDvCalc" in text
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        fresh=subprocess.run(["git","merge-base","--is-ancestor",FRESH,commit]).returncode
        assert fresh in (0,1)
        ledgers=("leaf-functions","setting-functions",*DAG_LEDGERS) if fresh==0 else ("leaf-functions","setting-functions")
        for ledger in ledgers:
            lines=git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in lines)
            assert all(f"{ENTRY:x}" not in line.lower() for line in lines)
        hits=subprocess.run(["git","grep","-il",f"{ENTRY:x}",commit,"--","docs/evidence",
                             "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
        assert "0x63bb94a4" in git("show",f"{commit}:docs/evidence/2295-avcam-high-resolution-exposure-ratios-and-codes.md")
        audited.append(commit)
    return dict(image=SHA,domain="9R",index_size=210,refs=audited)


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
