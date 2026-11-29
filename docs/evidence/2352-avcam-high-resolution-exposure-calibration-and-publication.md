# E2352 — High-resolution exposure calibration and publication

The ILCE-6400 v2.00 stock function `0x63bb8900` has one exact
412-byte S9R denominator row. It has two original BL callers.
BL `0x63bbb418` belongs to the
`job_SB_HiResMapDvCalc` owner `0x63bb94a4` identified by
[E2295](2295-avcam-high-resolution-exposure-ratios-and-codes.md)
and [E2307](2307-avcam-exposure-curve-weight-and-output.md).
BL `0x63bbe446` belongs to `0x63bbe3ac`. This record adds
one `UNMAPPED → SPEC_READY` grade for the local caller-width
numerical contract.

## Local calculation

The function takes a photographic record in r0, measurement in r1,
fallback/ceiling in r2 and destination in r3. The joined caller
loads both scalar inputs as unsigned halfwords. An input measurement
of zero writes only destination byte +0 as zero and returns zero.

For other measurements, the original slot `0x645a8e40` selects
the calibration record `0x6442a168`. Its u8 at +0x66 selects
halfword offsets (+0x18, +0x27e, +0x1a) of the input record when
zero and (+0x12, +0x16, +0x14) otherwise. Sum the selected
triplet modulo 65536 to obtain `reference_sum`. The input
triplet at +0x28, +0x2a and +0x2c gives `measured_sum` by
the same narrowing. Interpret `measured_sum - reference_sum`
as a signed halfword and clamp it to [−4095, 4095] to obtain `d`.
The threshold input `t` is obtained by loading the unsigned
halfword at calibration +8, shifting it left by five, and
keeping the low halfword.

The original E1893 helper returns the logarithm difference
`log = L(measurement) - L(t)`. The independent integer oracle
uses the two packaged logarithm tables and computes their index
by the input's bit length. The fixtures vary the logarithm
selector between 0 and 1. For `d ≠ 0`, native E2104 lookup
takes `a = abs(d) << 8` and returns its stock Q16 factor `F`
from the packaged 512-halfword table. Its index is
`(a >> 7) & 511`, and the factor is
`(65536 + table[index]) << (a >> 16)`. The admitted code range
makes this factor positive.

- Positive `d` selects `min(32767, (F * measurement) >> 16)`
  with an unsigned wide product.
- Negative `d` uses the unsigned quotient
  `((measurement << 16) mod 2^32) // F`. The original reads
  the same factor twice on this path. The caller supplies a u16
  measurement, so this shift discards no bits in the verified
  domain.
- Zero `d` uses the measurement unchanged.

Subtract `t` from the chosen value to obtain signed `residual`.
If the residual is nonnegative, the shared halfword `field`
is the fallback. Otherwise it is the low halfword of
`L(t) - L(-residual)`. A second stock slot at `0x645a7588`
selects the calibration cap halfword at record +0x14. The gain is
the signed halfword interpretation of
`log + min(cap, 8192)`. A nonpositive gain gives corrected
field zero. Gains 1 through 256 scale the signed interpretation
of `field` by gain/256, truncating toward zero and taking the
low halfword. A greater gain retains the unscaled field.
The result is the signed corrected field clamped between zero
and the incoming unsigned fallback.

The original stores in this order:

| Destination | Width in bytes | Value |
| --- | ---: | --- |
| +4, +6, +2, +8 | 2 each | measurement, log, measured sum, reference sum |
| +0xc | 4 | residual |
| +0x10, +0x12, +0x14 | 2 each | field, field, corrected field |
| `0x6443e442` | 2 | low halfword of residual through stock slot `0x645a5ad4` |
| +0x16 | 2 | result |
| +0 | 1 | one for nonzero result, otherwise zero |

## Provenance and replay

The joined window starts at `0x63bbb406`. It primes destination
byte +0 through the stock preindexed record store, loads the
measurement through packaged slot `0x645a5510`, reads the fallback
from r7+0x62, calls the original function, and stops after the BL
returns at `0x63bbb41c`. The replay leaves the original pointer
words and lookup tables intact. It stages the numerical values
behind those pointers in private memory. The second call site is
confirmed statically. Upstream measurement/calibration production
and the later caller publication are outside this evidence.

Each extraction executes 11,784 direct returns and 11,784
joined windows per pass. Both passes verify the writes' final
values and neighboring canaries, all original child arguments,
unchanged input record, restored stack and saved registers, result,
and zero-input behavior. The first pass also compares ordered
store addresses, widths and operands. The second has no memory
callbacks. Neither pass modifies CPSR. Cases distinguish both
banks, both stock logarithm tables, positive/negative/zero
differences, residual sign, clamping, signed scaling, halfword
sum and reference wrap, caller pre-store, and unchanged bytes.

## Reproduction

Use Python with assertions, Unicorn 2.1.4, Capstone 5.0.7 and
the corrected 58,144-row SQLite index. Run from the repository root.
Both packaged ILCE-6400 v2.00 extractions are 16,674,456 bytes at
base `0x635c6000`, with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Membership defaults to `db7386ce` and `cb518d61`. It checks both DAG
ledgers and the leaf and setting ledgers on these revisions.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Twin receipt SHA-256
`8ffbd98508ef8334a6c1d6fc515d3dee23ecf2d697017affec33bda4b379bd0e`.

### verify.py

```python
"""Replay the original high-resolution exposure calibration result."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,START,JOIN=0x63bb8900,0x63bbb406,0x63bbb41c
PIC,SEL,LIMIT,PUB,MEASURE=0x645a21e4,0x6442a168,0x6433c070,0x6443e442,0x644496a2
LOGSEL=0x6441ca68
LOGTABLES=(0x63f7ab7b,0x63f7aa5e)
FACTOR=0x63e69c38
DELTA,EXP,DIV=0x63db50c2,0x63b4d4c0,0x635d9b28
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
RANGES=((ENTRY,0x63bb8a8a),(START,JOIN),(DELTA,0x63db50d6),
        (0x63b4cfa0,0x63b4cfd8),(EXP,0x63b4d4e2),(DIV,0x635da022))
STACK,DATA,STOP=0x20000000,0x20100000,0x20200000
SP=STACK+0x800
INPUT,OUT,ARG=DATA+0x100,DATA+0x500,DATA+0x700
U32=0xffffffff

def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image

def s(value,width):
    base=1<<(width-1)
    return ((value+base)%(base*2))-base

def oracle(image,mode,logsel,saved,alt,ref,measurement,cap,fallback):
    def logarithm(x):
        x=max(1,x)
        k=x.bit_length()-1
        index=((x<<(31-k))>>23)&255
        return 256*k+image[LOGTABLES[logsel]-BASE+index]
    def exp(x):
        index=(x>>7)&511
        exponent=x>>16
        return U32 if exponent>15 else (65536+unpack_from("<H",image,FACTOR-BASE+2*index)[0])<<exponent
    if not measurement:
        return 0,[(0,1,0)],None,[],"zero"
    scale=(ref<<5)&65535
    log=logarithm(measurement)-logarithm(scale)
    calls=[(DELTA,(measurement,scale))]
    measured=sum(saved)&65535
    reference=sum(alt[bool(mode)])&65535
    diff=max(-4095,min(4095,s(measured-reference,16)))
    if diff>0:
        code=diff*256
        calls.append((EXP,(code,)))
        adjusted=min(32767,(exp(code)*measurement)>>16)
        branch="positive"
    elif diff<0:
        code=-diff*256
        factor=exp(code)
        numerator=(measurement<<16)&U32
        calls.extend(((EXP,(code,)),(EXP,(code,)),(DIV,(numerator,factor))))
        adjusted=numerator//factor
        branch="negative"
    else:
        adjusted=measurement
        branch="equal"
    residual=adjusted-scale
    if residual<0:
        primary=(-residual,scale)
        calls.append((DELTA,primary))
        field=logarithm(scale)-logarithm(-residual)
    else:
        field=fallback
    field&=65535
    gain=s((log+min(cap,8192))&65535,16)
    corrected=0 if gain<=0 else (s(field,16)*gain if gain<=256 else None)
    if corrected is None:
        corrected=field
    elif gain>0:
        corrected=(abs(corrected)//256)*(-1 if corrected<0 else 1)
    corrected&=65535
    result=max(0,min(s(corrected,16),fallback))
    writes=[(4,2,measurement&65535),(6,2,log&65535),(2,2,measured),(8,2,reference),
            (12,4,residual&U32),(16,2,field),(18,2,field),(20,2,corrected),
            (PUB-OUT,2,residual&65535),(22,2,result),(0,1,int(result!=0))]
    return result,writes,residual,calls,branch

def run(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    rx={p for a,b in RANGES for p in range(a&~4095,(b+4095)&~4095,4096)}
    ro={x&~4095 for x in (*LOGTABLES,FACTOR,FACTOR+1023,0x645a4798,0x645a8e40,0x645a7588,0x645a5ad4,0x645a5510)}
    rw={x&~4095 for x in (SEL,LIMIT,PUB,MEASURE,LOGSEL)}
    for p in rx|ro|rw:
        assert sum(p in subset for subset in (rx,ro,rw))==1
        mode=u.UC_PROT_READ|(u.UC_PROT_EXEC if p in rx else (u.UC_PROT_WRITE if p in rw else 0))
        vm.mem_map(p,4096,mode)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (STACK,DATA):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    calls=[]
    writes=[]
    current=[]
    path=[]
    joined=False
    def code(cpu,pc,size,_):
        assert any(a<=pc and pc+size<=b for a,b in RANGES if joined or a!=START),hex(pc)
        if pc in (0x63bb898e,0x63bb8992,0x63bb89d6,0x63bb8a0a,0x63bb8a10,
                   0x63bb8a42,0x63bb8a4a,0x63bb8a52,0x63bb8a68):
            path.append(pc)
        if pc==ENTRY:
            current.append(tuple(cpu.reg_read(r) for r in R[:4]))
        if pc in (DELTA,EXP,DIV):
            n=1 if pc==EXP else 2
            calls.append((pc,tuple(cpu.reg_read(r) for r in R[:n])))
    def write(cpu,access,a,n,v,_):
        if SP-160<=a and a+n<=SP:
            return
        assert OUT<=a<a+n<=OUT+24 or (a,n)==(PUB,2),(hex(a),n)
        writes.append((a-OUT,n,v & ((1 << (n*8))-1)))
    vm.hook_add(u.UC_HOOK_CODE,code)
    fixture_params=list(product((0,3),(0,1),(0,1,32,33,500,32767,65535),(0,127,128,1000,2047),
                                (0,256,8193),(0,20,32767,0xffff),
                                (-4096,-4095,-7,0,7,4095,4096)))
    fixture_params.extend((mode,logsel,4242,ref,760,128,bias)
                          for mode,logsel,ref,bias in product((0,3),(0,1),(2048,65535),(-7,0,7)))
    for trace in (True,False):
        hook=vm.hook_add(u.UC_HOOK_MEM_WRITE,write) if trace else None
        digest=sha256()
        counts=Counter()
        for mode,logsel,measurement,ref,cap,fallback,bias in fixture_params:
            saved=(65535,5142,0) if mode else (2113,1492,912)
            measured=sum(saved)&65535
            coeff=(measured-bias)&65535
            sh=(coeff*2//5,coeff//3)
            chosen=(sh[0],sh[1],coeff-sum(sh)) if not mode else (65535,1,coeff)
            alternate=(15,333,2455)
            alt=(alternate,chosen) if mode else (chosen,alternate)
            regs=list(range(0x71100100,0x7110010d))
            buf=bytearray(b"\xa7"*0x300)
            for off,val in zip((0x28,0x2a,0x2c,0x18,0x27e,0x1a,0x12,0x16,0x14),(*saved,*alt[0],*alt[1])):
                pack_into("<H",buf,off,val)
            expected,expected_writes,residual,expected_calls,branch=oracle(
                image,mode,logsel,saved,alt,ref,measurement,cap,fallback)
            for joined in (False,True):
                observed=bytearray(b"\x5a"*40)
                vm.mem_write(INPUT,bytes(buf))
                vm.mem_write(OUT-8,bytes(observed))
                vm.mem_write(SP-192,b"\x6c"*256)
                vm.mem_write(ARG+0x62,pack("<H",fallback))
                vm.mem_write(SEL+0x66,bytes([mode]))
                vm.mem_write(SEL+8,pack("<H",ref))
                vm.mem_write(MEASURE,pack("<H",measurement))
                vm.mem_write(LIMIT+0x14,pack("<H",cap))
                vm.mem_write(PUB,b"\x33\xcc")
                vm.mem_write(LOGSEL,bytes([logsel]))
                regs[:4]=[INPUT,measurement,fallback,OUT]
                if joined:
                    regs[4:7]=[INPUT,OUT-0xe4,PIC]
                    regs[7]=ARG
                    regs[9]=0xbc # caller primes the first output byte
                    observed[8]=0xbc
                for reg,value in zip(R,regs):
                    vm.reg_write(reg,value)
                vm.reg_write(arm.UC_ARM_REG_SP,SP)
                vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
                calls.clear()
                writes.clear()
                current.clear()
                path.clear()
                stop=JOIN if joined else STOP
                vm.emu_start((START if joined else ENTRY)|1,stop,count=4000)
                assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
                assert vm.reg_read(R[0])==expected,(calls,expected_writes,mode,measurement,ref,cap,fallback,bias)
                assert current==[(INPUT,measurement,fallback,OUT)]
                assert calls==expected_calls,(calls,expected_calls)
                for off,n,value in expected_writes:
                    if off<24:
                        observed[8+off:8+off+n]=value.to_bytes(n,"little")
                assert vm.mem_read(OUT-8,40)==observed
                assert vm.mem_read(PUB,2)==(b"\x33\xcc" if residual is None else pack("<H",residual&65535))
                assert vm.mem_read(INPUT,len(buf))==buf
                assert vm.mem_read(SP-192,32)==b"\x6c"*32 and vm.mem_read(SP,64)==b"\x6c"*64
                assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
                assert tuple(vm.reg_read(r) for r in R[4:12])==tuple(regs[4:12])
                if trace:
                    assert writes==([(0,1,0xbc)] if joined else [])+expected_writes,(writes,expected_writes)
                counts["joined" if joined else "direct"]+=1
                counts[branch]+=1
                for pc in set(path):
                    counts[f"branch_{pc:x}"]+=1
                counts["positive_result"]+=expected>0
                digest.update(observed)
        if trace:
            vm.hook_del(hook)
            summary=(dict(counts),digest.hexdigest())
        else:
            assert summary==(dict(counts),digest.hexdigest())
    return dict(image=SHA,counts_per_pass=summary[0],result_sha256=summary[1],passes=2)

if __name__=="__main__":
    assert __debug__
    print(json.dumps(run(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Verify the original EC photographic caller, calibration slots and exact index row."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import (BASE,SHA,ENTRY,START,PIC,SEL,LIMIT,PUB,MEASURE,LOGSEL,
                    LOGTABLES,FACTOR,DELTA,EXP,DIV,stock)

REFS=("db7386ce","cb518d61")
INCOMING=((0x63bbb418,0x63bb94a4,"bl"),(0x63bbe446,0x63bbe3ac,"bl"))
OUTGOING=((0x63bb8958,DELTA,"bl"),(0x63bb89b2,EXP,"bl"),(0x63bb89e6,EXP,"bl"),
          (0x63bb89f4,EXP,"bl"),(0x63bb89fc,DIV,"bl"),(0x63bb8a16,DELTA,"bl"))
CAL=((0x63bb8a90,0x645a8e40,SEL),(0x63bb8a94,0x645a7588,LIMIT),
     (0x63bb8a98,0x645a5ad4,PUB),(0x63bbb528,0x645a5510,MEASURE))

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(a):
        i,=d.disasm(image[a-BASE:a-BASE+4],a,1)
        return i.mnemonic,i.op_str
    def word(a):
        return unpack_from("<I",image,a-BASE)[0]
    for a,_,_ in INCOMING:
        assert op(a)==("bl",f"#{ENTRY:#x}")
    for a,t,_ in OUTGOING:
        assert op(a)==("bl",f"#{t:#x}")
    assert op(START)==("ldr","r2, [pc, #0x120]")
    assert op(0x63bbb412)==("ldrh","r1, [r2]")
    assert op(0x63bbb414)==("ldrh.w","r2, [r7, #0x62]")
    assert op(0x63bbb40c)==("strb","sb, [r3, #0xe4]!")
    assert op(0x63bb890e)==("add","r4, pc")
    assert 0x63bb8912+word(0x63bb8a8c)==PIC
    for pool,slot,target in CAL:
        assert PIC+word(pool)==slot and word(slot)==target
    assert word(0x645a4798)==LOGSEL
    assert op(0x63b4d4c8)==("add","r3, pc") and word(0x63b4d4e4)+0x63b4d4cc==FACTOR
    assert not any(a+256>BASE+len(image) for a in LOGTABLES)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(sig),sig).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[(412,"code","prologue")]
        assert tuple(db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(ENTRY,)))==INCOMING
        assert tuple(db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(ENTRY,)))==OUTGOING
    for ref in refs:
        def show(path):
            return subprocess.check_output(("git","show",f"{ref}:{path}"),text=True)
        original=show("docs/evidence/2307-avcam-exposure-curve-weight-and-output.md")
        assert "original `job_SB_HiResMapDvCalc` owner at `0x63bb94a4`" in original
        denominator=json.loads(show("docs/avcam-map/denominators.json"))
        assert denominator["function_count"]==58144
        shard=json.loads(show("docs/avcam-map/shards/S9R_residue.json"))
        assert shard["functions"]["total"]==56782
        maps=subprocess.check_output(("git","ls-tree","--name-only",f"{ref}:docs/avcam-map"),text=True)
        ledger_names={name for name in maps.splitlines() if
                      name=="leaf-functions.jsonl" or name=="setting-functions.jsonl" or
                      (name.startswith("dag-functions-") and name.endswith(".jsonl"))}
        assert {"leaf-functions.jsonl","setting-functions.jsonl"}<=ledger_names
        for name in ledger_names:
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY
                       for line in show(f"docs/avcam-map/{name}").splitlines())
        hits=subprocess.run(("git","grep","-in","63bb8900",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"),
                            capture_output=True,text=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
    return dict(image=SHA,shard="S9R",va=hex(ENTRY),index_size=412,
                incoming=[hex(row[0]) for row in INCOMING],refs=list(refs))

if __name__=="__main__":
    assert __debug__
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
