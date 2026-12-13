"""Exercise the packed transport with a mock frame provider and driver."""
import struct
import sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_INTR
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R3, UC_ARM_REG_R7, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)
from build_zve10 import root, build
sys.path.insert(0,str(root/"research/firmware/dwc3_raw_usb3"))
import capture_arw_usb3 as rx

mod=build()
raw=mod.read_bytes()
size,checksum,bss,on,off,hooks=struct.unpack_from("<6I",raw,44)
assert hooks==1 and bss==65552 and raw[108+size:112+size]==b"RLC1"
code=raw[108:108+size]
with mod.with_suffix(".elf").open("rb") as stream:
    elf=ELFFile(stream)
    submit=elf.get_section_by_name(".symtab").get_symbol_by_name("arw_submit")[0].entry.st_value
    assert elf.get_section_by_name(".text").data()==code
data=Path(sys.argv[1]).read_bytes() if len(sys.argv)>1 else b"II*\0"+bytes(24337148)
base,stop,stack,table=0x100000,0x118000,0x120000,0x130000
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
u.mem_map(base,0x50000)
u.mem_write(base,code)
regs=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
def call(pc,*args):
    for r,v in zip(regs,args):u.reg_write(r,v)
    u.reg_write(UC_ARM_REG_SP,stack)
    u.reg_write(UC_ARM_REG_LR,stop+1)
    u.emu_start(base+pc,stop,count=3000000)
    assert u.reg_read(UC_ARM_REG_PC)==stop
    return u.reg_read(regs[0])

def syscall(u,irq,_):
    global last,cursor
    nr=u.reg_read(UC_ARM_REG_R7)
    fd,cmd,p=[u.reg_read(r) for r in regs[:3]]
    ret=0
    if nr==5:
        path=bytes(u.mem_read(fd,24)).split(b"\0")[0]
        assert path in (b"/dev/raw_usb3",b"/tmp_bt/raw_usb3")
        ret=0xfffffffe if path==b"/dev/raw_usb3" and case!="single" else 9
    elif nr==54:
        assert fd==9
        if cmd==0x40045201:
            assert u.mem_read(p,4)==bytes([1,0,0,0])
        elif cmd==0x80205204:
            u.mem_write(p,struct.pack("<8I",1,1,1,0,0,0,0,0))
        elif cmd==0x40f05202:
            desc=u.mem_read(p,240)
            uid,index,n,w,h,fmt,k,flags,total=struct.unpack_from("<QIIHHHHII",desc)
            assert 1<=k<=26 and total==len(data) and index==len(records)
            start=cursor
            for j in range(k):
                addr,length=struct.unpack_from("<II",desc,32+8*j)
                assert addr==0x90000000+cursor and 0<length<=8388608
                cursor+=length
            assert cursor-start==n
            records.append(rx.HEADER.pack(rx.MAGIC,64,uid,0,index,n,w,h,fmt,
                           0,k,0,flags>>16,total,0,0)+data[start:cursor])
            last=(uid,index,n+64)
        elif cmd==0xc0205203:
            uid,index,n=last
            u.mem_write(p,struct.pack("<IIQIIiI",100,int(case!="timeout"),uid,
                         index+(case=="mismatch"),n-(case=="short"),0,1))
        else:raise AssertionError(hex(cmd))
    else:assert nr==6 and fd==9
    u.reg_write(regs[0],ret)
u.hook_add(UC_HOOK_INTR,syscall)
for case,unit,expected in [("single",len(data),0),("pages",4096,0),
                           ("short",4096,1),("mismatch",4096,2),("timeout",4096,2)]:
    records=[]
    cursor=0
    u.mem_write(base+size,bytes(bss))
    ext=b"".join(struct.pack("<II",0x90000000+i,min(unit,len(data)-i))
                 for i in range(0,len(data),unit))
    u.mem_write(table,ext)
    u.mem_write(stack,struct.pack("<III",len(data),6000,4000))
    args=(42,0,table,len(ext)//8)
    assert call(submit,*args)==0xffffffff
    call(on,1)
    assert call(submit,*args)==(-expected & 0xffffffff)
    if not expected:
        it=iter(records)
        assert rx.receive_frame(lambda:next(it,None))==(42,data)
    else:assert len(records)==1
    call(off,0)
    assert call(submit,*args)==0xffffffff
    print(case,len(records),"records passed")
# Run the packed hook from the actual PreWriteStill BL at a relocated base.
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6
lib=0x9000000
image=(root/".local/dumps/camera_2025/usr/usr/lib/libObj.so").read_bytes()
u.mem_map(lib,0x1400000)
u.mem_write(lib,image[:0x135dd8c])
target,length,fix=struct.unpack_from("<IBB",raw,68)
site=lib+target-0x06592000
assert bytes(u.mem_read(site,length))==raw[76:76+length]
patch=bytearray(raw[92:92+length])
struct.pack_into("<I",patch,fix,base+struct.unpack_from("<I",patch,fix)[0])
u.mem_write(site,bytes(patch))
frame=0x140000
msg=frame+0x2980
sync=frame+0x4000
route=frame+0x7000
def put(addr,value):
    u.mem_write(addr,struct.pack("<I",value))
def word(addr):
    return struct.unpack("<I",u.mem_read(addr,4))[0]
put(frame+16,frame+300)
put(frame+12,42)
put(frame+0x9c,sync)
put(route+48,2)
put(route+28,0x4200)
put(table,0x90000000)
put(table+4,len(data))
u.mem_write(table+16,b"DSC00001.ARW\0")
u.mem_write(table+32,struct.pack("<4I",len(data),4,6048,4024))
def api(u,pc,sz,_):
    a,b,c=[u.reg_read(r) for r in regs[:3]]
    offlib=pc-lib
    ret=0
    if offlib==0x10b630:
        if b==0x1019 or c==43:return_value=0
        else:
            assert c=={0x3000:38,0x3001:38,0x3002:38,0x3003:8,0x3005:35,0x5008:40}[b]
            assert a==(frame+300 if b==0x5008 else msg)
            return_value=b
        ret=return_value
    elif offlib==0x10ecfc: ret=1
    elif offlib==0x10c148: ret={0x3001:table,0x3002:table+4,0x3000:table+8}[a]
    elif offlib==0x1096e8: ret=len(data)
    elif offlib==0x108f98: ret=table+16
    elif offlib==0x108604: ret=table+32
    elif offlib==0x10801c: frees.append(a)
    elif offlib==0x10ec70: pass
    elif offlib==0xa18668:
        assert u.reg_read(UC_ARM_REG_R6)==0x9bf56c
        assert u.reg_read(UC_ARM_REG_SP)==stack-48
        assert u.reg_read(UC_ARM_REG_R4)==frame and u.reg_read(UC_ARM_REG_R5)==msg
        u.emu_stop()
        return
    elif offlib==0xa1d902 or offlib==0xa1d94e:
        u.emu_stop()
        return
    elif offlib==0x10bcb0:signals.append(1)
    elif offlib in (0x1aec48,0x1aec56,0xa01f68):pass
    elif offlib==0x10e2e0:raise AssertionError("unexpected wait")
    else:return
    u.reg_write(regs[0],ret)
    u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
u.hook_add(UC_HOOK_CODE,api,begin=lib,end=lib+0x13fffff)
put(table+8,123)
for case in ["jpeg","mixed","raw","short","timeout","mismatch"]:
    records,frees,signals=[],[],[]
    cursor=0
    u.mem_write(base+size,bytes(bss))
    call(on,1)
    put(sync+0x2044,0)
    put(sync+0x204c,99)
    u.mem_write(msg+0x2d,bytes([case in ("mixed","jpeg"),case!="jpeg"]))
    u.reg_write(UC_ARM_REG_SP,stack)
    u.reg_write(UC_ARM_REG_R4,frame)
    u.reg_write(UC_ARM_REG_R5,route)
    u.reg_write(regs[0],frame)
    u.reg_write(regs[1],msg)
    u.emu_start(lib+0xa1d8eb,stop,count=100000)
    pc=u.reg_read(UC_ARM_REG_PC)-lib
    print("delivery",case,hex(pc),frees,signals)
    if case in ("jpeg","mixed"):
        assert pc==0xa18668 and not records and not frees
    elif case=="raw":
        assert pc==0xa1d902 and signals==[1] and frees==[123]
        assert word(sync+0x2044)==word(sync+0x204c)==0
        assert rx.receive_frame(iter(records).__next__)[1]==data
    else:
        assert pc==0xa1d94e and not signals and frees==([123] if case=="short" else [])
