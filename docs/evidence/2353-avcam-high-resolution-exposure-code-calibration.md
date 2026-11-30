# E2353 — High-resolution exposure code calibration

The exact S9R function at `0x63bb8c64` (352 indexed bytes) receives a private record pointer and a prepared unsigned 16-bit exposure code in r1. The original high-resolution exposure owner `0x63bb94a4` calls it at `0x63bbb1bc` with the code from r8. A second exposure adjustment owner at `0x63bb8dc4` calls it at `0x63bb8e90`. Both use the returned code as the next calculation's input. E2295 identifies the high-resolution owner; E2307 verifies the separate adjustment immediately following this call at both sites. This replay enters the calibration function and runs both of its stock numerical children through the original return.

Let C be the input code. The original initial byte I is the unsigned byte saturation of `64 + trunc((C−4096)/32)`, with the quotient truncated toward zero. The four byte writes at offsets +0x2b4 through +0x2b7 initially publish 0, 255, I and I in that order. A zero enable byte at +0x70 returns C unchanged.

With calibration enabled by any nonzero byte at +0x70:

- The interpolation coordinate is the unsigned byte saturation of `130 + byte[+0x53] − byte[+0x51]`. The unsigned selector at +0x52 chooses one of two fixed stock table groups by the threshold 72. Each group has five ordered knots and two sets of byte endpoints. At or below 72 the knots are 0, 16, 35, 57 and 255, with endpoints at 0x63f7b504 and 0x63f7b4ff. Above 72 the knots are 0, 36, 56, 70 and 255, with endpoints at 0x63f7b4bb and 0x63f7b4b6. Internal knot equality selects the following segment.
- The original interpolation helper returns the corresponding endpoint at each boundary. For an interior point it adds a rounded nonnegative increment to the smaller endpoint. The increment is the quotient of distance from that endpoint times the endpoint difference, plus half the knot span rounded down, divided by the span. A descending pair measures distance from the right knot. This specifies its half-tie behavior independently of any signed slope.
- The first interpolated byte is a nonnegative adjustment added to the center byte at +0x50 and capped at 255. The second interpolated byte is sign-extended before addition to the center and saturation to [0,255]. The fixed second endpoint tables contain only high-bit byte values, so this adjustment is negative throughout the domain. The original selects the lower bound if I is below it, otherwise the smaller of I and the upper bound.
- Three ordered byte writes replace +0x2b4 with the lower bound, +0x2b5 with the upper bound, and +0x2b7 with the chosen byte. +0x2b6 retains I. The aligned numeric return is `(chosen+64)*32` in r0.

Each stock extraction reproduced 25,650 original returns. The 25,630 enabled cases cover both table groups, all eight segments and the full attainable range of coordinate inputs before saturation. The 20 disabled cases include negative-quotient rounding boundaries, initial byte saturation boundaries and both ends of the prepared halfword request. The corpus includes high-bit record bytes, both selector extremes, multiple nonzero enable values and center byte saturation. The verifier compares all private record bytes, ordered stores, caller-preserved registers, SP, actual return PC and stack canaries. It confines native execution to the function body through the return at 0x63bb8da6, the stock saturation and byte-interpolation helpers, and positive-divisor arithmetic. Literal words after the return supply the exact stock table addresses.

Only 0x63bb8c64 advances UNMAPPED to SPEC_READY for the prepared halfword code, nonnull private record and original packaged tables. The two callers provide photographic attribution. Upstream record generation, the subsequent exposure calculations and physical exposure are outside the replay.

## Reproduction

Save the Python blocks together in `PACKET`. Run from the repository root with Python assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. Both local stock ILCE-6400 v2.00 extractions have the same 16,674,456-byte image at base 0x635c6000 with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$INDEX"
```

The deterministic observation digest is `4fe0296be50d81dc24a57459f16063dfa56130dee81e4d570fa5749d4228ebdf`. The portable membership check defaults to the merged history anchor `db7386ce` and scans all four authored function ledgers by exact address. Both stock extractions also passed against the integrated parent `cb518d61` using the regenerated SQLite index and explicit positional refs.

The matching receipts have SHA-256 `4c8d4f4bb0f0802a605fabae9fd52e22750c61dfb1e7168f3c8dd21bd088d658`.

### verify.py

```python
"""Replay the original high-resolution exposure code on private records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY = 0x63bb8c64
CODE = ((ENTRY, 0x63bb8daa), (0x63dbe068, 0x63dbe07c),
        (0x63dbe340, 0x63dbe3c8), (0x635d9da0, 0x635da022))
TABLES = {
    0x63f7b509: (0, 36, 56, 70, 255),
    0x63f7b4bb: (14, 6, 3, 3, 3),
    0x63f7b4b6: (226, 248, 253, 255, 255),
    0x63f7b4b1: (0, 16, 35, 57, 255),
    0x63f7b504: (10, 5, 3, 3, 3),
    0x63f7b4ff: (238, 248, 250, 253, 253),
}
DATA = ((0x63bb8dac, 0x63bb8dc4), *((p, p+5) for p in TABLES))
OBJ, STACK, RETURN = 0x1d500000, 0x1d600000, 0x1d700000
SP = STACK + 0x800
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    raw = Path(path).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == SHA
    return raw


def clip(value):
    return max(0, min(255, value))


def interpolation(x, left, right, first, last):
    if x <= left:
        return first
    if x >= right:
        return last
    if first < last:
        return first + ((x-left)*(last-first)+(right-left)//2)//(right-left)
    return last + ((right-x)*(first-last)+(right-left)//2)//(right-left)


def oracle(code, enable, center, source1, selector, source2):
    diff = code - 4096
    initial = clip(64 + (-((-diff)//32) if diff < 0 else diff//32))
    writes = [(0x2b4, 0), (0x2b5, 255), (0x2b6, initial), (0x2b7, initial)]
    if not enable:
        return code, writes, None
    x = clip(130 + source2 - source1)
    high = selector > 72
    keys, add, sub = ((0x63f7b509, 0x63f7b4bb, 0x63f7b4b6) if high else
                      (0x63f7b4b1, 0x63f7b504, 0x63f7b4ff))
    segment = sum(x >= p for p in TABLES[keys][1:-1])
    left, right = TABLES[keys][segment:segment+2]
    up = interpolation(x, left, right, *TABLES[add][segment:segment+2])
    down = interpolation(x, left, right, *TABLES[sub][segment:segment+2])
    lower = clip(center + down - 256)
    upper = clip(center + up)
    chosen = lower if initial < lower else min(initial, upper)
    writes.extend(((0x2b4, lower), (0x2b5, upper), (0x2b7, chosen)))
    return (chosen + 64)*32, writes, (high, segment, lower, upper, chosen)


def verify(raw):
    for addr, values in TABLES.items():
        assert tuple(raw[addr-BASE:addr-BASE+5]) == values
    machine = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {p for lo, hi in CODE+DATA for p in range(lo&~4095, hi, 4096)}:
        machine.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    for lo, hi in CODE+DATA:
        machine.mem_write(lo, raw[lo-BASE:hi-BASE])
    for addr in (OBJ, STACK):
        machine.mem_map(addr, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)

    writes, divisions = [], []
    allowed_inputs = {OBJ+i for i in (0x50, 0x51, 0x52, 0x53, 0x70)}

    def code_edge(_cpu, pc, size, _user):
        assert any(lo <= pc and pc+size <= hi for lo, hi in CODE), hex(pc)
        if pc == 0x635d9da0:
            dividend, divisor = (_cpu.reg_read(r) for r in REG[:2])
            assert 1 <= divisor <= 255 and dividend < 65536
            divisions.append((dividend, divisor))

    def memory(_cpu, access, addr, size, value, _user):
        read = access == u.UC_MEM_READ
        if SP-72 <= addr and addr+size <= SP:
            return
        if read:
            assert (addr in allowed_inputs and size == 1 or
                    any(lo <= addr and addr+size <= hi for lo, hi in DATA)), hex(addr)
        else:
            assert size == 1 and OBJ+0x2b4 <= addr <= OBJ+0x2b7, hex(addr)
            writes.append((addr-OBJ, value))

    machine.hook_add(u.UC_HOOK_CODE, code_edge)
    machine.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    digest = sha256()
    cases = set()
    codes = (0, 2015, 2016, 2047, 2048, 2049, 4063, 4064, 4065,
             4095, 4096, 4097, 4127, 4128, 8159, 8191, 10207, 10239, 10240, 65535)
    cases.update((code, 0, 199, 3, 72, 1) for code in codes)
    for x, mode, center, initial in product(range(-125, 386), (72, 73), (0, 14, 128, 249, 255),
                                            (0, 65, 127, 128, 255)):
        delta = x - 130
        cases.add((2048+32*initial, 1, center, max(0,-delta), mode, max(0,delta)))
    cases.update((code, enable, 128, 230, selector, 120)
                 for code, enable, selector in product(codes, (2, 255), (0, 255)))
    seen = set()
    for case in sorted(cases):
        code, enable, center, source1, selector, source2 = case
        expected, publication, route = oracle(*case)
        if route:
            seen.add(route[:2])
        record = bytearray(b"\xa5"*4096)
        record[0x50:0x54] = bytes((center, source1, selector, source2))
        record[0x70] = enable
        machine.mem_write(OBJ, bytes(record))
        memory_before = b"\x79"*4096
        machine.mem_write(STACK, memory_before)
        saved = tuple(0x12345600+i for i in range(4, 12))
        for i, value in enumerate(saved, 4):
            machine.reg_write(REG[i], value)
        machine.reg_write(a.UC_ARM_REG_SP, SP)
        machine.reg_write(a.UC_ARM_REG_LR, RETURN | 1)
        machine.reg_write(REG[0], OBJ)
        machine.reg_write(REG[1], code)
        writes.clear()
        divisions.clear()
        machine.emu_start(ENTRY | 1, RETURN, count=1000)
        assert machine.reg_read(a.UC_ARM_REG_PC) == RETURN
        assert machine.reg_read(a.UC_ARM_REG_SP) == SP
        assert tuple(machine.reg_read(REG[i]) for i in range(4, 12)) == saved
        assert machine.reg_read(REG[0]) == expected and writes == publication, (case, writes, publication)
        for offset, v in publication:
            record[offset] = v
        assert machine.mem_read(OBJ, 4096) == record
        assert machine.mem_read(STACK, SP-72-STACK) == memory_before[:SP-72-STACK]
        assert machine.mem_read(SP, 4096-(SP-STACK)) == memory_before[SP-STACK:]
        digest.update((json.dumps([case, expected, writes, divisions],separators=(",", ":"))+"\n").encode())
    assert seen == set(product((False, True), range(4)))
    return dict(image=SHA, returns=len(cases), disabled=len(codes), enabled=len(cases)-len(codes),
                table_segments=len(seen), observations_sha256=digest.hexdigest())


if __name__ == "__main__":
    print(json.dumps(verify(stock(sys.argv[1])), sort_keys=True))
```

### membership.py

```python
"""Authenticate the indexed exposure-code owner and two incoming direct calls."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SHA, stock

EDGES = ((0x63bb8e90, 0x63bb8dc4, "bl"), (0x63bbb1bc, 0x63bb94a4, "bl"))


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def check(raw, index, refs):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site, _, kind in EDGES:
        ins, = decoder.disasm(raw[site-BASE:site-BASE+4], site, 1)
        assert (ins.mnemonic, ins.op_str) == (kind, f"#{ENTRY:#x}")
    for site, dst in ((0x63bb8c7a, 0x63dbe068), (0x63bb8cb0, 0x63dbe068),
                      (0x63bb8d0a, 0x63dbe3a6), (0x63bb8d3e, 0x63dbe3a6),
                      (0x63bb8d56, 0x63dbe3a6), (0x63bb8d76, 0x63dbe068)):
        ins, = decoder.disasm(raw[site-BASE:site-BASE+4], site, 1)
        assert (ins.mnemonic, ins.op_str) == ("bl", f"#{dst:#x}")
    witness = b"EC: job_SB_HiResMapDvCalc IsoCont error!!!  IsoCont:%h, ss_AgcStdgOfs:%h\0"
    offset = 0x63f7a5bd-BASE
    assert raw[offset:offset+len(witness)] == witness
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        assert owners.get(ENTRY, "9R") == "9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall() == [
            (352,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall() == list(EDGES)
        assert db.execute("select site_va from string_ref where function_va=0x63bb94a4 and string_va=0x63f7a5bd"
                          ).fetchall() == [(0x63bba938,)]
    audited = []
    for ref in refs:
        commit = git("rev-parse", ref).strip()
        names = git("ls-tree", "--name-only", f"{commit}:docs/avcam-map").splitlines()
        required = {"leaf-functions", "setting-functions", "dag-functions-1", "dag-functions-2"}
        available = {name.removesuffix(".jsonl") for name in names if name.endswith(".jsonl")}
        if commit[:8] not in {"edd7be1f", "18c2d04c"}:
            assert required <= available, (commit, required-available)
        for kind in sorted(required & available):
            entries = git("show", f"{commit}:docs/avcam-map/{kind}.jsonl")
            assert all(int(str(json.loads(line)["va"]), 0) != ENTRY for line in entries.splitlines())
        probe = subprocess.run(["git", "grep", "-in", "63bb8c64", commit, "--",
                                "docs/evidence", "docs/avcam-map", "docs/map/sources"],
                               capture_output=True, text=True)
        assert probe.returncode == 1 and not probe.stderr and not probe.stdout
        audited.append(commit)
    return dict(image=SHA, entry=hex(ENTRY), index_size=352, shard="S9R", refs=audited)


if __name__ == "__main__":
    print(json.dumps(check(stock(sys.argv[1]), sys.argv[2], sys.argv[3:] or ["db7386ce"]),
                     sort_keys=True))
```
