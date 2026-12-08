#!/usr/bin/env python3
"""Find the av-cam.bin code that sends a constant DMM unit type to dmm.ko (D2B).

dmm.ko dispatches a request through ``msg_hdlr`` by the halfword opcode at
message offset ``+0x0C``. For opcodes 1 (AllocUnitNew), 2 (AllocUnitShare),
3 (AllocUnitReuse), 12 (AllocUnitRendezvous), 24 (GetUnitSize),
25 (GetUnitMaxAlloc) and 26 (GetUnitHandle) the handler passes the word at
``+0x10`` to a ``dmm_unit_ctrl_*`` function as the unit type (E2767). This tool
looks for the same shape on the sending side:

1. Every function of the av-cam image (from the shared ``avcam_map.sqlite``)
   is disassembled as Thumb-2 and run through a small forward dataflow over
   its basic blocks. Register values are tracked as constant sets, entry
   parameters (``r0``..``r3``), stack-pointer offsets, the return value of a
   call, or "unknown".
2. A *message site* is a store of a constant unit opcode as a halfword at
   ``base + X`` together with a word store at ``base + X + 4`` on the same
   base. The value of that word store is the unit-type argument.
3. When the unit-type value is an entry parameter, the function is a *sink*
   for that parameter. A call that passes a parameter of the caller into a
   sink parameter makes the caller a sink too (wrappers), up to a fixed
   depth.
4. A call that passes a constant (or the constant return set of a callee)
   into a sink parameter is a *consumer site* for each such constant.

Every result names the site, the chain of sinks down to the message, and the
opcode. The tool reports only what the dataflow proves on straight Thumb-2
code; values that arrive through memory, stack arguments or indirect calls
are not followed, so an absent unit is not proven unused.

Usage::

    python -m tools.research.dmm_unit_consumers scan \
        --avcam <av-cam.bin> --db artifacts/analysis/avcam-map/avcam_map.sqlite \
        --units docs/idtdmm-map/shards/D2B_dmm_opengate_budgets.json \
        --out artifacts/analysis/idtdmm-map/dmm_unit_consumers.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import struct
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ORIL_BASE = 0x635C6000
UNIT_OPCODES = {
    1: "AllocUnitNew",
    2: "AllocUnitShare",
    3: "AllocUnitReuse",
    12: "AllocUnitRendezvous",
    24: "GetUnitSize",
    25: "GetUnitMaxAlloc",
    26: "GetUnitHandle",
}
MESSAGE_CLASS = 0x55
MAX_SET = 256
MAX_WRAPPER_DEPTH = 6
WORD = 0xFFFFFFFF

REG_INDEX = {f"r{i}": i for i in range(13)}
REG_INDEX.update({"sb": 9, "sl": 10, "fp": 11, "ip": 12, "sp": 13, "lr": 14, "pc": 15})
SP, LR, PC = 13, 14, 15

# Value forms: ("c", frozenset[int]) constants, ("p", i) entry register i,
# ("sp", k) stack pointer + k, ("ret", va) return value of a call to va,
# ("t", addr, reg) a unique unknown definition, None = unknown.


def const(*values: int) -> tuple:
    return ("c", frozenset(v & WORD for v in values))


def merge(a, b):
    if a == b:
        return a
    if a and b and a[0] == "c" and b[0] == "c":
        union = a[1] | b[1]
        return ("c", union) if len(union) <= MAX_SET else None
    return None


IT_FORM = re.compile(r"^it[te]{0,3}$")
NOT_BRANCHES = {"bl", "blx", "bx", "bic", "bics", "bfi", "bfc", "bkpt"}


def is_branch(mnemonic: str) -> bool:
    """True for b and b<cond> (with or without a .w/.n suffix)."""
    base = mnemonic.split(".")[0]
    return base.startswith("b") and base not in NOT_BRANCHES and len(base) in (1, 3)


def _apply(value, fn):
    if value and value[0] == "c":
        return ("c", frozenset(fn(v) & WORD for v in value[1]))
    return None


class Analyzer:
    """Dataflow over one Thumb-2 function."""

    def __init__(self, image: bytes, base: int):
        import capstone  # imported lazily so the module loads without it

        self.image = image
        self.base = base
        self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
        self.md.detail = True
        self.cs = capstone

    def word_at(self, va: int):
        offset = va - self.base
        if 0 <= offset <= len(self.image) - 4:
            return struct.unpack_from("<I", self.image, offset)[0]
        return None

    def _decode(self, start: int, end: int) -> list:
        """Decode [start, end), skipping literal pools and jump tables."""
        data_ranges: list[tuple[int, int]] = []
        for _ in range(3):
            insns, pc = [], start
            while pc < end:
                hit = next((r for r in data_ranges if r[0] <= pc < r[1]), None)
                if hit:
                    pc = hit[1]
                    continue
                offset = pc - self.base
                chunk = self.image[offset:offset + 4]
                decoded = next(self.md.disasm(chunk, pc), None)
                if decoded is None:
                    pc += 2
                    continue
                insns.append(decoded)
                pc += decoded.size
            found = []
            for insn in insns:
                found.extend(self._data_refs(insn, end))
            new = [r for r in found if r not in data_ranges]
            if not new:
                return insns
            data_ranges.extend(new)
        return insns

    def _data_refs(self, insn, end):
        cs = self.cs
        refs = []
        if insn.mnemonic.startswith("ldr") and insn.operands:
            for op in insn.operands:
                if op.type == cs.arm.ARM_OP_MEM and op.mem.base == cs.arm.ARM_REG_PC:
                    address = ((insn.address + 4) & ~3) + op.mem.disp
                    size = 8 if insn.mnemonic.startswith("ldrd") else 4
                    refs.append((address, address + size))
        if insn.mnemonic in ("tbb", "tbh"):
            table = insn.address + 4
            step = 1 if insn.mnemonic == "tbb" else 2
            limit, pos = end, table
            while pos < limit and pos + step <= end:
                offset = pos - self.base
                entry = self.image[offset] if step == 1 else struct.unpack_from(
                    "<H", self.image, offset)[0]
                limit = min(limit, table + 2 * entry)
                pos += step
            refs.append((table, (pos + 1) & ~1))
        return refs

    def jump_targets(self, insn) -> list[int]:
        table = insn.address + 4
        step = 1 if insn.mnemonic == "tbb" else 2
        targets, pos, limit = [], table, None
        while limit is None or pos < limit:
            offset = pos - self.base
            if offset + step > len(self.image):
                break
            entry = self.image[offset] if step == 1 else struct.unpack_from(
                "<H", self.image, offset)[0]
            target = table + 2 * entry
            targets.append(target)
            limit = target if limit is None else min(limit, target)
            pos += step
        return targets

    def reg(self, insn, reg_id):
        return REG_INDEX.get(insn.reg_name(reg_id))

    def analyze(self, va: int, size: int) -> dict:
        cs = self.cs
        arm = cs.arm
        end = va + size
        insns = self._decode(va, end)
        if not insns:
            return {"calls": [], "stores": [], "returns": []}
        index = {i.address: n for n, i in enumerate(insns)}
        # Instructions are decoded one at a time, so capstone does not carry IT
        # state; mark the instructions each IT block covers here.
        self.in_it = set()
        for n, insn in enumerate(insns):
            if IT_FORM.match(insn.mnemonic):
                for covered in insns[n + 1:n + len(insn.mnemonic)]:
                    self.in_it.add(covered.address)
        leaders = {va}
        succ: dict[int, list[int]] = {}
        for n, insn in enumerate(insns):
            nxt = insns[n + 1].address if n + 1 < len(insns) else None
            m = insn.mnemonic
            targets = []
            terminator = False
            if m in ("tbb", "tbh"):
                targets = [t for t in self.jump_targets(insn) if va <= t < end]
                terminator = True
            elif m.startswith(("cbz", "cbnz")):
                targets = [insn.operands[1].imm]
            elif is_branch(m):
                target = insn.operands[0].imm if insn.operands and \
                    insn.operands[0].type == arm.ARM_OP_IMM else None
                conditional = insn.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID) \
                    or insn.address in self.in_it
                if target is not None and va <= target < end:
                    targets = [target]
                terminator = not conditional
            elif m == "bx" or (m.startswith("pop") and any(
                    op.type == arm.ARM_OP_REG and self.reg(insn, op.reg) == PC
                    for op in insn.operands)) or (m.startswith("ldr") and insn.operands
                    and self.reg(insn, insn.operands[0].reg) == PC):
                terminator = insn.address not in self.in_it
            if targets or terminator:
                leaders.update(t for t in targets if t in index)
                if nxt is not None:
                    leaders.add(nxt)
            succ[insn.address] = [t for t in targets if t in index] + (
                [nxt] if nxt is not None and not terminator else [])
        leaders = sorted(a for a in leaders if a in index)
        blocks = {}
        for k, lead in enumerate(leaders):
            stop = leaders[k + 1] if k + 1 < len(leaders) else end
            blocks[lead] = [i for i in insns[index[lead]:] if i.address < stop]
        entry = [("p", i) if i < 4 else None for i in range(16)]
        entry[SP] = ("sp", 0)
        unknown_entry = [None] * 16
        unknown_entry[SP] = None
        state_in = {lead: None for lead in blocks}
        state_in[va] = entry
        # Propagate from the entry first; blocks never reached that way (for
        # example after an unresolved indirect branch) then start "unknown".
        work = [va]
        pending = [lead for lead in blocks if lead != va]
        events: dict = {}
        visits = 0
        while (work or pending) and visits < 20000:
            if not work:
                lead = pending.pop(0)
                if state_in[lead] is not None:
                    continue
                state_in[lead] = list(unknown_entry)
                work.append(lead)
            lead = work.pop(0)
            visits += 1
            state = self.run_block(blocks[lead], list(state_in[lead]), events, va, end)
            last = blocks[lead][-1]
            for target in succ.get(last.address, []):
                if target not in state_in:
                    continue
                old = state_in[target]
                new = list(state) if old is None else [merge(a, b) for a, b in zip(old, state)]
                if old != new:
                    state_in[target] = new
                    if target not in work:
                        work.append(target)
        calls, stores, returns = [], [], []
        for (kind, address), payload in sorted(events.items()):
            if kind == "call":
                calls.append(payload)
            elif kind == "store":
                stores.extend(payload)
            elif kind == "ret":
                returns.append(payload)
        return {"calls": calls, "stores": stores, "returns": returns}

    def run_block(self, block, state, events, va, end):
        """Run one block. An IT block runs as its then-path and its else-path
        (each slot executed unconditionally on its own path); the two states
        are merged afterwards."""
        k = 0
        while k < len(block):
            insn = block[k]
            if IT_FORM.match(insn.mnemonic):
                covered = block[k + 1:k + len(insn.mnemonic)]
                slots = ["t"] + list(insn.mnemonic[2:])
                paths = []
                for taken in ("t", "e"):
                    path = list(state)
                    self.force = True
                    for slot, inner in zip(slots, covered):
                        if slot == taken:
                            self.step(inner, path, events, va, end)
                    self.force = False
                    paths.append(path)
                state = [merge(a, b) for a, b in zip(*paths)]
                k += 1 + len(covered)
                continue
            self.step(insn, state, events, va, end)
            k += 1
        return state

    def step(self, insn, state, events, va, end):  # noqa: C901 - one switch
        arm = self.cs.arm
        m = insn.mnemonic.split(".")[0]
        ops = insn.operands
        in_it = insn.address in getattr(self, "in_it", ()) and not getattr(
            self, "force", False)
        conditional = (insn.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID) or in_it) \
            and not is_branch(m)

        def token(reg):
            return ("t", insn.address, reg)

        def value(op):
            if op.type == arm.ARM_OP_IMM:
                return const(op.imm)
            if op.type == arm.ARM_OP_REG:
                r = self.reg(insn, op.reg)
                if r is None or r == PC:
                    return None
                if op.shift.type != arm.ARM_SFT_INVALID and op.shift.value:
                    return None
                return state[r]
            return None

        def write(reg, val):
            if reg is None or reg == PC:
                return
            state[reg] = merge(state[reg], val) if conditional else val

        if m in ("bl", "blx"):
            target = ops[0].imm if ops and ops[0].type == arm.ARM_OP_IMM else None
            events[("call", insn.address)] = {
                "site": insn.address, "target": target, "args": state[:4]}
            for r in (0, 1, 2, 3, 12, LR):
                state[r] = None if conditional else token(r)
            if target is not None and not conditional:
                state[0] = ("ret", target)
            return
        if m == "b" and ops and ops[0].type == arm.ARM_OP_IMM and not in_it and \
                not va <= ops[0].imm < end and insn.cc in (arm.ARM_CC_AL, arm.ARM_CC_INVALID):
            events[("call", insn.address)] = {
                "site": insn.address, "target": ops[0].imm, "args": state[:4],
                "tail": True}
            return
        is_return = m == "bx" or (m == "pop" and any(
            op.type == arm.ARM_OP_REG and self.reg(insn, op.reg) == PC for op in ops))
        if is_return:
            events[("ret", insn.address)] = {"site": insn.address, "r0": state[0]}
        if m in ("str", "strh", "strb", "strd") and len(ops) >= 2:
            mem_index = next((k for k, op in enumerate(ops) if op.type == arm.ARM_OP_MEM), None)
            if mem_index is None:
                self._clobber(insn, state, token)
                return
            mem = ops[mem_index].mem
            base = self.reg(insn, mem.base)
            post_index = mem_index + 1 < len(ops)
            if mem.index == 0 and not post_index and base is not None:
                base_value = state[base]
                if base_value is not None:
                    width = {"str": 4, "strh": 2, "strb": 1, "strd": 4}[m]
                    out = []
                    values = [value(op) for op in ops[:mem_index]]
                    for k, v in enumerate(values):
                        out.append({"site": insn.address, "base": base_value,
                                    "off": mem.disp + 4 * k, "width": width, "value": v})
                    events[("store", insn.address)] = out
            if insn.writeback and base is not None and base != PC:
                state[base] = token(base)
            return
        if m == "push":
            n = len(ops)
            state[SP] = ("sp", state[SP][1] - 4 * n) if state[SP] and \
                state[SP][0] == "sp" else None
            return
        if m == "pop":
            for op in ops:
                r = self.reg(insn, op.reg)
                if r is not None and r != PC:
                    state[r] = None if conditional else token(r)
            if conditional:
                state[SP] = None
                return
            state[SP] = ("sp", state[SP][1] + 4 * len(ops)) if state[SP] and \
                state[SP][0] == "sp" else None
            return
        if not ops or ops[0].type != arm.ARM_OP_REG:
            self._clobber(insn, state, token)
            return
        rd = self.reg(insn, ops[0].reg)
        src = ops[1:]
        if m in ("mov", "movs", "movw") and len(src) == 1:
            write(rd, value(src[0]))
            return
        if m in ("mvn", "mvns") and len(src) == 1 and src[0].type == arm.ARM_OP_IMM:
            write(rd, const(~src[0].imm))
            return
        if m == "movt" and len(src) == 1:
            imm = src[0].imm
            write(rd, _apply(state[rd], lambda v: (v & 0xFFFF) | (imm << 16)))
            return
        if m == "adr" and len(src) == 1:
            write(rd, const(((insn.address + 4) & ~3) + src[0].imm))
            return
        if m.startswith("ldr") and len(src) == 1 and src[0].type == arm.ARM_OP_MEM and \
                self.reg(insn, src[0].mem.base) == PC and m in ("ldr",):
            word = self.word_at(((insn.address + 4) & ~3) + src[0].mem.disp)
            write(rd, const(word) if word is not None else token(rd))
            return
        arith = {"add": lambda a, b: a + b, "sub": lambda a, b: a - b,
                 "orr": lambda a, b: a | b, "bic": lambda a, b: a & ~b,
                 "eor": lambda a, b: a ^ b, "and": lambda a, b: a & b,
                 "lsl": lambda a, b: a << b, "lsr": lambda a, b: a >> b}
        name = m[:-1] if m.endswith("s") and m[:-1] in arith else m
        if name in arith and src and src[-1].type == arm.ARM_OP_IMM and len(src) <= 2:
            source = value(src[0]) if len(src) == 2 else state[rd]
            imm = src[-1].imm
            if source and source[0] == "sp" and name in ("add", "sub"):
                write(rd, ("sp", source[1] + (imm if name == "add" else -imm)))
                return
            write(rd, _apply(source, lambda v: arith[name](v, imm)))
            return
        self._clobber(insn, state, token)

    def _clobber(self, insn, state, token):
        try:
            _, written = insn.regs_access()
        except Exception:  # capstone may not know an encoding's access list
            written = []
        for reg_id in written:
            r = self.reg(insn, reg_id)
            if r is not None and r != PC:
                state[r] = token(r)


def message_sites(stores: list) -> list:
    """Pair a constant unit opcode halfword store with the word 4 bytes later.

    A pair counts only when the same base also receives the DMM message class
    halfword ``0x55`` at opcode offset ``+0x14`` (av-cam's DMM request
    builders store it there; E2767). Stack bases are normalised so that
    stores made at different stack depths still line up.
    """
    sites = []
    by_base: dict = {}
    for store in stores:
        base = store["base"]
        if base[0] == "sp":
            key, off = "sp", base[1] + store["off"]
        else:
            key, off = repr(base), store["off"]
        by_base.setdefault(key, []).append(dict(store, off=off))
    for group in by_base.values():
        classes = {s["off"] for s in group if s["width"] == 2 and s["value"] == const(
            MESSAGE_CLASS)}
        for op_store in group:
            v = op_store["value"]
            if op_store["width"] != 2 or not v or v[0] != "c" or len(v[1]) != 1:
                continue
            opcode = next(iter(v[1]))
            if opcode not in UNIT_OPCODES or op_store["off"] + 0x14 not in classes:
                continue
            for unit_store in group:
                if unit_store["width"] == 4 and unit_store["off"] == op_store["off"] + 4:
                    sites.append({"opcode": opcode, "opcode_site": op_store["site"],
                                  "unit_site": unit_store["site"],
                                  "value": unit_store["value"]})
    return sites


def summarize(analyzer: "Analyzer", va: int, size: int) -> dict:
    """Return the per-function facts that ``resolve`` consumes."""
    result = analyzer.analyze(va, size)
    return {
        "messages": message_sites(result["stores"]),
        "calls": [c for c in result["calls"] if c["target"] is not None],
        "returns": [r["r0"] for r in result["returns"]],
    }


def _worker(args):
    image_path, base, chunk = args
    image = Path(image_path).read_bytes()
    analyzer = Analyzer(image, base)
    out = {}
    for va, size in chunk:
        try:
            out[va] = summarize(analyzer, va, size)
        except Exception as error:  # recorded and counted as an analysis error
            out[va] = {"error": repr(error)}
    return out


def constant_returns(summary: dict) -> frozenset | None:
    values = summary.get("returns") or []
    if not values or any(not v or v[0] != "c" for v in values):
        return None
    union = frozenset().union(*(v[1] for v in values))
    return union if len(union) <= MAX_SET else None


def resolve(summaries: dict) -> dict:
    """Find sinks, wrappers and constant consumer sites."""
    sinks: dict[tuple[int, int], dict] = {}
    consumers = []
    dynamic = []
    returns = {va: constant_returns(s) for va, s in summaries.items() if "error" not in s}

    def constants_of(value):
        if not value:
            return None
        if value[0] == "c":
            return value[1]
        if value[0] == "ret":
            return returns.get(value[1])
        return None

    for va, summary in summaries.items():
        for message in summary.get("messages", []):
            value = message["value"]
            chain = [{"function": va, "opcode": message["opcode"],
                      "unit_store": message["unit_site"]}]
            if value and value[0] == "p":
                sinks[(va, value[1])] = {"depth": 0, "chain": chain,
                                         "opcode": message["opcode"]}
            elif constants_of(value) is not None:
                for unit in sorted(constants_of(value)):
                    consumers.append({"unit": unit, "site": message["unit_site"],
                                      "function": va, "via": "message",
                                      "opcode": message["opcode"], "chain": chain})
            else:
                dynamic.append({"function": va, "opcode": message["opcode"],
                                "unit_store": message["unit_site"]})
    for depth in range(1, MAX_WRAPPER_DEPTH + 1):
        added = {}
        for va, summary in summaries.items():
            for call in summary.get("calls", []):
                for arg in range(4):
                    sink = sinks.get((call["target"], arg))
                    if not sink or sink["depth"] != depth - 1:
                        continue
                    value = call["args"][arg]
                    if value and value[0] == "p" and (va, value[1]) not in sinks:
                        added[(va, value[1])] = {
                            "depth": depth, "opcode": sink["opcode"],
                            "chain": [{"function": va, "site": call["site"]}] + sink["chain"]}
        if not added:
            break
        sinks.update(added)
    for va, summary in summaries.items():
        for call in summary.get("calls", []):
            for arg in range(4):
                sink = sinks.get((call["target"], arg))
                if not sink:
                    continue
                values = constants_of(call["args"][arg])
                if values is None:
                    continue
                via = "return" if call["args"][arg][0] == "ret" else "constant"
                for unit in sorted(values):
                    consumers.append({
                        "unit": unit, "site": call["site"], "function": va, "via": via,
                        "opcode": sink["opcode"],
                        "chain": [{"function": va, "site": call["site"]}] + sink["chain"]})
    return {"sinks": sinks, "consumers": consumers, "dynamic_messages": dynamic}


def _hex_chain(chain):
    return [{k: (f"{v:#x}" if isinstance(v, int) and k != "opcode" else v)
             for k, v in step.items()} for step in chain]


def scan(avcam: Path, db: Path, units_path: Path, workers: int) -> dict:
    image = avcam.read_bytes()
    digest = hashlib.sha256(image).hexdigest()
    if digest != AVCAM_SHA256:
        raise SystemExit(f"identity mismatch: av-cam.bin sha256 {digest}")
    connection = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    meta = dict(connection.execute("select key, value from meta"))
    if meta.get("image_sha256") != AVCAM_SHA256:
        raise SystemExit("avcam_map.sqlite was built from a different image")
    functions = connection.execute(
        "select va, size from function where region = 'code' order by va").fetchall()
    chunks = [functions[i::workers * 8] for i in range(workers * 8)]
    summaries = {}
    with ProcessPoolExecutor(workers) as pool:
        for part in pool.map(_worker, [(str(avcam), ORIL_BASE, c) for c in chunks]):
            summaries.update(part)
    resolved = resolve(summaries)
    shard = json.loads(units_path.read_text(encoding="utf-8"))
    wanted = {int(item["unit"], 16): item["state"] for item in shard["items"]}
    by_unit: dict[int, list] = {}
    for consumer in resolved["consumers"]:
        if consumer["unit"] in wanted:
            by_unit.setdefault(consumer["unit"], []).append(consumer)
    errors = sorted(va for va, s in summaries.items() if "error" in s)
    return {
        "input": {"avcam_sha256": digest, "functions": len(functions),
                  "analysis_errors": len(errors)},
        "unit_opcodes": {str(k): v for k, v in UNIT_OPCODES.items()},
        "sinks": len(resolved["sinks"]),
        "sink_list": sorted(
            [{"function": f"{va:#x}", "param": f"r{arg}", "depth": s["depth"],
              "opcode": s["opcode"]} for (va, arg), s in resolved["sinks"].items()],
            key=lambda s: (s["depth"], s["function"])),
        "dynamic_messages": [{"function": f"{d['function']:#x}", "opcode": d["opcode"],
                              "unit_store": f"{d['unit_store']:#x}"}
                             for d in resolved["dynamic_messages"]],
        "consumer_sites": len(resolved["consumers"]),
        "units_with_consumer": {
            f"{unit:#x}": {
                "shard_state": wanted[unit],
                "sites": [{"site": f"{c['site']:#x}", "function": f"{c['function']:#x}",
                           "via": c["via"], "opcode": c["opcode"],
                           "chain": _hex_chain(c["chain"])}
                          for c in sorted(by_unit[unit], key=lambda c: c["site"])]}
            for unit in sorted(by_unit)},
        "all_consumer_units": sorted({f"{c['unit']:#x}" for c in resolved["consumers"]}),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("scan")
    run.add_argument("--avcam", type=Path, required=True)
    run.add_argument("--db", type=Path, required=True)
    run.add_argument("--units", type=Path, required=True)
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--workers", type=int, default=8)
    args = parser.parse_args(argv)
    report = scan(args.avcam, args.db, args.units, args.workers)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    decompiled = [u for u, v in report["units_with_consumer"].items()
                  if v["shard_state"] == "DECOMPILED"]
    print(f"functions={report['input']['functions']} errors="
          f"{report['input']['analysis_errors']} sinks={report['sinks']} "
          f"consumer_sites={report['consumer_sites']} shard_units_with_consumer="
          f"{len(report['units_with_consumer'])} decompiled_units_with_consumer="
          f"{len(decompiled)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
