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

    def __init__(self, image: bytes, base: int, readonly=None):
        import capstone  # imported lazily so the module loads without it

        self.image = image
        self.base = base
        # Opt-in (E2772): read-only VA ranges whose words may be folded into
        # constants when a load's address is a known constant.
        self.readonly = list(readonly or [])
        # Opt-in (E2772): VA ranges where an indexed word load with a constant
        # base and constant index may be folded (tables in writable data; the
        # caller must check the tables for writers). Folded sites are recorded.
        self.indexed_tables: list = []
        self.folded_loads: list = []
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
        if self.readonly or self.indexed_tables:
            folded = self._fold(insn, m, src, state)
            if folded is not None:
                write(rd, folded)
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

    def in_readonly(self, address: int, size: int = 4) -> bool:
        return any(start <= address and address + size <= end
                   for start, end in self.readonly)

    def _fold(self, insn, m, src, state):
        """Read-only folding (opt-in): ``add rd, pc`` on a constant, and a word
        ``ldr`` from a constant address inside a read-only range."""
        arm = self.cs.arm
        rd = self.reg(insn, insn.operands[0].reg)
        if m == "add" and len(src) == 1 and src[0].type == arm.ARM_OP_REG and \
                self.reg(insn, src[0].reg) == PC:
            return _apply(state[rd], lambda v: v + insn.address + 4) or ("t", insn.address, rd)
        if self.indexed_tables and m == "ldr" and len(src) == 1 and \
                src[0].type == arm.ARM_OP_MEM and src[0].mem.index != 0 and \
                not insn.writeback and src[0].mem.disp == 0:
            base = self.reg(insn, src[0].mem.base)
            index = self.reg(insn, src[0].mem.index)
            base_value = state[base] if base is not None and base != PC else None
            index_value = state[index] if index is not None and index != PC else None
            shift = src[0].shift.value if src[0].shift.type == arm.ARM_SFT_LSL else 0
            if base_value and index_value and base_value[0] == "c" and \
                    len(base_value[1]) == 1 and index_value[0] == "p" and \
                    any(s <= next(iter(base_value[1])) < e for s, e in self.indexed_tables):
                # A table indexed by an entry register: resolved per call site.
                return ("tbl", next(iter(base_value[1])), shift, index_value[1])
            if base_value and index_value and base_value[0] == "c" and \
                    index_value[0] == "c" and src[0].shift.type in (
                        arm.ARM_SFT_LSL, arm.ARM_SFT_INVALID):
                addresses = [(b + (i << shift)) & WORD
                             for b in base_value[1] for i in index_value[1]]
                if addresses and all(any(s <= a and a + 4 <= e
                                         for s, e in self.indexed_tables)
                                     for a in addresses):
                    self.folded_loads.append(
                        {"site": insn.address, "addresses": sorted(set(addresses))})
                    return const(*[self.word_at(a) for a in addresses])
        if m == "ldr" and len(src) == 1 and src[0].type == arm.ARM_OP_MEM and \
                src[0].mem.index == 0 and not insn.writeback:
            base = self.reg(insn, src[0].mem.base)
            value = state[base] if base is not None and base != PC else None
            if value and value[0] == "c":
                addresses = [(v + src[0].mem.disp) & WORD for v in value[1]]
                if all(self.in_readonly(a) for a in addresses):
                    return const(*[self.word_at(a) for a in addresses])
        return None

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
    summary = {
        "messages": message_sites(result["stores"]),
        "calls": [c for c in result["calls"] if c["target"] is not None],
        "returns": [r["r0"] for r in result["returns"]],
    }
    const_stores = sorted({(v + store["off"]) & WORD for store in result["stores"]
                           if store["base"] and store["base"][0] == "c"
                           for v in store["base"][1]})
    if const_stores:
        summary["const_stores"] = const_stores
    return summary


def _worker(args):
    image_path, base, chunk, readonly, tables = args
    image = Path(image_path).read_bytes()
    analyzer = Analyzer(image, base, readonly)
    analyzer.indexed_tables = tables
    out = {}
    for va, size in chunk:
        analyzer.folded_loads = []
        try:
            out[va] = summarize(analyzer, va, size)
            if analyzer.folded_loads:
                out[va]["folded"] = analyzer.folded_loads
        except Exception as error:  # recorded and counted as an analysis error
            out[va] = {"error": repr(error)}
    return out


def constant_returns(summary: dict) -> frozenset | None:
    values = summary.get("returns") or []
    if not values or any(not v or v[0] != "c" for v in values):
        return None
    union = frozenset().union(*(v[1] for v in values))
    return union if len(union) <= MAX_SET else None


def resolve(summaries: dict, read_word=None) -> dict:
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
    # Table-index sinks (E2772): a function that passes table[param << shift]
    # into a sink parameter. A caller's constant index then selects the unit.
    table_sinks = {}
    for va, summary in summaries.items():
        for call in summary.get("calls", []):
            for arg in range(4):
                sink = sinks.get((call["target"], arg))
                value = call["args"][arg]
                if sink and value and value[0] == "tbl":
                    table_sinks[(va, value[3])] = {
                        "table": value[1], "shift": value[2], "opcode": sink["opcode"],
                        "chain": [{"function": va, "site": call["site"],
                                   "table": value[1]}] + sink["chain"]}
    table_indices: dict = {}
    if read_word is not None:
        for va, summary in summaries.items():
            for call in summary.get("calls", []):
                for arg in range(4):
                    entry = table_sinks.get((call["target"], arg))
                    if not entry:
                        continue
                    indices = constants_of(call["args"][arg])
                    if indices is None:
                        continue
                    for index in sorted(indices):
                        address = entry["table"] + (index << entry["shift"])
                        table_indices.setdefault(entry["table"], set()).add(address)
                        consumers.append({
                            "unit": read_word(address), "site": call["site"],
                            "function": va, "via": f"table-index {index}",
                            "opcode": entry["opcode"],
                            "chain": [{"function": va, "site": call["site"]}] +
                                     entry["chain"]})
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
    writes = {}
    for table, addresses in table_indices.items():
        writes[table] = sorted({(va, a) for va, summary in summaries.items()
                                for a in summary.get("const_stores", [])
                                if any(a <= x < a + 4 or x <= a < x + 4 for x in addresses)})
    return {"sinks": sinks, "consumers": consumers, "dynamic_messages": dynamic,
            "table_sinks": table_sinks, "table_writes": writes,
            "table_entries": {t: sorted(a) for t, a in table_indices.items()}}


def _hex_chain(chain):
    return [{k: (f"{v:#x}" if isinstance(v, int) and k != "opcode" else v)
             for k, v in step.items()} for step in chain]


def call_entries(functions: list, callees) -> list:
    """Extra entry points (E2772): call targets that are not function starts.

    The shared index starts some functions at their ``push`` and misses a
    hoisted ``ldr rX, [pc]`` before it, which is where callers enter. Each such
    target is analyzed from the call target to the end of the function that
    contains it (or to the next known start)."""
    import bisect

    starts = [va for va, _ in functions]
    known = set(starts)
    extra = []
    for target in sorted(set(callees) - known):
        k = bisect.bisect_right(starts, target)
        if k < len(starts) and k > 0:
            prev_va, prev_size = functions[k - 1]
            end = prev_va + prev_size if target < prev_va + prev_size else starts[k]
        elif k < len(starts):
            end = starts[k]
        else:
            continue
        if starts[k] - target <= 4 and target not in known:
            end = max(end, functions[k][0] + functions[k][1])
        if 0 < end - target <= 0x10000:
            extra.append((target, end - target))
    return extra


def scan(avcam: Path, db: Path, units_path: Path, workers: int,
         fold_readonly: bool = False, use_call_entries: bool = False,
         fold_data_tables: bool = False) -> dict:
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
    extra = []
    if use_call_entries:
        code = connection.execute(
            "select start_va, end_va from region where kind = 'code'").fetchone()
        callees = [va for (va,) in connection.execute(
            "select distinct callee_va from call_edge where callee_va >= ? and callee_va < ?",
            code)]
        extra = call_entries(functions, callees)
        functions = sorted(functions + extra)
    readonly = []
    if fold_readonly:
        readonly = [(start, end) for start, end in connection.execute(
            "select start_va, end_va from region where kind = 'rodata' order by start_va")]
    tables = []
    if fold_data_tables:
        tables = [(start, end) for start, end in connection.execute(
            "select start_va, end_va from region where kind in ('data', 'rodata') "
            "order by start_va")]
    chunks = [functions[i::workers * 8] for i in range(workers * 8)]
    summaries = {}
    with ProcessPoolExecutor(workers) as pool:
        for part in pool.map(_worker, [(str(avcam), ORIL_BASE, c, readonly, tables)
                                       for c in chunks]):
            summaries.update(part)
    resolved = resolve(summaries, read_word=lambda va: struct.unpack_from(
        "<I", image, va - ORIL_BASE)[0])
    shard = json.loads(units_path.read_text(encoding="utf-8"))
    wanted = {int(item["unit"], 16): item["state"] for item in shard["items"]}
    by_unit: dict[int, list] = {}
    for consumer in resolved["consumers"]:
        if consumer["unit"] in wanted:
            by_unit.setdefault(consumer["unit"], []).append(consumer)
    errors = sorted(va for va, s in summaries.items() if "error" in s)
    return {
        "input": {"avcam_sha256": digest, "functions": len(functions),
                  "analysis_errors": len(errors), "call_entries": len(extra),
                  "fold_data_tables": [[f"{a:#x}", f"{b:#x}"] for a, b in tables],
                  "fold_readonly": [[f"{a:#x}", f"{b:#x}"] for a, b in readonly]},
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
        "table_sinks": [
            {"function": f"{va:#x}", "param": f"r{arg}", "table": f"{t['table']:#x}",
             "shift": t["shift"], "opcode": t["opcode"]}
            for (va, arg), t in sorted(resolved["table_sinks"].items())],
        "table_entries_used": {
            f"{t:#x}": [f"{a:#x}" for a in addresses]
            for t, addresses in resolved["table_entries"].items()},
        "table_constant_address_writes": {
            f"{t:#x}": [[f"{va:#x}", f"{a:#x}"] for va, a in w]
            for t, w in resolved["table_writes"].items()},
        "folded_indexed_loads_count": sum(len(s.get("folded", []))
                                          for s in summaries.values()),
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
    run.add_argument("--fold-readonly", action="store_true",
                     help="fold word loads from constant addresses in rodata regions")
    run.add_argument("--call-entries", action="store_true",
                     help="also analyze call targets that are not indexed function starts")
    run.add_argument("--fold-data-tables", action="store_true",
                     help="fold indexed word loads with constant base and index from "
                          "data and rodata regions (check the tables for writers)")
    args = parser.parse_args(argv)
    report = scan(args.avcam, args.db, args.units, args.workers, args.fold_readonly,
                  args.call_entries, args.fold_data_tables)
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
