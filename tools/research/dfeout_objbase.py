"""Object-base register sites for the DFE output-path map (Phase 1).

The Phase 0 scan (``dfeout_scan``) only sees registers whose address is a literal
in the accessing function. Several DFE blocks keep their register base in a C++
object (``this+4``) and reach registers through vtable methods, or receive their
configuration from ``(address, value)`` register scripts in ``.data``. This module
adds those sites with two separate origins:

``objbase-replay``
    The declared classes in ``CLASSES`` are constructed with their original
    constructor and their declared methods are run on original ``av-cam.bin``
    bytes in Unicorn (Cortex-A9, Thumb). Every access to a dfeout target page is
    recorded with the method VA as ``function_va`` and the accessing instruction
    as ``site_va``. Each method runs twice, with RAM-backed MMIO reading all zeros
    and all ones; a written value is kept only when both runs write the same value
    at that site, so fixture-dependent values are never reported as constants.

    Interceptions (returning 0 unless stated): the logger ``0x6393ff0c``, the
    ``liro.ko`` lock/unlock import stubs ``0x635dcfa4``/``0x635dcfc0``, and the
    ``Ofmt_Mwrap`` pre-check ``0x637856c8`` (return 1). E8100 shows both pre-check
    results give the same register traffic. These are disclosed boundaries, so
    the sites are leads (``LOCATED`` at most from this origin), not replay proofs.

``objbase-script``
    Terminated arrays of 8-byte ``(address, value)`` pairs that are referenced by
    at least one 4-aligned pointer word in the image and touch a page owned by a
    class in ``CLASSES``. For those classes E8100 shows the player ``0x63789740``
    writes each pair in order, so each pair on that page becomes a ``write`` site
    with ``function_va = 0x63789740``, ``site_va`` = the pair's VA and its value.
    Arrays nothing points at (for example a constructor's literal pool) are
    ignored. Referenced scripts on other target pages are only counted per page
    (``script_leads``): which code plays them is not established, so they add no
    sites.

Evidence: E4003 (classes, constructors, vtables), E8100 (replayed contract,
scripts). Nothing here claims a register is written at runtime in a given mode.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import struct

try:
    from tools.research import dfeout_domains as domains
    from tools.research.dfeout_scan import ORIL_BASE, AccessSite
except ImportError:  # pragma: no cover
    import dfeout_domains as domains  # type: ignore
    from dfeout_scan import ORIL_BASE, AccessSite  # type: ignore

LOGGER = 0x6393FF0C
LIRO_LOCK = 0x635DCFA4
LIRO_UNLOCK = 0x635DCFC0
SCRIPT_PLAYER = 0x63789740

_STOP = 0x62000000
_STACK = 0x62100000
_SCRATCH = 0x62200000
_OBJ = _SCRATCH + 0x100
_ARG = _SCRATCH + 0x400
_DFE_LO, _DFE_HI = 0xFC000000, 0xFC100000
_MAX_INSNS = 200000  # Mwrap stop gives up after 1,001 status polls
_MAX_SCRIPT_PAIRS = 512


@dataclass(frozen=True)
class MethodCall:
    """One call to replay: a vtable slot (``slot``) or a fixed VA (``va``)."""

    slot: int | None = None
    va: int | None = None
    arg_id: int | None = None  # r1 = object whose id byte (+8) is ``arg_id``


@dataclass(frozen=True)
class ObjectClass:
    name: str
    ctor: int
    vtable: int
    instances: tuple[tuple[int, ...], ...]  # constructor args after ``this``
    calls: tuple[MethodCall, ...]
    pages: tuple[int, ...]  # register pages the class owns (base values' pages)
    stubs: tuple[tuple[int, int], ...] = ()  # extra (VA, return value) interceptions
    evidence: tuple[str, ...] = ()


CLASSES: tuple[ObjectClass, ...] = (
    ObjectClass(
        name="Camera::DFECore::Ofmt_OutSgc",
        ctor=0x63780AC0,
        vtable=0x644FAC90,
        instances=((0,), (1,)),
        # [0] start, [2] enable, [4] route (dest id 1), [5]/[6] status, [7] dump, [1] stop.
        calls=(MethodCall(slot=0), MethodCall(slot=2), MethodCall(slot=4, arg_id=1),
               MethodCall(slot=5), MethodCall(slot=6), MethodCall(slot=7), MethodCall(slot=1)),
        pages=(0xFC0A7000,),
        evidence=("E4003", "E8100"),
    ),
    ObjectClass(
        name="Camera::DFECore::Ofmt_Mwrap",
        ctor=0x63785D98,
        vtable=0x644FAFA0,
        instances=((0, 0), (0, 1), (1, 0), (1, 1)),
        # [0] start, [10] start (no lock), [6] status, [7] dump, then stop 0x63785ddc.
        calls=(MethodCall(slot=0), MethodCall(slot=10), MethodCall(slot=6), MethodCall(slot=7),
               MethodCall(va=0x63785DDC)),
        pages=(0xFC0A7000,),
        stubs=((0x637856C8, 1),),
        evidence=("E4003", "E8100"),
    ),
)


@dataclass
class ObjbaseStats:
    classes: int = 0
    replayed_calls: int = 0
    incomplete_calls: list[str] = field(default_factory=list)
    stub_hits: dict[str, int] = field(default_factory=dict)
    scripts: int = 0
    script_pairs_on_target: int = 0
    script_leads: dict[str, int] = field(default_factory=dict)  # page -> referenced scripts


def _u32(data: bytes, base: int, va: int) -> int:
    return struct.unpack_from("<I", data, va - base)[0]


# --------------------------------------------------------------------------- replay
def _replay_class(data: bytes, base: int, cls: ObjectClass, fill: int, stats: ObjbaseStats):
    """Return {(fn, site, addr, kind, width): value-or-None} for one read fill."""
    from unicorn import (UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                         UC_MEM_WRITE, UC_MODE_THUMB, Uc, UcError)
    from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
                                   UC_CPU_ARM_CORTEX_A9)

    out: dict[tuple[int, int, int, str, int], int | None] = {}
    stubs = {LOGGER: 0, LIRO_LOCK: 0, LIRO_UNLOCK: 0, **dict(cls.stubs)}
    for inst in cls.instances:
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(_STOP, 0x1000)
        mu.mem_write(_STOP, b"\x00\xbf" * 8)
        mu.mem_map(_STACK, 0x20000)
        mu.mem_map(_SCRATCH, 0x40000)
        mu.mem_map(base, (len(data) + 0xFFFFFF) & ~0xFFFFFF)
        mu.mem_write(base, data)
        mu.mem_map(_DFE_LO, _DFE_HI - _DFE_LO)
        if fill:
            mu.mem_write(_DFE_LO, struct.pack("<I", fill) * ((_DFE_HI - _DFE_LO) // 4))
        state = {"fn": cls.ctor}

        def on_mem(uc, access, address, size, value, _ud):
            if not domains.page_of(address) in domains.PAGE_BY_ADDR:
                return
            pc = uc.reg_read(UC_ARM_REG_PC) & ~1
            kind = "write" if access == UC_MEM_WRITE else "read"
            val = value & ((1 << (8 * size)) - 1) if kind == "write" else None
            out[(state["fn"], pc, address, kind, size)] = val

        def make_stub(va, ret):
            def hook(uc, _a, _s, _d):
                key = f"{va:#x}"
                stats.stub_hits[key] = stats.stub_hits.get(key, 0) + 1
                uc.reg_write(UC_ARM_REG_R0, ret)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return hook

        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mem, begin=_DFE_LO, end=_DFE_HI - 1)
        for va, ret in stubs.items():
            mu.hook_add(UC_HOOK_CODE, make_stub(va, ret), begin=va, end=va + 1)

        def call(fn: int, r0: int, r1: int = 0, r2: int = 0) -> bool:
            state["fn"] = fn
            mu.reg_write(UC_ARM_REG_CPSR, mu.reg_read(UC_ARM_REG_CPSR) & ~((3 << 25) | (0x3F << 10)))
            for reg, v in ((UC_ARM_REG_R0, r0), (UC_ARM_REG_R1, r1), (UC_ARM_REG_R2, r2), (UC_ARM_REG_R3, 0)):
                mu.reg_write(reg, v)
            mu.reg_write(UC_ARM_REG_SP, _STACK + 0x1F000)
            mu.reg_write(UC_ARM_REG_LR, _STOP | 1)
            try:
                mu.emu_start(fn | 1, _STOP, count=_MAX_INSNS)
            except UcError:
                return False
            return mu.reg_read(UC_ARM_REG_PC) & ~1 == _STOP

        mu.mem_write(_SCRATCH, bytes(0x1000))
        mu.mem_write(_OBJ + 8, bytes((inst[0],)))
        args = list(inst) + [0, 0]
        if not call(cls.ctor, _OBJ, args[0], args[1]):
            stats.incomplete_calls.append(f"{cls.name} ctor {inst} fill={fill:#x}")
            continue
        for mc in cls.calls:
            fn = mc.va if mc.va is not None else _u32(data, base, cls.vtable + 4 * mc.slot) & ~1
            r1 = 0
            if mc.arg_id is not None:
                mu.mem_write(_ARG + 8, bytes((mc.arg_id,)))
                r1 = _ARG
            stats.replayed_calls += 1
            if not call(fn, _OBJ, r1):
                # A bounded poll that never sees its exit bit (all-ones fill) ends here.
                stats.incomplete_calls.append(f"{cls.name} {fn:#x} {inst} fill={fill:#x}")
    return out


def replay_sites(data: bytes, base: int = ORIL_BASE,
                 classes: tuple[ObjectClass, ...] = CLASSES) -> tuple[list[AccessSite], ObjbaseStats]:
    stats = ObjbaseStats(classes=len(classes))
    sites: list[AccessSite] = []
    for cls in classes:
        runs = [_replay_class(data, base, cls, fill, stats) for fill in (0, 0xFFFFFFFF)]
        keys = sorted(set(runs[0]) | set(runs[1]))
        for key in keys:
            fn, site, addr, kind, width = key
            value = None
            if kind == "write" and key in runs[0] and key in runs[1] and runs[0][key] == runs[1][key]:
                value = runs[0][key]
            sites.append(AccessSite(fn, site, addr, kind, width, value, False))
    return sites, stats


# --------------------------------------------------------------------------- scripts
def script_sites(data: bytes, base: int = ORIL_BASE, classes: tuple[ObjectClass, ...] = CLASSES
                 ) -> tuple[list[AccessSite], int, int, dict[str, int]]:
    """Return (sites, scripts used, their pairs on owned pages, leads per other page)."""
    owned = {p for cls in classes for p in cls.pages}
    n = len(data) // 4
    words = struct.unpack_from(f"<{n}I", data, 0)

    def is_dev(a: int) -> bool:
        return a >= 0xF0000000

    starts: set[int] = set()
    for i, w in enumerate(words):
        if domains.page_of(w) in domains.PAGE_BY_ADDR and i + 1 < n:
            j = i
            while j - 2 >= 0 and is_dev(words[j - 2]):
                j -= 2
            starts.add(j)
    candidates: dict[int, list[tuple[int, int, int]]] = {}
    for s in sorted(starts):
        pairs = []
        k = s
        while k + 1 < n and is_dev(words[k]) and len(pairs) < _MAX_SCRIPT_PAIRS:
            pairs.append((base + 4 * k, words[k], words[k + 1]))
            k += 2
        if k < n and words[k] == 0 and pairs:
            candidates[base + 4 * s] = pairs
    referenced = {w for w in words if w in candidates}
    sites: list[AccessSite] = []
    used = 0
    on_owned = 0
    leads: dict[str, int] = {}
    for start in sorted(referenced):
        pages = {domains.page_of(a) for _va, a, _v in candidates[start]}
        if pages & owned:
            used += 1
            for pair_va, addr, value in candidates[start]:
                if domains.page_of(addr) in owned:
                    sites.append(AccessSite(SCRIPT_PLAYER, pair_va, addr, "write", 4, value, False))
                    on_owned += 1
        else:
            for page in sorted(p for p in pages if p in domains.PAGE_BY_ADDR):
                key = f"{page:#x}"
                leads[key] = leads.get(key, 0) + 1
    return sites, used, on_owned, leads


def object_base_sites(data: bytes, base: int = ORIL_BASE) -> tuple[list[AccessSite], list[AccessSite], ObjbaseStats]:
    """Return (replay sites, script sites, stats)."""
    replay, stats = replay_sites(data, base)
    scripts, count, pairs, leads = script_sites(data, base)
    stats.scripts, stats.script_pairs_on_target, stats.script_leads = count, pairs, leads
    return replay, scripts, stats
