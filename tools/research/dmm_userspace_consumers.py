#!/usr/bin/env python3
"""Find userspace code that sends a constant DMM unit type to dmm.ko (D2B).

Userspace requests use the layout E0148 recorded: an 0x18-byte buffer with the
opcode halfword at ``+0x00``, a handle halfword at ``+0x02`` and the unit type
word at ``+0x04``. The kernel sees the same buffer 0x0C bytes later in its
message, so ``+0x04`` here is dmm.ko's ``+0x10`` (E2767).

There is no class marker in these buffers, so the builders are not found by a
pattern alone. ``SEEDS`` lists the functions whose code was read: the first
five (E2769) and eight more (E2771) store a unit type next to a constant unit
opcode. A seed's parameter is the register that carries the unit; a seed with
parameter ``None`` stores a constant unit itself, and each such constant is a
consumer at the seed. The scan re-checks each seed on the input and fails if its
message store is not where the seed says.

From the seeds, the scan works over every ARM ELF file under the given root:

1. Functions are the defined ``STT_FUNC`` symbols plus the targets of Thumb
   ``bl`` instructions found by a linear sweep of ``.text``. A function ends
   at the next known start. ARM-mode (even-address) functions are counted and
   skipped.
2. Each function runs through the same Thumb-2 dataflow as the av-cam scan
   (``dmm_unit_consumers.Analyzer``).
3. Calls are linked by address inside a file, and through PLT stubs by symbol
   name across files. A caller that passes one of its own parameters into a
   sink parameter becomes a sink (wrapper). A caller that passes a constant,
   or the constant return set of a callee, is a consumer site.

Values that pass through memory, stack arguments, C++ virtual calls or other
indirect calls are not followed, so an absent unit is not proven unused.

Usage::

    python -m tools.research.dmm_userspace_consumers scan \
        --root <nflasha15_unpacked> \
        --units docs/idtdmm-map/shards/D2B_dmm_opengate_budgets.json \
        --out artifacts/analysis/idtdmm-map/dmm_userspace_consumers.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

try:
    from tools.research import dmm_unit_consumers as core
except ImportError:  # run from tools/research directly
    import dmm_unit_consumers as core  # type: ignore

MAX_FUNCTION = 0x10000
MAX_WRAPPER_DEPTH = 6
EM_ARM = 40

# (file, symbol, unit-type parameter, opcodes the builder may store)
SEEDS = (
    ("lib/libmprctrl.so", "_ZN9DmmAccess26DmmAllocateNEWAndOpen_bodyEjttt", 0, (1, 2, 3)),
    ("lib/libBizFw.so", "_ZN17OBJAVBBCBASECLASS5DmmCh8allocNewEP17dmm_comp_alc_unitjtj", 2, (1,)),
    ("lib/libBizFw.so", "_ZN17OBJAVBBCBASECLASS5DmmCh5reuseEP17dmm_comp_alc_unittjjtj", 3, (3,)),
    ("lib/libBizFw.so", "_ZN17OBJAVBBCBASECLASS5DmmCh10allocShareEP17dmm_comp_alc_unitjtt", 2, (2,)),
    ("lib/libInfraMediaCommon.so", "mcmn_dmm_alloc", 0, (1,)),
    # E2771: further builders; all send to QUEUE_DMM 0x0061003c.
    ("lib/dataflowInfraFramework.so",
     "_ZN20DataflowInfraUtility19AllocMemFromDmmSyncEjPt", 0, (1,)),
    ("lib/dataflowInfraFramework.so",
     "_ZN20DataflowInfraUtility23AllocOpenMemFromDmmSyncEjPtPiPj", 0, (1,)),
    ("lib/libInfraDlnaControl.so",
     "_ZN15DlnaControlUser11DlnaControl14dmm_alloc_unitEjRsRi", 0, (1,)),
    ("lib/libInfraMakeScenario.so",
     "_ZN20InfraMakeScenarioDMM11AllocMemoryEjPtPNS_9MemExtentE", 1, (1,)),
    ("lib/libJiritsu.so", "_ZN6DmmMgr21sync_alloc_dmm_bufferEj", 1, (1,)),
    ("lib/libOnDemandLoader.so", "_ZN11Odl_MemArea19reqDmmCmdAlcUnitNewEjjt", 1, (1,)),
    ("lib/libupdaterufp.so", "udtr_alloc_dmm", 0, (1,)),
    ("lib/libsencore.so", "_Z9dmm_allocmPt", None, (1,)),
)


def _rot(word: int) -> int:
    rotate = ((word >> 8) & 0xF) * 2
    value = word & 0xFF
    return ((value >> rotate) | (value << (32 - rotate))) & 0xFFFFFFFF


def parse_plt(raw: bytes, base: int, start: int, end: int, got: dict) -> dict:
    """Map ARM PLT stubs (``add ip, pc``; ``add ip, ip``; ``ldr pc, [ip]!``)
    in [start, end) to the symbol whose GOT slot they load."""
    plt = {}
    va = start
    while va + 12 <= end:
        words = struct.unpack_from("<3I", raw, va - base)
        if (words[0] & 0xFFFFF000) == 0xE28FC000 and \
                (words[1] & 0xFFFFF000) == 0xE28CC000 and \
                (words[2] & 0xFFFFF000) == 0xE5BCF000:
            slot = va + 8 + _rot(words[0]) + _rot(words[1]) + (words[2] & 0xFFF)
            if slot in got:
                plt[va] = got[slot]
                plt[va - 4] = got[slot]  # Thumb "bx pc" prefix form
            va += 12
        else:
            va += 4
    return plt


def load_elf(path: Path) -> dict | None:
    """Return the facts the scan needs, or None for a non-ARM / non-ELF file."""
    from elftools.elf.elffile import ELFFile

    raw = path.read_bytes()
    if raw[:4] != b"\x7fELF":
        return None
    elf = ELFFile(open(path, "rb"))
    if elf["e_machine"] != "EM_ARM":
        return None
    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    if not loads or loads[0]["p_offset"] != 0:
        return {"skip": "first PT_LOAD does not start at file offset 0"}
    base = loads[0]["p_vaddr"]
    limit = base + loads[0]["p_filesz"]
    text = elf.get_section_by_name(".text")
    if text is None:
        return {"skip": "no .text"}
    exports, functions, arm_mode = {}, {}, 0
    for name in (".dynsym", ".symtab"):
        table = elf.get_section_by_name(name)
        if table is None:
            continue
        for symbol in table.iter_symbols():
            if symbol["st_info"]["type"] != "STT_FUNC" or symbol["st_shndx"] == "SHN_UNDEF":
                continue
            value = symbol["st_value"]
            if not value & 1:
                arm_mode += 1
                continue
            va = value & ~1
            if name == ".dynsym":
                exports.setdefault(va, symbol.name)
            if symbol["st_size"]:
                functions[va] = max(functions.get(va, 0), symbol["st_size"])
    plt = {}
    relocations = elf.get_section_by_name(".rel.plt")
    plt_section = elf.get_section_by_name(".plt")
    if relocations is not None and plt_section is not None:
        dynsym = elf.get_section_by_name(".dynsym")
        got = {r["r_offset"]: dynsym.get_symbol(r["r_info_sym"]).name
               for r in relocations.iter_relocations()}
        plt = parse_plt(raw, base, plt_section["sh_addr"],
                        plt_section["sh_addr"] + plt_section["sh_size"], got)
    readonly = (base, limit) if not loads[0]["p_flags"] & 2 else None
    return {"raw": raw, "base": base, "limit": limit, "readonly": readonly,
            "text": (text["sh_addr"], text["sh_addr"] + text["sh_size"]),
            "exports": exports, "functions": functions, "plt": plt,
            "arm_mode_symbols": arm_mode}


def sweep_bl_targets(raw: bytes, base: int, start: int, end: int) -> set[int]:
    """Targets of Thumb ``bl`` instructions inside [start, end)."""
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    targets = set()
    pc = start
    while pc < end:
        resumed = pc
        for address, size, mnemonic, op_str in md.disasm_lite(
                raw[pc - base:end - base], pc):
            if mnemonic == "bl" and op_str.startswith("#"):
                target = int(op_str[1:], 16)
                if start <= target < end:
                    targets.add(target)
            pc = address + size
        if pc == resumed:
            pc += 2
    return targets


def function_list(info: dict) -> list[tuple[int, int]]:
    start, end = info["text"]
    starts = set(va for va in info["functions"] if start <= va < end)
    starts |= sweep_bl_targets(info["raw"], info["base"], start, end)
    ordered = sorted(starts)
    out = []
    for k, va in enumerate(ordered):
        nxt = ordered[k + 1] if k + 1 < len(ordered) else end
        size = info["functions"].get(va) or (nxt - va)
        out.append((va, min(size, nxt - va, MAX_FUNCTION)))
    return out


def userspace_messages(stores: list) -> list:
    """Opcode halfword at X and word at X+4 on one base (no class marker)."""
    sites = []
    groups: dict = {}
    for store in stores:
        base = store["base"]
        if base[0] == "sp":
            key, off = "sp", base[1] + store["off"]
        else:
            key, off = repr(base), store["off"]
        groups.setdefault(key, []).append(dict(store, off=off))
    for group in groups.values():
        for op_store in group:
            value = op_store["value"]
            if op_store["width"] != 2 or not value or value[0] != "c" or len(value[1]) != 1:
                continue
            opcode = next(iter(value[1]))
            if opcode not in core.UNIT_OPCODES:
                continue
            for unit_store in group:
                if unit_store["width"] == 4 and unit_store["off"] == op_store["off"] + 4:
                    sites.append({"opcode": opcode, "value": unit_store["value"],
                                  "unit_site": unit_store["site"]})
    return sites


_CACHE: dict = {}


def _worker(task):
    path, chunk, seed_vas, fold = task
    info = _CACHE.get(path)
    if info is None:
        info = load_elf(Path(path))
        _CACHE.clear()
        _CACHE[path] = info
    readonly = [info["readonly"]] if fold and info.get("readonly") else []
    analyzer = core.Analyzer(info["raw"], info["base"], readonly)
    out = {}
    for va, size in chunk:
        try:
            result = analyzer.analyze(va, size)
        except Exception as error:  # counted as an analysis error
            out[va] = {"error": repr(error)}
            continue
        out[va] = {
            "calls": [c for c in result["calls"] if c["target"] is not None],
            "returns": [r["r0"] for r in result["returns"]],
        }
        if va in seed_vas:
            out[va]["messages"] = userspace_messages(result["stores"])
    return path, out


def resolve(files: dict, summaries: dict, seeds: list) -> dict:
    """files: rel -> info; summaries: rel -> {va: summary}; seeds: checked seeds."""
    sinks: dict = {}
    consumers = []
    for seed in seeds:
        if seed["param"] is None:
            for unit in seed["constants"]:
                consumers.append({
                    "unit": unit, "file": seed["file"], "function": seed["va"],
                    "site": seed["unit_site"], "via": "builder-constant",
                    "opcodes": list(seed["checked_opcodes"]),
                    "chain": [{"file": seed["file"], "function": seed["va"]}]})
            continue
        info = {"depth": 0, "opcodes": seed["opcodes"],
                "chain": [{"file": seed["file"], "function": seed["va"]}]}
        sinks[("loc", seed["file"], seed["va"], seed["param"])] = info
        sinks[("name", seed["symbol"], seed["param"])] = info

    def keys(rel, target, param):
        info = files[rel]
        name = info["plt"].get(target) or info["exports"].get(target)
        out = [("loc", rel, target, param)]
        if name:
            out.append(("name", name, param))
        return out

    def sink_for(rel, target, param):
        for key in keys(rel, target, param):
            if key in sinks:
                return sinks[key]
        return None

    returns_local = {}
    returns_name = {}
    for rel, functions in summaries.items():
        for va, summary in functions.items():
            if "error" in summary:
                continue
            values = core.constant_returns(summary)
            if values is None:
                continue
            returns_local[(rel, va)] = values
            name = files[rel]["exports"].get(va)
            if name:
                returns_name[name] = values

    def constants_of(rel, value):
        if not value:
            return None
        if value[0] == "c":
            return value[1]
        if value[0] == "ret":
            target = value[1]
            name = files[rel]["plt"].get(target)
            if name:
                return returns_name.get(name)
            return returns_local.get((rel, target))
        return None

    for depth in range(1, MAX_WRAPPER_DEPTH + 1):
        added = {}
        for rel, functions in summaries.items():
            for va, summary in functions.items():
                for call in summary.get("calls", []):
                    for arg in range(4):
                        sink = sink_for(rel, call["target"], arg)
                        if not sink or sink["depth"] != depth - 1:
                            continue
                        value = call["args"][arg]
                        if not value or value[0] != "p":
                            continue
                        new = {"depth": depth, "opcodes": sink["opcodes"],
                               "chain": [{"file": rel, "function": va,
                                          "site": call["site"]}] + sink["chain"]}
                        for key in keys(rel, va, value[1]):
                            if key not in sinks and key not in added:
                                added[key] = new
        if not added:
            break
        sinks.update(added)
    for rel, functions in summaries.items():
        for va, summary in functions.items():
            for call in summary.get("calls", []):
                for arg in range(4):
                    sink = sink_for(rel, call["target"], arg)
                    if not sink:
                        continue
                    values = constants_of(rel, call["args"][arg])
                    if values is None:
                        continue
                    via = "return" if call["args"][arg][0] == "ret" else "constant"
                    for unit in sorted(values):
                        consumers.append({
                            "unit": unit, "file": rel, "function": va,
                            "site": call["site"], "via": via,
                            "opcodes": list(sink["opcodes"]),
                            "chain": [{"file": rel, "function": va,
                                       "site": call["site"]}] + sink["chain"]})
    return {"sinks": sinks, "consumers": consumers}


def _hex(step: dict) -> dict:
    return {k: (f"{v:#x}" if isinstance(v, int) else v) for k, v in step.items()}


def scan(root: Path, units_path: Path, workers: int, fold_readonly: bool = False) -> dict:
    files, skipped = {}, {}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        try:
            info = load_elf(path)
        except Exception as error:  # unreadable ELF headers are reported, not fatal
            skipped[rel] = repr(error)
            continue
        if info is None:
            continue
        if "skip" in info:
            skipped[rel] = info["skip"]
            continue
        info["sha256"] = hashlib.sha256(info["raw"]).hexdigest()
        files[rel] = info
    seeds = []
    for rel, symbol, param, opcodes in SEEDS:
        info = files.get(rel)
        va = next((v for v, n in (info or {}).get("exports", {}).items() if n == symbol), None)
        if va is None:
            raise SystemExit(f"seed {rel}:{symbol} not found")
        seeds.append({"file": rel, "symbol": symbol, "va": va, "param": param,
                      "opcodes": opcodes})
    tasks, totals = [], {}
    for rel, info in files.items():
        functions = function_list(info)
        totals[rel] = len(functions)
        seed_vas = {s["va"] for s in seeds if s["file"] == rel}
        step = max(1, len(functions) // (workers * 4) + 1)
        for k in range(0, len(functions), step):
            tasks.append((str(root / rel), functions[k:k + step], seed_vas, fold_readonly))
    summaries: dict = {rel: {} for rel in files}
    with ProcessPoolExecutor(workers) as pool:
        for path, part in pool.map(_worker, tasks, chunksize=1):
            summaries[Path(path).relative_to(root).as_posix()].update(part)
    for seed in seeds:
        messages = summaries[seed["file"]].get(seed["va"], {}).get("messages", [])
        if seed["param"] is None:
            constant = [m for m in messages if m["value"] and m["value"][0] == "c"]
            found = {m["opcode"] for m in constant}
            seed["constants"] = sorted(set().union(*(m["value"][1] for m in constant)))                 if constant else []
            seed["unit_site"] = constant[0]["unit_site"] if constant else None
        else:
            found = {m["opcode"] for m in messages if m["value"] == ("p", seed["param"])}
        if not found or not found <= set(seed["opcodes"]):
            raise SystemExit(
                f"seed {seed['symbol']}: message check failed ({sorted(found)})")
        seed["checked_opcodes"] = sorted(found)
    result = resolve(files, summaries, seeds)
    shard = json.loads(units_path.read_text(encoding="utf-8"))
    wanted = {int(item["unit"], 16): item["state"] for item in shard["items"]}
    by_unit: dict = {}
    for consumer in result["consumers"]:
        if consumer["unit"] in wanted:
            by_unit.setdefault(consumer["unit"], []).append(consumer)
    errors = sum(1 for f in summaries.values() for s in f.values() if "error" in s)
    sink_rows = []
    seen = set()
    for key, sink in result["sinks"].items():
        head = sink["chain"][0]
        ident = (head["file"], head["function"], key[-1])
        if ident in seen:
            continue
        seen.add(ident)
        sink_rows.append({"file": head["file"], "function": f"{head['function']:#x}",
                          "param": f"r{key[-1]}", "depth": sink["depth"]})
    return {
        "input": {"root_files": len(files), "functions": sum(totals.values()),
                  "fold_readonly": fold_readonly,
                  "analysis_errors": errors, "skipped": skipped,
                  "files": {rel: {"sha256": info["sha256"], "functions": totals[rel],
                                  "arm_mode_symbols": info["arm_mode_symbols"]}
                            for rel, info in files.items()}},
        "seeds": [dict(s, va=f"{s['va']:#x}", opcodes=list(s["opcodes"]),
                       unit_site=(f"{s['unit_site']:#x}" if s.get("unit_site") else None),
                       constants=[f"{c:#x}" for c in s.get("constants", [])])
                  for s in seeds],
        "sinks": sorted(sink_rows, key=lambda s: (s["depth"], s["file"], s["function"])),
        "consumer_sites": len(result["consumers"]),
        "units_with_consumer": {
            f"{unit:#x}": {
                "shard_state": wanted[unit],
                "sites": [{"file": c["file"], "site": f"{c['site']:#x}",
                           "function": f"{c['function']:#x}", "via": c["via"],
                           "opcodes": c["opcodes"],
                           "chain": [_hex(step) for step in c["chain"]]}
                          for c in sorted(by_unit[unit],
                                          key=lambda c: (c["file"], c["site"]))]}
            for unit in sorted(by_unit)},
        "all_consumer_units": sorted({f"{c['unit']:#x}" for c in result["consumers"]}),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("scan")
    run.add_argument("--root", type=Path, required=True)
    run.add_argument("--units", type=Path, required=True)
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--workers", type=int, default=8)
    run.add_argument("--fold-readonly", action="store_true",
                     help="fold word loads from constant addresses in the read-only segment")
    args = parser.parse_args(argv)
    report = scan(args.root, args.units, args.workers, args.fold_readonly)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    decompiled = [u for u, v in report["units_with_consumer"].items()
                  if v["shard_state"] == "DECOMPILED"]
    print(f"files={report['input']['root_files']} functions="
          f"{report['input']['functions']} errors={report['input']['analysis_errors']} "
          f"sinks={len(report['sinks'])} consumer_sites={report['consumer_sites']} "
          f"shard_units_with_consumer={len(report['units_with_consumer'])} "
          f"decompiled_units_with_consumer={len(decompiled)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
