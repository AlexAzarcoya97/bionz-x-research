#!/usr/bin/env python3
"""Prove and record complete local contracts of ``av-cam.bin`` call-DAG functions.

``thumb_dag_contract`` extends ``thumb_leaf_contract`` (E1966) across bounded,
acyclic direct ``BL`` call chains and cross-row ``B``/``B.W`` branches inside
``av-cam.bin`` ``.text``, and replays every reachable instruction of the entry
and its transitive callees in Unicorn with **no synthesized callee return**.

Admission rules (extending ``avcam_leaf_specs``):

* the entry is an exact ``code`` row of the Phase 0 SQLite index and has a
  confirmed ``BL`` entry witness reached by recursive descent from its calling
  row;
* the body executes at least one ``BL`` callee or branches across its Phase 0
  row boundary (pure single-row leaves belong to ``leaf-functions.jsonl``);
* no address inside ``[va, va + index_size)`` is cited in any repository text
  file at ``--cited-rev`` (excluding ``dag-functions*.jsonl`` callee lists,
  while explicitly excluding every ``[va, va + index_size)`` already recorded
  in ``setting-functions.jsonl``, ``leaf-functions.jsonl`` or prior DAG
  ledgers);
* ``thumb_dag_contract.prove_dag`` replays every enumerated path and every
  reachable instruction across the entry and its callees without difference.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess

try:
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import thumb_dag_contract as dag
    from tools.research import thumb_leaf_contract as leaf
    from tools.research import thumb_leaf_replay as replay
except ImportError:
    import avcam_leaf_specs as leaf_specs  # type: ignore
    import thumb_dag_contract as dag  # type: ignore
    import thumb_leaf_contract as leaf  # type: ignore
    import thumb_leaf_replay as replay  # type: ignore

BASE = leaf_specs.BASE
IMAGE_SHA256 = leaf_specs.IMAGE_SHA256
EVIDENCE = "E7001"
LEDGER = Path("docs/avcam-map/dag-functions.jsonl")
SETTING_LEDGER = leaf_specs.PRIOR_LEDGER
LEAF_LEDGER = leaf_specs.LEDGER
RANDOM_CASES = 64
STATE = "SPEC_READY"
RAW_FLAG_TERMS = leaf_specs.RAW_FLAG_TERMS
METHOD = ("recursive-descent call-DAG decode from the entry, symbolic execution of every path "
          "across transitive BL/B callees, Unicorn replay of the original bytes on path, "
          "boundary, alias and random inputs with zero synthesized returns")


def tracked_texts_excluding_dag(root: Path, revision: str) -> list[str]:
    """Read tracked text files at ``revision``, skipping ``dag-functions*.jsonl``."""
    git = ["git", "-C", str(root)]
    listing = subprocess.run([*git, "ls-tree", "-r", "-z", "--name-only", revision],
                             capture_output=True, check=True).stdout.split(b"\0")
    names = []
    for raw in listing:
        if not raw:
            continue
        name = raw.decode("utf-8")
        p = Path(name)
        if p.name.startswith("dag-functions") and p.suffix == ".jsonl":
            continue
        if p.suffix.lower() in leaf_specs._TEXT_SUFFIXES:
            names.append(name)
    request = "".join(f"{revision}:{name}\n" for name in names).encode("utf-8")
    stream = subprocess.run([*git, "cat-file", "--batch"], input=request,
                            capture_output=True, check=True).stdout
    texts, position = [], 0
    for name in names:
        end = stream.index(b"\n", position)
        header = stream[position:end].split()
        if len(header) != 3 or header[1] != b"blob":
            raise SystemExit(f"cannot read {name} at {revision}")
        size = int(header[2])
        texts.append(stream[end + 1:end + 1 + size].decode("utf-8", errors="replace"))
        position = end + 1 + size + 1
    return texts


def _cached_entry_witness(image: leaf.CodeImage, index: leaf_specs.Index, va: int,
                          cache: dict[int, dict[int, int]]) -> dict | None:
    edges = index.callers.get(va, [])
    for site, caller in edges:
        if caller not in index.rows:
            continue
        if caller not in cache:
            cache[caller] = leaf.direct_call_sites(image, caller, caller + index.rows[caller][0])
        if cache[caller].get(site) == va:
            return {"site": f"{site:#010x}", "caller": f"{caller:#010x}",
                    "indexed_bl_sites": len(edges),
                    "indexed_callers": len({caller for _site, caller in edges})}
    return None


def examine(image: leaf.CodeImage, index: leaf_specs.Index, cited: list[int],
            code_low: int, code_high: int, va: int,
            limits: dag.DagLimits = dag.DagLimits(),
            witness_cache: dict[int, dict[int, int]] | None = None) -> dict:
    """Classify one Phase 0 row for the call-DAG ledger."""
    size, region, origins = index.rows[va]
    row = {"va": f"{va:#010x}", "shard": index.shard(va), "index_size": size,
           "region": region, "origins": origins.split(",")}
    try:
        if region != "code":
            raise leaf.Reject("not-in-code-region")
        if leaf_specs._range_cited(cited, va, va + size):
            raise leaf.Reject("already-cited")
        dag_contract = dag.derive_dag(image, va, va + size, code_low, code_high, limits)
        if not dag_contract.crosses_row:
            raise leaf.Reject("pure-leaf")
        contract = dag_contract.contract
        for address, _sz in contract.literals:
            if not index.in_code(address):
                raise leaf.Reject("literal-outside-code", f"{address:#x}")
        cache = {} if witness_cache is None else witness_cache
        witness = _cached_entry_witness(image, index, va, cache)
        if witness is None:
            raise leaf.Reject("proven-symbolic-no-direct-call-witness")
        proof = replay.prove(image, va, va + size, seed=va, random_cases=RANDOM_CASES,
                             limits=limits, contract=contract)
    except leaf.Reject as reject:
        row.update(status="rejected", reason=reject.reason, detail=reject.detail)
        return row
    callers = {caller for _site, caller in index.callers.get(va, [])}
    body = contract.body
    row.update(
        status="proven",
        callees=[f"{callee:#010x}" for callee in dag_contract.callees],
        max_call_depth=dag_contract.max_call_depth_used,
        body_instruction_count=len(body.insns),
        body_bytes=sum(insn.size for insn in body.insns.values()),
        return_sites=[f"{site:#010x}" for site in body.returns],
        body_sha256=proof.receipt["body_sha256"],
        literal_words=len(contract.literals),
        literal_sha256=proof.receipt["literal_sha256"],
        entry_witness=witness,
        caller_shards=sorted({index.shard(caller) for caller in callers}),
        shape=proof.shape,
        paths=len(contract.paths),
        stack_bytes=contract.stack_bytes,
        contract=proof.text,
        receipt=proof.receipt,
        receipt_sha256=proof.receipt_sha256,
    )
    return row


_WORKER: dict = {}


def _worker_init(image_path: str, database: str, cited: list[int],
                 code_low: int, code_high: int) -> None:
    _WORKER["image"] = leaf.CodeImage(leaf_specs.load_image(Path(image_path)), BASE)
    _WORKER["index"] = leaf_specs.Index(Path(database))
    _WORKER["cited"] = cited
    _WORKER["code_low"] = code_low
    _WORKER["code_high"] = code_high
    _WORKER["witness_cache"] = {}


def _scan_worker(va: int) -> dict:
    return examine(_WORKER["image"], _WORKER["index"], _WORKER["cited"],
                   _WORKER["code_low"], _WORKER["code_high"], va,
                   witness_cache=_WORKER["witness_cache"])


def _verify_worker(record: dict) -> tuple[str, dict]:
    va = int(record["va"], 16)
    row = examine(_WORKER["image"], _WORKER["index"], [],
                  _WORKER["code_low"], _WORKER["code_high"], va,
                  witness_cache=_WORKER["witness_cache"])
    return record["va"], row


def ledger_record(row: dict) -> dict:
    receipt = row["receipt"]
    cases = receipt["cases"]
    proof = (f"{METHOD}; {row['paths']} path(s), all replayed; inputs: "
             + ", ".join(f"{count} {label}" for label, count in cases.items())
             + f"; {receipt['accesses_compared']} memory accesses and every register compared; "
             f"receipt sha256 {row['receipt_sha256']}")
    return {
        "va": row["va"],
        "roles": {"dag": [EVIDENCE]},
        "shard": row["shard"],
        "index_size": row["index_size"],
        "region": row["region"],
        "origins": row["origins"],
        "callees": row["callees"],
        "max_call_depth": row["max_call_depth"],
        "body_instruction_count": row["body_instruction_count"],
        "return_sites": row["return_sites"],
        "body_sha256": row["body_sha256"],
        "literal_sha256": row["literal_sha256"],
        "entry_witness": row["entry_witness"],
        "shape": row["shape"],
        "paths": row["paths"],
        "stack_bytes": row["stack_bytes"],
        "contract": row["contract"],
        "proof": [proof],
        "receipt_sha256": row["receipt_sha256"],
        "state": STATE,
    }


def scan(image_path: Path, database: Path, out_dir: Path, root: Path, cited_rev: str,
         also_cited: list[Path], prior_dag_ledgers: list[Path], jobs: int,
         only: list[int] | None = None) -> dict:
    index = leaf_specs.Index(database)
    low = min(start for start, _end in index.code)
    high = max(end for _start, end in index.code)
    revision = subprocess.run(["git", "-C", str(root), "rev-parse", cited_rev],
                              capture_output=True, check=True, text=True).stdout.strip()
    texts = tracked_texts_excluding_dag(root, revision)
    texts += [Path(path).read_text(encoding="utf-8", errors="replace") for path in also_cited]
    cited_set = set(leaf_specs.cited_addresses(texts, low, high))
    for ledger_file in prior_dag_ledgers:
        if Path(ledger_file).is_file():
            for rec in leaf_specs.read_ledger(Path(ledger_file)):
                cited_set.add(int(rec["va"], 16))
    cited = sorted(cited_set)
    targets = sorted(only if only is not None else index.rows)
    with ProcessPoolExecutor(max_workers=jobs, initializer=_worker_init,
                             initargs=(str(image_path), str(database), cited, low, high)) as pool:
        rows = list(pool.map(_scan_worker, targets, chunksize=64))
    reasons = Counter(row.get("reason", row["status"]) for row in rows)
    payload = {
        "schema_version": 1,
        "image_sha256": IMAGE_SHA256,
        "function_rows": len(index.rows),
        "examined": len(rows),
        "cited_revision": revision,
        "cited_text_files": len(texts) - len(also_cited),
        "cited_code_addresses": len(cited),
        "also_cited_sources": [Path(path).name for path in also_cited],
        "random_cases": RANDOM_CASES,
        "limits": vars(dag.DagLimits()),
        "summary": dict(sorted(reasons.items(), key=lambda item: (-item[1], item[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "dag_scan.json"
    path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    payload["path"] = str(path)
    return payload


def select(scan_path: Path, count: int, max_contract: int,
           shard_filter: str | None = None,
           exclude: frozenset[int] = frozenset()) -> list[dict]:
    """Deterministic round-robin sample across ``(shard, shape, caller_shards)``."""
    payload = json.loads(Path(scan_path).read_text(encoding="utf-8"))
    proven = [
        row for row in payload["rows"]
        if row["status"] == "proven"
        and len(row["contract"]) <= max_contract
        and int(row["va"], 16) not in exclude
        and (shard_filter is None or row["shard"] == shard_filter)
        and not any(term in row["contract"] for term in RAW_FLAG_TERMS)
    ]
    groups: dict[tuple, list[dict]] = {}
    for row in proven:
        groups.setdefault((row["shard"], row["shape"], tuple(row["caller_shards"])),
                          []).append(row)
    for rows in groups.values():
        rows.sort(key=lambda row: hashlib.sha256(row["va"].encode()).hexdigest())
    chosen: list[dict] = []
    order = sorted(groups)
    while len(chosen) < count and any(groups.values()):
        for key in order:
            if groups[key] and len(chosen) < count:
                chosen.append(groups[key].pop(0))
    chosen.sort(key=lambda row: int(row["va"], 16))
    return [ledger_record(row) for row in chosen]


def check_ledger(records: list[dict], prior_records: list[dict] | None = None) -> Counter:
    """Offline structural validation of a call-DAG ledger."""
    by_shard: Counter = Counter()
    last = -1
    prior_vas = {int(item["va"], 16) for item in prior_records or []}
    for record in records:
        va = int(record["va"], 16)
        if va & 1 or va <= last:
            raise ValueError(f"{record['va']}: addresses must be even, unique and ascending")
        last = va
        if va in prior_vas:
            raise ValueError(f"{record['va']} is already in a prior function ledger")
        if record["state"] != STATE or record["roles"] != {"dag": [EVIDENCE]}:
            raise ValueError(f"{record['va']}: unexpected state or role")
        if record["receipt_sha256"] not in record["proof"][0]:
            raise ValueError(f"{record['va']}: the proof does not name its receipt")
        if not record["contract"].isascii() or not record["return_sites"]:
            raise ValueError(f"{record['va']}: malformed contract or return sites")
        if not isinstance(record.get("callees"), list) or record.get("max_call_depth", -1) < 0:
            raise ValueError(f"{record['va']}: missing callees or max_call_depth")
        by_shard[record["shard"]] += 1
    return by_shard


def verify(image_path: Path, database: Path, ledger_paths: list[Path],
           prior_paths: list[Path], jobs: int = 8) -> Counter:
    """Re-derive and Unicorn-replay every ledger row across ``ledger_paths``."""
    index = leaf_specs.Index(database)
    low = min(start for start, _end in index.code)
    high = max(end for _start, end in index.code)
    records: list[dict] = []
    for path in ledger_paths:
        records.extend(leaf_specs.read_ledger(path))
    records.sort(key=lambda rec: int(rec["va"], 16))
    prior: list[dict] = []
    for path in prior_paths:
        if path.is_file():
            prior.extend(leaf_specs.read_ledger(path))
    by_shard = check_ledger(records, prior)
    for record in records:
        if int(record["va"], 16) not in index.rows:
            raise SystemExit(f"{record['va']} is not an index row")
    with ProcessPoolExecutor(max_workers=jobs, initializer=_worker_init,
                             initargs=(str(image_path), str(database), [], low, high)) as pool:
        results = dict(pool.map(_verify_worker, records, chunksize=16))
    for record in records:
        row = results[record["va"]]
        if row["status"] != "proven":
            raise SystemExit(f"{record['va']}: {row.get('reason')} {row.get('detail')}")
        fresh = ledger_record(row)
        if fresh != record:
            keys = sorted(key for key in fresh if fresh[key] != record.get(key))
            raise SystemExit(f"{record['va']}: ledger differs in {', '.join(keys)}")
    return by_shard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="examine index rows and prove call-DAG contracts")
    scan_p.add_argument("image", type=Path)
    scan_p.add_argument("database", type=Path)
    scan_p.add_argument("--out", type=Path, required=True)
    scan_p.add_argument("--root", type=Path, default=Path("."))
    scan_p.add_argument("--cited-rev", default="HEAD")
    scan_p.add_argument("--also-cited", type=Path, nargs="*", default=[])
    scan_p.add_argument("--prior-dag", type=Path, nargs="*", default=[LEDGER])
    scan_p.add_argument("--jobs", type=int, default=8)
    scan_p.add_argument("--only", type=lambda text: int(text, 0), nargs="*")

    sel_p = sub.add_parser("select", help="select proven DAG contracts from a scan")
    sel_p.add_argument("scan", type=Path)
    sel_p.add_argument("--count", type=int, default=300)
    sel_p.add_argument("--max-contract", type=int, default=1200)
    sel_p.add_argument("--shard", default=None)
    sel_p.add_argument("--exclude", type=lambda text: int(text, 0), nargs="*", default=[])
    sel_p.add_argument("--ledger", type=Path, default=LEDGER)

    ver_p = sub.add_parser("verify", help="re-prove every DAG ledger row from the image")
    ver_p.add_argument("image", type=Path)
    ver_p.add_argument("database", type=Path)
    ver_p.add_argument("ledgers", type=Path, nargs="+")
    ver_p.add_argument("--prior", type=Path, nargs="*", default=[SETTING_LEDGER, LEAF_LEDGER])
    ver_p.add_argument("--jobs", type=int, default=8)

    cnt_p = sub.add_parser("counts", help="print per-shard function-count delta")
    cnt_p.add_argument("ledgers", type=Path, nargs="+")

    args = parser.parse_args(argv)
    if args.command == "scan":
        payload = scan(args.image, args.database, args.out, args.root, args.cited_rev,
                       args.also_cited, args.prior_dag, args.jobs, args.only)
        print(f"examined {payload['examined']} rows -> {payload['path']}")
        for reason, count in payload["summary"].items():
            print(f"  {count:6d}  {reason}")
        return 0
    if args.command == "select":
        records = select(args.scan, args.count, args.max_contract,
                         args.shard, frozenset(args.exclude))
        check_ledger(records)
        leaf_specs.write_ledger(args.ledger, records)
        print(f"wrote {len(records)} records to {args.ledger}")
        return 0
    if args.command == "verify":
        by_shard = verify(args.image, args.database, args.ledgers, args.prior, args.jobs)
        print(f"verified {sum(by_shard.values())} ledger rows: {dict(sorted(by_shard.items()))}")
        return 0
    records = []
    for path in args.ledgers:
        records.extend(leaf_specs.read_ledger(path))
    records.sort(key=lambda rec: int(rec["va"], 16))
    by_shard = check_ledger(records)
    for shard, count in sorted(by_shard.items()):
        print(f"{shard}: spec_ready +{count}, unmapped -{count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
