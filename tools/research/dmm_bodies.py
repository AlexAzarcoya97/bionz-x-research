"""Per-body DMM table matrix from an explicitly supplied module/config pair.

Runs the original ``dmm_ext_tbl_Init`` and ``dmm_unit_tbl_Init`` parsers in the
bounded cold-module slice of :mod:`tools.research.dmm_config_trace`, then
decodes the 64 AllocRule bytes of every extent header and resolves the
rule -> unit -> extent -> root chains. This is package-configuration parsing,
not allocator state: no kernel, IPC, device or camera path is executed.

Inputs are opt-in and identity-checked. The ``--bodies`` file is JSON::

    {"bodies": [{"name": "...", "module": "path/dmm.ko",
                 "module_sha256": "...", "config": "path/DmmConfig.bin",
                 "config_sha256": "..."}]}

Relative paths resolve against the repository root. A missing or mismatched
hash, a duplicate body name, or one of the recorded non-input images stops the
run before any table is decoded.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re

from project_paths import PROJECT_ROOT

BODY_KEYS = {'name', 'module', 'module_sha256', 'config', 'config_sha256'}
SHA256_RE = re.compile(r'^[0-9a-f]{64}$')
MAX_CHAIN_DEPTH = 64

# Images that are not the DMM package inputs this harness models. They are
# rejected by identity so a boot-initrd copy cannot silently stand in for the
# package pair.
NON_INPUT_SHA256 = {
    '8faf7e63ae0d1bb30a2126a4c0f26c492aeb5dfb4a6dc60b212aea8fe8051cbb':
        'updater initrd etc/DmmConfig.bin (1,416 bytes, not setting/DmmConfig.bin)',
    '81146c145802366c1d265ec0e1cbf30ee3c52759dacab822df1bced012a6f126':
        'updater initrd usr/kmod/dmm.ko (106,048 bytes, not the package kmod)',
}

LIMITS = [
    'Offline package-table parse only; parsed tables are not allocator state.',
    'Constructed cold module memory and stack; only the imports dmm_config_trace services.',
    'The selected DmmConfig.bin is the package file, not live /setting state on a body.',
    'No camera, /dev/mem, QEMU guest or IPC path is touched.',
]


class SpecError(ValueError):
    """An input body specification is incomplete or unsafe to use."""


def _resolve(path):
    candidate = Path(path)
    return candidate if candidate.is_absolute() else PROJECT_ROOT / candidate


def load_body_specs(path):
    """Load and validate the opt-in body list."""
    document = json.loads(Path(path).read_text(encoding='utf-8'))
    if set(document) != {'bodies'} or not isinstance(document['bodies'], list):
        raise SpecError('expected one top-level "bodies" list')
    if not document['bodies']:
        raise SpecError('body list is empty')
    names = set()
    bodies = []
    for index, row in enumerate(document['bodies']):
        if not isinstance(row, dict) or set(row) != BODY_KEYS:
            raise SpecError(f'body {index}: expected exactly {sorted(BODY_KEYS)}')
        name = row['name']
        if not isinstance(name, str) or not name.strip():
            raise SpecError(f'body {index}: empty name')
        if name in names:
            raise SpecError(f'body {index}: duplicate name {name!r}')
        names.add(name)
        for role in ('module', 'config'):
            if not isinstance(row[role], str) or not row[role]:
                raise SpecError(f'body {name!r}: empty {role} path')
        for role in ('module_sha256', 'config_sha256'):
            if not isinstance(row[role], str) or not SHA256_RE.fullmatch(row[role]):
                raise SpecError(f'body {name!r}: {role} is not a lowercase sha256')
        bodies.append(dict(row))
    return bodies


def _checked_input(path_text, expected, role):
    path = _resolve(path_text)
    if not path.is_file():
        raise SpecError(f'{role} not found: {path}')
    data = path.read_bytes()
    if not data:
        raise SpecError(f'{role} is empty: {path}')
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise SpecError(f'{role} sha256 mismatch: expected {expected}, found {actual} ({path})')
    if actual in NON_INPUT_SHA256:
        raise SpecError(f'{role} is a recorded non-input: {NON_INPUT_SHA256[actual]} ({path})')
    return path, data, actual


def _headers(tables):
    return list(tables['root_extents']) + list(tables['extents'])


def decode_rule_matrix(config, headers):
    """Decode header[+0x10..+0x4f] as the 64 rule bytes of every header."""
    rows = []
    values = set()
    active_counts = [0] * 64
    rule0_histogram = Counter()
    for header in headers:
        offset = header.get('header_file_offset')
        extent_id = header['header'][3]
        if offset is None:
            raise ValueError(f'extent 0x{extent_id:03x} has no recorded config offset')
        if offset < 0 or offset + 0x50 > len(config):
            raise ValueError(f'extent 0x{extent_id:03x} rules exceed the supplied config')
        rules = list(config[offset + 0x10:offset + 0x50])
        if len(rules) != 64:
            raise ValueError(f'extent 0x{extent_id:03x} rule bytes are not 64')
        values.update(rules)
        for rule, flag in enumerate(rules):
            if flag:
                active_counts[rule] += 1
        rule0_histogram[rules[0]] += 1
        rows.append({
            'id': extent_id,
            'parent': header['header'][2],
            'file_offset': offset,
            'rules_hex': bytes(rules).hex(),
        })
    return {
        'value_set': sorted(values),
        'active_counts': active_counts,
        'rule0_histogram': {f'0x{value:02x}': count
                            for value, count in sorted(rule0_histogram.items())},
        'headers': rows,
    }


def index_tables(tables):
    """Index header ids, leaf owners and rule bytes for chain resolution."""
    headers = _headers(tables)
    by_id = defaultdict(list)
    leaf_owners = defaultdict(list)
    rules_by_id = defaultdict(list)
    for header in headers:
        extent_id = header['header'][3]
        by_id[extent_id].append(header)
        rules_by_id[extent_id].append(header.get('rules'))
        for child in header['children']:
            leaf_owners[child[2]].append(extent_id)
    return {
        'headers': headers,
        'by_id': dict(by_id),
        'leaf_owners': {key: value for key, value in leaf_owners.items()},
        'rules_by_id': dict(rules_by_id),
    }


def _rules_for(index, header_id):
    rows = index['rules_by_id'].get(header_id)
    if not rows or any(rules is None for rules in rows):
        raise ValueError(f'no decoded rule bytes for header 0x{header_id:03x}')
    if len(rows) != 1:
        raise ValueError(f'duplicate header id 0x{header_id:03x} is ambiguous')
    return rows[0]


def describe_parent_links(tables, index):
    """Classify every header's word[2] parent reference.

    The root header points at itself (id 0 in the parsed bodies), so a parent
    equal to the header's own id is the terminal. A parent id that names a
    header is followed as a header; one that names only a child-row extent is
    followed through that row's owning header. An id that names both keeps the
    header reading, which is the per-node-kind rule the chains use.
    """
    roots = []
    header_links = leaf_links = 0
    also_leaf = 0
    unresolved = []
    for header in index['headers']:
        extent_id = header['header'][3]
        parent = header['header'][2]
        if parent == extent_id:
            roots.append(extent_id)
            continue
        is_header = parent in index['by_id']
        is_leaf = parent in index['leaf_owners']
        if is_header:
            header_links += 1
            if is_leaf:
                also_leaf += 1
        elif is_leaf:
            leaf_links += 1
        else:
            unresolved.append({'id': extent_id, 'parent': parent})
    return {
        'root_ids': roots,
        'roots': len(roots),
        'non_root_headers': len(index['headers']) - len(roots),
        'header_parent_links': header_links,
        'leaf_parent_links': leaf_links,
        'header_parents_also_leaf_ids': also_leaf,
        'unresolved_parent_links': unresolved,
    }


def _chain_entry(node, role, owner=None):
    entry = {'id': node, 'role': role}
    if owner is not None:
        entry['owner'] = owner
    return entry


def resolve_extent_chain(start, index, max_depth=MAX_CHAIN_DEPTH):
    """Resolve one extent id to its root, following word[2] and leaf owners.

    A header id climbs through its own word[2]; a parent equal to the header's
    own id is the root terminal. A parent that names only a child-row extent is
    a leaf: each distinct owning header is a branch, the leaf entry records
    that owner (its rule bytes count), and climbing continues from the owner's
    word[2]. An id that names both a header and a leaf keeps the header
    reading. Duplicate child rows with the same owner are one branch.
    """
    results = []
    unresolved = []
    ambiguous = []
    cycles = 0
    depth_exceeded = 0
    deepest = 0
    stack = [(start, [], set())]
    while stack:
        node, path, seen = stack.pop()
        if len(path) > max_depth:
            depth_exceeded += 1
            continue
        deepest = max(deepest, len(path))
        if node in seen:
            cycles += 1
            continue
        seen = seen | {node}
        headers = index['by_id'].get(node)
        if headers:
            for header in headers:
                parent = header['header'][2]
                entry = _chain_entry(node, 'root' if parent == node else 'header')
                if parent == node:
                    results.append({'path': path + [entry], 'root': node})
                else:
                    stack.append((parent, path + [entry], seen))
            continue
        owners = index['leaf_owners'].get(node)
        if owners:
            for owner in sorted(set(owners)):
                owner_rows = index['by_id'].get(owner, [])
                if len(owner_rows) != 1:
                    ambiguous.append({'id': owner, 'path': [item['id'] for item in path]})
                    continue
                parent = owner_rows[0]['header'][2]
                entry = _chain_entry(node, 'leaf', owner=owner)
                if parent == owner:
                    results.append({'path': path + [entry], 'root': owner})
                else:
                    stack.append((parent, path + [entry], seen))
            continue
        unresolved.append({'id': node, 'path': [item['id'] for item in path]})
    return {
        'chains': results,
        'unresolved': unresolved,
        'ambiguous': ambiguous,
        'cycles': cycles,
        'depth_exceeded': depth_exceeded,
        'deepest': deepest,
    }


def chain_rule_intersection(chain, index):
    """Rules active on every non-root header that owns a node of one chain.

    The root header points at itself and is the pool owner, not a sub-extent;
    its own rule bytes are not applied to the intersection. Every other header
    on the chain, including a leaf's recorded owner, must admit the rule.
    """
    header_ids = []
    for entry in chain['path']:
        header_id = entry['owner'] if entry['role'] == 'leaf' else entry['id']
        rows = index['by_id'].get(header_id, [])
        if rows and rows[0]['header'][2] == header_id:
            continue
        header_ids.append(header_id)
    active = set(range(64))
    for header_id in header_ids:
        rules = _rules_for(index, header_id)
        active &= {rule for rule, flag in enumerate(rules) if flag}
    return sorted(active)


def resolve_closure(tables, index):
    """Aggregate every unit extent reference's root-terminating chains."""
    unit_refs = 0
    paths = 0
    rule_specific_paths = 0
    unresolved = []
    ambiguous = []
    cycles = 0
    depth_exceeded = 0
    deepest = 0
    roots = Counter()
    for unit in tables['units']:
        for extent_id in unit['extents']:
            unit_refs += 1
            result = resolve_extent_chain(extent_id, index)
            paths += len(result['chains'])
            for chain in result['chains']:
                roots[chain['root']] += 1
                rule_specific_paths += len(chain_rule_intersection(chain, index))
            for item in result['unresolved']:
                unresolved.append({'unit': unit['unit'], 'extent': extent_id,
                                   'missing': item['id']})
            for item in result['ambiguous']:
                ambiguous.append({'unit': unit['unit'], 'extent': extent_id,
                                  'id': item['id']})
            cycles += result['cycles']
            depth_exceeded += result['depth_exceeded']
            deepest = max(deepest, result['deepest'])
    return {
        'unit_refs': unit_refs,
        'chains': paths,
        'rule_specific_paths': rule_specific_paths,
        'unresolved_refs': unresolved,
        'ambiguous_refs': ambiguous,
        'cycles': cycles,
        'depth_exceeded': depth_exceeded,
        'deepest_path': deepest,
        'terminal_roots': {f'0x{root:03x}': count for root, count in sorted(roots.items())},
    }


def describe_units(tables, index, unit_types):
    """Return every chain for the requested unit types."""
    described = {}
    for unit_type in unit_types:
        rows = [unit for unit in tables['units'] if unit['unit'] == unit_type]
        entry = {'present': bool(rows), 'rows': []}
        for unit in rows:
            chains = []
            missing = []
            for extent_id in unit['extents']:
                result = resolve_extent_chain(extent_id, index)
                for chain in result['chains']:
                    chains.append({
                        'extent': extent_id,
                        'path': chain['path'],
                        'root': chain['root'],
                        'rules': chain_rule_intersection(chain, index),
                    })
                missing.extend({'extent': extent_id, 'missing': item['id']}
                               for item in result['unresolved'])
            entry['rows'].append({
                'extents': unit['extents'],
                'chains': chains,
                'unresolved': missing,
            })
        described[f'0x{unit_type:08x}'] = entry
    return described


def format_chain(chain):
    parts = []
    for entry in chain['path']:
        if entry['role'] == 'leaf':
            parts.append(f"0x{entry['id']:03x}[row:0x{entry['owner']:03x}]")
        elif entry['role'] == 'root':
            parts.append(f"0x{entry['id']:03x}[root]")
        else:
            parts.append(f"0x{entry['id']:03x}")
    return ' -> '.join(parts)


def parse_body(spec, unit_types):
    """Parse one body with both original table parsers and decode its matrix."""
    from tools.research.dmm_config_trace import DmmConfigProbe

    module_path, module, module_sha = _checked_input(
        spec['module'], spec['module_sha256'], 'module')
    config_path, config, config_sha = _checked_input(
        spec['config'], spec['config_sha256'], 'config')
    probe = DmmConfigProbe(module, config)
    calls = []
    for name in ('dmm_ext_tbl_Init', 'dmm_unit_tbl_Init'):
        result = probe.call(name)
        calls.append({
            'function': name,
            'status': result['status'],
            'return_value': result['return_value'],
            'config_cursor': result.get('config_cursor'),
            'instructions': result['instructions_executed'],
            'helper_calls': result['helper_calls'],
        })
        if result['status'] != 'isolated_function_return' or result['return_value'] != 0:
            raise RuntimeError(f"{spec['name']}: {name} did not return 0 "
                               f"({result['status']}, {result['return_value']})")
    tables = probe.tables()
    headers = _headers(tables)
    rules = decode_rule_matrix(config, headers)
    for header, row in zip(headers, rules['headers']):
        header['rules'] = list(bytes.fromhex(row['rules_hex']))
    index = index_tables(tables)
    parents = describe_parent_links(tables, index)
    closure = resolve_closure(tables, index)
    return {
        'name': spec['name'],
        'module': {'path': str(module_path), 'sha256': module_sha, 'size': len(module)},
        'config': {'path': str(config_path), 'sha256': config_sha, 'size': len(config)},
        'parsers': calls,
        'counts': {
            'root_headers': len(tables['root_extents']),
            'extent_headers': len(tables['extents']),
            'headers': len(headers),
            'headers_with_config_offset': sum(
                1 for header in headers if header.get('header_file_offset') is not None),
            'unit_records': len(tables['units']),
        },
        'parent_links': parents,
        'rules': rules,
        'closure': closure,
        'units': describe_units(tables, index, unit_types),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bodies', required=True,
                        help='JSON body list (name, paths and sha256 identities)')
    parser.add_argument('--units', default='0xe0b00,0x280,0x276,0x274',
                        help='comma-separated unit types to describe')
    parser.add_argument('--out', help='write the full matrix JSON here')
    args = parser.parse_args(argv)

    unit_types = [int(value, 0) for value in args.units.split(',') if value]
    report = {'tool': 'tools.research.dmm_bodies', 'limits': LIMITS, 'bodies': []}
    for spec in load_body_specs(args.bodies):
        body = parse_body(spec, unit_types)
        report['bodies'].append(body)
        print(f"{body['name']}")
        print(f"  dmm.ko {body['module']['sha256']} ({body['module']['size']} B)")
        print(f"  DmmConfig.bin {body['config']['sha256']} ({body['config']['size']} B)")
        for call in body['parsers']:
            print(f"  {call['function']}: cursor {call['config_cursor']}, "
                  f"{call['instructions']} instructions")
        counts = body['counts']
        print(f"  headers {counts['headers']} (root {counts['root_headers']}, "
              f"extents {counts['extent_headers']}), units {counts['unit_records']}")
        parents = body['parent_links']
        print(f"  parents: roots {parents['roots']}, header links "
              f"{parents['header_parent_links']}, leaf links {parents['leaf_parent_links']}, "
              f"unresolved {len(parents['unresolved_parent_links'])}")
        closure = body['closure']
        print(f"  closure: {closure['unit_refs']} unit refs -> {closure['chains']} chains "
              f"({closure['rule_specific_paths']} chain-rule paths), "
              f"{len(closure['unresolved_refs'])} unresolved, {closure['cycles']} cycles")
        for name, unit in body['units'].items():
            if not unit['present']:
                print(f"  unit {name}: absent")
                continue
            for row in unit['rows']:
                print(f"  unit {name}: extents {[hex(x) for x in row['extents']]}")
                for chain in row['chains']:
                    print(f"    {format_chain(chain)} rules {chain['rules']}")
    if args.out:
        output = Path(args.out)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        print(f'wrote {output}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
