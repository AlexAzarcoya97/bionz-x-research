"""Read-only offline map of the ILCE-7M3 4.04 warm-boot image (WBI) controls (E0866 section 6).

It reads the preserved firmware package and never touches a camera. It reports:

* the WBI1 header of the packaged ``nflasha5`` image;
* the ``task_struct`` records inside the decoded image whose ``comm`` and pid/tgid match the
  processes observed on the real body (pid and tgid sit 228 bytes before ``comm``);
* the ``warm.*`` / WBI kernel command-line parameters in both ``kemco.txt`` files;
* the four ``/sys/power`` WBI attributes (name, mode, show, store) and the kernel symbols for
  them, read from the attribute records that ``create_warm_boot_proc`` registers;
* which kernel modules import ``wbi_drop`` and which root-filesystem files name the WBI or
  SSBoot control files.

Usage::

    python -m tools.research.wbi_map_ilce7m3 [--firmware DIR] [--report FILE]

Only addresses, sizes, counts and parameter values are reported; no image bytes are written.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys

from project_paths import PROJECT_ROOT

FIRMWARE = os.path.join(PROJECT_ROOT, 'firmware', 'extracted_a7iii_v4.04', 'firmware.tar_unpacked')
KALLSYMS = os.path.join(PROJECT_ROOT, 'artifacts', 'analysis', 'a7iii-4.04', 'kallsyms.json')
KERNEL_BASE = 0x60108000
ATTR_POINTERS = 0x6049D3B8  # literal pool of __boottime_create_warm_boot_proc: four attribute records
TASK_PID_DELTA = -228
OBSERVED_PIDS = {'bootin.elf': 155, 'ash': 162, 'im.elf': 163}
KEMCO_KEYS = re.compile(r'^(warm\.|wbi|wbimem|cmpr\.|basic\.prof_path|ssboot)')
CONTROL_NAMES = (b'/proc/ssboot', b'/sys/power/image_', b'image_drop', b'image_mode', b'/sys/power/state')


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def parse_kemco(text):
    """Return the WBI-related ``key=value`` parameters of a kemco.txt, in order (repeats kept)."""
    found = []
    for token in text.split():
        if '=' in token and KEMCO_KEYS.match(token):
            key, value = token.split('=', 1)
            found.append((key, value))
    return found


def find_tasks(memory, observed, delta=TASK_PID_DELTA):
    """Find 4-byte aligned 16-byte ``comm`` fields whose pid and tgid at ``delta`` match."""
    hits = {}
    for name, pid in observed.items():
        raw = name.encode()
        if len(raw) >= 16:
            raise ValueError('comm longer than 15 bytes')
        pattern = re.escape(raw) + b'\x00'
        for match in re.finditer(pattern, memory):
            offset = match.start()
            if offset % 4 or offset + delta < 0 or memory[offset:offset + 16][len(raw):].strip(b'\x00'):
                continue
            if struct.unpack_from('<II', memory, offset + delta) == (pid, pid):
                hits.setdefault(name, []).append(offset)
    return hits


def read_cstring(image, address, base=KERNEL_BASE, limit=64):
    offset = address - base
    if not 0 <= offset < len(image):
        return None
    return image[offset:offset + limit].split(b'\x00')[0].decode('ascii', 'replace')


def attribute_records(image, pool, count=4, base=KERNEL_BASE):
    """Decode ``struct kobj_attribute`` records {name, mode, show, store} listed in a literal pool."""
    records = []
    for index in range(count):
        record = struct.unpack_from('<I', image, pool - base + 4 * index)[0]
        name, mode, show, store = struct.unpack_from('<IIII', image, record - base)
        records.append({'record': record, 'name': read_cstring(image, name, base),
                        'mode': oct(mode & 0o7777), 'show': show, 'store': store})
    return records


def symbol_names(path, addresses):
    if not os.path.exists(path):
        return {}
    wanted = set(addresses)
    names = {}
    with open(path) as handle:
        for symbol in json.load(handle)['symbols']:
            if symbol['address'] in wanted:
                names.setdefault(symbol['address'], symbol['name'])
    return names


def decode_wbi(path):
    sys.path.insert(0, PROJECT_ROOT)
    from tools.research.wbi_memory import decode_section, parse_sections
    with open(path, 'rb') as handle:
        raw = handle.read()
    header, sections = parse_sections(raw)
    memory = bytearray()
    for section in sections:
        data, _, _ = decode_section(raw, section)
        memory.extend(data)
    return header, sections, bytes(memory)


def files_naming(root, needles, skip_suffix=('.ko',)):
    hits = {}
    for folder, _, names in os.walk(root):
        for name in names:
            path = os.path.join(folder, name)
            if name.endswith(skip_suffix) or os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, 'rb') as handle:
                data = handle.read()
            matched = sorted(n.decode() for n in needles if n in data)
            if matched:
                hits[os.path.relpath(path, root)] = matched
    return hits


def modules_importing(root, symbol):
    found = []
    for folder, _, names in os.walk(root):
        for name in names:
            if name.endswith('.ko'):
                with open(os.path.join(folder, name), 'rb') as handle:
                    if b'\x00' + symbol + b'\x00' in handle.read():
                        found.append(os.path.relpath(os.path.join(folder, name), root))
    return sorted(set(found))


def build_report(firmware):
    dev = os.path.join(firmware, '0700_part_image', 'dev')
    wbi_path = os.path.join(dev, 'nflasha5')
    kernel_path = os.path.join(dev, 'nflasha3_unpacked', 'vmlinux.bin')
    header, sections, memory = decode_wbi(wbi_path)
    with open(kernel_path, 'rb') as handle:
        kernel = handle.read()
    records = attribute_records(kernel, ATTR_POINTERS)
    names = symbol_names(KALLSYMS, [r['show'] for r in records] + [r['store'] for r in records])
    for record in records:
        record['show'] = '%#x %s' % (record['show'], names.get(record['show'], ''))
        record['store'] = '%#x %s' % (record['store'], names.get(record['store'], ''))
        record['record'] = '%#x' % record['record']
    kemco = {}
    for rel in ('0800_appli/setting/kemco.txt', '0400_updater/dev/nflasha1_unpacked/boot/kemco.txt'):
        with open(os.path.join(firmware, rel), errors='replace') as handle:
            kemco[rel] = parse_kemco(handle.read())
    tasks = find_tasks(memory, OBSERVED_PIDS)
    roots = [os.path.join(dev, p) for p in ('nflasha7_unpacked', 'nflasha15_unpacked',
                                            'nflasha3_unpacked/initrd.img_unpacked')]
    return {
        'inputs': {'nflasha5_sha256': sha256(wbi_path), 'vmlinux_sha256': sha256(kernel_path)},
        'wbi_header': {k: (hex(v) if isinstance(v, int) else v) for k, v in header.items()},
        'wbi_sections': len(sections), 'wbi_expanded_bytes': len(memory),
        'tasks_matching_observed_pids': {k: [hex(o) for o in v] for k, v in tasks.items()},
        'linux_banner_in_image': bool(re.search(rb'Linux version 3\.0\.27_nl-rt106\+', memory)),
        'sys_power_attributes': records,
        'kemco_wbi_parameters': kemco,
        'modules_importing_wbi_drop': {os.path.basename(r): modules_importing(r, b'wbi_drop') for r in roots},
        'rootfs_files_naming_controls': {os.path.basename(r): files_naming(r, CONTROL_NAMES) for r in roots},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--firmware', default=FIRMWARE)
    parser.add_argument('--report')
    args = parser.parse_args(argv)
    report = json.dumps(build_report(args.firmware), indent=1)
    if args.report:
        with open(args.report, 'w') as handle:
            handle.write(report + '\n')
    print(report)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
