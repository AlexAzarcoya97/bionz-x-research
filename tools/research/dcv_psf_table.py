"""dcv_psf_table_movie*.bin reader and corrected-layout generator (pure Python, integer arithmetic).

Layout (E0678, re-verified here on the retail 8.2.5.7 files):
  bytes 0x00..0x2F ASCII tags; u16 @0x30 file size; u16 @0x40 zone grid (cols, rows) = (9, 7);
  zone data starts at byte 144 (0x90).
  movie / movie_4k (10,728 B): 63 zones x 84 int16 = 9x9 row-major kernel + 3 zero pads (centre tap 40).
  movie_bayer (18,288 B): 3 groups (byte offsets 144, 6192, 12240) x 63 zones x 48 int16.
    group 0 = rows of 10 (5-tap same-phase row + 4-tap other-green-phase row + 0), centre tap 22;
    groups 1, 2 = 5x5 row-major kernel then zeros, centre tap 12.

The legacy Arrivederci v4/v5 builder started at 0xEC and scaled 48-value blocks, which cuts across the
84-value zone records of the 9x9 tables and leaves most of zone (0,0) group 0 of the Bayer table stock.
This generator scales every tap of each zone record by the rational gain NUM/DEN, rounding half away
from zero (mirror-equal taps stay equal), then folds the rounding error into the centre tap so that the
zone sum equals round(NUM/DEN * stock_sum). Header and zero pads are unchanged. The C mod
(mods/dcv_soft/dcv_soft.c) implements the same integer arithmetic; both are checked with FNV-1a 32.

usage: python3 -m tools.research.dcv_psf_table check FILE
       python3 dcv_table.py scale SRC NUM DEN OUT
"""
import hashlib
import struct
import sys

DATA = 144
COLS, ROWS = 9, 7
NZ = COLS * ROWS
SIZE_9X9 = DATA + NZ * 84 * 2          # 10,728
SIZE_BAYER = DATA + 3 * NZ * 48 * 2    # 18,288


def layout(blob):
    """-> list of (byte offset, n taps, centre index) for every zone record."""
    if struct.unpack_from('<H', blob, 0x30)[0] != len(blob):
        raise ValueError('size field mismatch')
    if struct.unpack_from('<2H', blob, 0x40) != (COLS, ROWS):
        raise ValueError('zone grid is not 9x7')
    if len(blob) == SIZE_9X9:
        return [(DATA + z * 168, 84, 40) for z in range(NZ)]
    if len(blob) == SIZE_BAYER:
        offs = struct.unpack_from('<3I', blob, 0x78)
        if offs != (144, 6192, 12240):
            raise ValueError('unexpected Bayer group offsets')
        return [(offs[g] + z * 96, 48, 22 if g == 0 else 12) for g in range(3) for z in range(NZ)]
    raise ValueError(f'unknown table size {len(blob)}')


def records(blob):
    return [list(struct.unpack_from(f'<{n}h', blob, off)) for off, n, _ in layout(blob)]


def rnd_ratio(v, num, den):
    """round(v * num / den), half away from zero, exact integers."""
    a = abs(v) * num * 2 + den
    q = a // (2 * den)
    return q if v >= 0 else -q


def scale_record(rec, centre, num, den):
    out = [rnd_ratio(v, num, den) for v in rec]
    out[centre] += rnd_ratio(sum(rec), num, den) - sum(out)
    return out


def build(blob, num, den):
    if not (0 <= num <= den):
        raise ValueError('gain must be in [0, 1]')
    out = bytearray(blob)
    for (off, n, c), rec in zip(layout(blob), records(blob)):
        s = scale_record(rec, c, num, den)
        if not all(-32768 <= v <= 32767 for v in s):
            raise ValueError('tap out of int16 range')
        struct.pack_into(f'<{n}h', out, off, *s)
    assert out[:DATA] == blob[:DATA]
    return bytes(out)


def fnv1a32(data):
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def symmetric9(k):
    g = [k[r * 9:(r + 1) * 9] for r in range(9)]
    return all(g[r][c] == g[8 - r][c] == g[r][8 - c] for r in range(9) for c in range(9))


def health(blob):
    lay = layout(blob)
    recs = records(blob)
    cent = [r[c] for (_, _, c), r in zip(lay, recs)]
    sums = [sum(r) for r in recs]
    rep = {'sha256': hashlib.sha256(blob).hexdigest(), 'fnv1a32': '%08x' % fnv1a32(blob),
           'centre_min': min(cent), 'centre_max': max(cent), 'sum_min': min(sums), 'sum_max': max(sums)}
    if len(blob) == SIZE_9X9:
        rep['asymmetric_zones'] = sum(not symmetric9(r[:81]) for r in recs)
        rep['identical_zones'] = len({tuple(r) for r in recs}) == 1
    else:
        rep['identical_zones_per_group'] = [len({tuple(r) for r in recs[g * NZ:(g + 1) * NZ]}) == 1 for g in range(3)]
    return rep


if __name__ == '__main__':
    if sys.argv[1] == 'check':
        print(health(open(sys.argv[2], 'rb').read()))
    elif sys.argv[1] == 'scale':
        src = open(sys.argv[2], 'rb').read()
        out = build(src, int(sys.argv[3]), int(sys.argv[4]))
        open(sys.argv[5], 'wb').write(out)
        print(health(out))
    else:
        raise SystemExit(__doc__)
