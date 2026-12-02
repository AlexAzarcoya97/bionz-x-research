"""E8141. Test the coverage limits of the static VA search on stock ORIL."""

import hashlib
import struct
import unittest
from collections import defaultdict
from functools import lru_cache

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone.arm_const import ARM_REG_R0

from tests.test_dfeout_diagnostic_references import BASE, IMAGE_SHA256, _find_avcam_image

END = 0x63DC7280
UNRESOLVED = {
    0x63EE5AA7, 0x63EE9F30, 0x63EEA666, 0x63EF2439, 0x63EF59EF, 0x63EF5A98,
    0x63EF5DC6, 0x63EF5E3B, 0x63EF5F12, 0x63EF5F5A, 0x63EFA018, 0x63EFA4F9,
    0x63F094DA, 0x63F1673F, 0x63F167B0, 0x63F493A4,
}
PIC_CONTROLS = {0x63EF2287, 0x63EF2361, 0x63F17CC1, 0x63F17DCE, 0x63F7FAD7}
POINTER_CONTROLS = {0x63EB3D76, 0x63F135A5, 0x63F3D8A1, 0x63F87C8E}


def thumb_pic_operands(image, targets):
    """Literal LDR into Rd, then ADD Rd, PC with a direct bounded path between them."""
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    cs.detail = True

    @lru_cache(maxsize=16384)
    def instruction(pc):
        return next(cs.disasm(image[pc - BASE:pc - BASE + 4], pc, count=1), None)

    def reaches(start, add, rd):
        pending = [(start, 0)]
        seen = set()
        while pending:
            pc, depth = pending.pop()
            if pc == add:
                return True
            if pc in seen or depth >= 256 or abs(pc - start) > 16384:
                continue
            seen.add(pc)
            ins = instruction(pc)
            if ins is None:
                continue
            op, operands = ins.mnemonic, ins.op_str
            if ARM_REG_R0 + rd in ins.regs_access()[1]:
                continue
            if op in ("bl", "blx") or op.startswith(("bx", "tbb", "tbh", "svc", "udf")):
                continue
            if (op.startswith("pop") and "pc" in operands) or operands.startswith("pc,"):
                continue
            if (op.startswith("b") and not op.startswith(("bfi", "bfc", "bic"))) or op in ("cbz", "cbnz"):
                if "#" not in operands:
                    continue
                pending.append((int(operands.rsplit("#", 1)[1], 0), depth + 1))
                if op in ("b", "b.w"):
                    continue
            pending.append((pc + ins.size, depth + 1))
        return False

    resolved = defaultdict(set)
    low, high = min(targets), max(targets)
    for off in range(0, END - BASE - 4, 2):
        h, n = struct.unpack_from("<HH", image, off)
        if h >> 11 == 9:
            rd, disp, size = (h >> 8) & 7, (h & 255) * 4, 2
        elif h in (0xF8DF, 0xF85F):
            rd, disp, size = n >> 12, (n & 4095) * (1 if h == 0xF8DF else -1), 4
        else:
            continue
        load = BASE + off
        pool = ((off + 4) & ~3) + disp
        if pool < 0 or pool + 4 > len(image) or rd >= 13:
            continue
        displacement = struct.unpack_from("<I", image, pool)[0]
        anchor = load + 4 + displacement
        if not low - 16384 <= anchor <= high + 16384:
            continue
        for target in targets:
            add = target - displacement - 4
            if add % 2 or abs(add - load) > 16384 or not BASE <= add < END:
                continue
            hw = struct.unpack_from("<H", image, add - BASE)[0]
            if hw == (0x4478 | (rd & 7) | ((rd & 8) << 4)) and reaches(load + size, add, rd):
                resolved[target].add((load, add, BASE + pool))
    return resolved


class UnresolvedStringOperands(unittest.TestCase):
    def test_static_search_and_positive_controls(self):
        path = _find_avcam_image()
        if path is None:
            self.skipTest("local ILCE-6400 2.00 image required")
        image = path.read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), IMAGE_SHA256)
        self.assertEqual({va for va in UNRESOLVED | POINTER_CONTROLS
                          if image.find(struct.pack("<I", va)) >= 0}, POINTER_CONTROLS)
        for va in UNRESOLVED:
            start = va - BASE
            end = image.index(b"\0", start)
            self.assertEqual(image[start - 1], 0)
            self.assertGreater(end - start, 3)
        hits = thumb_pic_operands(image, UNRESOLVED | PIC_CONTROLS)
        self.assertEqual(set(hits), PIC_CONTROLS)
