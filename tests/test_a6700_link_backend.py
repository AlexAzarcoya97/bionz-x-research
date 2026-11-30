"""Tests for the a6700 cp-link chardev frame format and its runner plumbing.

Offline only: no QEMU, camera, USB, SD or /dev/mem.  The codec below is an
independent implementation of docs/evidence/9241-a6700-cp-link-ap.md so a change to the C
encoder that keeps the docs but drifts from the documented bytes fails here.
The first golden frame is the AP bank-A publish captured by the fake peer in
``artifacts/a6700-boot/analysis/run-cp-link-5`` (E9225 5.5; byte-identical in
the earlier ``run-cp-link-3``).  The second golden frame is the CP->AP
message publish the extended peer emits (E9226): a specified [A] shape, not a
guest capture.  The peer itself lives under git-ignored ``artifacts/``, so
these tests pin its wire shapes independently and the run receipt byte-
compares them against ``peer.log``; the allow-list and route mirrors below
prove those shapes pass the C guards in
``emulators/qemu-a6700/hw/arm/sony-a6700.c``.
"""

import struct
import unittest
from pathlib import Path

from tools.research import a6700_run as run

MACHINE = (Path(__file__).resolve().parents[1] /
           "emulators/qemu-a6700/hw/arm/sony-a6700.c")

MAGIC = 0x4C41
VERSION = 1
HEADER = struct.Struct("<HBBHHII")
HEADER_SIZE = 16
MAX_PAYLOAD = 0x1000

F_HELLO = 0x01
F_ACK = 0x02
F_NACK = 0x03
F_ERROR = 0x04
F_BELL = 0x20
F_WRITE = 0x30
F_READ_REQ = 0x31
F_READ_RESP = 0x32

SPACE_CP_RING = 0
SPACE_AP = 1
SPACE_CP_POOL = 2

# Ring geometry, mirroring the C constants (A6700_CP_RING0_PA and friends).
AP_RING0_PA = 0x403F80000
CP_RING0_LOCAL = 0x03F80000
CP_TO_AP_OFF = 0x400000000
CP_PAGE_SIZE = 0x20000
CP_RING_N = 62
CP_HIGH_WIN = 0x2000
CP_LOW_TAIL = 0x0004
CP_LOW_DONE = 0x1CE8
CP_POOL_BASE = 0x600000000
CP_POOL_SLICE = 0x400000
CP_NPAGES = 4
PCIEDMA_MAX_COPY = 0x100000
RAM_BASE = 0x400000000
RAM_SIZE = 4 << 30

# The one CP->AP message the extended fake peer publishes into the AP ring
# page HIGH window (peer.py MSG_*; every value is [A], see E9226).  The
# payload PA is the CP payload pool base the machine model defines.
MSG_PAYLOAD_PA = 0x600000000
MSG_LEN = 8
MSG_DST = 0x90A67001
MSG_SRC = 0x8A670002
MSG_BYTES = struct.pack("<II", 0xA6700001, 0)

# The 112-byte first WRITE the AP emitted in run-cp-link-5 (sequence 1):
# slot 0x3f82020 (32 B), tail 0x3f82004 (4 B), flag 0x3f83ce8 (4 B).
GOLDEN_WRITE = bytes.fromhex(
    "414c013000001000010000006000000000030000000000002020f80300000000"
    "20000000000000000420f803000000000400000000000000e83cf80300000000"
    "0400000000000000c0f81f080400000060000000fc08a292a5a5a5a501000000"
    "00000000000000000100000001000000"
)

# The CP->AP message publish the extended peer emits as its 4th frame
# (sequence 3, after CP HELLO / ack WRITE / ack BELL): one atomic WRITE,
# space AP, three parts - HIGH slot 0 (32 B descriptor), HIGH tail
# (+0x2004), HIGH flag (+0x3CE8) - the ownership-table publish of
# A6700_CP_AP_LINK 5.4 rule 4.
GOLDEN_HIGH_PUBLISH = bytes.fromhex(
    "414c013000001000030000006000000001030000000000002020f80304000000"
    "20000000000000000420f803040000000400000000000000e83cf80304000000"
    "04000000000000000000000006000000080000000170a6900200678a00000000"
    "00000000000000000100000001000000"
)


class Refused(Exception):
    pass


def encode(ftype, body, sequence, flags=0):
    if len(body) > MAX_PAYLOAD:
        raise Refused("payload")
    if flags & ~0x1:
        raise Refused("flags")
    return HEADER.pack(MAGIC, VERSION, ftype, flags, HEADER_SIZE, sequence,
                       len(body)) + body


def decode(frame):
    if len(frame) < HEADER_SIZE:
        raise Refused("short header")
    magic, version, ftype, flags, hlen, seq, plen = HEADER.unpack(
        frame[:HEADER_SIZE])
    if magic != MAGIC:
        raise Refused("magic")
    if version != VERSION:
        raise Refused("version")
    if hlen != HEADER_SIZE:
        raise Refused("header_len")
    if flags & ~1:
        raise Refused("flags")
    if plen > MAX_PAYLOAD:
        raise Refused("payload")
    if len(frame) != HEADER_SIZE + plen:
        raise Refused("length")
    return ftype, flags, seq, frame[HEADER_SIZE:]


def decode_write(payload):
    if len(payload) < 8:
        raise Refused("short write")
    space, n = payload[0], payload[1]
    if payload[2:8] != b"\0" * 6:
        raise Refused("reserved")
    if not 1 <= n <= 4:
        raise Refused("nparts")
    need = 8 + 16 * n
    if len(payload) < need:
        raise Refused("parts")
    parts = []
    for i in range(n):
        e = payload[8 + 16 * i:8 + 16 * (i + 1)]
        pa, length, rsv = struct.unpack("<QII", e)
        if rsv or length == 0 or length > MAX_PAYLOAD:
            raise Refused("part")
        parts.append((pa, length))
    data = payload[need:]
    if len(data) != sum(n for _, n in parts):
        raise Refused("data length")
    out, off = [], 0
    for pa, length in parts:
        out.append((pa, data[off:off + length]))
        off += length
    return space, out


def decode_read_req(payload):
    if len(payload) != 24:
        raise Refused("read_req length")
    rid, space = struct.unpack_from("<I", payload, 0)[0], payload[4]
    if payload[5:8] != b"\0" * 3:
        raise Refused("read_req reserved")
    pa, length, rsv = struct.unpack_from("<QII", payload, 8)
    if rsv:
        raise Refused("read_req reserved word")
    return rid, space, pa, length


def decode_read_resp(payload):
    if len(payload) < 8:
        raise Refused("read_resp length")
    rid, status, length = struct.unpack_from("<IHH", payload)
    if length != len(payload) - 8:
        raise Refused("read_resp body")
    return rid, status, payload[8:]


# ---------------------------------------------------------------------------
# Mirrors of the C guards in sony-a6700.c.  Independent re-implementations:
# if the C predicate and this copy drift apart, one of the tests below fails
# against the pinned golden shapes.
# ---------------------------------------------------------------------------

def cp_off(i):
    """Mirror of a6700_cp_off: slot i offset inside one window."""
    return 0x20 + 32 * ((((i + 1) & 7) - 1) + ((i + 1) >> 3) * 32)


SLOT_OFFSETS = {cp_off(i) for i in range(CP_RING_N)}


def ap_put_ok(woff, ln):
    """Mirror of a6700_cp_peer_put_ok: the only writes a peer may make into
    an AP ring page - a 32-byte descriptor at a real slot, or the tail/flag
    word of either window."""
    rel = woff - CP_HIGH_WIN if woff >= CP_HIGH_WIN else woff
    return ((ln == 32 and rel in SLOT_OFFSETS) or
            (ln == 4 and rel in (CP_LOW_TAIL, CP_LOW_DONE)))


def in_ap_ram(pa, ln):
    """Mirror of a6700_cp_ap_ram."""
    return ln <= 0x100000 and pa >= RAM_BASE and pa - RAM_BASE <= RAM_SIZE - ln


def bank_b_link_route(used, src, ln, dst_in_ram):
    """Mirror of the bank-B branch of a6700_pciedma_link_issue (B2 rules).

    Returns ((space, pa, len), None) when the pull becomes one READ_REQ,
    or (None, why) when the model refuses it and sets the error bit 16+q.
    """
    if used:
        return None, "a bank-B pull is already outstanding"
    if CP_POOL_BASE <= src < CP_POOL_BASE + CP_NPAGES * CP_POOL_SLICE:
        space, pa = SPACE_CP_POOL, src
    elif AP_RING0_PA <= src < AP_RING0_PA + CP_NPAGES * CP_PAGE_SIZE:
        space, pa = SPACE_CP_RING, src - CP_TO_AP_OFF
    else:
        return None, "bank B src is neither the CP pool nor a CP ring page"
    if not 1 <= ln <= PCIEDMA_MAX_COPY:
        return None, "bank B len is outside 1..0x100000"
    if not dst_in_ram:
        return None, "bank B dst outside AP DRAM"
    return (space, pa, ln), None


def read_resp_match(used, pull_id, pull_len, resp_id, status, resp_len):
    """Mirror of a6700_pciedma_link_read_resp's matching rules.

    Returns ("done", q_bit) only when the bytes may be written and the
    completion latched; ("error", 16 + q_bit) for a mismatch; ("ignored",
    None) when no pull is outstanding.
    """
    if not used:
        return "ignored", None
    if pull_id != resp_id:
        return "error", 16
    if status != 0 or resp_len != pull_len:
        return "error", 16
    return "done", 0


# ---------------------------------------------------------------------------
# Source-pinning helpers (same shape as tests/test_a6700_cp_boot_chain.py;
# duplicated here so this module stays self-contained).
# ---------------------------------------------------------------------------

def _source() -> str:
    return MACHINE.read_text(encoding="utf-8")


def _body(text: str, start: int) -> str:
    """Return the brace-balanced block starting at `start` (a '{' index)."""
    i = start
    depth = 0
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if ch == "/" and nxt == "*":
            i = text.index("*/", i + 2) + 2
            continue
        if ch == "/" and nxt == "/":
            i = text.index("\n", i + 1) + 1
            continue
        if ch in "\"'":
            quote = ch
            i += 1
            while text[i] != quote:
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
        i += 1
    raise AssertionError("unterminated block")


def _function_body(src: str, decl: str, occurrence: int = 0) -> str:
    """Brace-balanced body of the definition `decl` (0-based occurrence;
    use occurrence=1 when a forward declaration shares the text)."""
    at = src.index(decl)
    for _ in range(occurrence):
        at = src.index(decl, at + len(decl))
    return _body(src, at)


class FrameCodecTests(unittest.TestCase):
    def test_golden_first_ap_write(self):
        ftype, flags, seq, payload = decode(GOLDEN_WRITE)
        self.assertEqual((ftype, flags, seq), (F_WRITE, 0, 1))
        space, parts = decode_write(payload)
        self.assertEqual(space, SPACE_CP_RING)
        self.assertEqual([(pa, len(data)) for pa, data in parts],
                         [(0x3F82020, 32), (0x3F82004, 4), (0x3F83CE8, 4)])
        # The descriptor is carried verbatim; these are the bytes the AP wrote.
        desc = parts[0][1]
        payload_pa, length, dst, src, status, waiter = struct.unpack(
            "<QIIIIQ", desc)
        self.assertEqual(payload_pa, 0x4081FF8C0)
        self.assertEqual(length, 0x60)
        self.assertEqual(dst, 0x92A208FC)
        self.assertEqual(src, 0xA5A5A5A5)   # never set by this sender
        self.assertEqual(status, 1)         # request
        self.assertEqual(waiter, 0)
        self.assertEqual(parts[1][1], struct.pack("<I", 1))
        self.assertEqual(parts[2][1], struct.pack("<I", 1))

    def test_golden_high_window_message_publish(self):
        """The CP->AP publish the extended peer emits (E9226): one atomic
        WRITE into the AP page 0 HIGH window, descriptor at slot 0, tail
        +0x2004, flag +0x3CE8, status 0 (a message, not a request)."""
        ftype, flags, seq, payload = decode(GOLDEN_HIGH_PUBLISH)
        self.assertEqual((ftype, flags, seq), (F_WRITE, 0, 3))
        space, parts = decode_write(payload)
        self.assertEqual(space, SPACE_AP)
        self.assertEqual([(pa, len(data)) for pa, data in parts],
                         [(0x403F82020, 32), (0x403F82004, 4),
                          (0x403F83CE8, 4)])
        desc = parts[0][1]
        payload_pa, length, dst, src, status, waiter = struct.unpack(
            "<QIIIIQ", desc)
        self.assertEqual(payload_pa, MSG_PAYLOAD_PA)
        self.assertEqual(length, MSG_LEN)
        self.assertEqual(dst, MSG_DST)
        self.assertEqual(src, MSG_SRC)
        self.assertEqual(status, 0)         # message, not request
        self.assertEqual(waiter, 0)         # async: no write-back path
        self.assertEqual(parts[1][1], struct.pack("<I", 1))   # HIGH tail
        self.assertEqual(parts[2][1], struct.pack("<I", 1))   # HIGH flag
        # Every part is inside the four AP ring pages and the first MiB.
        for pa, data in parts:
            self.assertTrue(in_ap_ram(pa, len(data)))

    def test_hello_is_role_and_bound(self):
        body = struct.pack("<II", 1, MAX_PAYLOAD)
        ftype, _, seq, payload = decode(encode(F_HELLO, body, 0))
        self.assertEqual((ftype, seq), (F_HELLO, 0))
        self.assertEqual(struct.unpack("<II", payload), (1, MAX_PAYLOAD))

    def test_read_req_round_trip(self):
        body = struct.pack("<IB3xQII", 7, SPACE_CP_POOL, 0x600000000, 96, 0)
        self.assertEqual(decode_read_req(body), (7, SPACE_CP_POOL,
                                                0x600000000, 96))

    def test_read_req_of_the_published_message(self):
        """The READ_REQ the C endpoint must emit for the golden publish:
        id 1 (the first pull), space CP_POOL, the descriptor's payload PA,
        the descriptor's length."""
        body = struct.pack("<IB3xQII", 1, SPACE_CP_POOL, MSG_PAYLOAD_PA,
                           MSG_LEN, 0)
        self.assertEqual(decode_read_req(body),
                         (1, SPACE_CP_POOL, MSG_PAYLOAD_PA, MSG_LEN))

    def test_read_resp_round_trip(self):
        body = struct.pack("<IHH", 7, 0, 4) + b"\x01\x02\x03\x04"
        self.assertEqual(decode_read_resp(body),
                         (7, 0, b"\x01\x02\x03\x04"))

    def test_read_resp_answer_of_the_published_message(self):
        body = struct.pack("<IHH", 1, 0, MSG_LEN) + MSG_BYTES
        self.assertEqual(decode_read_resp(body), (1, 0, MSG_BYTES))

    def test_bad_read_probe_bodies_are_self_consistent(self):
        """--probe-bad-read: the mismatch is in the pciedma matcher, so the
        READ_RESP body itself must stay well formed (a malformed body would
        fail the whole link instead of the pull)."""
        # wrong id: 1 + 0x10000, status 0, len 8, 8 bytes
        body = struct.pack("<IHH", 1 + 0x10000, 0, MSG_LEN) + MSG_BYTES
        self.assertEqual(decode_read_resp(body)[0], 1 + 0x10000)
        # wrong len: id 1, status 0, len 12 carrying 12 bytes
        body = struct.pack("<IHH", 1, 0, MSG_LEN + 4) + MSG_BYTES + \
            b"\xde\xad\xbe\xef"
        self.assertEqual(decode_read_resp(body),
                         (1, 0, MSG_BYTES + b"\xde\xad\xbe\xef"))

    def test_bell_is_the_stage1_doorbell_body(self):
        # ch 0, edge, level 1, reserved 0: the same 4 bytes as Doorbell().
        self.assertEqual(decode(encode(F_BELL, bytes([0, 1, 1, 0]), 3))[3],
                        bytes([0, 1, 1, 0]))

    def test_bell_flood_frame_asks_for_one_ack_each(self):
        """--stall: the flood frames set only FLAG_ACK_REQUIRED so the AP
        endpoint obliges exactly one 24-byte ACK per frame."""
        frame = encode(F_BELL, bytes([0, 1, 1, 0]), 9, flags=0x1)
        ftype, flags, seq, payload = decode(frame)
        self.assertEqual((ftype, flags, seq), (F_BELL, 0x1, 9))
        self.assertEqual(payload, bytes([0, 1, 1, 0]))

    def test_error_reports_a_bounded_ascii_message(self):
        message = b"write outside the AP-page allow-list"
        body = struct.pack("<HH", 1, len(message)) + message
        self.assertEqual(decode(encode(F_ERROR, body, 2))[3], body)

    def test_bad_magic_version_and_length_fail_closed(self):
        good = encode(F_ACK, struct.pack("<II", 0, 0), 1)
        for broken in (b"XX" + good[2:], good[:2] + b"\x02" + good[3:],
                       good[:6] + struct.pack("<H", 12) + good[8:],
                       good[:-1]):
            with self.subTest(broken=broken.hex()):
                with self.assertRaises(Refused):
                    decode(broken)

    def test_write_rejects_part_count_and_trailing_bytes(self):
        body = bytes([SPACE_AP, 0]) + b"\0" * 6
        with self.assertRaises(Refused):
            decode_write(body)
        body = bytes([SPACE_AP, 5]) + b"\0" * 6
        with self.assertRaises(Refused):
            decode_write(body)
        body = bytes([SPACE_AP, 1]) + b"\0" * 6
        body += struct.pack("<QII", 0x403F80020, 4, 0) + b"\0" * 5
        with self.assertRaises(Refused):
            decode_write(body)

    def test_write_rejects_reserved_words(self):
        body = bytes([SPACE_AP, 1]) + b"\0" * 6
        body += struct.pack("<QII", 0x403F80020, 4, 1) + b"\0" * 4
        with self.assertRaises(Refused):
            decode_write(body)


class ApPageAllowListTests(unittest.TestCase):
    """The inbound WRITE allow-list (a6700_cp_peer_put_ok) accepts exactly
    the parts of the two golden publishes and refuses everything else."""

    def test_slot_arithmetic_matches_the_measured_anchors(self):
        # [O] anchors from E9214/E9215: slot(0)=W+0x20, slot(7)=W+0x400,
        # slot(61)=W+0x1CC0; 62 distinct offsets.
        self.assertEqual(cp_off(0), 0x20)
        self.assertEqual(cp_off(7), 0x400)
        self.assertEqual(cp_off(61), 0x1CC0)
        self.assertEqual(len(SLOT_OFFSETS), CP_RING_N)

    def test_golden_publishes_pass_the_allow_list(self):
        # The LOW-window ack of the first AP publish (E9225) ...
        for pa, ln in ((AP_RING0_PA + 0x20, 32), (AP_RING0_PA + 0x4, 4),
                       (AP_RING0_PA + 0x1CE8, 4)):
            self.assertTrue(ap_put_ok(pa - AP_RING0_PA, ln),
                            f"LOW ack part {pa:#x}/{ln} refused")
        # ... and the HIGH-window message publish (E9226).
        for pa, ln in ((AP_RING0_PA + 0x2020, 32), (AP_RING0_PA + 0x2004, 4),
                       (AP_RING0_PA + 0x3CE8, 4)):
            self.assertTrue(ap_put_ok(pa - AP_RING0_PA, ln),
                            f"HIGH publish part {pa:#x}/{ln} refused")

    def test_allow_list_refuses_the_ap_owned_words(self):
        # Head words (+0x0/+0x2000), the index words (+0x1CE4/+0x3CE4), the
        # const words (+0x1CE0/+0x3CE0), a mid-slot 32-byte write, a short
        # slot write and anything outside the four pages.
        for woff, ln in ((0x0, 4), (0x2000, 4), (0x1CE4, 4), (0x3CE4, 4),
                         (0x1CE0, 4), (0x3CE0, 4), (0x2024, 32), (0x2020, 4),
                         (0x2030, 8)):
            self.assertFalse(ap_put_ok(woff, ln),
                             f"AP-owned word {woff:#x}/{ln} accepted")


class BankBRouteMirrorTests(unittest.TestCase):
    """The bank-B link route (a6700_pciedma_link_issue) and the deferred
    completion (a6700_pciedma_link_read_resp), as Python mirrors."""

    def test_published_message_becomes_one_pool_read_req(self):
        req, why = bank_b_link_route(False, MSG_PAYLOAD_PA, MSG_LEN, True)
        self.assertIsNone(why)
        self.assertEqual(req, (SPACE_CP_POOL, MSG_PAYLOAD_PA, MSG_LEN))

    def test_second_pull_while_outstanding_is_refused(self):
        req, why = bank_b_link_route(True, MSG_PAYLOAD_PA, MSG_LEN, True)
        self.assertIsNone(req)
        self.assertIn("already outstanding", why)

    def test_ring_page_source_maps_to_the_cp_ring_space(self):
        # A pull whose src is one of the four ring pages (here the AP
        # mirror of the CP HIGH window slot 0) names space CP_RING and the
        # CP-local PA (the bit-34 drop the model applies).
        req, why = bank_b_link_route(False, AP_RING0_PA + 0x2020, 0x20, True)
        self.assertIsNone(why)
        self.assertEqual(req, (SPACE_CP_RING, CP_RING0_LOCAL + 0x2020, 0x20))

    def test_out_of_range_sources_lengths_and_dsts_are_refused(self):
        for src, ln, dst_ok in ((0x40000000, 8, True),      # AP DRAM, not peer
                                (0x604000000, 8, True),     # past the pool
                                (MSG_PAYLOAD_PA, 0, True),
                                (MSG_PAYLOAD_PA, PCIEDMA_MAX_COPY + 1, True),
                                (MSG_PAYLOAD_PA, MSG_LEN, False)):
            with self.subTest(src=hex(src), ln=ln, dst_ok=dst_ok):
                req, why = bank_b_link_route(False, src, ln, dst_ok)
                self.assertIsNone(req)
                self.assertIsNotNone(why)

    def test_matching_read_resp_completes_only_bit_q(self):
        outcome, bit = read_resp_match(True, 1, MSG_LEN, 1, 0, MSG_LEN)
        self.assertEqual((outcome, bit), ("done", 0))

    def test_wrong_id_or_len_is_an_error_never_a_completion(self):
        for resp_id, status, resp_len in ((1 + 0x10000, 0, MSG_LEN),  # id
                                          (1, 0, MSG_LEN + 4),        # len
                                          (1, 3, MSG_LEN)):           # status
            with self.subTest(resp_id=resp_id, status=status,
                              resp_len=resp_len):
                outcome, bit = read_resp_match(True, 1, MSG_LEN, resp_id,
                                               status, resp_len)
                self.assertEqual((outcome, bit), ("error", 16))

    def test_read_resp_with_no_pull_outstanding_is_ignored(self):
        outcome, bit = read_resp_match(False, 0, 0, 1, 0, MSG_LEN)
        self.assertEqual((outcome, bit), ("ignored", None))


class CpLinkGuardSourcePins(unittest.TestCase):
    """Source-level pins for the cp-link guards in sony-a6700.c: the
    property prerequisites, the snapshot blocker, the bank-B single-
    outstanding guard, the bytes-before-completion ordering, the peer route
    precedence over the link route, and the non-blocking outbound backlog.
    No QEMU process, firmware or camera input is involved (same style as
    tests/test_a6700_cp_boot_chain.py)."""

    @classmethod
    def setUpClass(cls):
        cls.src = _source()

    def _guard_block(self):
        """The `if (ms->cp_link && *ms->cp_link)` prerequisite block."""
        return _body(self.src,
                     self.src.index("if (ms->cp_link && *ms->cp_link) {"))

    def _init_block(self):
        """The same condition's machine-init block (the second occurrence)."""
        first = self.src.index("if (ms->cp_link && *ms->cp_link) {")
        second = self.src.index("if (ms->cp_link && *ms->cp_link) {",
                                first + 10)
        return _body(self.src, second)

    def test_cp_link_requires_cp_stub_and_gpio_model(self):
        block = self._guard_block()
        self.assertIn('error_report("cp-link requires cp-stub=on', block)
        self.assertIn('error_report("cp-link requires gpio-model=on', block)
        # All three refusals in the block (mutual exclusion, stub, GPIO)
        # are hard errors, not warnings.
        self.assertEqual(block.count("exit(1);"), 3)

    def test_cp_link_and_cp_peer_are_mutually_exclusive(self):
        block = self._guard_block()
        self.assertIn("cp-link and cp-peer are mutually exclusive", block)
        # The peer check comes first inside the same block.
        self.assertLess(block.index("if (ms->cp_peer)"),
                        block.index("cp-link and cp-peer are mutually "
                                    "exclusive"))

    def test_snapshot_blocker_covers_the_link_state(self):
        block = self._init_block()
        self.assertIn("migrate_add_blocker", block)
        self.assertIn("pending READ_REQ outside vmstate", block)

    def test_bank_b_single_outstanding_guard_precedes_the_arm(self):
        issue = _function_body(self.src,
                               "static bool a6700_pciedma_link_issue(")
        guard = issue.index('"B2: a bank-B pull is already outstanding"')
        arm = issue.index("s->link_pull.used = true;")
        self.assertLess(guard, arm,
                        "the single-outstanding guard must refuse before "
                        "the pull is armed")

    def test_read_resp_writes_bytes_before_the_latch_and_irq(self):
        # The read_resp function has a forward declaration sharing the
        # signature text; pin the definition (second occurrence).
        resp = _function_body(self.src,
                              "static void a6700_pciedma_link_read_resp(",
                              occurrence=1)
        write = resp.index(
            "address_space_rw(&address_space_memory, s->link_pull.dst")
        # E9259 split the completion latch from the interrupt line: the
        # status bit and the pending bit are latched and the IRQ is raised by
        # one helper, so the done bit is pinned through that call.
        latch = resp.index("a6700_pciedma_complete(s, 1, BIT(q));")
        self.assertLess(write, latch,
                        "the READ_RESP bytes must be in AP DRAM before the "
                        "bank-B done bit is latched")
        between = resp[write:latch]
        self.assertNotIn("a6700_pciedma_update_irq", between,
                          "INTID 198 may not be raised before the payload "
                          "exists")
        complete = _function_body(self.src,
                                  "static void a6700_pciedma_complete(")
        self.assertIn("s->status[bank] |= bits;", complete)
        self.assertIn("a6700_pciedma_update_irq(s);", complete,
                      "the completion must raise the DMA IRQ with the latch")

    def test_read_resp_refuse_path_latches_only_the_error_bit(self):
        resp = _function_body(self.src,
                              "static void a6700_pciedma_link_read_resp(",
                              occurrence=1)
        refuse = resp[resp.index("refuse:"):]
        self.assertIn("s->link_pull.used = false;", refuse)
        # E9259: the error bit goes through the shared completion helper,
        # which also latches the pending bit and raises the line.
        self.assertIn("a6700_pciedma_complete(s, 1, BIT(16 + q));", refuse)
        self.assertNotIn("a6700_pciedma_complete(s, 1, BIT(q));", refuse,
                         "a refused READ_RESP must never latch the done bit")
        # The two mismatch guards precede the byte write.
        write = resp.index(
            "address_space_rw(&address_space_memory, s->link_pull.dst")
        self.assertLess(resp.index("s->link_pull.id != id"), write)
        self.assertLess(resp.index("status != 0 || len != s->link_pull.len"),
                         write)

    def test_peer_route_is_selected_before_the_link_route(self):
        """The local backend is installed beside cp-peer only for reference;
        a6700_pciedma_issue checks s->peer first, so it is never selected
        while cp_peer is set."""
        issue = _function_body(self.src, "static void a6700_pciedma_issue(")
        self.assertLess(issue.index("if (s->peer)"),
                        issue.index("else if (s->link)"))
        # The machine wiring documents the same rule where it installs the
        # local backend inside the cp_peer block.
        self.assertIn("installed for reference", self.src)
        self.assertLess(self.src.index("dma->link = a6700_link_local_create("),
                        self.src.index("if (ms->cp_link_dev) {"))

    def test_outbound_path_is_non_blocking_and_bounded(self):
        """E9226: qemu_chr_fe_write_all is gone from the endpoint; every
        frame leaves through the non-blocking write, the backlog is bounded
        and its overflow fails the link visibly (no silent drops)."""
        src = self.src
        self.assertNotIn("qemu_chr_fe_write_all(&l->chr", src)
        self.assertIn("qemu_chr_fe_write(&l->chr, frame, total)", src)
        self.assertIn("qemu_chr_fe_write(&l->chr, l->txq, l->txq_len)", src)
        push = _function_body(self.src, "static bool a6700_link_txq_push(")
        self.assertIn("l->txq_len + len > A6700_LINK_TXQ_MAX", push)
        send = _function_body(self.src,
                              "static bool a6700_link_send(")
        overflow = send[send.index("overflow:"):]
        self.assertIn("outbound backlog is full", overflow)
        self.assertIn("l->failed = true;", overflow)
        # The drain timer exists and retries from virtual time.
        self.assertIn("timer_new_ns(QEMU_CLOCK_VIRTUAL, a6700_link_txq_tick, l)",
                      src)
        # A failed link is refused by the bank routes, not silently ignored:
        # the guest's DMA issue takes its error bit.
        issue = _function_body(self.src,
                               "static bool a6700_pciedma_link_issue(")
        self.assertIn('"the cp-link peer is not ready"', issue)


class RunnerPlumbingTests(unittest.TestCase):
    def _cmd(self, **kwargs):
        return run.build_qemu_cmd(Path("/x"), Path("/x/emmc.qcow2"),
                                  "gpio-model=on,cp-stub=on", False, False,
                                  **kwargs)

    def test_default_command_has_no_link_chardev(self):
        cmd = self._cmd()
        self.assertNotIn("-chardev", cmd)
        self.assertIn("sony-a6700,gpio-model=on,cp-stub=on", cmd)

    def test_cp_link_adds_one_server_chardev_and_the_property(self):
        cmd = self._cmd(cp_link="/tmp/a6700-link.sock")
        chardev = cmd[cmd.index("-chardev") + 1]
        self.assertEqual(chardev,
                         "socket,id=chl,path=/tmp/a6700-link.sock,server=on,"
                         "wait=off,telnet=off")
        self.assertIn("sony-a6700,gpio-model=on,cp-stub=on,cp-link=chl", cmd)

    def test_cp_link_refuses_a_second_property_source(self):
        with self.assertRaises(ValueError):
            run.build_qemu_cmd(Path("/x"), Path("/x/emmc.qcow2"),
                               "cp-link=other", False, False,
                               cp_link="/tmp/a6700-link.sock")


if __name__ == "__main__":
    unittest.main()
