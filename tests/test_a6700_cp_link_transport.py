"""Tests for the CP-side typed link transport (E9254) and its runner plumbing.

Offline only: the frame shapes are checked against ``tools/research/a6700_link.py``
(the shared codec the C endpoint mirrors) and the C machine source is pinned for
the decoded contract - property/default-off, frame constants, HELLO role CP,
bounded non-blocking backlog, CP-ring bounds and protected words, the peer
shadow, the INTID 290/289 bell mapping and the runner command/summary.  No QEMU
and no camera are touched.
"""
from __future__ import annotations

import contextlib
import io
import json
import socket
import stat
import tempfile
import unittest
from pathlib import Path

from tools.research import a6700_cp_run as cp
from tools.research import a6700_link as link

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700-cp.c"

#: The four parts of the good-path WRITE the E9254 peer sends (run 151): the
#: AP bank-A publish shape (slot 32 B, tail 4 B, flag 4 B) plus the LOW flag,
#: which the guest's own window memset does not clear.
SLOT0_PA = 0x03F82020
HIGH_TAIL_PA = 0x03F82004
HIGH_FLAG_PA = 0x03F83CE8
LOW_FLAG_PA = 0x03F81CE8
PATTERN = bytes(range(0x10, 0x30))


def function_body(src: str, header: str) -> str:
    """The text of one C function definition (not its prototype)."""
    start = src.rindex(header)          # the definition follows the prototype
    open_brace = src.index("{", start)
    if ";" in src[start:open_brace]:
        raise AssertionError(f"{header!r} matched a declaration, not a definition")
    depth = 0
    for i in range(open_brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise AssertionError(f"unbalanced braces after {header!r}")


class FrameShapeTests(unittest.TestCase):
    """The codec the C endpoint mirrors, checked without QEMU."""

    def test_wire_constants(self) -> None:
        self.assertEqual(link.MAGIC, 0x4C41)
        self.assertEqual(link.VERSION, 1)
        self.assertEqual(link.HEADER_SIZE, 16)
        self.assertEqual(link.MAX_PAYLOAD, 0x1000)
        self.assertEqual(link.MIN_PAYLOAD, 64)
        self.assertEqual(int(link.FrameType.HELLO), 0x01)
        self.assertEqual(int(link.FrameType.ACK), 0x02)
        self.assertEqual(int(link.FrameType.NACK), 0x03)
        self.assertEqual(int(link.FrameType.ERROR), 0x04)
        self.assertEqual(int(link.FrameType.BELL), 0x20)
        self.assertEqual(int(link.FrameType.WRITE), 0x30)
        self.assertEqual(int(link.FrameType.READ_REQ), 0x31)
        self.assertEqual(int(link.FrameType.READ_RESP), 0x32)

    def test_role_cp_hello_is_two_and_little_endian(self) -> None:
        hello = link.Hello(link.Role.CP, link.MAX_PAYLOAD)
        self.assertEqual(int(link.Role.CP), 2)
        self.assertEqual(int(link.Role.AP), 1)
        self.assertEqual(hello.to_bytes(), bytes.fromhex("0200000000100000"))
        self.assertEqual(link.Hello.from_bytes(hello.to_bytes()).role, link.Role.CP)
        # The peer's HELLO (role AP) is what the CP endpoint accepts.
        self.assertEqual(link.Hello(link.Role.AP, 4096).to_bytes(),
                         bytes.fromhex("0100000000100000"))

    def test_spaces_and_ring_page_addresses(self) -> None:
        self.assertEqual(int(link.Space.CP_RING), 0)
        self.assertEqual(int(link.Space.AP), 1)
        self.assertEqual(int(link.Space.CP_POOL), 2)
        self.assertEqual(link.ring_page(link.Side.CP, 0, 0), 0x03F80000)
        self.assertEqual(link.ring_page(link.Side.CP, 1, 1), 0x03FE0000)
        self.assertEqual(link.ring_page(link.Side.AP, 0, 0), 0x403F80000)

    def test_protected_words_never_collide_with_a_slot(self) -> None:
        # Slot 61 ends at 0x1CDF and the const word starts at 0x1CE0, so the
        # six CP-owned words (two heads, two consts, two indices) are outside
        # every slot range.
        self.assertEqual(link.ring_slot_offset(0), 0x20)
        self.assertEqual(link.ring_slot_offset(61), 0x1CC0)
        for off in (0x0000, 0x1CE0, 0x1CE4, 0x2000, 0x3CE0, 0x3CE4):
            self.assertIsNone(link.ring_slot_index(off), hex(off))
        slot_ends = [(link.ring_slot_offset(i), link.ring_slot_offset(i) + 32)
                     for i in range(link.RING_SLOT_COUNT)]
        for off in (0x0000, 0x1CE0, 0x1CE4, 0x2000, 0x3CE0, 0x3CE4):
            for start, end in slot_ends:
                self.assertFalse(start < off + 4 and off < end,
                                 f"protected {off:#x} overlaps slot {start:#x}")

    def test_golden_four_part_cp_ring_write(self) -> None:
        # Byte-identical to the WRITE the E9254 peer sent in run 151 and the CP
        # endpoint applied (`WRITE #1 space CP_RING parts 4`).
        parts = [(SLOT0_PA, PATTERN), (HIGH_TAIL_PA, b"\x01\x00\x00\x00"),
                 (HIGH_FLAG_PA, b"\x01\x00\x00\x00"),
                 (LOW_FLAG_PA, b"\x01\x00\x00\x00")]
        body = link.Write(link.Space.CP_RING,
                          tuple(link.WritePart(pa, data) for pa, data in parts))
        self.assertEqual(len(body.to_bytes()), 8 + 4 * 16 + 32 + 12)
        self.assertEqual(body.to_bytes().hex(),
                         "0004000000000000"
                         "2020f803000000002000000000000000"
                         "0420f803000000000400000000000000"
                         "e83cf803000000000400000000000000"
                         "e81cf803000000000400000000000000"
                         "101112131415161718191a1b1c1d1e1f"
                         "202122232425262728292a2b2c2d2e2f"
                         "010000000100000001000000")
        self.assertEqual(link.Write.from_bytes(body.to_bytes()).space,
                         link.Space.CP_RING)

    def test_read_req_and_resp_layouts(self) -> None:
        req = link.ReadReq(1, link.Space.CP_RING, SLOT0_PA, 32)
        self.assertEqual(len(req.to_bytes()), 24)
        self.assertEqual(req.to_bytes()[:8].hex(), "0100000000000000")
        resp = link.ReadResp(1, 0, PATTERN)
        self.assertEqual(resp.to_bytes()[:8].hex(), "0100000000002000")
        self.assertEqual(link.ReadResp.from_bytes(resp.to_bytes()).data, PATTERN)

    def test_bell_is_the_stage1_doorbell_body(self) -> None:
        bell = link.Doorbell(0, link.DoorbellKind.EDGE, 1)
        self.assertEqual(bell.to_bytes(), bytes.fromhex("00010100"))
        self.assertEqual(link.BELL(1, link.DoorbellKind.EDGE, 1).to_bytes(),
                         bytes.fromhex("01010100"))
        # Only ch 0/1, kind edge/level and level 0/1 are accepted bodies.
        for bad in ((2, 1, 1), (0, 3, 1), (0, 1, 2)):
            with self.assertRaises(ValueError):
                link.Doorbell(*bad)

    def test_max_payload_matches_the_cp_send_core_bound(self) -> None:
        # [O] 0x5591AE cmp.w sb,#0x1000 (E9240 3.2): no body is larger.
        with self.assertRaises(ValueError):
            link.WritePart(0x03F82020, b"\x00" * (link.MAX_PAYLOAD + 1))


class MachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")

    def test_property_is_a_default_off_string(self) -> None:
        self.assertIn('object_class_property_add_str(oc, "cp-link", cp_get_link, '
                      'cp_set_link);', self.src)
        self.assertIn('->cp_link = g_strdup("");', self.src)
        self.assertIn("Chardev id of the typed CP<->AP link ", self.src)
        # The default path never creates the endpoint: the guard needs a
        # non-empty id.
        self.assertIn("if (s->cp_link && *s->cp_link) {", self.src)

    def test_frame_constants_are_pinned(self) -> None:
        self.assertIn("#define CP_LINK_MAGIC            0x4C41U", self.src)
        self.assertIn("#define CP_LINK_VERSION          1", self.src)
        self.assertIn("#define CP_LINK_HEADER_SIZE      16", self.src)
        self.assertIn("#define CP_LINK_MAX_PAYLOAD      0x1000", self.src)
        self.assertIn("#define CP_LINK_MIN_PAYLOAD      64", self.src)
        for name, value in (("HELLO", "0x01"), ("ACK", "0x02"), ("NACK", "0x03"),
                            ("ERROR", "0x04"), ("BELL", "0x20"), ("WRITE", "0x30"),
                            ("READ_REQ", "0x31"), ("READ_RESP", "0x32")):
            self.assertIn(f"#define CP_LINK_F_{name}", self.src)
            line = [ln for ln in self.src.splitlines()
                    if ln.startswith(f"#define CP_LINK_F_{name}")][0]
            self.assertIn(value, line)
        self.assertIn("#define CP_LINK_SPACE_CP_RING    0", self.src)
        self.assertIn("#define CP_LINK_SPACE_AP         1", self.src)
        self.assertIn("#define CP_LINK_SPACE_CP_POOL    2", self.src)

    def test_hello_is_role_cp_and_only_ap_is_accepted(self) -> None:
        self.assertIn("#define CP_LINK_ROLE_CP          2", self.src)
        self.assertIn("#define CP_LINK_ROLE_AP          1", self.src)
        self.assertIn("stl_le_p(hello + 0, CP_LINK_ROLE_CP);", self.src)
        self.assertIn("stl_le_p(hello + 4, CP_LINK_MAX_PAYLOAD);", self.src)
        handle = function_body(self.src, "static void cp_link_handle(")
        self.assertIn("role != CP_LINK_ROLE_AP", handle)
        self.assertIn("max_payload < CP_LINK_MIN_PAYLOAD", handle)
        self.assertIn("max_payload > CP_LINK_MAX_PAYLOAD", handle)
        # No frame is applied before the handshake.
        self.assertIn('"frame before the HELLO handshake"', handle)
        self.assertLess(handle.index("if (!l->ready) {"),
                        handle.index("switch (type) {"))

    def test_outbound_path_is_non_blocking_and_bounded(self) -> None:
        self.assertNotIn("qemu_chr_fe_write_all", self.src)
        self.assertIn("#define CP_LINK_TXQ_MAX          (8 * 1024)", self.src)
        self.assertIn("#define CP_LINK_TX_RETRY_NS      1000000ULL", self.src)
        send = function_body(self.src, "static bool cp_link_send(")
        self.assertIn("qemu_chr_fe_write(&l->chr, frame, total)", send)
        self.assertIn("outbound backlog is full", send)
        self.assertIn("l->failed = true;", send)
        drain = function_body(self.src, "static void cp_link_txq_drain(")
        self.assertIn("qemu_chr_fe_write(&l->chr, l->txq, l->txq_len)", drain)
        push = function_body(self.src, "static bool cp_link_txq_push(")
        self.assertIn("l->txq_len + len > CP_LINK_TXQ_MAX", push)
        self.assertIn("timer_new_ns(QEMU_CLOCK_VIRTUAL, cp_link_txq_tick, l)",
                      self.src)

    def test_cp_ring_bounds_and_protected_words(self) -> None:
        self.assertIn("#define CP_LINK_RING_BASE        0x03F80000ULL", self.src)
        self.assertIn("#define CP_LINK_RING_END         0x04000000ULL", self.src)
        for off, _ in ((0x0000, ""), (0x1CE0, ""), (0x1CE4, ""),
                       (0x2000, ""), (0x3CE0, ""), (0x3CE4, "")):
            self.assertIn(f"{{ 0x{off:04X}, ", self.src)
        apply = function_body(self.src, "static bool cp_link_apply_write(")
        # All-or-nothing: every part is validated before any apply.
        first_apply = apply.index("address_space_rw(")
        self.assertLess(apply.index("for (i = 0; i < n; i++) {"), first_apply)
        self.assertIn("cp_link_cp_ring_off(pa[i], len[i], &off)", apply)
        # The CP ring write lands in guest DRAM, never in the shadow.
        self.assertIn("address_space_rw(&address_space_memory, pa[i],", apply)
        self.assertIn("memcpy(l->dmac->peer + (pa[i] - CP_LINK_AP_PAGE_BASE), data,",
                      apply)

    def test_peer_shadow_is_a_separate_memory(self) -> None:
        self.assertIn("#define CP_LINK_AP_PAGE_BASE     0x403F80000ULL", self.src)
        self.assertIn("#define CP_LINK_AP_PAGE_END      0x404000000ULL", self.src)
        # A bank-A copy is published as one WRITE part at the AP page address
        # of the shadow offset; the flush happens once per list.
        copies = function_body(self.src, "static uint64_t cp_dmac_do_copies(")
        self.assertIn("s->peer + copies[k].shadow", copies)
        self.assertIn("cp_link_publish(s->link, copies[k].shadow,", copies)
        issue = function_body(self.src, "static void cp_dmac_issue(")
        self.assertIn("cp_link_publish_flush(s->link)", issue)
        flush = function_body(self.src, "static bool cp_link_publish_flush(")
        self.assertIn("body[0] = CP_LINK_SPACE_AP;", flush)
        self.assertIn("stq_le_p(e, l->part_pa[i]);", flush)
        publish = function_body(self.src, "static void cp_link_publish(")
        self.assertIn("l->part_pa[l->nparts] = CP_LINK_AP_PAGE_BASE + off;", publish)
        # The shadow is still the model's private buffer, never a guest region.
        self.assertIn("s->peer = g_malloc0(CP_DMAC_PEER_SIZE);", self.src)
        self.assertNotIn("memory_region_init_ram(&s->peer", self.src)

    def test_read_req_is_answered_from_cp_dram(self) -> None:
        read = function_body(self.src, "static void cp_link_serve_read(")
        self.assertIn("space != CP_LINK_SPACE_CP_RING && space != CP_LINK_SPACE_CP_POOL",
                      read)
        self.assertIn('"READ_REQ space %u is neither CP_RING nor CP_POOL"', read)
        self.assertIn("len > CP_LINK_MAX_PAYLOAD - CP_LINK_READ_RESP_HDR", read)
        self.assertIn("address_space_rw(&address_space_memory, pa, "
                      "MEMTXATTRS_UNSPECIFIED, data,", read)
        self.assertIn("stl_le_p(body + 0, id);", read)
        self.assertIn("CP_LINK_F_READ_RESP", read)

    def test_bell_maps_to_intid_290_and_289_only(self) -> None:
        self.assertIn("#define CP_LINK_INTID_CH0        290", self.src)
        self.assertIn("#define CP_LINK_INTID_CH1        289", self.src)
        self.assertIn("#define CP_LINK_SPI_CH0          (CP_LINK_INTID_CH0 - 32)",
                      self.src)
        self.assertIn("#define CP_LINK_SPI_CH1          (CP_LINK_INTID_CH1 - 32)",
                      self.src)
        bell = function_body(self.src, "static void cp_link_bell(")
        self.assertIn("qemu_set_irq(l->bell[ch], 1);", bell)
        self.assertIn("CP_LINK_BELL_HOLD_NS", bell)
        self.assertIn("BELL ch %u -> INTID %u", bell)
        # Nothing derives a bell from a status bit or a GPIO pin.
        self.assertNotIn("gpio", bell.lower())
        self.assertNotIn("status", bell.lower())

    def test_machine_wiring_and_snapshot_blocker(self) -> None:
        init = function_body(self.src, "static void sony_a6700_cp_init(")
        self.assertIn("s->cp_link_dev = cp_link_chardev_create(", init)
        self.assertIn("qdev_get_gpio_in(gic, CP_LINK_SPI_CH0)", init)
        self.assertIn("qdev_get_gpio_in(gic, CP_LINK_SPI_CH1)", init)
        self.assertIn("migrate_add_blocker(&blocker, &error_fatal);", init)
        self.assertIn("snapshots blocked", init)
        # The DMAC model hands its shadow to the link.
        self.assertIn("dmac = cp_create_dmac_model(sysmem, "
                      "qdev_get_gpio_in(gic, CP_DMAC_SPI));", init)
        self.assertIn("static CpDmac *cp_create_dmac_model(", self.src)

    def test_dmac_link_pair_is_assigned_at_create_site(self) -> None:
        """E9280 section 11: both directions of the DMAC<->link pair exist."""
        create = function_body(self.src, "static CpLinkChardev *cp_link_chardev_create(")
        self.assertIn("l->dmac = dmac;", create)
        self.assertIn("if (dmac) {\n        dmac->link = l;\n    }", create)
        # The link is never set anywhere else, and the default stays NULL.
        self.assertEqual(self.src.count("->link = "), 1)
        self.assertIn("CpLinkChardev *link;", self.src)


class RunnerPlumbingTests(unittest.TestCase):
    def test_default_command_is_unchanged(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on")
        self.assertEqual(cmd[-2:], ["-monitor", "none"])
        self.assertNotIn("-chardev", cmd)
        self.assertNotIn("cp-link", cmd[cmd.index("-M") + 1])

    def test_cp_link_adds_one_server_chardev_and_the_property(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, dmac_model=True,
                           cp_link="/tmp/a6700-cp-link.sock")
        self.assertEqual(cmd[-2:],
                         ["-chardev",
                          "socket,id=chl_2,path=/tmp/a6700-cp-link.sock,"
                          "server=on,wait=off,telnet=off"])
        self.assertTrue(cmd[cmd.index("-M") + 1].endswith(
            ",cp-dmac-model=on,cp-link=chl_2"), cmd[cmd.index("-M") + 1])

    def test_cp_link_refuses_a_second_property_and_bad_paths(self) -> None:
        with self.assertRaises(SystemExit):
            cp.append_cp_link("sony-a6700-cp,cp-image=/x,cp-link=other",
                              "/tmp/a.sock")
        with self.assertRaises(SystemExit):
            cp.append_cp_link("sony-a6700-cp", "/tmp/a,b.sock")

    def test_summary_field_and_command(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d) / "qemu-stub"
            stub.write_text("#!/bin/sh\nexit 0\n")
            stub.chmod(0o755)
            img = Path(d) / "img.bin"
            img.write_bytes(b"\x00" * 16)
            run = Path(d) / "run"
            orig = cp.QBIN
            cp.QBIN = stub
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    cp.main([str(run), "--image", str(img), "--tomco", "none",
                             "--backup", "none", "--timeout", "2",
                             "--no-hmp-sample", "--cp-dmac-model",
                             "--cp-link", str(Path(d) / "link.sock")])
            finally:
                cp.QBIN = orig
            data = json.loads((run / "summary.json").read_text())
        self.assertEqual(data["cp_link"], str(Path(d) / "link.sock"))
        self.assertEqual(data["cp_link_chardev"], "chl_2")
        cmd = data["command"]
        self.assertEqual(cmd[cmd.index("-chardev") + 1],
                         "socket,id=chl_2,path=" + str(Path(d) / "link.sock") +
                         ",server=on,wait=off,telnet=off")

    def test_stale_non_socket_path_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d) / "qemu-stub"
            stub.write_text("#!/bin/sh\nexit 0\n")
            stub.chmod(0o755)
            img = Path(d) / "img.bin"
            img.write_bytes(b"\x00" * 16)
            stale = Path(d) / "stale.sock"
            stale.write_text("not a socket")
            orig = cp.QBIN
            cp.QBIN = stub
            try:
                with self.assertRaises(SystemExit) as e:
                    cp.main([str(Path(d) / "run"), "--image", str(img),
                             "--tomco", "none", "--backup", "none",
                             "--no-hmp-sample", "--cp-link", str(stale)])
            finally:
                cp.QBIN = orig
            self.assertIn("refuses to remove a non-socket", str(e.exception))
            self.assertTrue(stale.is_file())

    def test_stale_socket_is_removed_before_the_run(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d) / "qemu-stub"
            stub.write_text("#!/bin/sh\nexit 0\n")
            stub.chmod(0o755)
            img = Path(d) / "img.bin"
            img.write_bytes(b"\x00" * 16)
            sock_path = Path(d) / "link.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.close()
            self.assertTrue(stat.S_ISSOCK(sock_path.stat().st_mode))
            orig = cp.QBIN
            cp.QBIN = stub
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    cp.main([str(Path(d) / "run"), "--image", str(img),
                             "--tomco", "none", "--backup", "none",
                             "--timeout", "2", "--no-hmp-sample",
                             "--cp-link", str(sock_path)])
            finally:
                cp.QBIN = orig
            # The stub QEMU never binds it, so a successful run leaves no entry.
            self.assertFalse(sock_path.exists())


if __name__ == "__main__":
    unittest.main()
