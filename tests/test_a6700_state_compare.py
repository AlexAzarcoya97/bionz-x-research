"""Hermetic tests for tools.research.a6700_state_compare (constructed text only, no captures)."""
import json
from pathlib import Path
import tempfile
import unittest

from tools.research import a6700_state_compare as sc

LIVE_1 = """           CPU0       CPU1
 27:        100        200     GIC-0  27 Level     arch_timer
 54:          0         79     GIC-0  54 Level     liro-54
 91:       1000          0     GIC-0  91 Edge      pcie_ep_int_hi
198:          0          0     GIC-0 198 Level     PCIeDMAC, dw-plat-pcie-msi
IPI0:        10         20       Rescheduling interrupts
__RC__:0
"""
LIVE_2 = LIVE_1.replace("1000 ", "1500 ")
SIM = """$ cat /proc/interrupts
           CPU0       CPU1
 27:         50         60     GIC-0  27 Level     arch_timer
 54:          0          0     GIC-0  54 Edge      liro-54
198:          3          0     GIC-0 198 Level     PCIeDMAC, dw-plat-pcie-msi
300:          1          0     GIC-0 300 Level     sim-extra
"""


class ParserTests(unittest.TestCase):
    def test_interrupt_lines_are_parsed_and_other_lines_skipped(self):
        rows = sc.parse_interrupts(LIVE_1)
        self.assertEqual(sorted(rows), [27, 54, 91, 198])
        self.assertEqual(rows[27]["total"], 300)
        self.assertEqual(rows[54]["cpus"], [1])
        self.assertEqual(rows[91]["trigger"], "Edge")
        self.assertEqual(rows[198]["name"], "PCIeDMAC, dw-plat-pcie-msi")

    def test_modules_mounts_and_task_names(self):
        modules = "liro 90112 0 - Live 0xffffff8000bea000 (PO)\ncdrom 32768 1 sr_mod, Live 0x0\n$ cat /proc/modules\n"
        self.assertEqual(sc.parse_modules(modules), ["liro", "cdrom"])
        mounts = "proc /proc proc rw,relatime 0 0\n/dev/x /usr ext2 ro 0 0\n__RC__:0\n"
        self.assertEqual(sc.parse_mounts(mounts), [("proc", "/proc", "proc"), ("/dev/x", "/usr", "ext2")])
        tasks = "10 (Usb Control) S 1 0\n11 (grm_gpe) S 1 0\nnoise\n"
        self.assertEqual(sc.parse_task_names(tasks), ["Usb Control", "grm_gpe"])


class CompareTests(unittest.TestCase):
    def test_interrupt_status_and_rate(self):
        rows = {row["irq"]: row for row in sc.interrupt_rows(
            sc.parse_interrupts(LIVE_1), sc.parse_interrupts(LIVE_2), 5.0, sc.parse_interrupts(SIM))}
        self.assertEqual(rows[27]["status"], "both fire")
        self.assertEqual(rows[54]["status"], "SILENT in emulator")
        self.assertIn("trigger", rows[54]["notes"][0])
        self.assertEqual(rows[91]["status"], "MISSING in emulator")
        self.assertEqual(rows[91]["rate"], 100.0)
        self.assertEqual(rows[198]["status"], "fires only in emulator")
        self.assertEqual(rows[300]["status"], "emulator only")

    def test_without_an_emulator_capture_nothing_is_called_missing(self):
        rows = sc.interrupt_rows(sc.parse_interrupts(LIVE_1), None, None, None)
        self.assertTrue(all(row["status"].startswith("live only") for row in rows))
        self.assertFalse(sc.set_diff(["a"], None)["compared"])

    def test_report_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "run" / "state"
            state.mkdir(parents=True)
            (state / "interrupts_1.txt").write_text(LIVE_1, encoding="utf-8")
            (state / "interrupts_2.txt").write_text(LIVE_2, encoding="utf-8")
            (state / "modules.txt").write_text("liro 1 0 - Live 0x0\n", encoding="utf-8")
            (state / "pid_5_tasks.txt").write_text("5 (grm_gpe) S 1\n", encoding="utf-8")
            (state.parent / "report.json").write_text(json.dumps({"state": {"queries": [
                {"name": "interrupts_1", "t": "2026-01-01T00:00:00+00:00"},
                {"name": "interrupts_2", "t": "2026-01-01T00:00:05+00:00"}]}}), encoding="utf-8")
            sim = Path(tmp) / "sim.txt"
            sim.write_text(SIM, encoding="utf-8")
            out = Path(tmp) / "out" / "report.md"
            self.assertEqual(sc.main(["--live-state", str(state), "--sim-interrupts", str(sim),
                                      "--out", str(out)]), 0)
            text = out.read_text(encoding="utf-8")
            self.assertIn("| 91 | Edge | pcie_ep_int_hi | 1000 | 100.0 |  | MISSING in emulator |", text)
            self.assertIn("No emulator capture given. Camera: 1 distinct entries.", text)
            self.assertEqual(sc.main(["--live-state", str(Path(tmp))]), 2)
            self.assertEqual(sc.main(["--live-state", str(state), "--sim-modules", str(Path(tmp) / "no")]), 2)


if __name__ == "__main__":
    unittest.main()
