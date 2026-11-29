"""Tests for tools/research/a6700_cp_run.py and the sony-a6700-cp machine source."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tools.research import a6700_cp_run as cp

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700-cp.c"
LINE = ("a6700-cp: UNMAPPED write addr=0xf1000004 size=4 val=0x1 pc=0x00108abc\n")


class ParserTests(unittest.TestCase):
    def test_parses_first_unmapped_line(self) -> None:
        self.assertEqual(cp.parse_stop("noise\n" + LINE + LINE.replace("write", "read")),
                         {"kind": "write", "addr": "0xf1000004", "size": 4, "pc": "0x00108abc"})

    def test_no_stop(self) -> None:
        self.assertIsNone(cp.parse_stop("a6700-cp: something else\n"))

    def test_command_has_no_gdbstub(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on")
        self.assertIn("sony-a6700-cp,cp-image=/x.bin,mmio-stop=on,cp-cores=4", cmd)
        self.assertFalse({"-s", "-S", "-gdb"} & set(cmd))


class DumpTests(unittest.TestCase):
    def test_commands(self) -> None:
        self.assertEqual(cp.dump_commands(), [
            "pmemsave 0xc0000 131072 boottime.bin",
            "pmemsave 0xe0000 131072 klog.bin"])

    def test_strings(self) -> None:
        data = b"\x00ab\x00hello world\x01\x02short\x00sixsix\xff"
        self.assertEqual(cp.extract_strings(data), ["hello world", "sixsix"])

    def test_trace_args_only_when_requested(self) -> None:
        base = cp.build_cmd(Path("/x"), "on")
        self.assertNotIn("-d", base)
        cmd = cp.build_cmd(Path("/x"), "on", 4, None, None, None, Path("/r/q.log"))
        self.assertEqual(cmd[cmd.index("-d") + 1], "int,guest_errors,cpu_reset")
        self.assertEqual(cmd[cmd.index("-D") + 1], "/r/q.log")

    def test_monitor_only_with_dump(self) -> None:
        self.assertIn("none", cp.build_cmd(Path("/x"), "on")[-1])
        self.assertIn("unix:h,server,nowait",
                      cp.build_cmd(Path("/x"), "on", 4, Path("/r/h"))[-1])


class SampleTests(unittest.TestCase):
    def test_parse_pcs(self) -> None:
        text = ("(qemu) x\x1b[K\r\nCPU#0\r\nR12=00000001 R13=01af1fa0 R14=00602480 R15=005f7b1c\r\n"
                "PSR=1\r\nCPU#1\r\nR12=0 R14=00000001 R15=005e94f8\r\n")
        self.assertEqual(cp.parse_pcs(text), {0: "005f7b1c", 1: "005e94f8"})
        self.assertEqual(cp.parse_pcs("CPU#0\r\nR15=0060"), {})


class StallTests(unittest.TestCase):
    A = {"0": "001521fc", "1": "0062556c", "2": "0062556c", "3": "0062556c"}
    B = dict(A, **{"0": "005e94f8"})

    def test_stalled_needs_three_identical_samples(self) -> None:
        self.assertFalse(cp.stalled([self.A, self.A]))
        self.assertFalse(cp.stalled([self.B, self.A, self.A]))
        self.assertTrue(cp.stalled([self.B, self.A, self.A, self.A]))
        self.assertFalse(cp.stalled([self.A, self.A, self.B]))

    def test_parse_regs_has_lr(self) -> None:
        text = "CPU#0\r\nR12=1 R13=2 R14=00625b9c R15=001521fc\r\nPSR=1\r\n"
        self.assertEqual(cp.parse_regs(text), {0: {"pc": "001521fc", "lr": "00625b9c"}})

    def test_default_timeout_is_short_and_sampling_on(self) -> None:
        import argparse
        import io
        import contextlib
        seen = {}
        orig = cp.run
        cp.run = lambda a: seen.update(vars(a)) or {
            "exit_status": 0, "verdict": "exited", "stop": None}
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                cp.main(["x"])
        finally:
            cp.run = orig
        self.assertEqual(seen["timeout"], 20)
        self.assertTrue(seen["hmp_sample"])
        self.assertEqual(seen["sample_interval"], 3)


class CliRefusalTests(unittest.TestCase):
    def test_refuses_existing_rundir(self) -> None:
        with tempfile.TemporaryDirectory() as d, self.assertRaises(SystemExit) as e:
            cp.main([d])
        self.assertIn("refusing", str(e.exception))

    def test_refuses_missing_image(self) -> None:
        with tempfile.TemporaryDirectory() as d, self.assertRaises(SystemExit) as e:
            cp.main([str(Path(d) / "run"), "--image", str(Path(d) / "none.bin")])
        self.assertIn("image not found", str(e.exception))

    def test_rejects_bad_mmio_stop(self) -> None:
        with self.assertRaises(SystemExit):
            cp.main(["x", "--mmio-stop", "maybe"])


class MachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")

    def test_fail_closed_default_and_exit_2(self) -> None:
        self.assertIn("->mmio_stop = true;", self.src)
        self.assertIn("_exit(2);", self.src)
        self.assertIn("a6700-cp: UNMAPPED %s addr=", self.src)

    def test_catchall_is_lowest_priority_and_ram_is_memcfg(self) -> None:
        self.assertIn("\"cntfrq\", 2000000", self.src)
        self.assertIn("catchall, -1000", self.src)
        for base, size in (("0x00000000", "0x10000000"),
                           ("0x1B800000", "0x24800000"), ("0x80000000", "0x40000000"),
                           ("0xD4000000", "0x0C000000")):
            self.assertIn(f"{{ {base}, {size},", self.src)

    def test_cores_property_bounded_and_default_four(self) -> None:
        self.assertIn("cp_cores = CP_MAX_CORES;", self.src)
        self.assertIn("#define CP_MAX_CORES    4", self.src)
        self.assertIn("cp-cores must be 1..", self.src)

    def test_gic_addresses_and_cbar(self) -> None:
        self.assertIn("#define CP_GIC_CBAR     0xF13A0000ULL", self.src)
        self.assertIn("(CP_GIC_CBAR + 0x1000)", self.src)
        self.assertIn("(CP_GIC_CBAR + 0x2000)", self.src)
        self.assertIn('"reset-cbar", CP_GIC_CBAR', self.src)
        self.assertIn('"revision", 2', self.src)

    def test_timer_reused_by_name_unwired(self) -> None:
        self.assertIn('qdev_new("a6700-timer")', self.src)
        self.assertIn("0xF1042000ULL", self.src)
        self.assertNotIn("sysbus_connect_irq(SYS_BUS_DEVICE(timer)", self.src)

    def test_tomco_loader_and_gic_size(self) -> None:
        self.assertIn("#define CP_TOMCO_ADDR   0x00100000ULL", self.src)
        self.assertIn('"cp-tomco"', self.src)
        self.assertIn('"tomco", cp_get_tomco', self.src)
        self.assertIn("#define CP_NUM_SPI      448", self.src)

    def test_scu_plain_regs_duplicated(self) -> None:
        self.assertIn('cp_create_regs(sysmem, "cp-scu", 0xF1388000, 0x1000, true)', self.src)

    def test_scu_pll_lock_and_clk_pipe_windows(self) -> None:
        # 0xB58944 polls SCU PLL bit 24 after setting bit 27; the 0xF5400000 clock
        # controller and the 0xF5410000 pipeline block are plain stored words.
        self.assertIn("static bool cp_is_scu_pll(hwaddr abs)", self.src)
        self.assertIn("abs >= 0xF1388100 && abs < 0xF1388120", self.src)
        self.assertIn('cp_create_regs(sysmem, "cp-clk", 0xF5400000, 0x10000, false)', self.src)
        self.assertIn('cp_create_regs(sysmem, "cp-pipe", 0xF5410000, 0x2000, false)', self.src)

    def test_wdt_plain_regs_no_expiry(self) -> None:
        self.assertIn('cp_create_regs(sysmem, "cp-wdt", 0xF1052000, 0x1000, false)', self.src)
        self.assertIn("WDT EXPIRY/RESET IS NOT MODELLED", self.src)

    def test_phy_dmac_plain_and_gpio_by_name(self) -> None:
        self.assertIn('cp_create_regs(sysmem, "cp-pcie-phy", 0xF11C0000, 0x40000, false)', self.src)
        self.assertIn('cp_create_regs(sysmem, "cp-pcie-dmac", 0xF6780000, 0x1000, false)', self.src)
        self.assertIn('qdev_new("a6700-gpio")', self.src)

    def test_uart_pl011_unwired_irq(self) -> None:
        self.assertIn("pl011_create(0xF1000000ULL, NULL, serial_hd(0));", self.src)
        self.assertIn("file:", " ".join(cp.build_cmd(Path("/x"), "on", 4, None, None, Path("/r/u"))))

    def test_backup_loader_bounded(self) -> None:
        self.assertIn("#define CP_BACKUP_ADDR  0x04000000ULL", self.src)
        self.assertIn("CP_BACKUP_ADDR + len > CP_BACKUP_LIMIT", self.src)
        self.assertIn('"cp-backup"', self.src)

    def test_entry_and_no_silent_default_image(self) -> None:
        self.assertIn("#define CP_ENTRY        0x00108000ULL", self.src)
        self.assertIn("cp-image=<path> is required", self.src)


@unittest.skipUnless(cp.QBIN.is_file() and cp.DEFAULT_IMAGE.is_file(),
                     "QEMU binary or cpapp-b.bin absent")
class RealMachineTests(unittest.TestCase):
    def test_real_run_reaches_idle_without_unmapped_or_crash(self) -> None:
        # Observed with 4 cores, GICv2 and the reused a6700-timer: no unmapped access
        # is left in the first 20 s; all cores sit in the OS idle loop (wfi at
        # 0x005e94f4) with no interrupt source (cp-run-004).  Pins "no crash, no
        # UNMAPPED, killed by the timeout"; tighten when the next stop is modelled.
        with tempfile.TemporaryDirectory() as d:
            run = Path(d) / "run"
            s = cp.run(cp.argparse.Namespace(rundir=str(run), image=str(cp.DEFAULT_IMAGE),
                                             timeout=20, mmio_stop="on", cores=4,
                                             dump_klog=False, hmp_sample=False, sample_interval=3, tomco="none", trace_int=False, backup="none"))
            err = (run / "stderr.log").read_text(errors="replace")
            self.assertEqual(json.loads((run / "summary.json").read_text())["cores"], 4)
        self.assertIsNone(s["stop"])
        self.assertTrue(str(s["exit_status"]).startswith("timeout"), s["exit_status"])
        self.assertNotIn("Assertion", err)
        self.assertNotIn("UNMAPPED", err)

    def test_real_run_with_tomco_ends_stalled_in_exception_monitor(self) -> None:
        # Observed (cp-run-016..018): with tomco.txt, the I2C register files and the
        # PL011, core 0 takes a data abort (DFSR 0x7, DFAR 0x10: NULL table pointer
        # at 0x019CA368 read by the Thumb lookup at 0xBCD5B4) and sits in the UART
        # getc poll at 0x1521fc while cores 1-3 park in wfe at 0x62556c.  The runner
        # reports verdict "stalled" (3 identical PC samples).  45 s wall bound: under
        # host load the guest needs longer than 20 s to reach the monitor.
        if not cp.DEFAULT_TOMCO.is_file():
            self.skipTest("tomco.txt absent")
        with tempfile.TemporaryDirectory() as d:
            s = cp.run(cp.argparse.Namespace(rundir=str(Path(d) / "run"),
                                             image=str(cp.DEFAULT_IMAGE), timeout=45,
                                             mmio_stop="on", cores=4, dump_klog=False,
                                             hmp_sample=True, sample_interval=3,
                                             tomco=str(cp.DEFAULT_TOMCO), trace_int=False,
                                             backup="none"))
        self.assertEqual(s["verdict"], "stalled")
        self.assertEqual(s["stop"]["kind"], "stalled")
        self.assertEqual(s["stop"]["pcs"]["0"], "001521fc")

    def test_real_run_with_backup_reaches_init1_device_scan_abort(self) -> None:
        # Observed (cp-run-025/027 with the SCU PLL, clock and pipeline stubs): with
        # tomco.txt and Backup.bin the 14 user init routines all run (boottime log),
        # then task INIT1 takes a data abort (DFSR 0x7, DFAR 0x0) at 0xC0135E in the
        # device-registry lookup while 0x019D8070 is still 0 (FUN_00bffa2e returned
        # nonzero) and parks in the exception monitor at 0x001521FC.  The BK4
        # NULL-table abort seen without Backup.bin is gone.  45 s wall bound.
        if not (cp.DEFAULT_TOMCO.is_file() and cp.DEFAULT_BACKUP.is_file()):
            self.skipTest("tomco.txt or Backup.bin absent")
        with tempfile.TemporaryDirectory() as d:
            s = cp.run(cp.argparse.Namespace(rundir=str(Path(d) / "run"),
                                             image=str(cp.DEFAULT_IMAGE), timeout=45,
                                             mmio_stop="on", cores=4, dump_klog=False,
                                             hmp_sample=True, sample_interval=3,
                                             tomco=str(cp.DEFAULT_TOMCO), trace_int=False,
                                             backup=str(cp.DEFAULT_BACKUP)))
            err = (Path(d) / "run" / "stderr.log").read_text(errors="replace")
        self.assertTrue(s["pc_samples"])
        self.assertEqual(s["verdict"], "stalled")
        self.assertEqual(s["stop"]["pcs"]["0"], "001521fc")
        self.assertNotIn("UNMAPPED", err)
        self.assertEqual(s["backup_sha256"][:8], "63a1f044")


if __name__ == "__main__":
    unittest.main()
