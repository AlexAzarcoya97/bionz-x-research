"""Offline checks for the ILCE-6700 Jiritsu RAM-chunk acquisition tool (no USB, no camera)."""
import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.research import a6700_jiritsu_dump as dump

RAM = "/tmp_wbshd/a6700-" + "0123456789abcdef" * 2


class FakeDevice:
    """Records Senser packets and replies with a scripted Jiritsu status and payload."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.sent = []

    def sendSenserPacket(self, pfunc, body):
        self.sent.append((pfunc, bytes(body)))
        status, payload = self.replies.pop(0)
        return 0, struct.pack("<I", status) + payload


class WorkerScriptTests(unittest.TestCase):
    def test_script_stays_in_declared_ram_and_removes_its_own_files(self):
        script = dump.worker_script(RAM).decode("ascii")
        self.assertIn(f"R={RAM}", script)
        self.assertIn(f"busybox rm -f {dump.LOADER} {dump.RUN_SH}", script)
        for forbidden in ("/setting", "ld.so.preload", "nflasha23", "mount ", "mkfs", "dd of=/dev"):
            self.assertNotIn(forbidden, script)

    def test_ram_directory_must_be_a_fresh_nonce_below_tmp_wbshd(self):
        for bad in ("/tmp/a6700-" + "0" * 32, RAM + "/x", "/tmp_wbshd/a6700-xyz", "/tmp_network/a6700-" + "0" * 32):
            with self.assertRaises(ValueError):
                dump.worker_script(bad)


class ChunkJobTests(unittest.TestCase):
    def test_job_is_a_bounded_read_only_dd_with_pad(self):
        job = dump.chunk_job("nflasha2", RAM, 4096 * 3, 4096 * 2).decode("ascii")
        self.assertIn("if=/dev/nflasha2", job)
        self.assertIn(f"of={RAM}/chunk", job)
        self.assertIn("skip=3 count=2", job)
        self.assertIn(f"printf END >>{RAM}/chunk", job)
        self.assertNotIn("of=/dev", job)

    def test_rejects_excluded_unknown_unaligned_and_out_of_range(self):
        for args in (("nflasha23", RAM, 0, 4096), ("nflasha99", RAM, 0, 4096), ("nflasha2", RAM, 1, 4096),
                     ("nflasha2", RAM, 0, 4097), ("nflasha2", RAM, 0, dump.CHUNK_BYTES + 4096),
                     ("nflasha13", RAM, 4194304, 4096), ("nflasha2", RAM, -4096, 4096)):
            with self.assertRaises(ValueError):
                dump.chunk_job(*args)

    def test_default_partitions_are_every_nonzero_partition_except_nflasha23(self):
        selected = set(dump.expand_partitions(dump.DEFAULT_PARTITIONS))
        self.assertEqual(selected, set(dump.ALL_PARTITIONS))
        self.assertTrue({"nflasha3", "nflasha5", "nflasha8", "nflasha15", "nflasha30"} <= selected)
        self.assertNotIn("nflasha23", selected)
        self.assertNotIn("nflasha23", dump.PARTITIONS)
        with self.assertRaises(ValueError):
            dump.expand_partitions(["all", "nflasha15"])
        with self.assertRaises(ValueError):
            dump.expand_partitions(["nflasha23"])

    def test_partition_sizes_match_live_proc_partitions_blocks(self):
        live_kib = {"nflasha1": 24512, "nflasha2": 20480, "nflasha3": 76800,
                    "nflasha4": 12288, "nflasha5": 307200, "nflasha6": 25600,
                    "nflasha7": 16384, "nflasha8": 65536, "nflasha10": 12288,
                    "nflasha11": 307200, "nflasha12": 40960, "nflasha13": 4096,
                    "nflasha15": 732160, "nflasha18": 20480, "nflasha22": 66560,
                    "nflasha30": 22528}
        for name, kib in live_kib.items():
            self.assertEqual(dump.PARTITIONS[name], kib * 1024, name)


class ParseInfoTests(unittest.TestCase):
    def test_memfree_and_partition_sizes(self):
        text = ("MemFree:         15652 kB\nmajor minor  #blocks  name\n\n"
                " 252        1      24512 pnflasha1\n 252        7      16384 pnflasha7\n"
                "   1        0       8192 ram0\n")
        info = dump.parse_info(text)
        self.assertEqual(info["memfree_kib"], 15652)
        self.assertEqual(info["sizes"], {"nflasha1": 24512 * 1024, "nflasha7": 16384 * 1024})


class ChannelTests(unittest.TestCase):
    def test_read_uses_the_traversal_framing_and_rejects_unsafe_paths(self):
        device = FakeDevice([(0, b"abc")])
        channel = dump.Channel(device, [])
        self.assertEqual(channel.read("/etc/hosts"), b"abc")
        pfunc, body = device.sent[0]
        self.assertEqual(pfunc, 0x40)
        self.assertEqual(body, struct.pack("<HH", 0x1001, 8) + b"\x01\x00\x00/../etc/hosts\0")
        for bad in ("etc/hosts", "/etc/../shadow", "/tmp/a b", "/etc/\n"):
            with self.assertRaises(ValueError):
                channel.read(bad)

    def test_only_read_and_upload_commands_exist(self):
        channel = dump.Channel(FakeDevice([]), [])
        for code in (1, 2, 3, 4, 5, 6, 9, 14, 18):  # mode, mount, format, start, debug, firmup, delete, factory
            with self.assertRaises(ValueError):
                channel.exchange(code, b"")

    def test_upload_is_limited_to_owned_files(self):
        channel = dump.Channel(FakeDevice([]), [])
        for path in ("/tmp/other", "/setting/x", "/tmp_wbshd/a6700-1/input", RAM + "/chunk", "/dev/nflasha1"):
            with self.assertRaises(ValueError):
                channel.write(path, b"x", RAM)
        with self.assertRaises(ValueError):
            channel.write(f"{RAM}/input", b"x", None)
        with self.assertRaises(ValueError):
            channel.write(dump.RUN_SH, b"", RAM)

    def test_ram_files_are_addressed_through_the_fixed_traversal_prefix(self):
        device = FakeDevice([(0, b""), (0, b"")])
        dump.Channel(device, []).write(f"{RAM}/input", b"job", RAM)
        self.assertEqual(device.sent[0][1][4:], b"\0/tmp/jiritsu/../.." + f"{RAM}/input".encode() + b"\0")
        self.assertEqual(device.sent[1][1][4:], b"\x00\xff\x00job")

    def test_status_is_surfaced_and_transient_reads_retry(self):
        device = FakeDevice([(0x10000006, b""), (0x10000008, b""), (0, b"ok")])
        with mock.patch.object(dump.time, "sleep"):
            self.assertEqual(dump.Channel(device, []).read_retry("/etc/hosts"), b"ok")
        with self.assertRaises(dump.JiritsuStatus):
            dump.Channel(FakeDevice([(0x10000001, b"")]), []).read_retry("/etc/hosts")


class JobPollingTests(unittest.TestCase):
    def run_with_reads(self, reads):
        class Channel:
            def __init__(self):
                self.reads = list(reads)

            def write(self, path, data, ram_dir):
                pass

            def read(self, path):
                item = self.reads.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item

        with mock.patch.object(dump.time, "sleep"):
            return dump.run_job(Channel(), RAM, b"true\n")

    def test_output_poll_retries_transient_statuses(self):
        job_id = dump.JOB_COUNTER[0] + 1
        text = self.run_with_reads([dump.JiritsuStatus(0x10000006),
                                    dump.JiritsuStatus(0x10000008),
                                    dump.JiritsuStatus(0x1000000A),
                                    f"__JOB__:{job_id}\n".encode()])
        self.assertIn(f"__JOB__:{job_id}", text)

    def test_output_poll_still_fails_on_a_non_transient_status(self):
        with self.assertRaises(dump.JiritsuStatus):
            self.run_with_reads([dump.JiritsuStatus(0x10000001)])


class FakeChannel:
    """Camera stand-in: serves a partition image the way the worker and GET_FILE would."""

    def __init__(self, image, fail_reads=0):
        self.image = image
        self.fail_reads = fail_reads
        self.current = None

    def read_retry(self, path):
        assert path.endswith("/chunk")
        if self.fail_reads:
            self.fail_reads -= 1
            raise dump.JiritsuStatus(0x10000006)
        return self.current + b"END"


class CaptureTests(unittest.TestCase):
    def capture(self, image, *, fail_reads=0, name="nflasha13"):
        fake = FakeChannel(image, fail_reads)

        def run_job(channel, ram_dir, job, **_):
            text = job.decode("ascii")
            skip = int(text.split("skip=")[1].split()[0])
            count = int(text.split("count=")[1].split()[0])
            fake.current = image[skip * 4096:(skip + count) * 4096]
            return (f"{count}+0 records in\n{count}+0 records out\n"
                    f"{hashlib.sha1(fake.current).hexdigest()}  {ram_dir}/chunk\n__RC__:0\n__JOB__:1\n")

        dump.STEP_STATE["bytes"] = dump.CHUNK_BYTES
        report = {"partitions": {}}
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(dump, "run_job", run_job), \
                mock.patch.dict(dump.PARTITIONS, {name: len(image)}):
            dump.capture_partition(fake, RAM, name, len(image), Path(directory), report, None)
            return report, (Path(directory) / f"{name}.bin").read_bytes()

    def test_chunks_are_verified_unpadded_and_reassembled(self):
        image = bytes(range(256)) * (16 * dump.CHUNK_BYTES // 256 // 4) + b"\x7f" * 8192
        report, data = self.capture(image[: 3 * dump.CHUNK_BYTES // 2])
        self.assertEqual(data, image[: 3 * dump.CHUNK_BYTES // 2])
        self.assertEqual(report["partitions"]["nflasha13"]["sha256"], hashlib.sha256(data).hexdigest())

    def test_zero_chunks_are_not_transferred(self):
        report, data = self.capture(bytes(dump.CHUNK_BYTES))
        self.assertEqual(data, bytes(dump.CHUNK_BYTES))
        self.assertEqual(report["partitions"]["nflasha13"]["zero_chunks"], 1)
        self.assertEqual(report["partitions"]["nflasha13"]["fetched_chunks"], 0)

    def test_persistent_read_failure_halves_the_chunk_then_stops_at_the_minimum(self):
        image = b"\x55" * dump.CHUNK_BYTES
        report, data = self.capture(image, fail_reads=2)
        self.assertEqual(data, image)
        self.assertEqual(len(report["step_reductions"]), 2)
        self.assertEqual(report["partitions"]["nflasha13"]["chunk_bytes_at_end"], dump.CHUNK_BYTES // 4)

    def test_missing_pad_is_refused(self):
        image = b"\x55" * 8192
        fake = FakeChannel(image)
        fake.read_retry = lambda path: image  # no END pad
        dump.STEP_STATE["bytes"] = dump.CHUNK_BYTES

        def run_job(channel, ram_dir, job, **_):
            return ("2+0 records in\n2+0 records out\n"
                    f"{hashlib.sha1(image).hexdigest()}  {ram_dir}/chunk\n__RC__:0\n__JOB__:1\n")

        with tempfile.TemporaryDirectory() as directory, mock.patch.object(dump, "run_job", run_job), \
                mock.patch.dict(dump.PARTITIONS, {"nflasha13": 8192}):
            with self.assertRaisesRegex(RuntimeError, "pad missing"):
                dump.capture_partition(fake, RAM, "nflasha13", 8192, Path(directory), {"partitions": {}}, None)


class StateModeTests(unittest.TestCase):
    def test_every_fixed_query_is_a_read_only_proc_or_sys_text_read(self):
        names = [name for name, _ in dump.STATE_QUERIES] + [dump.STATE_END_QUERY[0]]
        self.assertEqual(len(names), len(set(names)))
        for name, command in dump.STATE_QUERIES + (dump.STATE_END_QUERY,):
            self.assertEqual(dump.validate_state_command(command), command, name)
            for forbidden in ("/dev/", "nflasha", "kmsg", "dd ", ">", "dmesg -c", "rm "):
                self.assertNotIn(forbidden, command, name)
            self.assertNotRegex(command, r"/(mem|kmem)(\s|$)", name)
        self.assertEqual(names[0], "uptime_start")
        self.assertEqual(names[-1], "uptime_end")
        self.assertEqual([n for n in names if n.startswith("interrupts")],
                         ["interrupts_1", "interrupts_2"])

    def test_validator_refuses_writes_memory_and_device_reads(self):
        for bad in ("busybox dd if=/dev/nflasha2 of=/x", "busybox cat /dev/mem",
                    "busybox cat /proc/1/mem", "busybox cat /proc/kmsg", "busybox dmesg -c",
                    "busybox cat /proc/uptime > /tmp/x", "busybox cat /proc/uptime | busybox tee x",
                    "busybox rm -f /tmp/jiritsu/run.sh", "echo 1 > /proc/sysrq-trigger",
                    "busybox cat /etc/passwd", "busybox cat /setting/Backup.bin",
                    "busybox cat /proc/1/environ", "busybox cat /proc/kcore",
                    "busybox cat /proc/uptime\nbusybox reboot", "sh -c id",
                    "busybox cat $(busybox ls /dev)", "busybox ls /sys/class; busybox reboot"):
            with self.assertRaises(ValueError, msg=bad):
                dump.validate_state_command(bad)

    def test_pid_template_is_validated_and_bounded(self):
        self.assertEqual(dump.state_pid_command(506),
                         "busybox cat /proc/506/cmdline /proc/506/status /proc/506/maps")
        for bad in (0, -1, 1 << 22, "506", True, 5.0):
            with self.assertRaises(ValueError):
                dump.state_pid_command(bad)
        self.assertEqual(dump.state_pid_tasks_command(506), "busybox cat /proc/506/task/*/stat")
        for bad in (0, -1, 1 << 22, "506", True, 5.0, "1/../2"):
            with self.assertRaises(ValueError):
                dump.state_pid_tasks_command(bad)

    def test_user_pids_keep_nonzero_vsize_and_names_with_spaces(self):
        # Fields 4..21 (18 values), then starttime (22) and vsize (23).
        head = " ".join(["0"] * 18)
        text = (f"1 (init) S {head} 5 99\n"
                f"2 (kthreadd) S {head} 7 0\n"
                f"506 (im elf) S {head} 9 88000\n"
                # Real kernel-thread line (2026-12-06 receipt): starttime 5, vsize 0.
                "10 (migration/0) S 2 0 0 0 -1 69238848 0 0 0 0 0 120 0 0 -160 0 1 0 5 0 0 "
                "18446744073709551615 0 0 0 0 0 0 0 2147483647 0 1 0 0 17 0 159 1 0 0 0 0 0\n"
                # Real user-process line: starttime 170, vsize 6009442304.
                "534 (im.elf) S 1 0 0 0 -1 4210944 734579 4374023 2651 12 240055 133682 13898 "
                "2039 20 0 202 0 170 6009442304 948100 18446744073709551615 4194304 4229451\n"
                "garbage line\n__RC__:0\n")
        self.assertEqual(dump.user_pids(text), [(1, "init"), (506, "im elf"), (534, "im.elf")])

    def test_state_mode_refuses_without_confirmation_and_with_partition_options(self):
        base = ["--output-dir", "x", "--loader", "x", "--pmca-source", "x", "--state"]
        with mock.patch.object(dump, "acquire") as acquire:
            self.assertEqual(dump.main(base), 2)
            for extra in (["--partitions", "nflasha2"], ["--diagnose"], ["--diagnose-first"],
                          ["--max-chunks", "1"]):
                self.assertEqual(dump.main(base + extra + ["--confirm-helper-upload"]), 2, extra)
            acquire.assert_not_called()

    def test_capture_state_runs_the_list_reads_maps_and_records_uptime(self):
        tail = " ".join(["0"] * 17)
        sent = []

        def run_job(channel, ram_dir, job, **_):
            command = job.decode("ascii").strip()
            sent.append(command)
            if command == "busybox cat /proc/uptime":
                body = "10.00 5.00\n" if len(sent) == 1 else "40.50 20.00\n"
            elif command.startswith("for d in /proc/"):
                body = f"7 (appFw) S 1 {tail} 4096 1\n3 (kworker/0:1) S 2 {tail} 0 0\n"
            elif command == "busybox cat /proc/modules":
                raise TimeoutError("Camera job did not finish")
            else:
                body = "x\n"
            return body + "__RC__:0\n__JOB__:1\n"

        report = {}
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(dump, "run_job", run_job), \
                mock.patch.object(dump.time, "sleep") as sleep:
            dump.capture_state(object(), RAM, Path(directory), report)
            files = sorted(p.name for p in (Path(directory) / "state").iterdir())
        sleep.assert_called_once_with(dump.STATE_INTERRUPTS_GAP_S)
        self.assertIn(dump.state_pid_command(7), sent)
        self.assertIn(dump.state_pid_tasks_command(7), sent)
        self.assertFalse(any("/proc/3/" in command for command in sent))
        self.assertEqual(report["state"]["user_pids"], [{"pid": 7, "comm": "appFw"}])
        self.assertEqual(report["state"]["uptime"], {"uptime_start": 10.0, "uptime_end": 40.5})
        self.assertTrue(report["state"]["uptime_monotonic"])
        modules = [r for r in report["state"]["queries"] if r["name"] == "modules"][0]
        self.assertIn("TimeoutError", modules["error"])
        self.assertNotIn("modules.txt", files)
        self.assertIn("pid_7.txt", files)
        self.assertIn("pid_7_tasks.txt", files)

    def test_default_state_list_reads_udm_gpio_and_input_without_writing(self):
        commands = dict(dump.STATE_QUERIES)
        self.assertEqual(commands["udm_gpio"], "busybox cat /proc/udm/gpio")
        self.assertEqual(commands["udm_input"], "busybox cat /proc/udm/input")
        self.assertFalse(any("echo" in c or ">" in c for c in commands.values()))

    def test_input_mode_commands_are_exact_and_refused_by_the_read_only_validator(self):
        for name, command in dump.INPUT_MODE_QUERIES + (dump.INPUT_MODE_RESTORE,):
            self.assertEqual(dump.validate_input_mode_command(command), command, name)
            with self.assertRaises(ValueError):
                dump.validate_state_command(command)
        self.assertEqual(dump.INPUT_MODE_RESTORE[1].split(";")[0], "echo table >/proc/udm/input")
        for bad in ("echo adc >/proc/udm/gpio; busybox cat /proc/udm/gpio",
                    "echo multi_selector_soft 1 >/proc/udm/input",
                    "echo vgrip >/proc/udm/input; busybox cat /proc/udm/input",
                    "echo adc >/proc/udm/input; busybox reboot"):
            with self.assertRaises(ValueError):
                dump.validate_input_mode_command(bad)

    def test_input_modes_need_state_and_their_own_confirmation(self):
        base = ["--output-dir", "x", "--loader", "x", "--pmca-source", "x",
                "--confirm-helper-upload", "--state-input-modes"]
        with mock.patch.object(dump, "acquire") as acquire:
            self.assertEqual(dump.main(base + ["--state"]), 2)
            self.assertEqual(dump.main(base + ["--confirm-input-mode-write"]), 2)
            acquire.assert_not_called()
            dump.main(base + ["--state", "--confirm-input-mode-write"])
            acquire.assert_called_once()

    def test_input_modes_run_last_and_restore_table_after_a_failure(self):
        sent = []

        def run_job(channel, ram_dir, job, **_):
            command = job.decode("ascii").strip()
            sent.append(command)
            if command.startswith("echo gpio"):
                raise TimeoutError("Camera job did not finish")
            return "x\n__RC__:0\n__JOB__:1\n"

        report = {}
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(dump, "run_job", run_job), \
                mock.patch.object(dump.time, "sleep"):
            dump.capture_state(object(), RAM, Path(directory), report, input_modes=True)
        writes = [c for c in sent if c.startswith("echo ")]
        self.assertEqual([c.split()[1] for c in writes], ["adc", "gpio", "get", "front", "table"])
        self.assertEqual(sent[-1], dump.STATE_END_QUERY[1])
        self.assertEqual(sent[-2], dump.INPUT_MODE_RESTORE[1])
        first_write = sent.index(writes[0])
        self.assertTrue(all(not c.startswith("echo") for c in sent[:first_write]))
        self.assertTrue(report["state"]["input_modes"])

    def test_without_the_opt_in_nothing_is_written(self):
        sent = []

        def run_job(channel, ram_dir, job, **_):
            sent.append(job.decode("ascii"))
            return "x\n__RC__:0\n__JOB__:1\n"

        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(dump, "run_job", run_job), \
                mock.patch.object(dump.time, "sleep"):
            dump.capture_state(object(), RAM, Path(directory), {})
        self.assertFalse(any("echo" in c or ">" in c for c in sent))

    def test_provenance_records_argv_and_tool_hash(self):
        prov = dump.tool_provenance(["--state", "--confirm-helper-upload"])
        self.assertEqual(prov["argv"], ["--state", "--confirm-helper-upload"])
        source = Path(dump.__file__).read_bytes()
        self.assertEqual(prov["tool_sha256"], hashlib.sha256(source).hexdigest())
        self.assertIn("git_head", prov)
        self.assertIn("tool_dirty", prov)


class LoaderSourceTests(unittest.TestCase):
    def test_loader_source_is_freestanding_and_non_persistent(self):
        source = (Path(__file__).resolve().parents[1] / "tools" / "native_camera"
                  / "a6700_jiritsu_loader.S").read_text(encoding="utf-8")
        self.assertIn("__NR_clone", source)
        self.assertIn("exit_group", source)
        for forbidden in ("/setting", "ld.so.preload", "mount", "nflasha"):
            self.assertNotIn(forbidden, source.replace("Nothing is written to\n * /setting or /etc/ld.so.preload", ""))

    def test_cli_refuses_the_camera_without_confirmation(self):
        self.assertEqual(dump.main(["--output-dir", "x", "--loader", "x", "--pmca-source", "x"]), 2)


if __name__ == "__main__":
    unittest.main()
