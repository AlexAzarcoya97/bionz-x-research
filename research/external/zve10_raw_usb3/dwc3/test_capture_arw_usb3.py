import ctypes
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import contextmanager
import unittest
from unittest.mock import Mock, patch

import capture_arw_usb3 as rx


class ReceiverTests(unittest.TestCase):
    @staticmethod
    def wire(uid, *parts):
        return b"".join(rx.HEADER.pack(rx.MAGIC, 64, uid, 0, i, len(body),
            2, 4, 4, 0, 1, 0, len(parts), sum(map(len, parts)), 0, 0) + body
            for i, body in enumerate(parts))

    def test_burst_single_session(self):
        wire = self.wire(1, b"II*", b"\0one") + self.wire(1, b"II*\0two")
        self.reader(wire[:1], b"", wire[1:66], wire[66:])
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            self.assertEqual(rx.capture(self.usb, 5, burst=(2, directory)), 14)
            self.assertEqual([p.read_bytes() for p in sorted(directory.iterdir())],
                             [b"II*\0one", b"II*\0two"])
        self.usb.winusb.WinUsb_Initialize.assert_called_once()
        self.usb.remote_session.assert_not_called()

    def test_burst_interrupted(self):
        self.reader(self.wire(1, b"II*\0one") + self.wire(2, b"II*\0two")[:-1],
                    self.disconnect())
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with self.assertRaises(EOFError):
                rx.capture(self.usb, 5, burst=(2, directory))
            self.assertEqual([p.read_bytes() for p in directory.iterdir()], [b"II*\0one"])
        self.usb.find_device_path.assert_called_once()

    def test_burst_bad_second_signature(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            stream = iter([self.wire(1, b"II*\0one") + self.wire(2, b"bad!")])
            with self.assertRaises(ValueError):
                rx.save_burst(lambda: next(stream, None), 2, directory)
            self.assertEqual(len(list(directory.glob("*.arw"))), 1)
            self.assertFalse(list(directory.glob("*.part")))

    def setUp(self):
        self.usb = Mock(GENERIC_READ=1, GENERIC_WRITE=2, FILE_SHARE_READ=1,
                        FILE_SHARE_WRITE=2, INVALID_HANDLE_VALUE=-1)
        self.usb.find_device_path.return_value = "usb"
        self.usb.read_sg_telemetry.return_value = (1,) + (0,) * 7

        def initialize(handle, interface):
            interface._obj.value = 42
            return True

        self.usb.winusb.WinUsb_Initialize.side_effect = initialize

    def reader(self, *items):
        records = iter(items)

        def read(interface, buffer, size, timeout):
            data = next(records)
            if isinstance(data, Exception):
                raise data
            ctypes.memmove(buffer, data, len(data))
            return len(data)

        self.usb.read_one_sg_frame.side_effect = read

    @staticmethod
    def disconnect():
        error = OSError("lost device")
        error.winerror = 433
        return error

    @patch.object(rx.time, "sleep")
    def test_mode_switch(self, sleep):
        self.usb.find_device_path.side_effect = [None, "first", None, "second"]
        payload = b"II*\0demo"
        header = rx.HEADER.pack(rx.MAGIC, 64, 123, 0, 0, 8, 2, 4, 4, 0, 1, 0, 1, 8, 0, 0)
        self.reader(self.disconnect(), b"", header[:3], header[3:] + payload)
        self.assertEqual(rx.capture(self.usb, 5), (123, payload))
        self.assertEqual(self.usb.winusb.WinUsb_Free.call_count, 2)
        self.assertEqual(self.usb.kernel32.CloseHandle.call_count, 2)

    def test_no_splicing(self):
        self.reader(b"USB", self.disconnect())
        with self.assertRaisesRegex(EOFError, "3 wire bytes"):
            rx.capture(self.usb, 5)
        self.usb.find_device_path.assert_called_once()

    def test_composite(self):
        transport = rx.CompositeRaw(self.usb)
        def query(handle, alt, desc):
            desc._obj[:] = [9, 4, 3, 0, 1, 255, 0, 0, 0]
            return True
        def pipe(handle, alt, index, out):
            out._obj.kind = 2
            out._obj.address = 0x84
            return True
        self.usb.winusb.WinUsb_QueryInterfaceSettings.side_effect = query
        self.usb.winusb.WinUsb_QueryPipe.side_effect = pipe
        events = []
        @contextmanager
        def remote():
            events.append("open")
            try:
                yield
            finally:
                events.append("close")
        transport.remote_session = remote
        def read(interface, buffer, size, timeout, *, pipe):
            self.assertEqual(pipe, 0x84)
            events.append("read")
            record = rx.HEADER.pack(rx.MAGIC, 64, 5, 0, 0, 8, 2, 4, 4, 0, 1, 0, 1, 8, 0, 0) + b"II*\0demo"
            ctypes.memmove(buffer, record, len(record))
            return len(record)
        self.usb.read_one_sg_frame.side_effect = read
        self.assertEqual(rx.read_session(transport, "child", rx.time.monotonic()+5)[0], 5)
        self.assertEqual(events, ["open", "read", "close"])
        self.assertEqual(self.usb.set_stream_mode.call_args.kwargs, {"interface_id": 3})
        self.assertEqual(self.usb.read_sg_telemetry.call_args.kwargs, {"interface_id": 3})
        self.assertEqual(self.usb.winusb.WinUsb_SetPipePolicy.call_args.args[1], 0x84)

    def test_reject_still_image_interface(self):
        def query(handle, alt, desc):
            desc._obj[:] = [9, 4, 0, 0, 3, 6, 1, 1, 0]
            return True
        self.usb.winusb.WinUsb_QueryInterfaceSettings.side_effect = query
        with self.assertRaises(ValueError):
            rx.read_session(rx.CompositeRaw(self.usb), "wrong", rx.time.monotonic()+5)
        self.usb.set_stream_mode.assert_not_called()
        self.usb.winusb.WinUsb_QueryPipe.assert_not_called()

    def test_timeout(self):
        self.reader(TimeoutError("deadline"))
        with self.assertRaisesRegex(TimeoutError, "deadline"):
            rx.capture(self.usb, 5)
        self.assertEqual(self.usb.read_sg_telemetry.call_count, 2)

    @patch.object(rx.time, "sleep")
    @patch.object(rx.time, "monotonic", side_effect=[0, 0, .2, 1])
    def test_absent(self, clock, sleep):
        self.usb.find_device_path.return_value = None
        with self.assertRaises(TimeoutError):
            rx.capture(self.usb, 1)
        self.usb.kernel32.CreateFileW.assert_not_called()


if __name__ == "__main__":
    unittest.main()
