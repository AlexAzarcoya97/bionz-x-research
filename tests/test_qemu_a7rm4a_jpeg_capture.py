"""ILCE-7RM4A still capture to a JPEG on the card (E0820).

* caif-capture-sync=on (CAIF_CAPTURE_SYNC=1) is an opt-in startup option of
  the sony-a6400 machine family: (3, 12) EBC follows (3, 5) CAP_DATA after
  500 us instead of 2 ms, and the 50 ms sub-micro heartbeat makes no strobe
  or SM_REQ edge while the CAIF link is busy.  Off, the CAIF timing is the
  one every earlier record used.
* The SA tanz_sort full-frame bound admits the 9504 x 6336 ILCE-7RM4A frame
  (198 tanzaku strips), above the 8192 bound kept for single encode ops.
"""

import re
import unittest

from project_paths import PROJECT_ROOT
from tests.test_qemu_emmc import NATIVE_AVAILABLE
from tests import test_qemu_liveview

OVERLAY = PROJECT_ROOT / 'emulators/qemu-a6400/qemu-overlay'


@unittest.skipUnless(NATIVE_AVAILABLE, 'Optional WSL/Linux sony-a6400 QEMU build absent')
class QemuA7rm4aCaifCaptureSyncTests(unittest.TestCase):
    start_qtest = test_qemu_liveview.QemuLiveViewPipelineTests.start_qtest
    _stop_proc = test_qemu_liveview.QemuLiveViewPipelineTests._stop_proc
    qtest = test_qemu_liveview.QemuLiveViewPipelineTests.qtest

    def test_machine_accepts_caif_capture_sync(self):
        for machine in ('sony-a7rm4a,still-capture=on,caif-capture-sync=on',
                        'sony-a6400,caif-capture-sync=off'):
            with self.subTest(machine=machine):
                proc, _ = self.start_qtest(machine)
                pending = [b'']
                self.qtest(proc, pending, 'clock_step 100000000')
                self.assertIsNone(proc.poll())


class A7rm4aJpegCaptureSourceTests(unittest.TestCase):
    def test_run_sh_maps_caif_capture_sync(self):
        text = (PROJECT_ROOT / 'emulators/qemu-a6400/run.sh').read_text(encoding='utf-8')
        self.assertIn('CAIF_CAPTURE_SYNC=1', text)
        self.assertIn('MACHINE="$MACHINE,caif-capture-sync=on"', text)

    def test_caif_capture_sync_is_off_by_default(self):
        text = (OVERLAY / 'hw/arm/sony_a6400.c').read_text(encoding='utf-8')
        self.assertRegex(text, r'\nstatic bool sony_a6400_caif_capture_sync;\n')
        self.assertIn('"caif-capture-sync is a startup option"', text)

    def test_tanz_sort_bound_admits_the_ilce_7rm4a_frame(self):
        text = (OVERLAY / 'hw/misc/cxd90014_sa.c').read_text(encoding='utf-8')
        bound = int(re.search(r'#define SA_TANZ_SORT_MAX_DIM (\d+)u', text).group(1))
        self.assertGreaterEqual(bound, 9504)
        self.assertLessEqual(bound, 65535)
        self.assertIn('t_total_width <= SA_TANZ_SORT_MAX_DIM', text)


if __name__ == '__main__':
    unittest.main()
