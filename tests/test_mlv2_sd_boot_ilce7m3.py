"""ILCE-7M3 4.04 SD worker (tools/native_camera/mlv2/sd_boot_ilce7m3.sh, E0806): syntax and safety invariants.

The worker runs inside the camera guest, started by mlv2_sd_boot_hook.so from /etc/ld.so.preload.
It must fail closed: no digest, no run; archive checked with sha256sum before tar; only the read-only
"diag" member is extracted and run; all writes stay on the tmpfs it mounts at /tmp_bt; the card is
only read through mlv2_card_read.elf; Mod Loader v2's guard is not invoked (not ported to 4.04).
"""

import re
import shutil
import subprocess
import unittest

from project_paths import PROJECT_ROOT

WORKER = PROJECT_ROOT / 'tools/native_camera/mlv2/sd_boot_ilce7m3.sh'


class SdBootIlce7m3WorkerTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKER.read_text(encoding='ascii')
        self.code = '\n'.join(line for line in self.text.splitlines() if not line.lstrip().startswith('#'))

    @unittest.skipUnless(shutil.which('sh'), 'no POSIX sh on this host')
    def test_posix_syntax(self):
        subprocess.run(['sh', '-n', str(WORKER)], check=True)

    def test_fails_closed_without_a_pinned_digest(self):
        self.assertIn('set -eu', self.code)
        self.assertIn('[ "$#" -eq 1 ] || exit 2', self.code)

    def test_archive_is_checked_before_extraction_and_only_diag_is_extracted(self):
        check = self.code.index('sha256sum -c -')
        extract = self.code.index('tar -xf card.tar diag')
        self.assertLess(check, extract)
        self.assertEqual(len(re.findall(r'tar -x', self.code)), 1)
        self.assertIn('run_tmo ./diag', self.code)

    def test_guard_is_not_invoked(self):
        self.assertNotRegex(self.code, r'\bguard\b')

    def test_writes_stay_on_the_tmp_bt_tmpfs(self):
        self.assertIn('mount -t tmpfs -o size=4096k,mode=0700 tmpfs /tmp_bt', self.code)
        self.assertIn('stage=/tmp_bt/mlv2', self.code)
        for target in re.findall(r'>\s*"?([^\s"&|;)]+)', self.code):
            self.assertTrue(target.startswith('"$stage') or target.startswith('$stage') or target == '/dev/null'
                            or target.startswith('&'), target)
        self.assertNotIn('of=', self.code)
        self.assertNotRegex(self.code, r'/setting/[^\s"]*\s*>|>\s*/setting|/etc/')

    def test_card_access_goes_through_the_reader_with_a_timeout(self):
        self.assertIn('reader=/setting/mlv2_card_read.elf', self.code)
        self.assertNotRegex(self.code, r'/dev/mmca[^1]')
        for call in re.findall(r'.*"\$reader".*', self.code):
            self.assertIn('run_tmo', call)


if __name__ == '__main__':
    unittest.main()
