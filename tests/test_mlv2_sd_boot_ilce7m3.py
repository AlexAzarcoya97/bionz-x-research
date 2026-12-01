"""ILCE-7M3 4.04 SD worker (tools/native_camera/mlv2/sd_boot_ilce7m3.sh, E0806, E0807): syntax and safety.

The worker runs inside the camera guest, started by mlv2_sd_boot_hook.so from /etc/ld.so.preload.
It must fail closed: no digest, no run; archive checked with sha256sum before any tar call; member
names are plain files (guard, mlv2.req, core.bin, *.mod) before extraction; "guard check" must report
a stock im.elf before "guard install"; all writes stay on the tmpfs it mounts at /tmp_bt; the card is
only read through mlv2_card_read.elf with a timeout; card removal disables the loader (sd-disabled).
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

    def test_archive_is_checked_and_listed_before_extraction(self):
        check = self.code.index('sha256sum -c -')
        listing = self.code.index('tar -tf card.tar')
        extract = self.code.index('tar -xf card.tar')
        self.assertLess(check, listing)
        self.assertLess(listing, extract)
        self.assertEqual(len(re.findall(r'tar -x', self.code)), 1)
        self.assertIn('*/*|.*) echo "A7M3_SD_BAD_MEMBER', self.code)
        self.assertIn('guard|mlv2.req|core.bin) ;;', self.code)

    def test_guard_check_must_report_stock_before_install(self):
        check = self.code.index('./guard check mlv2.req')
        stock = self.code.index("'^STATE hooks=stock v1_build=-1 shim=zero$'")
        install = self.code.index('./guard install mlv2.req')
        self.assertLess(check, stock)
        self.assertLess(stock, install)
        self.assertEqual(self.code.count('./guard install'), 1)
        self.assertNotIn('upgrade', self.code)
        self.assertLess(self.code.index(': > sd-managed'), install)

    def test_card_removal_disables_the_loader(self):
        self.assertIn(': > "$stage/sd-disabled"', self.code)
        self.assertIn(': > sd-disabled', self.code)
        self.assertIn('[ -e sd-stopped ] && validate_returned_card', self.code)

    def test_writes_stay_on_the_tmp_bt_tmpfs(self):
        self.assertIn('mount -t tmpfs -o size=4096k,mode=0700 tmpfs /tmp_bt', self.code)
        self.assertIn('stage=/tmp_bt/mlv2', self.code)
        in_stage = self.code.index('cd "$stage"')
        for m in re.finditer(r'>\s*"?([^\s"&|;)]+)', self.code):
            target = m.group(1)
            relative_in_stage = '/' not in target and not target.startswith('$') and m.start() > in_stage
            self.assertTrue(target.startswith('"$stage') or target.startswith('$stage') or target == '/dev/null'
                            or target.startswith('&') or relative_in_stage, target)
        self.assertNotIn('of=', self.code)
        self.assertNotRegex(self.code, r'/setting/[^\s"]*\s*>|>\s*/setting|/etc/')

    def test_card_access_goes_through_the_reader_with_a_timeout(self):
        self.assertIn('reader=/setting/mlv2_card_read.elf', self.code)
        self.assertNotRegex(self.code, r'/dev/mmca[^1]')
        for call in re.findall(r'.*"\$reader".*', self.code):
            self.assertIn('run_tmo', call)


if __name__ == '__main__':
    unittest.main()
