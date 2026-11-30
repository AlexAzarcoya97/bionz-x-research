"""ILCE-7M3 4.04 one-shot volatile launcher (tools/native_camera/mlv2/ram_launch_ilce7m3.sh) and its
RAM-loader constructor (tools/native_camera/jiritsu_ram_loader_ilce7m3.S): syntax and safety.

The launcher has the SD worker's runtime contract without any persistent part: it must refuse to run
from a kit directory that is not on tmpfs, refuse when a persistent Mod Loader install exists, never
write /setting or /etc, check the archive before extracting, require a stock im.elf before installing,
and verify the v2 hooks after installing. The constructor must only vfork/setsid/close/execve/exit.
"""

import re
import shutil
import subprocess
import unittest

from project_paths import PROJECT_ROOT

LAUNCHER = PROJECT_ROOT / 'tools/native_camera/mlv2/ram_launch_ilce7m3.sh'
LOADER = PROJECT_ROOT / 'tools/native_camera/jiritsu_ram_loader_ilce7m3.S'


class RamLaunchIlce7m3Tests(unittest.TestCase):
    def setUp(self):
        self.text = LAUNCHER.read_text(encoding='ascii')
        self.code = '\n'.join(line for line in self.text.splitlines() if not line.lstrip().startswith('#'))

    @unittest.skipUnless(shutil.which('sh'), 'no POSIX sh on this host')
    def test_posix_syntax(self):
        subprocess.run(['sh', '-n', str(LAUNCHER)], check=True)

    def test_fails_closed_without_a_pinned_digest(self):
        self.assertIn('set -eu', self.code)
        self.assertIn('[ "$#" -eq 1 ] || exit 2', self.code)

    def test_kit_must_be_on_tmpfs(self):
        self.assertIn('[ "$(fs_type_of "$kit")" = tmpfs ] || exit 3', self.code)
        self.assertLess(self.code.index('fs_type_of "$kit"'), self.code.index('mkdir "$stage"'))

    def test_never_writes_setting_or_etc(self):
        for line in self.code.splitlines():
            if '/setting' in line or '/etc' in line:
                self.assertNotRegex(line, r'>\s*"?/(setting|etc)|\b(rm|mv|cp|tee|dd|truncate|chmod)\b[^|]*/(setting|etc)')
        self.assertNotIn('ld.so.preload >', self.code)
        self.assertNotIn('remount', self.code)

    def test_refuses_an_existing_persistent_install(self):
        refuse = self.code.index('A7M3_RAM_REFUSED persistent preload hook present')
        self.assertLess(refuse, self.code.index('find_im_pid()'))
        self.assertIn('/setting/mlv2_sd_boot_hook.so', self.code)

    def test_archive_is_checked_and_listed_before_extraction(self):
        check = self.code.index('sha256sum -c -')
        listing = self.code.index('tar -tf card.tar')
        extract = self.code.index('tar -xf card.tar')
        self.assertLess(check, listing)
        self.assertLess(listing, extract)
        self.assertEqual(len(re.findall(r'tar -x', self.code)), 1)
        self.assertIn('*/*|.*) echo "A7M3_RAM_BAD_MEMBER', self.code)

    def test_guard_stock_before_install_and_v2_after(self):
        stock = self.code.index("'^STATE hooks=stock v1_build=-1 shim=zero$'")
        install = self.code.index('./guard install mlv2.req')
        verify = self.code.index("'^STATE hooks=v2 v1_build=-1 shim=shim$'")
        self.assertLess(stock, install)
        self.assertLess(install, verify)
        self.assertEqual(self.code.count('./guard install'), 1)
        self.assertNotIn('upgrade', self.code)

    def test_records_persistent_state_before_and_after(self):
        pre = self.code.index('echo "A7M3_RAM_PRE $pre"')
        post = self.code.index('echo "A7M3_RAM_POST $post"')
        self.assertLess(pre, self.code.index('./guard install'))
        self.assertLess(self.code.index('./guard install'), post)
        self.assertIn('A7M3_RAM_PERSISTENT_UNCHANGED', self.code)


class RamLoaderConstructorTests(unittest.TestCase):
    def test_only_the_expected_system_calls(self):
        text = LOADER.read_text(encoding='ascii')
        calls = re.findall(r'movs r7, #(\d+)', text)
        self.assertEqual(sorted(set(int(c) for c in calls)), [1, 6, 11, 66, 190])   # exit close execve setsid vfork
        self.assertIn('#define MLV2_RAM_SCRIPT "/tmp/jiritsu/ramdsk/mlv2_ram_launch.sh"', text)
        self.assertNotIn('/setting', text.split('*/', 1)[1])


if __name__ == '__main__':
    unittest.main()
