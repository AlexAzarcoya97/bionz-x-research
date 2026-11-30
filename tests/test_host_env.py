"""Host-environment resolution and launcher contracts; standard library only.

Covers the cross-machine path layer (project_paths host functions), the
GhidraMCP launcher argv, the host-config pinning and the a6700 readiness
report. No device, server or firmware access.
"""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from project_paths import (
    HOST_STATE_REL,
    host_config,
    host_config_path,
    host_platform,
    host_state_dir,
    repo_python,
)
from tools.research.a6700_env import build_checks, overall
from tools.research.ghidra_mcp import build_command, classpath, resolve_project
from tools.research.host_check import port_is_free, sync_safe, write_config


class HostPlatformTests(unittest.TestCase):
    def test_returns_a_known_platform(self):
        self.assertIn(host_platform({}), {"macos", "windows", "wsl", "linux"})

    def test_wsl_distro_env_selects_wsl(self):
        with patch("project_paths.sys.platform", "linux"):
            self.assertEqual(host_platform({"WSL_DISTRO_NAME": "Ubuntu"}), "wsl")


class HostConfigTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_environment_override_wins(self):
        config = host_config(self.root, env={"A6400_TOOLS_ROOT": "/opt/tools"})
        self.assertEqual(config["tools_root"], os.path.normpath("/opt/tools"))

    def test_stored_config_is_read_and_environment_still_wins(self):
        path = host_config_path(self.root, "macos")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "schema_version": 1, "ghidra_projects": "/stored/projects",
            "ghidra_home": "/stored/ghidra",
        }), encoding="utf-8")
        stored = host_config(self.root, env={})
        self.assertEqual(stored["ghidra_projects"], "/stored/projects")
        overridden = host_config(self.root, env={"GHIDRA_HOME": "/env/ghidra"})
        self.assertEqual(overridden["ghidra_home"], "/env/ghidra")

    def test_unsupported_schema_is_rejected(self):
        path = host_config_path(self.root, "macos")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"schema_version": 99}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "host config schema"):
            host_config(self.root, env={})

    def test_repo_python_prefers_a_repository_venv_then_falls_back(self):
        self.assertEqual(repo_python(self.root), Path(sys.executable))
        for relative in ("venv/bin/python", "venv/Scripts/python.exe"):
            with self.subTest(relative=relative):
                candidate = self.root / relative
                candidate.parent.mkdir(parents=True, exist_ok=True)
                candidate.write_text("#!/bin/sh\n", encoding="utf-8")
                self.assertEqual(repo_python(self.root), candidate)
                candidate.unlink()

    def test_host_state_dir_is_created_under_the_ignored_prefix(self):
        directory = host_state_dir(self.root, "macos")
        self.assertTrue(directory.is_dir())
        self.assertEqual(directory, self.root / HOST_STATE_REL / "macos")


class WriteConfigTests(unittest.TestCase):
    def test_write_config_pins_only_schema_and_path_keys(self):
        with tempfile.TemporaryDirectory() as temporary:
            config = host_config(temporary, env={})
            destination = Path(temporary) / "nested" / "hostconfig.json"
            write_config(config, destination)
            payload = json.loads(destination.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], 1)
            self.assertNotIn("platform", payload)
            self.assertIn("ghidra_projects", payload)


class PortTests(unittest.TestCase):
    def test_sync_safe_only_without_heavy_processes(self):
        self.assertTrue(sync_safe({"processes": {"qemu": [], "ghidra": []}}))
        self.assertFalse(sync_safe({"processes": {"qemu": [1], "ghidra": []}}))
        self.assertFalse(sync_safe({"processes": {"qemu": [], "ghidra": [2]}}))

    def test_port_is_free_uses_the_injected_probe(self):
        self.assertTrue(port_is_free(1, is_free=lambda _port: True))
        self.assertFalse(port_is_free(1, is_free=lambda _port: False))


class GhidraMcpTests(unittest.TestCase):
    def test_build_command_carries_classpath_and_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Ghidra" / "Framework" / "Dummy" / "lib").mkdir(parents=True)
            (root / "Ghidra" / "Framework" / "Dummy" / "lib" / "dummy.jar").write_bytes(b"")
            config = {"ghidra_home": str(root), "ghidra_projects": str(root / "projects")}
            jar = root / "GhidraMCP.jar"
            command = build_command(config, java="/usr/bin/java", jar=jar,
                                    project=root / "x.gpr", port=8089, bind="127.0.0.1", heap="4g")
            self.assertEqual(command[0], "/usr/bin/java")
            self.assertIn("com.xebyte.headless.GhidraMCPHeadlessServer", command)
            self.assertIn(str(jar), command[command.index("-classpath") + 1])
            self.assertEqual(command[command.index("--port") + 1], "8089")
            self.assertEqual(command[command.index("--project") + 1], str(root / "x.gpr"))
            home_flag = next(item for item in command if item.startswith("-Dghidra.home="))
            self.assertEqual(home_flag, f"-Dghidra.home={root}")

    def test_classpath_joins_with_the_host_separator(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(classpath(Path(temporary), Path("/x/j.jar")),
                             "/x/j.jar")

    def test_project_defaults_to_the_host_ghidra_projects_root(self):
        config = {"ghidra_projects": "/somewhere/ghidra-projects"}
        self.assertEqual(resolve_project(config, ""),
                         Path("/somewhere/ghidra-projects/a6700-headless.gpr"))


class A6700ReadinessTests(unittest.TestCase):
    def test_build_checks_reports_named_statuses(self):
        config = host_config(env={})
        checks = build_checks(config)
        names = {check["name"] for check in checks}
        self.assertIn("qemu binary (QBIN)", names)
        self.assertIn("ghidra-mcp jar", names)
        self.assertIn("input emmc-full.img", names)
        self.assertTrue(all(check["status"] in {"PASS", "WARN", "FAIL"} for check in checks))
        self.assertIn(overall(checks), {"PASS", "WARN", "FAIL"})


if __name__ == "__main__":
    unittest.main()
