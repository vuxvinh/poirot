"""Kiểm tra điểm vào mới và đường gọi tương thích, không cần AI hoặc mạng."""

from pathlib import Path
import os
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]


class PoirotEntrypointTests(unittest.TestCase):
    def run_cli(self, module, *args):
        result = subprocess.run(
            [sys.executable, "-m", module, *args],
            cwd=ROOT,
            capture_output=True,
            encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_new_entrypoint_loads_engine_without_ai_dependencies(self):
        output = self.run_cli("poirot", "--help")
        self.assertIn("poirot", output)
        self.assertIn("setup", output)
        self.assertIn("hunt", output)

    def test_source_entrypoint_supports_help_alias(self):
        output = self.run_cli("poirot", "help")
        self.assertIn("usage: poirot", output)

    def test_module_reports_project_version(self):
        output = self.run_cli("poirot", "--version")
        self.assertTrue(output.strip().startswith("poirot "))

    def test_hunt_subcommand_can_be_inspected_without_running_scan(self):
        output = self.run_cli("poirot", "hunt", "--help")
        self.assertIn("--quick", output)
        self.assertIn("target", output)


if __name__ == "__main__":
    unittest.main()
