import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VersionTests(unittest.TestCase):
    def test_version_flag_prints_pyproject_version(self):
        expected = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
        result = subprocess.run([sys.executable, "release_check.py", "--version"],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, f"coldrelease {expected}\n", ""))

    def test_build_info_identifies_source_bytes_without_borrowing_an_install_commit(self):
        result = subprocess.run([sys.executable, "release_check.py", "--build-info"],
                                cwd=ROOT, capture_output=True, text=True, check=True)
        info = json.loads(result.stdout)
        self.assertIsNone(info["installed_from_commit"])
        self.assertEqual(info["version"], tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"])
        self.assertEqual(info["module_sha256"], {
            name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            for name in ("release_check.py", "release_workflow.py", "release_templates.py")
        })

    def test_build_info_reports_the_recorded_git_commit_without_the_url(self):
        commit = "1" * 40
        url = "file:///private-fixture"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            checker = root / "release_check.py"
            shutil.copyfile(ROOT / checker.name, checker)
            dist = root / "coldrelease-0.0.0.dist-info"
            dist.mkdir()
            (dist / "METADATA").write_text("Name: coldrelease\nVersion: 0.0.0\n")
            (dist / "direct_url.json").write_text(json.dumps({
                "url": url, "vcs_info": {"vcs": "git", "commit_id": commit},
            }))
            result = subprocess.run([sys.executable, str(checker), "--build-info"],
                                    cwd=root, capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(result.stdout)["installed_from_commit"], commit)
            self.assertNotIn(url, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
