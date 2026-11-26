import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import release_check as rc
import test_release_workflow as flows

ROOT = Path(rc.__file__).parent


class ReadmeQuickstartTests(unittest.TestCase):
    def quickstart_blocks(self):
        readme = (ROOT / "README.md").read_text()
        start = readme.find("\n## Quickstart\n")
        end = readme.find("\n## Single-command audit\n")
        self.assertTrue(0 <= start < end, "README needs a Quickstart section before the single-command audit")
        blocks = re.findall(r"```sh\n(.*?)```", readme[start:end], re.S)
        self.assertGreaterEqual(len(blocks), 4)
        return blocks

    def test_prerequisites_name_the_debian_packages(self):
        install = self.quickstart_blocks()[0].split()
        for package in ("git", "python3-venv"):
            self.assertIn(package, install)

    def test_demo_blocks_run_verbatim_and_publish_one_commit(self):
        readme = (ROOT / "README.md").read_text()
        demo_section = readme.split("### Try the release workflow on a demo\n", 1)[1].split("\n### ", 1)[0]
        demo = "".join(re.findall(r"```sh\n(.*?)```", demo_section, re.S))
        self.assertTrue(demo)
        with tempfile.TemporaryDirectory() as tempdir:
            self.root = Path(tempdir)
            home = self.root / "home"
            home.mkdir()
            (home / ".profile").write_text("existing profile\n")
            (home / ".coldlocker").mkdir()
            before = sorted(home.rglob("*"))
            scratch = self.root / "scratch"
            scratch.mkdir()
            self.enterContext(flows.WorkflowTests.fake_scanners(self))
            tools = self.root / "bin"
            tools.mkdir()
            shim = tools / "coldrelease"
            shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{rc.__file__}" "$@"\n')
            shim.chmod(0o755)
            clone = self.root / "clone"
            clone.mkdir()
            shutil.copyfile(ROOT / "LICENSE", clone / "LICENSE")
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith(("GIT_", "XDG_", "RELEASE_CHECK_", "COLDRELEASE_"))}
            env.update(HOME=str(home), TMPDIR=str(scratch), PATH=str(tools) + os.pathsep + os.environ["PATH"])
            result = subprocess.run(["sh", "-c", demo], cwd=clone, env=env,
                                    capture_output=True, text=True, timeout=900)
            self.assertFalse((home / ".coldlocker" / "release-denylist.sha256").exists(),
                             "README demo wrote the caller's default release policy")
            self.assertEqual(sorted(home.rglob("*")), before)
            self.assertEqual((home / ".profile").read_text(), "existing profile\n")
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            outcomes = [json.loads(line)["outcome"] for line in result.stdout.splitlines() if line.startswith("{")]
            self.assertEqual(outcomes, ["PASS"] * 5)
            demo_dirs = list(scratch.iterdir())
            self.assertEqual(len(demo_dirs), 1)
            demo_dir = demo_dirs[0]
            self.assertEqual(demo_dir.stat().st_mode & 0o777, 0o700)
            published = subprocess.run(["git", "--git-dir", str(demo_dir / "public.git"),
                                        "rev-list", "--count", "main"], capture_output=True, text=True, env=env)
            self.assertEqual(published.stdout.strip(), "1")
            runs = demo_dir / "home/.local/state/coldrelease/runs"
            self.assertEqual(len(list(runs.glob("*/demo/published.json"))), 1)

            (tools / "cp").write_text("#!/bin/sh\nexit 43\n")
            (tools / "cp").chmod(0o755)
            result = subprocess.run(["sh", "-c", demo], cwd=clone, env=env,
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 43, result.stderr[-2000:])
            self.assertEqual(result.stdout, "")
            failed_demo, = set(scratch.iterdir()) - {demo_dir}
            self.assertFalse((failed_demo / "public.git").exists())
            self.assertFalse((failed_demo / "source" / ".git").exists())


if __name__ == "__main__":
    unittest.main()
