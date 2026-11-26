import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from release_check import inventory_digest
from release_templates import TEMPLATES


CLI = Path(__file__).resolve().parents[1] / "release_check.py"


class OfflineAuditTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.repo = Path(tmp) / "private"
        self.repo.mkdir()
        self.env = {
            "HOME": tmp,
            "PATH": os.environ["PATH"],
            "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
        }
        if "COLD_REPRO_TRACE" in os.environ:
            self.env["COLD_REPRO_TRACE"] = os.environ["COLD_REPRO_TRACE"]
        self.git("init", "-q", "-b", "main")
        self.git("remote", "add", "origin", "https://example.invalid/private/sample.git")
        (self.repo / "notes.txt").write_text("Private fixture\n")
        (self.repo / ".gitignore").write_text(".env\n")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Initial")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, env=self.env)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-B", str(CLI), *map(str, args)], cwd=self.repo,
                              env=self.env, capture_output=True, text=True, timeout=15)

    def snapshot(self):
        return (inventory_digest(self.repo), self.git("rev-parse", "HEAD^{tree}"),
                self.git("status", "--short", "--untracked-files=all"), (self.repo / ".git/index").read_bytes())

    def audit(self, exit_code, readiness, *options):
        before = self.snapshot()
        result = self.cli("audit", self.repo, "--json", *options)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(result.returncode, exit_code, (result.stdout, result.stderr))
        self.assertTrue(result.stdout, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["readiness"], readiness)
        return report["findings"]

    def test_red_reports_secret_private_ip_missing_license_and_denylist(self):
        sample = "fK7z" * 6
        private_ip = ".".join(("10", "111", "34", "7"))
        (self.repo / "notes.txt").write_text(f"KEY={'ghp_' + sample}\nserver={private_ip}\nproject=HiddenSaffron\n")
        denylist = self.repo.parent / "terms.txt"
        denylist.write_text("HiddenSaffron\n")
        findings = self.audit(1, "Red", "--denylist", denylist)
        self.assertTrue({"github-token", "ipv4", "missing-license", "denylist"} <= {f["kind"] for f in findings})
        self.assertNotIn(sample, json.dumps(findings))
        self.assertNotIn(private_ip, json.dumps(findings))
        self.assertNotIn("HiddenSaffron", json.dumps(findings))
        before = self.snapshot()
        result = self.cli("audit")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Red", result.stdout)
        self.assertIn("notes.txt", result.stdout)
        self.assertEqual(self.snapshot(), before)

    def test_green_on_clean_repo(self):
        self.add_license()
        self.assertEqual(self.audit(0, "Green"), [])

    def test_invalid_json_arguments_use_shared_parser(self):
        for args in (("audit", "."), ("scaffold", "SECURITY.md", ".")):
            with self.subTest(args=args):
                result = self.cli(*args, "--json", "--unknown")
                self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
                report = json.loads(result.stdout)
                self.assertEqual(report["schema_version"], 1)
                self.assertEqual(report["error"], "invalid-arguments")
        self.assertFalse((self.repo / "SECURITY.md").exists())

    def test_scaffold_reports_versioned_json(self):
        for repo, code, outcome, error in (
            (self.repo, 0, "PASS", None),
            (self.repo, 1, "FAIL", "file-exists"),
            (self.repo / "missing", 2, "INCOMPLETE", "scaffold-unavailable"),
        ):
            with self.subTest(outcome=outcome):
                result = subprocess.run(
                    [sys.executable, "-B", str(CLI), "scaffold", "SECURITY.md", str(repo), "--json"],
                    cwd=self.repo, env=self.env, stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(result.returncode, code, (result.stdout, result.stderr))
                self.assertEqual(result.stderr, "")
                expected = {"schema_version": 1, "outcome": outcome, "file": "SECURITY.md"}
                if error is not None:
                    expected["error"] = error
                try:
                    report = json.loads(result.stdout)
                except json.JSONDecodeError as error:
                    self.fail(f"Expected JSON on stdout: {error}")
                self.assertEqual(report, expected)

    def test_ignored_license_does_not_count(self):
        (self.repo / ".gitignore").write_text(".env\nLICENSE\n")
        self.add_license()
        self.assertIn("missing-license", {f["kind"] for f in self.audit(1, "Red")})

    def test_yellow_when_a_tracked_file_is_unavailable(self):
        self.add_license()
        notes = self.repo / "notes.txt"
        notes.unlink()
        self.assertIn("missing-tracked-file", {f["kind"] for f in self.audit(2, "Yellow")})
        os.mkfifo(notes)
        result = self.cli("audit", ".", "--json")
        self.assertEqual(result.returncode, 2, (result.stdout, result.stderr))
        self.assertIn("unreadable", {f["kind"] for f in json.loads(result.stdout)["findings"]})
        self.assertTrue(notes.is_fifo())

    def test_yellow_when_denylist_cannot_be_loaded(self):
        self.add_license()
        self.assertIn("denylist-unavailable", {f["kind"] for f in self.audit(2, "Yellow", "--denylist",
                                                                           self.repo.parent / "missing.json")})

    def add_license(self):
        (self.repo / "LICENSE").write_text(TEMPLATES["MIT"][1].replace("{holder}", "Example Maintainers"))

    def test_scaffold_explicitly_creates_templates_and_refuses_existing_paths(self):
        (self.repo / ".env").write_text("export SERVICE_SECRET=fixture-value\n")
        result = self.cli("scaffold", ".env.example")
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        example = self.repo / ".env.example"
        self.assertEqual(example.read_text(), "SERVICE_SECRET=\n")
        self.assertFalse((self.repo / "SECURITY.md").exists())
        self.assertFalse((self.repo / "LICENSE").exists())

        for name in ("SECURITY.md", "LICENSE"):
            with self.subTest(name=name):
                result = self.cli("scaffold", name, self.repo)
                self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                path = self.repo / name
                before = path.read_bytes()
                self.assertTrue(before)
                self.assertEqual(self.cli("scaffold", name).returncode, 1)
                self.assertEqual(path.read_bytes(), before)
        self.assertIn("Copyright (c) Name of copyright holder", (self.repo / "LICENSE").read_text())
        untouched = self.repo / "SECURITY.md"
        untouched.unlink()
        missing = self.repo.parent / "absent.md"
        untouched.symlink_to(missing)
        self.assertEqual(self.cli("scaffold", "SECURITY.md").returncode, 1)
        self.assertTrue(untouched.is_symlink())
        self.assertFalse(missing.exists())

        git_dir = self.repo / ".git"
        self.assertEqual(self.cli("scaffold", "LICENSE", git_dir).returncode, 2)
        self.assertFalse((git_dir / "LICENSE").exists())
