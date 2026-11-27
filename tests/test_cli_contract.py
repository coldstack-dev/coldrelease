import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

import release_check as rc
import test_release_check as fixtures


class CLIContractTests(unittest.TestCase):
    def setUp(self):
        self.testbed = fixtures.AuditTests()
        self.testbed.setUp()
        self.addCleanup(self.testbed.doCleanups)
        self.repo = self.testbed.repo
        self.env = {**os.environ, "XDG_CACHE_HOME": str(self.testbed.root / "cache")}
        self.policy = ("--denylist", str(self.testbed.denylist))

    def cli(self, *args, env=None):
        return subprocess.run([sys.executable, rc.__file__, *args], input="", capture_output=True,
                              text=True, env=self.env if env is None else env)

    def assert_result(self, result, code, **fields):
        self.assertEqual(result.returncode, code, (result.stdout, result.stderr))
        self.assertTrue(result.stdout, result.stderr)
        report = json.loads(result.stdout)
        self.assertIs(type(report.get("schema_version")), int)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual({key: report.get(key) for key in fields}, fields)
        return report

    def test_help_epilog_lists_primary_commands(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as exited:
            rc.main(["--help"])
        self.assertEqual(exited.exception.code, 0)
        for command in ("audit", "preflight", "export", "ship"):
            self.assertRegex(out.getvalue(), rf"(?m)^\s+{command}\s+\S")

    def test_status_json_is_versioned(self):
        self.assert_result(self.cli("status", str(self.repo), "--run", "new", "--json"),
                           0, outcome="PASS", state="new")

    def test_preflight_json_returns_success_findings_or_incomplete(self):
        args = ("preflight", str(self.repo), "--run", "contract", "--json", *self.policy)
        self.assert_result(self.cli(*args), 0, outcome="PASS")
        (self.repo / "SECURITY.md").unlink()
        result = self.assert_result(self.cli(*args), 1, outcome="FAIL")
        self.assertIn("missing-document", [finding["kind"] for finding in result["findings"]])
        self.assert_result(self.cli("preflight", str(self.repo / "absent"), "--json", *self.policy),
                           2, outcome="INCOMPLETE")

    def test_survey_json_uses_the_same_redacted_rows(self):
        listing = self.testbed.root / "sources"
        listing.write_text(str(self.repo / "absent") + "\n")
        report = self.assert_result(self.cli("survey", str(listing), "--json", *self.policy),
                                    2, outcome="INCOMPLETE")
        self.assertEqual(len(report["repositories"]), 1)
        self.assertEqual(report["repositories"][0]["outcome"], "INCOMPLETE")

    def test_invalid_json_invocation_does_not_echo_arguments(self):
        argument = "--unknown=must-not-appear-in-output"
        for args in (("status", str(self.repo)), (str(self.repo),)):
            with self.subTest(args=args):
                result = self.cli(*args, "--json", argument)
                self.assert_result(result, 2, error="invalid-arguments", ready=False)
                self.assertNotIn(argument, result.stdout + result.stderr)

    def test_owner_refusal_has_exit_one(self):
        result = self.cli("make-public", str(self.repo), "--run", "contract",
                          env={**self.env, "AI_AGENT": "1"})
        self.assertEqual((result.returncode, json.loads(result.stdout)["reasons"]), (1, ["agent-session"]))

    def test_review_with_pending_findings_has_exit_one(self):
        (self.repo / "SECURITY.md").unlink()
        self.assertEqual(self.cli("preflight", str(self.repo), "--run", "contract", *self.policy).returncode, 1)
        result = self.cli("review", str(self.repo), "--run", "contract", *self.policy)
        self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
        self.assertGreater(json.loads(result.stdout)["pending"], 0)

    def test_standalone_gate_and_explicit_fallback_emit_versioned_json(self):
        unavailable = str(self.testbed.root / "missing-coldbox")
        env = {**self.env, "COLDRELEASE_COLDBOX": unavailable}
        args = (str(self.repo), "--json", "--verify", "--reports", str(self.testbed.root / "reports"), *self.policy)
        self.assert_result(self.cli(*args, env=env), 0, outcome="PASS")
        backend = ("--verify-backend", "coldbox")
        self.assert_result(self.cli(*args, *backend, env=env), 2, outcome="INCOMPLETE")
        report = self.assert_result(self.cli(*args, *backend, "--allow-host-fallback", env=env), 0, outcome="PASS")
        saved = json.loads((self.testbed.root / "reports" / report["report"]).read_text())
        self.assertEqual(saved["verification"]["environment"],
                         {"backend": "host", "requested": "coldbox", "fallback": "coldbox-not-found"})

    def test_preflight_cache_retains_at_most_64_entries(self):
        cache = Path(self.env["XDG_CACHE_HOME"]) / "coldrelease" / "preflight-v1"
        cache.mkdir(parents=True)
        entries = [cache / f"{number:064x}.json" for number in range(64)]
        for entry in entries:
            entry.write_text("{}")
            os.utime(entry, (1, 1))
        other = cache / "notes.json"
        other.write_text("keep")
        outside = self.testbed.root / "outside"
        outside.write_text("keep")
        link = cache / ("a" * 64 + ".json")
        link.symlink_to(outside)
        scratch = cache / ".entry.json.tmp"
        scratch.write_text("interrupted write")
        result = self.cli("preflight", str(self.repo), "--run", "contract", *self.policy)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sum(entry.exists() for entry in entries), 63)
        stored = [entry for entry in cache.glob("*.json") if entry not in {*entries, link, other}]
        self.assertEqual(len(stored), 1)
        self.assertEqual(json.loads(stored[0].read_text())["key"], stored[0].stem)
        self.assertEqual(other.read_text(), "keep")
        self.assertFalse(scratch.exists())
        self.assertTrue(link.is_symlink())
        self.assertEqual(outside.read_text(), "keep")

    def test_preflight_leaves_symlinked_cache_directories_alone(self):
        cache = Path(self.env["XDG_CACHE_HOME"])
        cache.mkdir()
        product = cache / "coldrelease"
        outside = self.testbed.root / "other-cache"
        outside.mkdir()
        result = self.cli("preflight", str(self.repo), "--run", "contract", "--no-cache", *self.policy)
        self.assertEqual(result.returncode, 0, result.stderr)
        for is_product in (True, False):
            with self.subTest(is_product=is_product):
                link = product if is_product else product / "preflight-v1"
                link.symlink_to(outside, target_is_directory=True)
                cached = self.cli("preflight", str(self.repo), "--run", "contract", *self.policy)
                link.unlink()
                product.mkdir(exist_ok=True)
                self.assertEqual((cached.returncode, json.loads(cached.stdout)),
                                 (0, json.loads(result.stdout)), cached.stderr)
                self.assertEqual(list(outside.iterdir()), [])
