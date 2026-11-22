import json
import os
import signal
import subprocess
import unittest
from io import StringIO
from unittest.mock import patch

import release_check as rc
import release_workflow as workflow
from tests import test_first_release as first
from tests import test_private_http_target as http

NAME, REF = first.NAME, first.REF
RECOVER = ("gh api --hostname github.com --method PATCH repositories/456 -f visibility=private, then check: "
           "gh api --hostname github.com repositories/456 --jq .private")


class MakePublicTests(unittest.TestCase):
    def setUp(self):
        self.base = first.FirstReleaseTests()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.server = self.base.provider.server
        self.private_auth = self.server.expected_authorization
        self.patches = []
        self.fail_patch = set()
        self.enterContext(patch.object(workflow.GITHUB, "gh", side_effect=self.github))
        self.base.metadata = None
        with self.base.flow.fake_gitleaks():
            code, ready, err = self.base.create("--scanner", "gitleaks")
        self.assertEqual((code, ready["state"]), (0, "ready-to-publish"), err)
        self.head = ready["published_head"]
        self.approved = self.base.metadata
        self.lose_response = set()
        self.enterContext(patch.dict(os.environ))
        for marker in workflow.AGENT_MARKERS:
            os.environ.pop(marker, None)

    def github(self, timeout, *args):
        if args[5:6] and args[5].startswith("repositories/"):
            self.assertEqual(args[5], "repositories/456")
            if args[4] == "GET":
                private = self.approved["visibility"] == "private"
                return subprocess.CompletedProcess(args, 0, b"true\n" if private else b"false\n", b"")
            self.assertEqual(args[4], "PATCH")
            value = args[7].removeprefix("visibility=")
            self.patches.append(value)
            if value in self.fail_patch:
                return subprocess.CompletedProcess(args, 1, b"", b"gh: boom\n")
            self.approved["visibility"] = value
            if value == "private":
                self.server.expected_authorization = self.private_auth
            if value in self.lose_response:
                raise subprocess.TimeoutExpired("gh", timeout)
            return subprocess.CompletedProcess(args, 0, value.encode() + b"\n", b"")
        return self.base.github(timeout, *args)

    def make_public(self, *extra, typed=NAME, tty=True):
        with patch.object(os, "isatty", return_value=tty), patch("sys.stdin", StringIO(typed + "\n")):
            return self.base.command("make-public", "--use-git-credentials", *extra)

    def readable_after_flip(self):
        def anonymous_after_flip(*args):
            result = self.github(*args)
            if self.approved["visibility"] == "public":
                self.server.expected_authorization = None
            return result

        workflow.GITHUB.gh.side_effect = anonymous_after_flip

    def assert_still_private(self):
        self.assertEqual(self.base.metadata["visibility"], "private")
        self.assertFalse((self.base.flow.run / "public-verified.json").exists())

    def test_refuses_an_agent_session_even_with_a_tty(self):
        for marker in workflow.AGENT_MARKERS:
            with self.subTest(marker=marker), patch.dict(os.environ, {marker: "1"}):
                code, value, err = self.make_public()
                self.assertEqual((code, value["reasons"]), (1, ["agent-session"]), err)
        self.assertEqual(self.patches, [])
        self.assert_still_private()

    def test_refuses_without_a_terminal(self):
        code, value, err = self.make_public(tty=False)
        self.assertEqual((code, value["reasons"]), (1, ["owner-tty-required"]), err)
        self.assertEqual(self.patches, [])
        self.assert_still_private()

    def test_refuses_when_the_typed_name_does_not_match(self):
        code, value, err = self.make_public(typed="example/other")
        self.assertEqual((code, value["reasons"]), (1, ["owner-confirmation-mismatch"]), err)
        self.assertEqual(self.patches, [])
        self.assert_still_private()

    def test_refuses_target_moved_when_the_head_moved_after_ready_to_publish(self):
        moved = http.flows.fixtures.private_root_commit(self.base.bare)
        rc.git(self.base.bare, "update-ref", REF, moved)
        code, value, err = self.make_public()
        self.assertEqual((code, value["outcome"], value["reasons"]), (1, "FAIL", ["target-moved"]), err)
        self.assertEqual(self.patches, [])
        self.assert_still_private()

    def test_refuses_target_moved_when_the_repository_was_replaced(self):
        self.base.metadata["id"] += 1
        code, value, err = self.make_public()
        self.assertEqual((code, value["reasons"]), (1, ["target-moved"]), err)
        self.assertEqual(self.patches, [])

    def test_refuses_an_invalid_policy_before_any_visibility_change(self):
        code, value, err = self.make_public("--denylist", str(self.base.flow.repo / "terms.json"))
        self.assertEqual((code, value["reasons"]), (2, ["denylist-inside-source"]), err)
        self.assertEqual(self.patches, [])
        self.assert_still_private()

    def test_flips_public_and_records_the_anonymous_confirmation(self):
        self.readable_after_flip()
        code, value, err = self.make_public()
        self.assertEqual((code, value["state"], value["published_head"]), (0, "public-verified", self.head), err)
        self.assertEqual(self.patches, ["public"])
        self.assertEqual(json.loads((self.base.flow.run / "public-verified.json").read_text())["published_head"], self.head)
        self.assertEqual(self.base.command("status", "--json")[1]["state"], "public-verified")

    def test_flips_back_to_private_when_confirm_public_does_not_pass(self):
        code, value, err = self.make_public()
        self.assertEqual((code, value["outcome"], value["reasons"]), (1, "FAIL", ["published-clone-failed"]), err)
        self.assertEqual((value["state"], value["flip_back"]), ("flipped-back", {"private": True, "repository_id": 456}))
        self.assertEqual(self.patches, ["public", "private"])
        self.assert_still_private()

    def test_flips_back_when_the_gate_raises(self):
        with patch.object(workflow, "final_gate", side_effect=rc.AuditError("published-extra-refs")):
            code, value, err = self.make_public()
        self.assertEqual((code, value["reasons"], value["flip_back"]), (1, ["published-extra-refs"], {"private": True, "repository_id": 456}), err)
        self.assertEqual(self.patches, ["public", "private"])
        self.assert_still_private()

    def test_a_failed_flip_back_is_loud_and_non_zero(self):
        self.fail_patch.add("private")
        code, value, err = self.make_public()
        self.assertEqual((code, value["state"], value["reasons"]),
                         (1, "flip-back-failed", ["published-clone-failed", "flip-back-failed"]), err)
        self.assertEqual(value["flip_back"], {"private": False})
        self.assertIn("ALERT: flip-back to private FAILED", err)
        self.assertIn("repository 456 (" + NAME + ") may still be public. Run now: " + RECOVER + "\n", err)

    def test_a_second_signal_at_rollback_entry_does_not_stop_it(self):
        def interrupted_twice(*args, **kwargs):
            handler = signal.getsignal(signal.SIGINT)
            try:
                handler(signal.SIGINT, None)
            finally:
                handler(signal.SIGTERM, None)

        with patch.object(workflow, "final_gate", side_effect=interrupted_twice):
            code, value, err = self.make_public()
        self.assertEqual((code, value["reasons"], value["state"]), (1, ["interrupted"], "flipped-back"), err)
        self.assertEqual(self.patches, ["public", "private"])
        self.assert_still_private()

    def test_a_signal_during_the_public_request_lets_it_settle_then_flips_back(self):
        def signal_during_flip(timeout, *args):
            if args[4:6] == ("PATCH", "repositories/456") and args[7] == "visibility=public":
                os.kill(os.getpid(), signal.SIGINT)
            return self.github(timeout, *args)

        workflow.GITHUB.gh.side_effect = signal_during_flip
        with patch.object(workflow, "final_gate") as gate:
            code, value, err = self.make_public()
        gate.assert_not_called()
        self.assertEqual((code, value["reasons"], value["state"]), (1, ["interrupted"], "flipped-back"), err)
        self.assertEqual(self.patches, ["public", "private"])
        self.assert_still_private()

    def test_an_unanswered_public_request_is_reported_indeterminate_even_when_it_reads_private(self):
        self.lose_response.add("public")
        code, value, err = self.make_public()
        self.assertEqual((code, value["outcome"], value["state"]), (1, "FAIL", "flip-back-indeterminate"), err)
        self.assertEqual(value["reasons"], ["workflow-incomplete", "public-request-indeterminate"])
        self.assertEqual(self.patches, ["public", "private"])
        self.assertIn("ALERT: the request to make repository 456 (" + NAME + ") public did not answer", err)
        self.assertIn(RECOVER, err)

    def test_a_second_signal_during_the_flip_back_does_not_stop_it(self):
        handlers = [signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)]

        def signal_during_rollback(timeout, *args):
            if args[4:6] == ("PATCH", "repositories/456") and args[7] == "visibility=private":
                os.kill(os.getpid(), signal.SIGINT)
                os.kill(os.getpid(), signal.SIGTERM)
            return self.github(timeout, *args)

        workflow.GITHUB.gh.side_effect = signal_during_rollback
        with patch.object(workflow, "final_gate", side_effect=KeyboardInterrupt):
            code, value, err = self.make_public()
        self.assertEqual((code, value["reasons"], value["state"]), (1, ["interrupted"], "flipped-back"), err)
        self.assertEqual(self.patches, ["public", "private"])
        self.assert_still_private()
        self.assertEqual([signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)], handlers)

    def test_flips_back_before_touching_an_unwritable_run(self):
        unlink = workflow.Path.unlink

        def refuse_marker(path, *args, **kwargs):
            if path.name == "public-verified.json":
                raise PermissionError(path)
            return unlink(path, *args, **kwargs)

        with patch.object(workflow.Path, "unlink", refuse_marker):
            code, value, err = self.make_public()
        self.assertEqual((code, value["state"]), (1, "flipped-back"), err)
        self.assertEqual(value["reasons"], ["workflow-incomplete", "public-verified-marker-stale"])
        self.assertEqual(self.patches, ["public", "private"])
        self.assertEqual(self.approved["visibility"], "private")

    def test_refuses_when_the_name_is_reused_between_the_ref_check_and_the_flip(self):
        head_check = workflow.first_release_head

        def replace_after_ref_check(*args, **kwargs):
            result = head_check(*args, **kwargs)
            self.base.metadata = {**self.approved, "id": 789}
            return result

        with patch.object(workflow, "first_release_head", side_effect=replace_after_ref_check):
            code, value, err = self.make_public()
        self.assertEqual((code, value["reasons"]), (1, ["target-moved"]), err)
        self.assertEqual(self.patches, [])
        self.assertEqual(self.approved["visibility"], "private")

    def test_flips_back_when_interrupted_after_the_public_patch(self):
        with patch.object(workflow, "final_gate", side_effect=KeyboardInterrupt):
            code, value, err = self.make_public()
        self.assertEqual((code, value["reasons"], value["state"]), (1, ["interrupted"], "flipped-back"), err)
        self.assertEqual(self.patches, ["public", "private"])
        self.assert_still_private()

    def test_flips_back_the_approved_id_when_the_name_resolves_to_another_repository(self):
        self.readable_after_flip()
        patch_visibility = self.github

        def replace_after_flip(timeout, *args):
            result = patch_visibility(timeout, *args)
            if self.patches == ["public"] and self.base.metadata is self.approved:
                self.base.metadata = {**self.approved, "id": 789}
            return result

        self.github = replace_after_flip
        code, value, err = self.make_public()
        self.assertEqual((code, value["reasons"], value["state"]), (1, ["target-moved"], "flipped-back"), err)
        self.assertEqual(self.patches, ["public", "private"])
        self.assertEqual(self.approved["visibility"], "private")
        self.assertFalse((self.base.flow.run / "public-verified.json").exists())

    def test_reads_back_private_when_the_flip_back_response_is_lost(self):
        self.lose_response.add("private")
        code, value, err = self.make_public()
        self.assertEqual((code, value["state"], value["flip_back"]), (1, "flipped-back", {"private": True, "repository_id": 456}), err)


class GitHubSessionTests(unittest.TestCase):
    def test_gh_runs_in_its_own_session_so_a_group_signal_cannot_kill_a_visibility_request(self):
        with patch.object(workflow.subprocess, "run") as run:
            workflow.GitHub().gh(5, "api", "repositories/456")
        self.assertIs(run.call_args.kwargs["start_new_session"], True)


if __name__ == "__main__":
    unittest.main()
