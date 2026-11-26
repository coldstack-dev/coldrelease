import json
import multiprocessing
import os
import shlex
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


def crash_after_accept(repo, denylist, rewrite, approved, accepted):
    git = rc.git

    def local_git(repo, *args, **kwargs):
        return git(repo, "-c", rewrite + "=" + first.TARGET, *args, **kwargs)

    def github(timeout, *args):
        if args[4:6] == ("GET", "repos/" + NAME):
            return subprocess.CompletedProcess(args, 0, json.dumps(approved).encode(), b"")
        if args[4:8] == ("PATCH", "repositories/456", "-f", "visibility=public"):
            accepted.write_text("public")
            os.kill(os.getpid(), signal.SIGKILL)
        raise AssertionError(args)

    with (patch.object(rc, "git", side_effect=local_git), patch.object(workflow.GITHUB, "gh", side_effect=github),
          patch.object(os, "isatty", return_value=True), patch("sys.stdin", StringIO(NAME + "\n"))):
        workflow.main(["make-public", str(repo), "--run", "first", "--denylist", str(denylist), "--use-git-credentials"])


class MakePublicTests(unittest.TestCase):
    def setUp(self):
        self.base = first.FirstReleaseTests()
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.server = self.base.provider.server
        self.private_auth = self.server.expected_authorization
        self.patches = []
        self.fail_patch = set()
        self.wait = self.enterContext(patch.object(workflow, "sleep", create=True))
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
                return subprocess.CompletedProcess(args, 1, b"", b"gh: test provider failure (HTTP 422)\n")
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

    def test_rollback_retries_the_approved_id_after_a_rejected_private_patch(self):
        self.fail_patch.add("private")

        def reject_once(*args):
            result = self.github(*args)
            if self.patches == ["public", "private"]:
                self.fail_patch.clear()
            return result

        workflow.GITHUB.gh.side_effect = reject_once
        with patch.object(workflow, "final_gate", side_effect=rc.AuditError("target-moved")):
            code, value, err = self.make_public()
        self.assertEqual((code, value["state"], value["reasons"]), (1, "flipped-back", ["target-moved"]), err)
        self.assertEqual(self.patches, ["public", "private", "private"])
        self.assert_still_private()

    def test_anonymous_clone_recovers_when_visibility_propagates(self):
        self.wait.side_effect = lambda _: setattr(self.server, "expected_authorization", None)
        code, value, err = self.make_public()
        self.assertEqual((code, value["state"], self.patches), (0, "public-verified", ["public"]), err)
        self.wait.assert_called_once_with(2)
        self.assertEqual(value["public_gate"]["outcome"], "PASS")

    def test_printed_make_public_and_confirmation_use_credentials_only_for_the_private_check(self):
        status = self.base.command("status", "--json", "--use-git-credentials")[1]
        self.assertIn("omit --use-git-credentials", workflow.status_text(status))
        argv = shlex.split(status["then"])
        self.assertEqual(argv[:2], ["coldrelease", "make-public"])
        self.assertIn("--use-git-credentials", argv)
        self.readable_after_flip()
        with patch.object(os, "isatty", return_value=True), patch("sys.stdin", StringIO(NAME + "\n")):
            code, _, err = self.base.provider.main(argv[1:])
        self.assertEqual(code, 0, err)
        status = self.base.command("status", "--json", "--use-git-credentials")[1]
        confirm = shlex.split(status["next"])
        self.assertEqual(confirm[:2], ["coldrelease", "confirm-public"])
        self.assertNotIn("--use-git-credentials", confirm)
        self.assertEqual(self.base.provider.main(confirm[1:])[0], 0)
        code, result, _ = self.base.command("confirm-public", "--use-git-credentials")
        self.assertEqual((code, result["reasons"]), (2, ["git-credentials-selection"]))
        self.assertIn("omit --use-git-credentials", result["detail"])

    def test_flips_back_to_private_when_confirm_public_does_not_pass(self):
        code, value, err = self.make_public()
        self.assertEqual((code, value["outcome"], value["reasons"]), (1, "FAIL", ["published-clone-failed"]), err)
        self.assertEqual((value["state"], value["flip_back"]), ("flipped-back", {"private": True, "repository_id": 456}))
        self.assertEqual(self.patches, ["public", "private"])
        self.assertEqual([call.args[0] for call in self.wait.call_args_list], [2, 4, 8])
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
        self.assertIn("Private PATCH: HTTP 422. Visibility readback: public.", err)
        self.assertEqual(self.patches, ["public"] + ["private"] * 4)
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

    def test_hard_stop_after_public_patch_requires_recovery_on_resume(self):
        accepted = self.base.provider.project_root / "provider-public"
        child = multiprocessing.get_context("spawn").Process(target=crash_after_accept, args=(
            self.base.flow.repo, self.base.flow.testbed.denylist, self.base.rewrite, self.approved, accepted))
        child.start()
        try:
            child.join(60)
            self.assertEqual(child.exitcode, -signal.SIGKILL)
        finally:
            if child.is_alive():
                child.kill()
                child.join()
            child.close()
        self.assertEqual(accepted.read_text(), "public")
        self.assertFalse((self.base.flow.run / "public-verified.json").exists())
        self.approved["visibility"] = accepted.read_text()
        self.base.metadata = {**self.approved, "id": 789, "visibility": "private"}
        commands = [("status", "--json"), ("release", *self.base.flags, "--first-release"),
                    ("ship", *self.base.flags)]
        for command in commands:
            with self.subTest(command=command[0]):
                workflow.GITHUB.gh.reset_mock()
                code, value, err = self.base.command(*command)
                self.assertEqual((code, value.get("state")), (2, "unverified-public"), err)
                self.assertEqual(workflow.GITHUB.gh.call_args.args[5:7], ("GET", "repositories/456"))
                self.assertEqual((value["repository_id"], value["next"]), (456, RECOVER))
                self.assertNotIn("make-public", json.dumps(value))
        code, value, err = self.make_public()
        self.assertEqual((code, value.get("state")), (2, "unverified-public"), err)
        self.assertNotIn("Type ", err)
        self.assertEqual(self.patches, [])

        self.server.expected_authorization = None
        self.base.metadata["visibility"] = "public"
        code, value, err = self.base.command("confirm-public")
        self.assertEqual((code, value["reasons"]), (1, ["target-moved"]), err)
        self.assertFalse((self.base.flow.run / "public-verified.json").exists())
        self.base.metadata = self.approved
        code, value, err = self.base.command("confirm-public")
        self.assertEqual((code, value["state"]), (0, "public-verified"), err)
        self.assertEqual(self.base.command("status", "--json")[1]["state"], "public-verified")

    def test_intent_directory_sync_failure_prevents_the_public_request(self):
        run = self.base.flow.run
        fsync = os.fsync

        def fail_directory_sync(fd):
            if os.path.samestat(os.fstat(fd), run.stat()):
                if not (run / "visibility-intent.json").exists():
                    return fsync(fd)
                self.assertEqual(workflow.read_json(run / "visibility-intent.json"),
                                 {"repository_id": 456, "published_head": self.head})
                raise OSError("directory sync failed")
            fsync(fd)

        with patch.object(os, "fsync", side_effect=fail_directory_sync):
            code, value, err = self.make_public()
        self.assertEqual((code, value["reasons"]), (2, ["workflow-incomplete"]), err)
        self.assertEqual(self.patches, [])
        self.assert_still_private()
        self.assertEqual(self.base.command("status", "--json")[1]["state"], "ready-to-publish")
        self.readable_after_flip()
        code, value, err = self.make_public()
        self.assertEqual((code, value["state"], self.patches), (0, "public-verified", ["public"]), err)

    def test_unanswered_public_request_stays_blocked_when_private_or_unreadable(self):
        self.lose_response.add("public")
        self.assertEqual(self.make_public()[1]["state"], "flip-back-indeterminate")
        for response in (b"true", b"unknown"):
            with self.subTest(response=response), patch.object(workflow.GITHUB, "gh", return_value=
                    subprocess.CompletedProcess([], 0, response, b"")) as gh:
                code, value, err = self.base.command("status", "--json")
                self.assertEqual((code, value.get("state")), (2, "visibility-indeterminate"), err)
                if response == b"true":
                    self.assertIn("Repository 456 currently reads private. This run cannot be reused", value["next"])
                    self.assertIn("If it stays private, recovery is complete.", value["next"])
                    self.assertIn("If it becomes public, run: " + RECOVER, value["next"])
                else:
                    self.assertEqual(value["next"], RECOVER)
                self.assertEqual(gh.call_args.args[5:7], ("GET", "repositories/456"))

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
