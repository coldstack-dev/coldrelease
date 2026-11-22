import json
import os
import subprocess
import unittest
from unittest.mock import patch

import release_check as rc
import release_workflow as workflow
from tests import test_private_http_target as http


NAME = "example/first-release"
TARGET = "https://github.com/" + NAME + ".git"
REF = "refs/heads/main"


def read_approval(run):
    return json.loads((run / "approval.json").read_text())


class FirstReleaseTests(unittest.TestCase):
    def setUp(self):
        self.provider = http.PrivateHttpTargetTests()
        self.provider.setUp()
        self.addCleanup(self.provider.doCleanups)
        self.flow = self.provider.flow
        self.bare = self.provider.project_root / "private.git"
        self.created = []
        self.metadata = {"id": 123, "full_name": NAME, "visibility": "private", "default_branch": "main"}
        self.flags = [*self.flow.target_flags(TARGET), "--use-git-credentials"]
        self.rewrite = "url." + self.provider.target + ".insteadOf"
        git = rc.git

        def fixture_git(repo, *args, **kwargs):
            return git(repo, "-c", self.rewrite + "=" + TARGET, *args, **kwargs)

        self.enterContext(patch.object(rc, "git", side_effect=fixture_git))
        self.enterContext(patch.object(workflow.GITHUB, "gh", side_effect=self.github))
        self.enterContext(patch.object(rc, "verify", side_effect=http.flows.verified))

    def github(self, timeout, *args):
        if args[:2] == ("repo", "create"):
            self.created.append(args)
            self.metadata = {"id": 456, "full_name": NAME, "visibility": "private", "default_branch": "main"}
            return subprocess.CompletedProcess(args, 0, b"", b"")
        endpoint = args[5]
        self.assertEqual(args[:5], ("api", "--hostname", "github.com", "--method", "GET"))
        if endpoint == "repos/" + NAME:
            if self.metadata is None:
                return subprocess.CompletedProcess(args, 1, b'{"message":"Not Found","status":"404"}',
                                                   b"gh: Not Found (HTTP 404)\n")
            result = self.metadata
        elif endpoint == "repos/" + NAME + "/branches/main/protection":
            return subprocess.CompletedProcess(args, 1, b"", b"gh: Not Found (HTTP 404)\n")
        else:
            self.assertEqual(endpoint, "repos/" + NAME + "/rules/branches/main")
            result = []
        return subprocess.CompletedProcess(args, 0, json.dumps(result).encode(), b"")

    def command(self, name, *extra):
        return self.provider.workflow_cli(name, *extra)

    def approve(self):
        return self.command("approve", *self.flags, "--first-release")

    def push(self, approval, *, check=True):
        env = {**os.environ, "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": self.rewrite, "GIT_CONFIG_VALUE_0": TARGET}
        return subprocess.run(approval["push"], check=check, capture_output=True, env=env)

    def add_other_ref(self, ref):
        rc.git(self.bare, "fetch", str(self.flow.repo), "HEAD:" + ref)

    def test_guided_release_to_an_empty_private_destination_requires_anonymous_confirmation(self):
        metadata, self.metadata = self.metadata, None
        with self.flow.fake_gitleaks():
            code, staged, err = self.command("release", *self.flags, "--first-release", "--scanner", "gitleaks")
        self.assertEqual((code, staged["state"], staged["reasons"]), (2, "staged", ["first-release-create-private"]), err)
        self.assertEqual((staged["target"], staged["ref"]), (TARGET, REF))
        self.assertIn("with no README, license, or .gitignore", staged["next"])
        self.assertEqual(self.command("status", "--first-release", "--json")[1]["state"], "staged")
        self.assertFalse((self.flow.run / "approval.json").exists())
        self.metadata = metadata
        code, approved, err = self.command("release", *self.flags, "--first-release")
        self.assertEqual((code, approved["state"], approved["reasons"]), (2, "approved", ["release-not-pushed"]), err)
        self.assertEqual(self.command("status", "--json")[1]["state"], "approved")
        self.assertEqual(rc.git(self.bare, "for-each-ref"), b"")
        self.assertEqual(approved["push"][3:5], ["push", "public"])
        self.push(approved)
        code, pushed, err = self.command("release", *self.flags, "--first-release")
        self.assertEqual((code, pushed["state"], pushed["final_gate"]["outcome"]), (0, "ready-to-publish", "PASS"), err)
        head = rc.git(self.bare, "rev-parse", REF).decode().strip()
        tree = rc.git(self.bare, "rev-parse", REF + "^{tree}").decode().strip()
        self.assertEqual(rc.git(self.bare, "rev-list", "--parents", REF).decode().splitlines(), [head])
        self.assertEqual(pushed["visibility_checkpoint"], {"visibility": "private", "ref": REF, "head": head, "tree": tree})
        self.assertIn("make-public", pushed["next"])
        self.assertEqual(self.command("status", "--json")[1]["state"], "ready-to-publish")
        self.assertEqual(self.command("confirm-public")[1]["reasons"], ["published-clone-failed"])
        self.assertFalse((self.flow.run / "public-verified.json").exists())
        self.provider.server.expected_authorization = None
        self.metadata["visibility"] = "public"
        code, confirmed, err = self.command("confirm-public")
        self.assertEqual((code, confirmed["state"], confirmed["published_head"]), (0, "public-verified", head), err)
        self.assertEqual(self.command("status", "--json")[1]["state"], "public-verified")

    def test_create_makes_the_private_destination_pushes_one_root_commit_and_stops_ready_to_publish(self):
        self.metadata = None
        with self.flow.fake_gitleaks():
            code, ready, err = self.command("release", "--verify", "--use-git-credentials", "--first-release",
                                            "--create", NAME, "--scanner", "gitleaks")
        self.assertEqual((code, ready["state"], ready["final_gate"]["outcome"]), (0, "ready-to-publish", "PASS"), err)
        self.assertEqual(self.created, [("repo", "create", NAME, "--private")])
        self.assertEqual(read_approval(self.flow.run)["first_release_repository_id"], 456)
        head = rc.git(self.bare, "rev-parse", REF).decode().strip()
        self.assertEqual(rc.git(self.bare, "rev-list", "--parents", REF).decode().splitlines(), [head])
        self.assertEqual(rc.git(self.bare, "for-each-ref", "--format=%(refname)").decode().split(), [REF])
        self.assertEqual(rc.git(self.bare, "rev-parse", REF + "^{tree}").decode().strip(), ready["export_tree"])
        self.assertIn("make-public", ready["next"])
        self.assertNotIn("--visibility", ready["next"])
        status = self.command("status", "--json")[1]
        self.assertEqual((status["state"], status["published_head"]), ("ready-to-publish", head))
        self.assertIn("coldrelease ship", status["next"])
        self.assertEqual(self.metadata["visibility"], "private")
        code, again, err = self.command("release", "--verify", "--use-git-credentials", "--first-release", "--create", NAME)
        self.assertEqual((code, again["state"], again["published_head"]), (0, "ready-to-publish", head), err)
        self.assertEqual(len(self.created), 1)

    def test_create_refuses_without_first_release_or_with_another_target_and_creates_nothing(self):
        self.metadata = None
        for extra, reason in ((["--target", TARGET], "create-not-supported"),
                              (["--first-release", "--target", "https://github.com/example/other.git"], "create-target-mismatch"),
                              (["--first-release", "--create", "../x"], "create-name-invalid")):
            with self.subTest(reason=reason):
                args = ["release", "--verify", *extra] + ([] if "--create" in extra else ["--create", NAME])
                code, value, err = self.command(*args)
                self.assertEqual((code, value["reasons"]), (2, [reason]), err)
        self.assertEqual(self.created, [])
        self.assertFalse((self.flow.run / "approval.json").exists())

    def test_create_rechecks_the_destination_before_its_own_push(self):
        self.flow.export()
        self.assertEqual(self.approve()[0], 0)
        create = ["release", "--verify", "--use-git-credentials", "--first-release", "--create", NAME]
        self.metadata["visibility"] = "public"
        code, value, err = self.command(*create)
        self.assertEqual((code, value["reasons"]), (2, ["first-release-target-not-private"]), err)
        self.assertEqual(rc.git(self.bare, "for-each-ref"), b"")
        self.metadata["visibility"] = "private"
        self.add_other_ref(REF)
        moved = rc.git(self.bare, "rev-parse", REF)
        code, value, err = self.command(*create)
        self.assertEqual((code, value["reasons"]), (1, ["target-moved"]), err)
        self.assertEqual(rc.git(self.bare, "rev-parse", REF), moved)
        self.assertFalse((self.flow.run / "published.json").exists())
        self.assertEqual(self.created, [])

    def create(self, *extra):
        return self.command("release", "--verify", "--use-git-credentials", "--first-release", "--create", NAME, *extra)

    def test_create_fails_loudly_when_the_destination_turns_public_during_the_push(self):
        self.flow.export()
        self.assertEqual(self.approve()[0], 0)
        git = rc.git

        def flip_on_push(repo, *args, **kwargs):
            result = git(repo, *args, **kwargs)
            if "push" in args:
                self.metadata["visibility"] = "public"
            return result

        with patch.object(rc, "git", side_effect=flip_on_push):
            code, value, err = self.create()
        self.assertEqual((code, value["reasons"]), (1, ["first-release-exposed"]), err)
        self.assertFalse((self.flow.run / "published.json").exists())

    def test_create_fails_loudly_when_a_replacement_repository_answers_after_the_push(self):
        self.flow.export()
        self.assertEqual(self.approve()[0], 0)
        git = rc.git

        def replace_on_push(repo, *args, **kwargs):
            result = git(repo, *args, **kwargs)
            if "push" in args:
                self.metadata = {"id": 789, "full_name": NAME, "visibility": "public", "default_branch": "trunk"}
            return result

        with patch.object(rc, "git", side_effect=replace_on_push):
            code, value, err = self.create()
        self.assertEqual((code, value["reasons"]), (1, ["first-release-exposed"]), err)
        self.assertNotIn("pushed the root commit", err)

    def test_create_fails_loudly_when_the_destination_cannot_be_read_after_the_push(self):
        self.flow.export()
        self.assertEqual(self.approve()[0], 0)
        git = rc.git

        def time_out_after_push(repo, *args, **kwargs):
            result = git(repo, *args, **kwargs)
            if "push" in args:
                workflow.GITHUB.gh.side_effect = subprocess.TimeoutExpired("gh", 1)
            return result

        with patch.object(rc, "git", side_effect=time_out_after_push):
            code, value, err = self.create()
        self.assertEqual((code, value["reasons"]), (1, ["first-release-exposed"]), err)

    def assert_create_ignores_release_config(self, key, value):
        elsewhere = self.provider.project_root / "mirror.git"
        rc.git(self.provider.project_root, "init", "-q", "--bare", str(elsewhere))
        self.flow.export()
        self.assertEqual(self.approve()[0], 0)
        rc.git(self.flow.run / "release.git", "config", key, value.format(elsewhere=elsewhere))
        code, ready, err = self.create()
        self.assertEqual((code, ready.get("state")), (0, "ready-to-publish"), err)
        self.assertEqual(rc.git(self.bare, "rev-parse", REF).decode().strip(), ready["published_head"])
        self.assertEqual(rc.git(elsewhere, "for-each-ref"), b"")
        self.assertEqual(list(self.flow.run.glob("push-*")), [])

    def test_create_ignores_a_push_url_rewrite_in_the_release_repository(self):
        elsewhere = self.provider.project_root / "mirror.git"
        self.assert_create_ignores_release_config("url." + str(elsewhere) + ".pushInsteadOf", TARGET)

    def test_create_ignores_a_remote_named_like_the_target_in_the_release_repository(self):
        self.assert_create_ignores_release_config("remote." + TARGET + ".url", "{elsewhere}")

    def test_create_validates_the_approval_before_its_own_push(self):
        self.flow.export()
        self.assertEqual(self.approve()[0], 0)
        with patch.object(workflow, "owner_allows_public", return_value=False):
            code, value, err = self.create()
        self.assertEqual((code, value["reasons"]), (1, ["owner-public-push-no"]), err)
        self.assertEqual(rc.git(self.bare, "for-each-ref"), b"")

    def test_create_pushes_to_the_checked_target_not_a_rewritten_remote(self):
        self.flow.export()
        self.assertEqual(self.approve()[0], 0)
        elsewhere = self.provider.project_root / "elsewhere.git"
        rc.git(self.provider.project_root, "init", "-q", "--bare", str(elsewhere))
        rc.git(self.flow.run / "release.git", "config", "remote.public.pushurl", str(elsewhere))
        code, ready, err = self.create()
        self.assertEqual((code, ready["state"]), (0, "ready-to-publish"), err)
        self.assertEqual(rc.git(self.bare, "rev-parse", REF).decode().strip(), ready["published_head"])
        self.assertEqual(rc.git(elsewhere, "for-each-ref"), b"")

    def test_a_failed_recheck_withdraws_ready_to_publish_and_status_never_prints_a_cached_visibility_command(self):
        self.flow.export()
        self.assertEqual(self.approve()[0], 0)
        self.assertEqual(self.create()[1]["state"], "ready-to-publish")
        self.add_other_ref("refs/heads/late")
        status = self.command("status", "--json")[1]
        self.assertEqual(status["state"], "ready-to-publish")
        self.assertNotIn("--visibility", json.dumps(status))
        rc.git(self.bare, "update-ref", "-d", "refs/heads/late")
        self.add_other_ref("refs/heads/side")
        code, value, err = self.command("ship", *self.flags)
        self.assertEqual((code, value["reasons"], value["final_gate"]["error"]),
                         (1, ["final-gate-not-pass"], "published-extra-refs"), err)
        self.assertEqual(self.command("status", "--json")[1]["state"], "pushed")

    def test_first_release_refuses_a_nonempty_destination_even_when_the_release_branch_is_missing(self):
        self.flow.export()
        for ref in (REF, "refs/heads/side"):
            with self.subTest(ref=ref):
                self.add_other_ref(ref)
                code, value, err = self.approve()
                self.assertEqual((code, value["reasons"]), (1, ["first-release-target-not-empty"]), err)
                self.assertFalse((self.flow.run / "approval.json").exists())
                rc.git(self.bare, "update-ref", "-d", ref)

    def test_confirm_public_first_release_requires_the_named_lightweight_tag_at_the_approved_head(self):
        self.flow.export()
        code, approval, err = self.approve()
        self.assertEqual(code, 0, err)
        self.push(approval)
        self.assertEqual(self.command("publish", *self.flags)[0], 0)
        head = approval["release_head"]
        name = "v0.2.0"
        tag = "refs/tags/" + name
        flags = ("--release-tag", name)
        rc.git(self.bare, "update-ref", tag, head)
        code, refused, err = self.command("ship", *self.flags)
        self.assertEqual((code, refused["reasons"]), (1, ["published-extra-refs"]), err)
        code, refused, err = self.command("ship", *self.flags, *flags)
        self.assertEqual((code, refused["reasons"]), (2, ["release-tag-selection"]), err)

        self.provider.server.expected_authorization = None
        self.metadata["visibility"] = "public"
        marker = self.flow.run / "public-verified.json"
        code, confirmed, err = self.command("confirm-public", *flags)
        self.assertEqual((code, confirmed.get("state"), confirmed.get("published_head")),
                         (0, "public-verified", head), err)
        self.assertTrue(marker.exists())

        def assert_refused(*extra):
            code, result, err = self.command("confirm-public", *extra)
            self.assertEqual((code, result["outcome"], result["reasons"]),
                             (1, "FAIL", ["published-extra-refs"]), err)
            self.assertFalse(marker.exists())

        assert_refused()
        assert_refused("--release-tag", "v0.2.1")
        code, refused, err = self.command("confirm-public", "--release-tag", "v0..2.0")
        self.assertEqual((code, refused["reasons"]), (2, ["release-tag-invalid"]), err)
        for extra_ref in ("refs/tags/v0.2.1", "refs/notes/extra", "refs/heads/extra"):
            with self.subTest(extra_ref=extra_ref):
                rc.git(self.bare, "update-ref", extra_ref, head)
                assert_refused(*flags)
                rc.git(self.bare, "update-ref", "-d", extra_ref)

        other_head = http.flows.fixtures.private_root_commit(self.bare)
        rc.git(self.bare, "update-ref", tag, other_head)
        assert_refused(*flags)
        rc.git(self.bare, "-c", "user.name=Fixture", "-c", "user.email=fixture", "tag", "-a", "-f", "-m",
               "Release annotation", name, head)
        assert_refused(*flags)

    def test_first_release_refuses_a_moved_destination(self):
        self.flow.export()
        code, approval, err = self.approve()
        self.assertEqual((code, approval["state"]), (0, "approved"), err)
        self.add_other_ref(REF)
        self.assertNotEqual(self.push(approval, check=False).returncode, 0)
        code, value, err = self.command("publish", *self.flags)
        self.assertEqual((code, value["reasons"]), (1, ["target-moved"]), err)
        self.assertFalse((self.flow.run / "published.json").exists())

    def test_visibility_checkpoint_rechecks_refs_after_the_final_gate(self):
        self.flow.export()
        self.push(self.approve()[1])
        self.assertEqual(self.command("publish", *self.flags)[0], 0)
        run_gate = workflow.final_gate

        def move_after_gate(*args, **kwargs):
            result = run_gate(*args, **kwargs)
            self.assertEqual(result["outcome"], "PASS", result)
            self.add_other_ref("refs/heads/side")
            return result

        with patch.object(workflow, "final_gate", side_effect=move_after_gate):
            code, value, err = self.command("ship", *self.flags)
        self.assertEqual((code, value["reasons"]), (1, ["published-extra-refs"]), err)
        self.assertNotIn("next", value)

    def test_visibility_checkpoint_refuses_a_recreated_repository_with_the_same_head(self):
        self.flow.export()
        self.push(self.approve()[1])
        self.assertEqual(self.command("publish", *self.flags)[0], 0)
        self.metadata["id"] += 1
        code, value, err = self.command("ship", *self.flags)
        self.assertEqual((code, value["reasons"]), (1, ["target-moved"]), err)
        self.assertNotIn("next", value)
