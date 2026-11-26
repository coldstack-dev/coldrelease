import json
import unittest
from unittest.mock import patch

import release_check as rc
import release_workflow as workflow
from tests import test_release_workflow as flows


class PublicProductTests(unittest.TestCase):
    target = "https://github.com/demo-owner/demo-project.git"

    def setUp(self):
        self.flow = flows.WorkflowTests()
        self.flow.setUp()
        self.addCleanup(self.flow.doCleanups)
        self.public = self.flow.root / "published"
        self.public.mkdir()
        rc.git(self.public, "init", "-q", "-b", "main")
        (self.public / "pyproject.toml").write_text(
            '[project]\nname = "demo-dist"\n[project.scripts]\ndemo-cli = "demo:main"\ndemo-owner = "demo:main"\n')
        rc.git(self.public, "add", ".")
        rc.git(self.public, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
               "commit", "-qm", "Published metadata")
        for name in ("Demo-Project", "demo-dist", "demo-cli", "demo-owner", "private-tag"):
            self.flow.testbed.git("-c", "user.name=" + name, "-c", "user.email=fixture@example.invalid",
                                  "commit", "--allow-empty", "-qm", "Identity")

    def export(self, words, target=None):
        with (self.flow.repo / "README.md").open("a") as readme:
            readme.write("\n" + words + "\n")
        self.flow.testbed.commit("Documentation")
        self.flow.assert_status(self.flow.cli("plan", "--scanner", "gitleaks"), "PASS")
        git = rc.git

        def fixture_transport(repo, *args, **kwargs):
            if self.target in args and ("fetch" in args or "clone" in args):
                self.assertFalse(kwargs.get("credentials"))
                args = tuple(self.public.as_uri() if arg == self.target else arg for arg in args)
            return git(repo, *args, **kwargs)

        with patch.object(rc, "git", side_effect=fixture_transport), patch.object(rc, "verify", side_effect=flows.verified):
            _, result = self.flow.cli("export", "--verify", "--target", target or self.target)
        attempt = self.flow.run / "attempts" / result["attempt"]
        findings = json.loads((attempt / "report.json").read_bytes())["findings"]
        return {f["fingerprint"] for f in findings if f["kind"] == "denylist" and not f["reviewed"]}

    def test_export_exempts_only_verified_product_names(self):
        findings = self.export("demo-project demo-dist demo-cli private-tag demo-owner")
        self.assertEqual(findings, {rc.fingerprint("private-tag"), rc.fingerprint("demo-owner")})

    def test_operator_term_equal_to_repo_name_still_blocks(self):
        self.flow.testbed.denylist.write_text(json.dumps(["demo-project"]))
        self.assertIn(rc.fingerprint("demo-project"), self.export("demo-project"))

    def test_local_target_is_not_public_proof(self):
        self.assertIn(rc.fingerprint("demo-dist"), self.export("demo-dist", str(self.public)))

    def test_home_username_equal_to_public_script_still_blocks(self):
        note = self.flow.repo / "old-build.txt"
        note.write_text("Build in /home/" + "demo-cli/work.\n")
        self.flow.testbed.commit("Old build location")
        self.flow.testbed.git("rm", "-q", "--", note.name)
        self.flow.testbed.git("commit", "-qm", "Remove build location")
        self.assertIn(rc.fingerprint("demo-cli"), self.export("demo-cli"))

    def test_approval_rejects_another_destination_for_a_filtered_export(self):
        self.assertFalse(self.export("demo-project demo-cli"))
        receipt = json.loads((workflow.export_attempt(self.flow.run) / "receipt.json").read_bytes())
        head = rc.git(self.public, "rev-parse", "HEAD").decode().strip()
        self.assertEqual(receipt["public_name_destination"], [self.target, "refs/heads/main", head])
        _, result = self.flow.cli("approve", *self.flow.target_flags())
        self.assertIn("approval-target", result["reasons"])
        self.assertFalse((self.flow.run / "approval.json").exists())


class IPv6LiteralTests(unittest.TestCase):
    def test_loopback_literal_in_python(self):
        scanner = rc.Scanner([])
        scanner.text(b'host = "::1"\n', "tree", "server.py")
        self.assertEqual(scanner.findings, [])

    def test_other_ipv6_literals_still_block(self):
        scanner = rc.Scanner([])
        addresses = ["::2", "fd12::1", "fe80::1", "::1%eth0"]
        scanner.text("\n".join(f'host = "{addr}"' for addr in addresses).encode(), "tree", "server.py")
        self.assertEqual({f["fingerprint"] for f in scanner.findings if f["kind"] == "ipv6"},
                         {rc.fingerprint(addr) for addr in addresses})
