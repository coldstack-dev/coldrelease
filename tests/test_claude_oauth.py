import json
from pathlib import Path
import unittest

import release_check as rc

SK_ANT = "sk-" + "ant-"
OAT01 = "oat" + "01-"
OAT02 = "oat" + "02-"
OAT03 = "oat" + "03-"
API03 = "api" + "03-"
URLSAFE_BODY = "Ab12Cd34Ef56" + "_Gh78-Ij90Kl"
BASE64_BODY = "Ab12Cd34+Ef56" + "/Gh78Ij90=="
LOW_ENTROPY_BODY = "a" * 20
CLAUDE_ENV = "CLAUDE_CODE_" + "OAUTH_TOKEN"
ANTHROPIC_AUTH_ENV = "ANTHROPIC_" + "AUTH_TOKEN"
ANTHROPIC_OAUTH_ENV = "ANTHROPIC_" + "OAUTH_TOKEN"


class ClaudeOAuthTokenTests(unittest.TestCase):
    def scan(self, text: str, path: str = "config.env") -> list[dict]:
        scanner = rc.Scanner([])
        scanner.file(text.encode("utf-8"), "tree", path)
        return scanner.findings

    def test_sk_ant_oat_and_generic_sk_ant_tokens_detected(self):
        tokens = (
            SK_ANT + OAT01 + URLSAFE_BODY,
            SK_ANT + OAT02 + URLSAFE_BODY,
            SK_ANT + OAT02 + BASE64_BODY,
            SK_ANT + OAT02 + LOW_ENTROPY_BODY,
            SK_ANT + OAT03 + BASE64_BODY,
            SK_ANT + API03 + BASE64_BODY,
            SK_ANT + BASE64_BODY,
        )
        wrappers = (
            lambda t: t,
            lambda t: f'"{t}"',
            lambda t: f"'{t}'",
            lambda t: f"prefix_{t}",
            lambda t: f"{CLAUDE_ENV}={t}",
            lambda t: f"export {CLAUDE_ENV}=\"{t}\"",
            lambda t: json.dumps({CLAUDE_ENV: t}),
        )
        for token in tokens:
            for wrap in wrappers:
                sample = wrap(token)
                with self.subTest(sample=sample):
                    findings = self.scan(sample)
                    api_hits = [f for f in findings if f["kind"] == "api-key"]
                    self.assertTrue(api_hits, f"expected api-key finding for {sample!r}, got {findings}")
                    self.assertEqual(api_hits[0]["fingerprint"], rc.fingerprint(token))
                    self.assertFalse(api_hits[0]["reviewed"])

    def test_standalone_oat_tokens_assigned_to_claude_or_anthropic_env_vars(self):
        tokens = (
            OAT01 + URLSAFE_BODY,
            OAT02 + URLSAFE_BODY,
            OAT02 + BASE64_BODY,
            OAT02 + LOW_ENTROPY_BODY,
            OAT03 + "synthetic1234",
        )
        for token in tokens:
            samples = (
                ("app.env", f"{CLAUDE_ENV}={token}"),
                ("deploy.sh", f'export {CLAUDE_ENV}="{token}"'),
                ("config.py", f'{CLAUDE_ENV} = "{token}"'),
                ("config.py", f'os.environ["{CLAUDE_ENV}"] = "{token}"'),
                ("config.json", json.dumps({CLAUDE_ENV: token})),
                ("config.yaml", f"{CLAUDE_ENV}: {token}"),
                ("app.env", f"{ANTHROPIC_AUTH_ENV}={token}"),
                ("app.env", f'{ANTHROPIC_OAUTH_ENV}="{token}"'),
                ("app.env", f"MY_{CLAUDE_ENV}='{token}'"),
                ("config.py", f'{CLAUDE_ENV.lower()} = "{token}"'),
            )
            for path, sample in samples:
                with self.subTest(path=path, sample=sample):
                    findings = self.scan(sample, path)
                    oauth_hits = [f for f in findings if f["kind"] == "claude-oauth-token"]
                    self.assertTrue(oauth_hits, f"expected claude-oauth-token finding for {sample!r}, got {findings}")
                    self.assertEqual(oauth_hits[0]["fingerprint"], rc.fingerprint(token))
                    self.assertFalse(oauth_hits[0]["reviewed"])

    def test_claude_settings_local_json_detects_oauth_tokens(self):
        sk_tok1 = SK_ANT + OAT01 + BASE64_BODY
        sk_tok2 = SK_ANT + OAT02 + BASE64_BODY
        bare_tok2 = OAT02 + URLSAFE_BODY
        cases = (
            ("api-key", json.dumps({"env": {CLAUDE_ENV: sk_tok1}}, indent=2), sk_tok1),
            ("api-key", json.dumps({"env": {CLAUDE_ENV: sk_tok2}}, indent=2), sk_tok2),
            ("claude-oauth-token", json.dumps({"env": {CLAUDE_ENV: bare_tok2}}, indent=2), bare_tok2),
            ("claude-oauth-token", json.dumps({"permissions": {"allow": [f'Bash(export {CLAUDE_ENV}="{bare_tok2}" claude)']}}, indent=2), bare_tok2),
        )
        for secret_kind, body, token in cases:
            with self.subTest(secret_kind=secret_kind, token_prefix=token[:12]):
                findings = self.scan(body, ".claude/settings.local.json")
                self.assertIn(("secrets", secret_kind), {(f["category"], f["kind"]) for f in findings})
                self.assertIn(("agent-config", "literal-secret"), {(f["category"], f["kind"]) for f in findings})
                secret_hit = next(f for f in findings if f["kind"] == secret_kind)
                self.assertEqual(secret_hit["fingerprint"], rc.fingerprint(token))

    def test_ordinary_prose_placeholders_and_env_refs_do_not_false_positive(self):
        benign_cases = (
            ("notes.md", f"Claude Code v2.1.332 added {OAT02} alongside {OAT01} for {CLAUDE_ENV}."),
            ("notes.md", f"Log scrubbers matching {SK_ANT}{OAT01}... should also match {SK_ANT}{OAT02}..."),
            ("notes.md", f"{CLAUDE_ENV}: {OAT02} prefix tokens are now supported."),
            ("notes.md", f"{CLAUDE_ENV}: <your-oauth-token>"),
            ("notes.md", f"The {SK_ANT}{OAT02}example prefix is documented in release notes."),
            ("notes.md", f"Word boundary check: task-ant-{OAT02}{LOW_ENTROPY_BODY} is not a token."),
            ("config.env", f'{CLAUDE_ENV}="${{{CLAUDE_ENV}}}"'),
            ("config.py", f'{CLAUDE_ENV} = os.environ["{CLAUDE_ENV}"]'),
            (".claude/settings.local.json", json.dumps({"env": {CLAUDE_ENV: f"${{{CLAUDE_ENV}}}"}}, indent=2)),
            ("notes.txt", f"boat02-{LOW_ENTROPY_BODY}\ncoat01-{LOW_ENTROPY_BODY}\n"),
        )
        for path, text in benign_cases:
            with self.subTest(path=path, text=text):
                findings = self.scan(text, path)
                self.assertEqual(findings, [], f"unexpected findings for {text!r}: {findings}")

    def test_embedded_token_and_path_redaction_cover_sk_ant_oat02(self):
        token = SK_ANT + OAT02 + BASE64_BODY
        self.assertTrue(rc.embedded_token(f"prefix_{token}"))
        scanner = rc.Scanner([])
        self.assertTrue(scanner.safe_path(f"dumps/prefix_{token}.txt").startswith("[path-"))

    def test_fixture_source_has_no_raw_secret_literals(self):
        source = Path(__file__).read_text(encoding="utf-8")
        scanner = rc.Scanner([])
        scanner.file(source.encode("utf-8"), "tree", "tests/test_claude_oauth.py")
        self.assertEqual(scanner.findings, [])


if __name__ == "__main__":
    unittest.main()
