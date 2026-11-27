import gzip
import json
from pathlib import Path
import unittest

import release_check as rc
from test_archive_scan import tarred, zipped

FAKE = 'synthetic' + 'TestValue' + '0000'
HEX = '0123456789abcdef' * 2
SAMPLE = 'abc123' + 'def456'
BSAMPLE = SAMPLE.encode()
CLAUDE_OAUTH_ENV = 'CLAUDE_CODE_' + 'OAUTH_TOKEN'
SK_ANT_OAT01 = 'sk-' + 'ant-' + 'oat' + '01-' + 'Ab12Cd34Ef56' + '_Gh78-Ij90Kl'
SK_ANT_OAT02 = 'sk-' + 'ant-' + 'oat' + '02-' + 'Ab12Cd34+Ef56' + '/Gh78Ij90=='
BARE_OAT01 = 'oat' + '01-' + 'synthetic' + 'TokenValue12'
BARE_OAT02 = 'oat' + '02-' + 'synthetic' + 'TokenValue12'


def allow(*rules):
    return json.dumps({'permissions': {'allow': list(rules)}}, indent=2).encode() + b'\n'


def outcome(path, raw):
    scanner = rc.Scanner([])
    scanner.file(raw, 'tree', path)
    report = {'findings': scanner.findings, 'verification': {'status': 'pass'},
              'license': {'status': 'pass', 'dependencies': 'pass'}, 'stats': {'tree_files': 1, 'history_commits': 1}}
    return rc.outcome(report), [f for f in scanner.findings if f['category'] == 'agent-config']


FAILING = {
    'bearer-header': ('.claude/settings.json', allow("Bash(curl -H 'Authorization: " + 'Bearer ' + FAKE + "' https://api.example.com:*)")),
    'short-bearer': ('.claude/settings.json', allow('Bash(curl -H "Authorization: ' + 'Bearer ' + 'abc123x" https://api.example.com)')),
    'env-prefix-key': ('.claude/settings.local.json', allow('Bash(FOO_API_KEY=' + HEX + ' npm test)')),
    'env-prefix-password': ('.claude/settings.local.json', allow('Bash(PGPASS' + 'WORD=hunter2hunter2 psql -h db.example.com)')),
    'export-token': ('.claude/settings.local.json', allow('Bash(export SERVICE_TOKEN=' + FAKE + ':*)')),
    'basic-auth-url': ('.claude/settings.json', allow('Bash(curl https://deploy:' + FAKE + '@api.example.com/v1)')),
    'curl-user': ('.claude/settings.json', allow('Bash(curl -' + 'u deploy' + ':' + FAKE + ' https://api.example.com)')),
    'curl-user-long': ('.claude/settings.json', allow('Bash(curl --us' + 'er=deploy' + ':' + FAKE + ' https://api.example.com)')),
    'provider-key': ('.claude/settings.json', allow('Bash(OPENAI_API_KEY=sk' + '-proj-' + 'FAKE' * 6 + ' python run.py)')),
    'api-key-header': ('.claude/settings.json', allow("Bash(curl -H 'X-Api-Key: " + FAKE + "' https://api.example.com)")),
    'mysql-password': ('.claude/settings.json', allow('Bash(mysql -u root -p' + FAKE + ' app)')),
    'env-block': ('.claude/settings.json', json.dumps({'env': {'MY_SERVICE_TOKEN': SAMPLE}}, indent=2).encode()),
    'codex-config-env': ('.codex/config.toml', b'[mcp_servers.docs.env]\nDOCS_API_TOKEN = "' + BSAMPLE + b'"\n'),
    'codex-rules': ('.codex/rules/default.rules',
                    b'prefix_rule(pattern=["env", "DEPLOY_TOKEN=' + BSAMPLE + b'", "make"], decision="allow")\n'),
    'cursor-mcp-env': ('.cursor/mcp.json', json.dumps({'mcpServers': {'x': {'env': {'CLIENT_SECRET': SAMPLE}}}}).encode()),
    'codex-http-headers': ('.codex/config.toml', b'[mcp_servers.api]\nurl = "https://api.example.com/mcp"\n'
                                                 b'http_headers = { Authorization = "' + b'Bearer ' + BSAMPLE + b'" }\n'),
    'codex-http-headers-table': ('.codex/config.toml', b'[mcp_servers.api.http_headers]\n"X-Api-Key" = "' + BSAMPLE + b'"\n'),
    'json-value-on-next-line': ('.claude/settings.json', b'{\n  "env": {\n    "MY_SERVICE_TOKEN":\n      "' + BSAMPLE + b'"\n  }\n}\n'),
    'cursor-rule-fenced-yaml': ('.cursor/rules/deploy.mdc', b'Use this shape:\n\n```yaml\ntoken: "' + BSAMPLE + b'"\n```\n'),
    'cursor-rule-fenced-phrase': ('.cursor/rules/safety.mdc', b'```yaml\ntoken: Example Testphrase\n```\n'),
    'fence-tilde-inside-backticks': ('.cursor/rules/safety.mdc', b'```yaml\n~~~\ntoken: Example Testphrase\n```\n'),
    'fence-shorter-close': ('.cursor/rules/safety.mdc', b'````yaml\n```\ntoken: Example Testphrase\n````\n'),
    'fence-indented-close': ('.cursor/rules/safety.mdc', b'```yaml\n    ```\ntoken: Example Testphrase\n```\n'),
    'fence-info-text-close': ('.cursor/rules/safety.mdc', b'```yaml\n``` text\ntoken: Example Testphrase\n```\n'),
    'cursor-rule-unquoted-yaml': ('.cursor/rules/deploy.mdc', b'```yaml\npassword: hunterhunter\n```\n'),
    'nested-project': ('apps/web/.claude/settings.local.json', allow('Bash(DB_PASSWORD=' + SAMPLE + ' make migrate)')),
    'claude-oauth-sk-ant-oat01': ('.claude/settings.local.json', json.dumps({'env': {CLAUDE_OAUTH_ENV: SK_ANT_OAT01}}, indent=2).encode()),
    'claude-oauth-sk-ant-oat02': ('.claude/settings.local.json', json.dumps({'env': {CLAUDE_OAUTH_ENV: SK_ANT_OAT02}}, indent=2).encode()),
    'claude-oauth-bare-oat01': ('.claude/settings.local.json', json.dumps({'env': {CLAUDE_OAUTH_ENV: BARE_OAT01}}, indent=2).encode()),
    'claude-oauth-bare-oat02': ('.claude/settings.local.json', json.dumps({'env': {CLAUDE_OAUTH_ENV: BARE_OAT02}}, indent=2).encode()),
    'claude-oauth-allow-rule': ('.claude/settings.local.json', allow('Bash(' + CLAUDE_OAUTH_ENV + '=' + BARE_OAT02 + ' claude:*)')),
}

PASSING = {
    'benign-rules': ('.claude/settings.json', allow('Bash(git status:*)', 'Bash(pytest:*)', 'Bash(npm run test:*)',
                                                    'Bash(uv run pytest -q:*)', 'WebFetch(domain:docs.example.com)')),
    'claude-settings': ('.claude/settings.json', json.dumps({
        'apiKeyHelper': '~/bin/get-key.sh',
        'env': {'CLAUDE_CODE_MAX_OUTPUT_TOKENS': '8192', 'DISABLE_TELEMETRY': '1', 'API_TOKEN': '${API_TOKEN}'},
        'permissions': {'allow': ['Bash(gh auth token:*)', 'Bash(export FOO_TOKEN=$FOO_TOKEN)',
                                  'Bash(curl -H "Authorization: Bearer $TOKEN" https://api.example.com:*)',
                                  'Bash(mysql -u root -p app)', 'Bash(FOO_TOKEN=* make)', 'Bash(curl -' + 'u deploy' + ':$PASS https://api.example.com)'],
                        'deny': ['Read(./.env)']}}, indent=2).encode()),
    'codex-config': ('.codex/config.toml', b'model = "gpt-5"\napproval_policy = "on-request"\n[mcp_servers.gh]\ncommand = "npx"\n'
                                           b'bearer_token_env_var = "GITHUB_TOKEN"\nenv = { "API_KEY" = "$API_KEY" }\n'),
    'cursor-rule-prose': ('.cursor/rules/style.mdc', b'---\ndescription: style\n---\nNever hardcode the api_key: use env vars.\n'),
    'empty-default-reference': ('.claude/settings.json', allow('Bash(SERVICE_TOKEN=${SERVICE_TOKEN:-} make)')),
    'cursor-rule-sentence': ('.cursor/rules/safety.mdc', b'Never print an API token: revoke it if exposed.\n'),
    'cursor-rule-sentence-after-fence': ('.cursor/rules/safety.mdc', b'```yaml\nmode: strict\n```\nNever print an API token: Revoke it if exposed.\n'),
    'cursor-rule-sentence-after-tilde-fence': ('.cursor/rules/safety.mdc', b'~~~~\nmode: strict\n~~~~~\nNever print an API token: Revoke it if exposed.\n'),
    'cursor-rule-capitalized-sentence': ('.cursor/rules/safety.mdc', b'Never print an API token: Revoke it if exposed.\n'),
    'codex-header-reference': ('.codex/config.toml', b'[mcp_servers.api]\nhttp_headers = { Authorization = "Bearer $API_TOKEN" }\n'),
    'placeholder': ('.claude/settings.json', allow('Bash(SERVICE_TOKEN=<your-token> make)')),
    'claude-oauth-env-ref': ('.claude/settings.local.json', json.dumps({'env': {CLAUDE_OAUTH_ENV: '${' + CLAUDE_OAUTH_ENV + '}'}}, indent=2).encode()),
    'not-agent-config': ('docs/settings.json', allow('Bash(PGPASS' + 'WORD=hunter2hunter2 psql)')),
}


class AgentConfigTests(unittest.TestCase):
    def test_each_agent_config_secret_fails(self):
        for name, (path, raw) in FAILING.items():
            with self.subTest(name):
                result, findings = outcome(path, raw)
                self.assertEqual(result['outcome'], 'FAIL', findings)
                self.assertEqual([f['kind'] for f in findings], ['literal-secret'])

    def test_benign_agent_config_passes(self):
        for name, (path, raw) in PASSING.items():
            with self.subTest(name):
                result, findings = outcome(path, raw)
                self.assertEqual(findings, [])
                self.assertEqual(result['outcome'], 'PASS', result)

    def test_findings_name_the_line_and_hide_the_value(self):
        raw = allow('Bash(git status:*)', 'Bash(PGPASS' + 'WORD=hunter2hunter2 psql)')
        _, findings = outcome('.claude/settings.local.json', raw)
        self.assertEqual([(f['kind'], f['line']) for f in findings], [('literal-secret', 5)])
        self.assertEqual(findings[0]['fingerprint'], rc.fingerprint('hunter2hunter2'))
        self.assertNotIn('hunter2', repr(findings))

    def test_structured_values_report_their_own_line(self):
        _, findings = outcome(*FAILING['json-value-on-next-line'])
        self.assertEqual([f['line'] for f in findings], [4])

    def test_archive_members_and_history_are_checked(self):
        path, raw = FAILING['codex-rules']
        for archive, packed in (('bundle.zip', zipped({path: raw})), ('bundle.tgz', gzip.compress(tarred({path: raw}), mtime=0))):
            with self.subTest(archive):
                self.assertEqual([f['kind'] for f in outcome(archive, packed)[1]], ['literal-secret'])
        scanner = rc.Scanner([])
        scanner.file(raw, 'history', path, 'a' * 40)
        self.assertEqual([(f['scope'], f['category']) for f in scanner.findings if f['category'] == 'agent-config'],
                         [('history', 'agent-config')])

    def test_fixture_source_avoids_raw_gitleaks_literals(self):
        source = Path(__file__).read_text(encoding='utf-8')
        for forbidden in (SAMPLE, 'curl -' + 'u deploy' + ':', '--us' + 'er=deploy' + ':'):
            self.assertNotIn(forbidden, source)

    def test_claude_oauth_fixtures_avoid_raw_gitleaks_literals(self):
        source = Path(__file__).read_text(encoding='utf-8')
        for forbidden in (SK_ANT_OAT01, SK_ANT_OAT02, BARE_OAT01, BARE_OAT02):
            self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()
