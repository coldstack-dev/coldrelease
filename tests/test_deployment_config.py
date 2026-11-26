import gzip
import io
import tarfile
import unittest
from unittest import mock

import release_check as rc
from test_archive_scan import TERM, tarred, zipped


def outcome(path, raw, approvals=()):
    scanner = rc.Scanner([], approvals=list(approvals))
    scanner.file(raw, 'tree', path)
    report = {'findings': scanner.findings, 'verification': {'status': 'pass'},
              'license': {'status': 'pass', 'dependencies': 'pass'}, 'stats': {'tree_files': 1, 'history_commits': 1}}
    return rc.outcome(report), [f for f in scanner.findings if f['category'] == 'deployment-config']


WORKFLOW_SAFE = b"""on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
      LOG_LEVEL: debug
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
          token: ${{ secrets.CHECKOUT_TOKEN }}
      - run: make deploy
        env:
          DB_PASSWORD: "${{ secrets.DB_PASSWORD }}"
"""

FAILING = {
    'state': ('infra/terraform.tfstate', b'{}\n'),
    'state-backup': ('terraform.tfstate.backup', b'{}\n'),
    'tfvars': ('prod.tfvars', b'region = "x"\n'),
    'kubeconfig': ('deploy/kubeconfig', b'apiVersion: v1\n'),
    'kube-config': ('ops/.kube/config', b'apiVersion: v1\n'),
    'npmrc': ('.npmrc', b'//registry.npmjs.org/:_authToken=abc123\n'),
    'pypirc': ('.pypirc', b'[pypi]\nusername = __token__\npassword = pypi-x\n'),
    'docker-config': ('.docker/config.json', b'{"auths": {"registry.example": {"auth": "abc123"}}}\n'),
    'k8s-secret-data': ('k8s/secret.yaml', b'apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\ndata:\n  password: eA==\n'),
    'k8s-secret-string': ('k8s/all.yml', b'kind: ConfigMap\n---\nkind: Secret\nstringData:\n  token: hunter2\n'),
    'workflow-env': ('.github/workflows/ci.yml', WORKFLOW_SAFE.replace(b'"${{ secrets.DB_PASSWORD }}"', b'hunter2')),
    'workflow-with': ('.github/workflows/ci.yaml', WORKFLOW_SAFE.replace(b'${{ secrets.CHECKOUT_TOKEN }}', b'abc123')),
    'dockerfile-env': ('Dockerfile', b'FROM scratch\nENV API_KEY=abc123 MODE=prod\n'),
    'dockerfile-env-legacy': ('docker/app.Dockerfile', b'FROM scratch\nENV DB_PASSWORD hunter2\n'),
    'dockerfile-arg': ('Dockerfile.prod', b'FROM scratch\nARG NPM_TOKEN=abc123\n'),
    'compose-map': ('docker-compose.yml', b'services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: hunter2\n'),
    'workflow-quoted-boolean': ('.github/workflows/ci.yml', WORKFLOW_SAFE.replace(b'"${{ secrets.DB_PASSWORD }}"', b'"true"')),
    'workflow-dollar-literal': ('.github/workflows/ci.yml', WORKFLOW_SAFE.replace(b'"${{ secrets.DB_PASSWORD }}"', b'abc$def')),
    'workflow-inline-env': ('.github/workflows/ci.yml', WORKFLOW_SAFE.replace(b'LOG_LEVEL: debug', b'LOG_LEVEL: debug\n    container:\n      env: {MODE: x, TOKEN: abc123}')),
    'dockerfile-continuation': ('Dockerfile', b'FROM scratch\nENV MODE=prod \\\n    TOKEN=abc123\n'),
    'k8s-secret-in-list': ('k8s/list.yaml', b'kind: List\nitems:\n  - apiVersion: v1\n    kind: Secret\n    data:\n      token: eA==\n'),
    'docker-config-second-auth': ('.docker/config.json', b'{"auths": {"a": {"auth": "${A}"}, "b": {"auth": "abc123"}}}\n'),
    'workflow-mixed-expression': ('.github/workflows/ci.yml', WORKFLOW_SAFE.replace(b'"${{ secrets.DB_PASSWORD }}"', b'abc-${{ github.run_id }}')),
    'workflow-block-scalar': ('.github/workflows/ci.yml', WORKFLOW_SAFE.replace(b'"${{ secrets.DB_PASSWORD }}"', b'|\n            abc123')),
    'k8s-secret-flow': ('k8s/flow.yaml', b'{kind: Secret, data: {token: eA==}}\n'),
    'npmrc-boolean-text': ('.npmrc', b'//registry.npmjs.org/:_authToken=true\n'),
    'dockerfile-boolean-text': ('Dockerfile', b'FROM scratch\nENV API_KEY=true\n'),
    'compose-literal-default': ('docker-compose.yml', b'services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${DB_PASS:-hunter2}\n'),
    'k8s-empty-data-then-string-data': ('k8s/secret.yaml', b'kind: Secret\ndata: {}\nstringData:\n  token: hunter2\n'),
    'workflow-quoted-hash': ('.github/workflows/ci.yml', WORKFLOW_SAFE.replace(b'"${{ secrets.DB_PASSWORD }}"', b'" # abc"')),
    'k8s-secret-flow-multiline': ('k8s/flow.yaml', b'{kind: Secret,\n data: {token: eA==}}\n'),
    'compose-list': ('compose.prod.yaml', b'services:\n  db:\n    environment:\n      - POSTGRES_PASSWORD=hunter2\n'),
}

PASSING = {
    'workflow-secrets-only': ('.github/workflows/ci.yml', WORKFLOW_SAFE),
    'npmrc-env-reference': ('.npmrc', b'//registry.npmjs.org/:_authToken=${NPM_TOKEN}\nsave-exact=true\n'),
    'pypirc-no-password': ('.pypirc', b'[pypi]\nusername = __token__\n'),
    'docker-cred-helper': ('.docker/config.json', b'{"credsStore": "desktop"}\n'),
    'k8s-configmap': ('k8s/config.yaml', b'kind: ConfigMap\ndata:\n  mode: prod\n'),
    'k8s-secret-without-data': ('k8s/secret.yaml', b'kind: Secret\nmetadata:\n  name: app\ntype: Opaque\n'),
    'dockerfile-arg-without-default': ('Dockerfile', b'FROM scratch\nARG NPM_TOKEN\nENV SERVICE_API_KEY=${SERVICE_API_KEY}\n'),
    'compose-reference': ('docker-compose.yml', b'services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\n'),
    'k8s-list-empty-secret': ('k8s/list.yaml', b'kind: List\nitems:\n  - kind: Secret\n    metadata:\n      name: app\n  - kind: ConfigMap\n    data:\n      mode: prod\n'),
    'k8s-secret-data-comment-only': ('k8s/secret.yaml', b'kind: Secret\ndata:\n  # filled by the operator\ntype: Opaque\n'),
    'k8s-flow-list': ('k8s/list.yaml', b'{kind: List, items: [{kind: Secret}, {kind: ConfigMap, data: {mode: prod}}]}\n'),
    'workflow-inline-expression-commas': ('.github/workflows/ci.yml', WORKFLOW_SAFE.replace(
        b'LOG_LEVEL: debug', b'LOG_LEVEL: debug\n    container:\n      env: {TOKEN: "${{ format(\'{0},{1}\', secrets.A, secrets.B) }}"}')),
    'tf-source': ('main.tf', b'variable "region" {}\n'),
}


class DeploymentConfigTests(unittest.TestCase):
    def test_each_deployment_secret_fails(self):
        for name, (path, raw) in FAILING.items():
            with self.subTest(name):
                result, findings = outcome(path, raw)
                self.assertEqual(result['outcome'], 'FAIL', findings)
                self.assertTrue(findings)

    def test_clean_deployment_files_pass(self):
        for name, (path, raw) in PASSING.items():
            with self.subTest(name):
                result, findings = outcome(path, raw)
                self.assertEqual(findings, [])
                self.assertEqual(result['outcome'], 'PASS', result)

    def test_self_hosted_runner_needs_manual_review(self):
        for runs_on in (b'self-hosted', b'[self-hosted, linux]', b'\n      - self-hosted\n      - gpu'):
            with self.subTest(runs_on):
                raw = WORKFLOW_SAFE.replace(b'ubuntu-latest', runs_on)
                result, findings = outcome('.github/workflows/ci.yml', raw)
                self.assertEqual(result['outcome'], 'INCOMPLETE')
                line = 5 if runs_on.startswith(b'\n') else 4
                self.assertEqual([(f['kind'], f['line']) for f in findings], [('manual-review', line)])
                approval = {key: findings[0][key] for key in ('scope', 'kind', 'path', 'fingerprint')}
                self.assertEqual(outcome('.github/workflows/ci.yml', raw, [approval])[0]['outcome'], 'PASS')

    def test_literal_secret_findings_hide_the_value(self):
        path, raw = FAILING['workflow-env']
        _, findings = outcome(path, raw)
        self.assertEqual([(f['kind'], f['line']) for f in findings], [('literal-secret', 15)])
        self.assertNotIn('hunter2', repr(findings))

    def test_archive_members_at_any_depth_get_the_same_findings(self):
        for name, (path, raw) in FAILING.items():
            _, plain = outcome(path, raw)
            expected = [(f['kind'], f['line']) for f in plain]
            for archive, packed in (('bundle.zip', zipped({path: raw})), ('bundle.tgz', gzip.compress(tarred({path: raw}), mtime=0))):
                with self.subTest(name, archive=archive):
                    _, findings = outcome(archive, packed)
                    member = archive + ('!bundle.tar!' if archive.endswith('.tgz') else '!') + path
                    self.assertEqual([(f['kind'], f['line']) for f in findings], expected)
                    self.assertEqual({f['path'] for f in findings}, {member})

    def test_names_with_a_literal_bang_still_match(self):
        for path, raw in (('state.tfstate!backup', b'{}\n'), ('bundle.zip', zipped({'state.tfstate!backup': b'{}\n'}))):
            with self.subTest(path):
                _, findings = outcome(path, raw)
                self.assertEqual([f['kind'] for f in findings], ['deployment-state'])

    def test_every_reading_of_a_bang_path_runs_its_own_rules(self):
        path, raw = FAILING['compose-map']
        _, plain = outcome(path, raw)
        _, findings = outcome('prefix!.github/workflows/' + path, raw)
        self.assertEqual([(f['kind'], f['line']) for f in findings], [(f['kind'], f['line']) for f in plain])

    def test_bang_heavy_member_names_cost_two_rule_passes(self):
        path = '!' * 500 + '/.npmrc'
        rules = rc.Scanner.deployment_rules
        with mock.patch.object(rc.Scanner, 'deployment_rules', autospec=True, side_effect=rules) as spy:
            _, findings = outcome('bundle.zip', zipped({path: FAILING['npmrc'][1]}))
        self.assertEqual(spy.call_count, 3)
        self.assertEqual([f['kind'] for f in findings], ['registry-auth'])

    def test_root_directory_entries_are_not_config_files(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            for name in ('kubeconfig', '.npmrc'):
                folder = tarfile.TarInfo(name)
                folder.type = tarfile.DIRTYPE
                archive.addfile(folder)
        for path, raw in (('bundle.zip', zipped({'kubeconfig/': b'', '.npmrc/': b''})), ('bundle.tar', buffer.getvalue())):
            with self.subTest(path):
                self.assertEqual(outcome(path, raw)[1], [])

    def test_archive_directories_skip_deployment_but_keep_name_scans(self):
        name = TERM + '.credentials.tfstate'
        directory = 'dirs/' + name
        file = 'files/' + name
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            folder = tarfile.TarInfo(directory)
            folder.type = tarfile.DIRTYPE
            archive.addfile(folder)
            archive.addfile(tarfile.TarInfo(file))
        archives = (
            ('bundle.zip', zipped({directory + '/': b'', file: b''}), directory + '/'),
            ('bundle.tar', buffer.getvalue(), directory),
        )
        for path, raw, directory_member in archives:
            with self.subTest(path):
                scanner = rc.Scanner([TERM])
                scanner.file(raw, 'tree', path)
                directory_path = '[path-' + rc.fingerprint(path + '!' + directory_member) + ']'
                file_path = '[path-' + rc.fingerprint(path + '!' + file) + ']'
                findings = {(f['category'], f['kind'], f['path']) for f in scanner.findings}
                self.assertIn(('personal', 'denylist', directory_path), findings)
                self.assertIn(('secrets', 'credential-file', directory_path), findings)
                self.assertEqual(
                    {(kind, member) for category, kind, member in findings if category == 'deployment-config'},
                    {('deployment-state', file_path)},
                )

    def test_history_is_checked_too(self):
        scanner = rc.Scanner([])
        scanner.file(b'{}', 'history', 'terraform.tfstate', 'a' * 40)
        self.assertEqual([(f['scope'], f['kind']) for f in scanner.findings if f['category'] == 'deployment-config'],
                         [('history', 'deployment-state')])


if __name__ == '__main__':
    unittest.main()
