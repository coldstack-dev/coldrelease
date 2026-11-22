import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import release_workflow as rw  # noqa: E402


class _StubReleaseCheck:
    """Stands in for the release_check module: any entry point prints the
    reports-unwritable JSON error to stdout and exits non-zero."""

    def __getattr__(self, name):
        def run(*args, **kwargs):
            print(json.dumps({"outcome": "INCOMPLETE", "error": "reports-unwritable", "report": None}))
            return 2
        return run


class FinalGateStdoutErrorTests(unittest.TestCase):
    def test_reports_unwritable_error_from_stdout_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            args = mock.MagicMock()
            with mock.patch.object(rw, "rc", _StubReleaseCheck()), \
                    contextlib.redirect_stderr(io.StringIO()):
                result = rw.final_gate(args, base / "public-gate", "https://github.com/o/n.git",
                                       base / "manifest.json", "a" * 40, "b" * 40)
            self.assertEqual(result.get("error"), "reports-unwritable")
