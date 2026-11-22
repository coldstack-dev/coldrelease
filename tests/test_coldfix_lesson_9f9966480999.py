import argparse
import hashlib
import importlib
import json
import sys
import tempfile
import unittest
from pathlib import Path


class ReceiptEnvironmentRegressionTest(unittest.TestCase):
    def test_pass_receipt_rejects_backend_only_environment(self):
        repo_root = Path(__file__).resolve().parent
        sys.path.insert(0, str(repo_root))
        try:
            rc = importlib.import_module("release_check")
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            body = {
                "schema_version": 1,
                "outcome": "PASS",
                "reasons": [],
                "created_at": "x",
                "export_head": "a" * 40,
                "export_tree": "b" * 40,
                "bindings": {
                    key: "c" * 64
                    for key in ("inventory", "recipe", "policy", "scanners")
                },
                "verification_environment": {"backend": "coldbox"},
            }
            body["receipt_sha256"] = hashlib.sha256(
                rc.canonical_json(body)
            ).hexdigest()
            receipt_path = directory / "receipt.json"
            receipt_path.write_bytes(rc.canonical_json(body))

            # The validator's remaining options are irrelevant to the malformed
            # environment check; tolerate any additional option lookups.
            class Args(argparse.Namespace):
                def __getattr__(self, name):
                    return None

            result = rc.validate_receipt(receipt_path, directory, Args())
            self.assertEqual(result["reasons"], ["receipt-invalid"])


if __name__ == "__main__":
    unittest.main()
