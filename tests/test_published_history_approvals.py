import json
from pathlib import Path
import unittest

import release_check as rc

PUBLISHED_SCANNER_LITERALS = (
    'GITHUB_REPOSITORY = "' + 'git' + '@github.com:"\n'
    'kind = "tailnet-ip" if address in ipaddress.ip_network("' + '100.64' + '.0.0/10")\n'
)


class PublishedHistoryApprovalTests(unittest.TestCase):
    def test_scanner_literals_in_published_history_stay_approved(self):
        scanner = rc.Scanner([])
        scanner.text(PUBLISHED_SCANNER_LITERALS.encode(), "history", "release_check.py")
        personal = {(f["kind"], f["fingerprint"]) for f in scanner.findings if f["category"] == "personal"}
        self.assertEqual({kind for kind, _ in personal}, {"email", "tailnet-ip"})
        manifest = json.loads((Path(rc.__file__).parent / "release-check.json").read_text())
        approved = {(a["kind"], a["fingerprint"]) for a in manifest["approvals"]
                    if a["scope"] == "history" and a["path"] == "release_check.py"}
        self.assertLessEqual(personal, approved)

    def test_self_export_attribution_approval_expires_when_license_bytes_change(self):
        root = Path(rc.__file__).parent
        raw = (root / "LICENSE").read_bytes()
        holder, = rc.historical_licence_holders(raw)
        approvals = rc.manifest_for(root, None)["approvals"]
        for scope in ("tree", "history"):
            for content, expected in ((raw, True), (raw + b"\n", False)):
                with self.subTest(scope=scope, expected=expected):
                    scanner = rc.Scanner([holder], approvals=approvals)
                    scanner.file(content, scope, "LICENSE")
                    self.assertEqual([f["reviewed"] for f in scanner.findings
                                      if f["kind"] == "denylist"], [expected])


if __name__ == "__main__":
    unittest.main()
