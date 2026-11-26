import base64
import hashlib
import json
import random
import re
import string
import unittest
import uuid
import zlib
from unittest.mock import patch

import release_check as rc


class StructuredEntropyTests(unittest.TestCase):
    token = base64.b64encode(bytes(range(32))).decode()
    slug = "document-review-verification-" + "20261121T045102Z"

    def assert_hits(self, text, expected, path="notes.md"):
        scanner = rc.Scanner([])
        scanner.file(text.encode(), "tree", path)
        self.assertCountEqual(
            [(item["kind"], item["line"], item["fingerprint"]) for item in scanner.findings
             if item["category"] == "secrets" and not item["reviewed"]],
            [(kind, line, rc.fingerprint(value)) for kind, line, value in expected],
        )

    def test_base58_public_address_requires_cue_and_32_decoded_bytes(self):
        def encode(data):
            alphabet = "123456789" + "ABCDEFGHJKLMNPQRSTUVWXYZ" + "abcdefghijkmnopqrstuvwxyz"
            number = int.from_bytes(data, "big")
            digits = ""
            while number:
                number, remainder = divmod(number, 58)
                digits = alphabet[remainder] + digits
            return "1" * (len(data) - len(data.lstrip(bytes([0])))) + digits

        digest = hashlib.sha512(b"scanner fixture").digest()
        for raw in (digest[:32], bytes([0]) + digest[:31]):
            address = encode(raw)
            for cue in ("solana:", "address: ", "Addy :", "CA:", "contract: ", "mint:", "WALLET:"):
                self.assert_hits("Use " + cue + address + " here", [])
            for prefix in ("", "myaddress:", "private-wallet:", "key:", "address ", "mint: next "):
                self.assert_hits(prefix + address, [("entropy", 1, address)])
        for raw in (digest[:31], digest[:33], bytes([0]) + digest[:32], digest):
            token = encode(raw)
            self.assert_hits("solana:" + token, [("entropy", 1, token)])
        malformed = address[:-1] + "0"
        self.assert_hits("addy:" + malformed, [("entropy", 1, malformed)])

    def test_timestamped_uuid_matches_document_identity(self):
        identifier = uuid.UUID("f1e23d4a-56c7-48cf-a89c-3b7e5d2106ab")
        for suffix in (identifier.hex, str(identifier)):
            stem = "20261119T230227Z-" + suffix
            value = "sample-health-" + stem
            path = stem + ".md"
            text = "id: " + value + "\n" + self.token + "\npassword=" + value
            self.assert_hits(text, [("entropy", 2, self.token), ("assigned-secret", 3, value),
                                    ("entropy", 3, "password=" + value)], path)
            self.assert_hits("id: " + value, [("entropy", 1, value)], "other.md")
            self.assert_hits("id: " + value + self.token, [("entropy", 1, value + self.token)], path)

    def test_timestamped_markdown_labels_match_link_destinations(self):
        label = "[" + self.slug + "]"
        link = label + "(/reports/" + self.slug + ".md)"
        text = "- " + link + " " + self.token + "\n- " + label + "(/reports/other.md)"
        self.assert_hits(text, [("entropy", 1, self.token), ("entropy", 2, self.slug)])
        self.assert_hits(self.slug, [("entropy", 1, self.slug)])
        invalid = self.slug.replace("1121", "1131")
        self.assert_hits(link.replace(self.slug, invalid), [("entropy", 1, invalid)])

    def test_project_heading_matches_timestamped_directory(self):
        path = "projects/" + self.slug.lower() + "/Overview.md"
        text = "# " + self.slug + " " + self.token + '\ntitle: "' + self.slug + ' Overview"'
        self.assert_hits(text, [("entropy", 1, self.token)], path)
        self.assert_hits("# " + self.slug, [("entropy", 1, self.slug)])

    def test_boolean_environment_directive_scans_adjacent_values(self):
        name = "Environment=" + "EXAMPLE_PUBLIC_SETTINGS_ALLOW="
        directive = name + "1"
        text = directive + " OTHER=" + self.token + "\n" + name + self.token
        self.assert_hits(text, [("entropy", 1, "OTHER=" + self.token),
                                ("entropy", 2, name + self.token)], "worker.service")
        self.assert_hits("Document `" + directive + "` " + self.token, [("entropy", 1, self.token)])
        self.assert_hits("Bearer " + directive, [("entropy", 1, directive)])

    def test_ruleset_node_id_requires_complete_binary_structure_and_field(self):
        payload = bytes([148, 0, 170]) + b"Repository" + bytes.fromhex("ce34ac9651ce019467ba")

        def node_id(data):
            return "RRS_" + base64.urlsafe_b64encode(data).decode().rstrip("=")

        node = node_id(payload)
        invalid = node_id(payload[:3] + b"Reposit0ry" + payload[13:])
        text = "\n".join(json.dumps({"node_id": value, "other": self.token})
                         for value in (node, invalid, node + self.token))
        self.assert_hits(text, [("entropy", line, self.token) for line in (1, 2, 3)] +
                         [("entropy", 2, invalid), ("entropy", 3, node + self.token)])
        self.assert_hits("password=" + node, [("assigned-secret", 1, node),
                                              ("entropy", 1, "password=" + node)])

    def test_word_built_run_ids_keep_embedded_tokens_visible(self):
        repo = "ExampleTools/QueueWorker"
        run = repo.replace("/", "--") + "-gpt-6-luna-1795522412345678901"
        for field, indent in (("run", None), ("judged_from", 2)):
            def row(repo, run):
                return json.dumps({"repo": repo, "graded_status": "passed", field: run,
                                   "other": self.token}, indent=indent)

            adjacent = 1 if indent is None else 5
            self.assert_hits(row(repo, run), [("entropy", adjacent, self.token)])
            for variant in (run + "a", run.replace("QueueWorker", "OtherWorker"),
                            run.replace("17955", "a7955")):
                self.assert_hits(row(repo, variant), [("entropy", adjacent, self.token)])
        self.assert_hits(run, [])
        self.assert_hits("id: " + run, [])
        opaque = self.token.rstrip("=").replace("/", "x").replace("+", "y")
        injected_repo = repo + "-" + opaque
        injected_run = run.replace("QueueWorker", "QueueWorker-" + opaque)
        self.assert_hits(json.dumps({"repo": injected_repo, "run": injected_run}),
                         [("entropy", 1, injected_run)])
        embedded = "gh" + "p_" + "abcdefghijklmnopqrstu"
        injected = run.replace("Worker", "Worker" + embedded)
        self.assert_hits(json.dumps({"repo": repo + embedded, "run": injected}),
                         [("entropy", 1, injected)])

    def test_word_slugs_in_prose_labels_and_settings(self):
        day = 20261124
        clock = 1795522412345678901
        builder = "builder"
        workers, jobs = 83, 7
        values = (
            f"SampleOrg--data-archive-job-{day}-worker-alpha-3-7-{clock}",
            f"InteroperabilityPASS{clock}",
            f"MySQLDataSyncHTTPdocumentation{clock}",
            f"backupWorker{workers}mixing{jobs}jobs+quartzfields",
            f"WORKFLOW_AUDIT_TARGET={builder}-23",
            f"Environment=EXAMPLE_DEPLOYMENT_MODE={builder}-vm2-stage",
            f"background-TEAM-build-job-stage-{day}-321a59",
            "-".join(("REVIEW", "9abc8d7", "BUILD", "21job", "READY", "QUEUED", "PENDING", "09", "12")),
        )
        for value in values:
            with self.subTest(value=value):
                self.assertTrue(rc.opaque_secret(value))
                self.assert_hits(value, [])

    def test_long_repository_word_requires_corroboration(self):
        repo = "backgroundverification/QueueWorker"
        run = repo.replace("/", "--") + "-gpt-6-luna-1795522412345678901"
        self.assert_hits(json.dumps({"repo": repo, "run": run}), [])
        self.assert_hits(run, [("entropy", 1, run)])

    def test_explicit_tokens_standalone_and_inside_word_slugs(self):
        suffix = "DeployWorker42" * 3
        for kind, token in (
            ("github-token", "gh" + "p_" + suffix),
            ("github-token", "github_" + "pat_" + suffix),
            ("aws-key", "AK" + "IA" + "BCD23456" * 2),
            ("api-key", "s" + "k-" + suffix),
            ("api-key", "xo" + "xb-" + suffix),
            ("jwt", "ey" + "J" + suffix + ".payload.signature"),
        ):
            for text in (token, "deploy-" + token + "-prod"):
                with self.subTest(kind=kind, embedded=text != token):
                    scanner = rc.Scanner([])
                    scanner.file(text.encode(), "tree", "notes.md")
                    self.assertIn(kind, [f["kind"] for f in scanner.findings if not f["reviewed"]])

    def test_opaque_base62_and_base64_in_word_slugs(self):
        rng = random.Random(234)
        for i in range(64):
            encoded = base64.b64encode(b"gM" + hashlib.sha256(bytes([i])).digest()).decode()
            base62 = "bR7" + "".join(rng.sample(string.ascii_letters + string.digits, 29))
            urlsafe = encoded.translate(str.maketrans("+/", "-_")).rstrip("=")
            for token in (base62, encoded, encoded.rstrip("="), urlsafe):
                if "/" in token:
                    self.assertFalse(rc.structured_entropy_match(re.fullmatch(r".+", token), "notes.md"))
                    for text in (token, "deploy-" + token + "-prod", "api_" + token, token + ".json"):
                        self.assert_hits(text, [("entropy", 1, token)])
                    continue
                self.assertTrue(rc.opaque_secret(token))
                for text in (token, "deploy-" + token + "-prod"):
                    with self.subTest(sample=i, length=len(token), embedded=text != token):
                        self.assert_hits(text, [("entropy", 1, text)])

    def test_slash_base64_reaches_entropy_in_text_and_assignments(self):
        tokens = [base64.b64encode(hashlib.sha256(bytes([i])).digest()).decode() for i in range(32)]
        tokens = [token for token in tokens if "/" in token]
        self.assertTrue(any("+" in token for token in tokens))
        for token in tokens:
            self.assertTrue(rc.opaque_secret(token))
            self.assertFalse(rc.word_built_slug(token))
            for value in (token, token.rstrip("=")):
                text = f'{value}\nUse {value} here.\n"{value}"\nkey={value}'
                self.assert_hits(text, [("entropy", line, value) for line in range(1, 5)])

    def test_finding_paths_redact_slash_base64(self):
        values = (base64.b64encode(hashlib.sha256(bytes([i])).digest()).decode() for i in range(32))
        path = next(value for value in values if max(map(len, value.split("/"))) < 32)
        scanner = rc.Scanner([])
        scanner.file(b"plain text", "tree", path)
        self.assertEqual([f["path"] for f in scanner.findings if f["kind"] == "entropy"],
                         ["[path-" + rc.fingerprint(path) + "]"])
        for name in (path + ".json", path + "/x.txt", "reports/deploy-" + path + ".txt"):
            scanner = rc.Scanner([])
            scanner.file(b"plain text", "tree", name)
            self.assertEqual([f["path"] for f in scanner.findings if f["kind"] == "entropy"],
                             ["[path-" + rc.fingerprint(name) + "]"])

    def test_zlib_artifact_requires_a_complete_bounded_stream(self):
        text = b"Release verification result: all sample tasks completed.\n" * 40
        compressed = zlib.compress(text)
        def encode(raw):
            return base64.b64encode(raw).decode()

        artifact = encode(compressed)
        self.assertTrue(rc.opaque_secret(artifact))
        self.assert_hits(artifact, [])
        with patch.object(rc, "MAX_METADATA_BYTES", len(text) - 1):
            self.assert_hits(artifact, [("entropy", 1, artifact)])
        with patch.object(rc, "MAX_METADATA_BYTES", len(text)):
            self.assert_hits(artifact + "\n" + artifact, [("entropy", 2, artifact)])
        noise = hashlib.sha256(bytes([0])).digest()
        for raw in (noise, compressed[:-1], compressed[:-1] + bytes([compressed[-1] ^ 1]),
                    compressed + noise, zlib.compress(b"\xff" + noise)):
            token = encode(raw)
            self.assert_hits(token, [("entropy", 1, token)])
        scanner = rc.Scanner(["private-fixture"])
        payload = "private-fixture\npassword=" + encode(noise)
        scanner.file(encode(zlib.compress(payload.encode())).encode(), "tree", "notes.md")
        self.assertTrue({"denylist", "assigned-secret"} <= {f["kind"] for f in scanner.findings})

    def test_ed25519_requires_both_wire_format_and_algorithm_label(self):
        key = hashlib.sha256(bytes([0])).digest()
        header = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
        encoded = base64.b64encode(header + key).decode()
        self.assert_hits("ssh-ed25519 " + encoded, [])
        self.assert_hits(encoded, [("entropy", 1, encoded)])
        for raw in (key, header + key[:-1], header + key + b"x", header.replace(b"ssh", b"bad") + key):
            token = base64.b64encode(raw).decode()
            self.assert_hits("ssh-ed25519 " + token, [("entropy", 1, token)])

    def test_status_words_and_opaque_payloads_between_slashes(self):
        parts = ("archiveverification", "worker", "audit12OnBackground7At" + "PRsAPIconfiguration")
        phrase = "/".join(parts)
        self.assertTrue(rc.opaque_secret(phrase))
        self.assertFalse(rc.opaque_secret(parts[-1]))
        self.assertEqual(len(phrase) % 4, 0)
        self.assertTrue(all(rc.word_built_slug(part) for part in parts))
        self.assertFalse(rc.word_built_slug(phrase))
        self.assert_hits(phrase, [])
        for i in range(32):
            token = base64.b64encode(hashlib.sha256(bytes([i])).digest()).decode()
            for value in (token, token.rstrip("=")):
                joined = f"archive/{value}/worker"
                self.assert_hits(joined, [("entropy", 1, joined)])

    def test_word_paths_urls_links_and_repository_refs_stay_quiet(self):
        repo = "ExampleTools42/" + "BackgroundVerificationWorkers"
        self.assertEqual(len(repo) % 4, 0)
        path = "projects/" + repo + "/build7/release-notes"
        for text in (repo, path, "/" + path, "https://example.org/" + path, "[report](" + path + ".md)"):
            self.assertTrue(rc.opaque_secret(text))
            self.assertFalse(rc.word_built_slug(text))
            self.assert_hits(text, [])
        fragment = "v2/deployments/" + self.token.rstrip("=") + "/reports/1"
        self.assertTrue(rc.opaque_secret(fragment))
        self.assertEqual(len(fragment) % 4, 0)
        self.assert_hits("/var/build/cache-" + fragment + ".json", [])

    def test_windows_trace_filename_requires_parent_and_valid_timestamp(self):
        provider = "SystemEventProvider"
        stem = provider + "-DiskReadTrace-20261121-044135-123"
        directory = "C:\\Logs\\" + provider + "\\"
        for sep in ("\\", "\\\\"):
            path = directory.replace("\\", sep) + stem + ".etl"
            self.assert_hits(path + " " + self.token, [("entropy", 1, self.token)])
        for path, value in ((stem + ".etl", stem), (directory + stem + ".txt", stem),
                            (directory + stem.replace("1121", "1131") + ".etl", stem.replace("1121", "1131")),
                            (directory + stem + self.token + ".etl", stem + self.token)):
            self.assert_hits(path, [("entropy", 1, value)])

    def test_numbered_markdown_link_repeats_the_slug(self):
        slug = "quickly-verify-background-jobs-when-the-queue-expires"
        label = "R321-" + slug
        self.assert_hits("[" + label + "](/docs/" + label + ".md) " + self.token,
                         [("entropy", 1, self.token)])
        self.assert_hits("| [R321](" + label + ".md) | " + slug + " | " + self.token,
                         [("entropy", 1, self.token)])
        self.assert_hits("[R321](" + label + ".md)", [("entropy", 1, label)])
        self.assert_hits("[" + label + "](elsewhere.md)", [("entropy", 1, label)])

    def test_complete_inline_documentation_placeholders(self):
        example = 'password="' + '<secret>' + '"'
        url = 'https://' + '{}:{}@…'
        text = "Use `" + example + "` and `" + url + "`, " + self.token
        self.assert_hits(text, [("entropy", 1, self.token)])
        self.assert_hits(example, [("assigned-secret", 1, "<secret>")])
        self.assert_hits("`" + example + "`", [("assigned-secret", 1, "<secret>")], "service.conf")
        other = "example-only-password"
        self.assert_hits("`" + example + "` password=" + other, [("assigned-secret", 1, other)])
        self.assert_hits("`" + example.replace("<secret>", "<secret>extra") + "`",
                         [("assigned-secret", 1, "<secret>extra")])
        self.assert_hits("`" + url.replace(":{}", ":real-password") + "`",
                         [("credential-url", 1, url.replace(":{}", ":real-password") + "`")])
