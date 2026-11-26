import gzip
import io
import struct
import tarfile
import unittest
import zipfile
import zlib

import release_check as rc

TERM = "HiddenPerson"
ZIP_DATE_TIME = (2000, 1, 1, 0, 0, 0)


def zipped(members: dict[str, bytes], *, date_time: tuple[int, int, int, int, int, int] = ZIP_DATE_TIME) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            member = zipfile.ZipInfo(name, date_time=date_time)
            archive.writestr(member, data, compress_type=archive.compression)
    return buffer.getvalue()


def tarred(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def docx(body: str) -> bytes:
    return zipped({
        "[Content_Types].xml": b'<?xml version="1.0"?><Types/>',
        "word/document.xml": f'<w:document><w:body><w:p><w:r><w:t>{body}</w:t></w:r></w:p></w:body></w:document>'.encode(),
    })


def bomb(size: int) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        member = zipfile.ZipInfo("zeros.txt", date_time=ZIP_DATE_TIME)
        member.compress_type = archive.compression
        with archive.open(member, "w") as handle:
            chunk = b"0" * (1 << 20)
            for _ in range(size // len(chunk)):
                handle.write(chunk)
    return buffer.getvalue()


class ArchiveScanTests(unittest.TestCase):
    def scan(self, raw: bytes, path: str):
        scanner = rc.Scanner([TERM])
        scanner.file(raw, "tree", path)
        return scanner.findings

    def outcome(self, findings):
        return rc.outcome({"findings": findings, "verification": {"status": "pass"},
                           "license": {"status": "pass", "dependencies": "pass"},
                           "stats": {"tree_files": 1, "history_commits": 1}})

    def kinds(self, findings):
        return {(f["kind"], f["path"]) for f in findings}

    def test_docx_with_denylist_term_fails_at_member_path(self):
        findings = self.scan(docx(TERM), "report.docx")
        self.assertIn(("denylist", "report.docx!word/document.xml"), self.kinds(findings))
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_zip_with_denylist_term_fails_at_member_path(self):
        findings = self.scan(zipped({"inner/notes.txt": f"owner {TERM}\n".encode()}), "bundle.zip")
        self.assertIn(("denylist", "bundle.zip!inner/notes.txt"), self.kinds(findings))
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_clean_archives_still_need_review(self):
        for raw, path in ((zipped({"a.txt": b"public\n"}), "clean.zip"), (docx("Public text"), "clean.docx"),
                          (zipped({"a.txt": b"public\n"}), "clean.jar"), (tarred({"a.txt": b"public\n"}), "clean.tar"),
                          (gzip.compress(b"public\n", mtime=0), "clean.txt.gz")):
            with self.subTest(path=path):
                findings = self.scan(raw, path)
                self.assertEqual(self.kinds(findings), {("binary-review", path)})
                self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_nested_tar_gz_and_zip_members_are_scanned(self):
        inner = zipped({"deep/secret.txt": f"{TERM}\n".encode()})
        raw = gzip.compress(tarred({"pkg/inner.zip": inner}), mtime=0)
        findings = self.scan(raw, "release.tgz")
        self.assertIn(("denylist", "release.tgz!release.tar!pkg/inner.zip!deep/secret.txt"), self.kinds(findings))

    def test_gz_member_takes_name_without_suffix(self):
        findings = self.scan(gzip.compress(f"{TERM}\n".encode(), mtime=0), "logs/app.log.gz")
        self.assertIn(("denylist", "logs/app.log.gz!app.log"), self.kinds(findings))

    def test_archive_member_secrets_and_credential_names_are_detected(self):
        findings = self.scan(zipped({".env": b"x\n", "conf/.env": b"x\n", "key.txt": b"-----BEGIN RSA PRIVATE" + b" KEY-----\n"}), "conf.zip")
        kinds = self.kinds(findings)
        self.assertIn(("credential-file", "conf.zip!.env"), kinds)
        self.assertIn(("credential-file", "conf.zip!conf/.env"), kinds)
        self.assertIn(("private-key", "conf.zip!key.txt"), kinds)

    def test_pdf_flate_stream_text_is_scanned(self):
        stream = zlib.compress(f"BT ({TERM}) Tj ET".encode())
        raw = b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(stream)).encode() + b" /Filter /FlateDecode >>\nstream\n" + stream + b"\nendstream\nendobj\n%%EOF\n"
        findings = self.scan(raw, "paper.pdf")
        self.assertIn(("denylist", "paper.pdf!stream/1"), self.kinds(findings))
        self.assertIn(("manual-review", "paper.pdf"), self.kinds(findings))

    def test_docx_term_split_across_runs_fails(self):
        raw = zipped({"word/document.xml": b"<w:p><w:r><w:t>Hidden</w:t></w:r><w:r><w:t>Person</w:t></w:r></w:p>"})
        findings = self.scan(raw, "split.docx")
        self.assertIn(("denylist", "split.docx!word/document.xml"), self.kinds(findings))
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_xml_character_references_are_decoded(self):
        raw = zipped({"word/document.xml": b"<w:t>Hidden&#80;erson</w:t>"})
        findings = self.scan(raw, "ref.docx")
        self.assertIn(("denylist", "ref.docx!word/document.xml"), self.kinds(findings))

    def test_utf16_xml_split_runs_are_detected(self):
        xml = "<w:r><w:t>Hidden</w:t></w:r><w:r><w:t>Person</w:t></w:r>".encode("utf-16")
        findings = self.scan(zipped({"word/document.xml": xml}), "wide.docx")
        self.assertIn(("denylist", "wide.docx!word/document.xml"), self.kinds(findings))

    def test_tar_link_and_directory_names_are_checked(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            link = tarfile.TarInfo(".env")
            link.type, link.linkname = tarfile.SYMTYPE, "/etc/" + TERM
            archive.addfile(link)
            folder = tarfile.TarInfo(TERM + "-notes")
            folder.type = tarfile.DIRTYPE
            archive.addfile(folder)
        findings = self.scan(buffer.getvalue(), "links.tar")
        kinds = {f["kind"] for f in findings}
        self.assertIn(("credential-file", "links.tar!.env"), self.kinds(findings))
        self.assertIn("denylist", kinds)
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_pdf_header_does_not_hide_binary_review(self):
        findings = self.scan(b"%PDF-\0not really a pdf", "document.bin")
        self.assertIn(("binary-review", "document.bin"), self.kinds(findings))
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_pdf_content_requires_manual_review_under_any_name(self):
        text = b"BT (" + b"x" * 290 + b") Tj ET"
        compressor = zlib.compressobj(0)
        stream = compressor.compress(text) + compressor.flush()
        pdf = (b"%PDF-1.4\n1 0 obj << /Length " + str(len(stream)).encode()
               + b" /Filter /FlateDecode >> stream\n" + stream + b"\nendstream endobj\n%%EOF\n")
        self.assertNotIn(b"\0", pdf)
        for name in ("paper.dat", "paper"):
            findings = self.scan(pdf, name)
            self.assertIn(("manual-review", name), self.kinds(findings))
            self.assertEqual(self.outcome(findings)["outcome"], "INCOMPLETE")

    def test_directory_entries_count_toward_member_limit(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for i in range(rc.ARCHIVE_MAX_MEMBERS + 1):
                archive.writestr(zipfile.ZipInfo(f"d{i}/", date_time=ZIP_DATE_TIME), b"")
        findings = self.scan(buffer.getvalue(), "dirs.zip")
        self.assertIn(("archive-limit", "dirs.zip"), self.kinds(findings))
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            for i in range(rc.ARCHIVE_MAX_MEMBERS + 1):
                info = tarfile.TarInfo(f"l{i}")
                info.type, info.linkname = tarfile.SYMTYPE, "x"
                archive.addfile(info)
        findings = self.scan(buffer.getvalue(), "links.tar")
        self.assertIn(("archive-limit", "links.tar"), self.kinds(findings))

    def test_zip_bomb_is_incomplete_archive_limit(self):
        findings = self.scan(bomb(rc.ARCHIVE_MAX_BYTES + (1 << 20)), "bomb.zip")
        self.assertIn(("archive-limit", "bomb.zip"), self.kinds(findings))
        self.assertNotIn("binary-review", {f["kind"] for f in findings})
        result = self.outcome(findings)
        self.assertEqual(result["outcome"], "INCOMPLETE")
        self.assertIn("archive-limit", result["reasons"])

    def test_gzip_bomb_is_incomplete_archive_limit(self):
        raw = gzip.compress(b"0" * (rc.ARCHIVE_MAX_BYTES + 1), mtime=0)
        findings = self.scan(raw, "bomb.gz")
        self.assertIn(("archive-limit", "bomb.gz"), self.kinds(findings))
        self.assertEqual(self.outcome(findings)["outcome"], "INCOMPLETE")

    def test_nesting_beyond_depth_limit_is_incomplete(self):
        raw = b"public\n"
        for _ in range(rc.ARCHIVE_MAX_DEPTH + 1):
            raw = zipped({"layer.zip": raw})
        findings = self.scan(raw, "nested.zip")
        self.assertIn("archive-limit", {f["kind"] for f in findings})
        self.assertEqual(self.outcome(findings)["outcome"], "INCOMPLETE")

    def test_nested_zip_compressed_bytes_do_not_produce_false_ipv6(self):
        raw = b"public\n"
        for _ in range(rc.ARCHIVE_MAX_DEPTH + 1):
            raw = zipped({"layer.zip": raw}, date_time=(2026, 11, 24, 2, 25, 14))
        self.assertIn(b"::5", raw)
        findings = self.scan(raw, "nested.zip")
        self.assertEqual({f["kind"] for f in findings}, {"archive-limit"})
        self.assertEqual(self.outcome(findings)["outcome"], "INCOMPLETE")

    def test_zip_member_content_ipv6_still_fails(self):
        raw = zipped({"config.txt": b"peer = fd12::1\n"})
        findings = self.scan(raw, "bundle.zip")
        self.assertIn(("ipv6", "bundle.zip!config.txt"), self.kinds(findings))
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_zip_member_name_ipv6_still_fails(self):
        raw = zipped({"fd12::1/notes.txt": b"public\n"})
        findings = self.scan(raw, "bundle.zip")
        ipv6 = [f for f in findings if f["kind"] == "ipv6"]
        self.assertTrue(ipv6)
        self.assertEqual({f["fingerprint"] for f in ipv6}, {rc.fingerprint("fd12::1")})
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_zip_and_gzip_metadata_ipv6_still_fails(self):
        # ZIP archive comment, member comment, and member extra metadata
        for label, build in (
            ("archive-comment", lambda zf, info: setattr(zf, "comment", b"host fd12::1")),
            ("member-comment", lambda zf, info: setattr(info, "comment", b"host fd12::2")),
            ("member-extra", lambda zf, info: setattr(info, "extra", b"host fd12::3")),
        ):
            with self.subTest(case=label):
                buffer = io.BytesIO()
                with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
                    info = zipfile.ZipInfo("a.txt", date_time=ZIP_DATE_TIME)
                    build(zf, info)
                    zf.writestr(info, b"public\n", compress_type=zf.compression)
                findings = self.scan(buffer.getvalue(), "meta.zip")
                self.assertIn("ipv6", {f["kind"] for f in findings})
                self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

        # GZIP FNAME, FCOMMENT, and FEXTRA header metadata
        body = gzip.compress(b"public\n", mtime=0)[10:]
        for label, flags, header_extra in (
            ("gzip-fname", 0x08, b"fd12::4.log\0"),
            ("gzip-fcomment", 0x10, b"owner fd12::5\0"),
            ("gzip-fextra", 0x04, (len(b"fd12::6")).to_bytes(2, "little") + b"fd12::6"),
        ):
            with self.subTest(case=label):
                raw = bytes([0x1F, 0x8B, 8, flags, 0, 0, 0, 0, 0, 255]) + header_extra + body
                findings = self.scan(raw, "meta.gz")
                self.assertIn(("ipv6", "meta.gz!metadata"), self.kinds(findings))
                self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_unreadable_zip_member_and_corrupt_zip_never_pass(self):
        # Encrypted member with private IPv6 in its member name and comment
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            info = zipfile.ZipInfo("fd12::7.txt", date_time=ZIP_DATE_TIME)
            info.comment = b"host fd12::8"
            archive.writestr(info, b"public")
        encrypted = bytearray(buffer.getvalue())
        encrypted[6] |= 1
        central = encrypted.find(b"PK\x01\x02")
        encrypted[central + 8] |= 1
        findings = self.scan(bytes(encrypted), "locked.zip")
        self.assertIn(("binary-review", "locked.zip"), self.kinds(findings))
        self.assertEqual({f["fingerprint"] for f in findings if f["kind"] == "ipv6"},
                         {rc.fingerprint("fd12::7"), rc.fingerprint("fd12::8")})
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

        # Fake ZIP header prefixing plaintext IPv6 must still scan raw bytes
        fake = b"PK\x03\x04host = fd12::9\n"
        findings = self.scan(fake, "fake.zip")
        self.assertIn(("ipv6", "fake.zip"), self.kinds(findings))
        self.assertIn(("binary-review", "fake.zip"), self.kinds(findings))
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

        # Unsupported compression method (Deflate64, method 9) with plaintext IPv6 still fails with ipv6 fingerprint
        def method9_zip(payload: bytes) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
                zf.writestr(zipfile.ZipInfo("secret.txt", date_time=ZIP_DATE_TIME), payload)
            patched = bytearray(buf.getvalue())
            struct.pack_into("<H", patched, 8, 9)
            cd_pos = patched.find(b"PK\x01\x02")
            struct.pack_into("<H", patched, cd_pos + 10, 9)
            return bytes(patched)

        raw_ipv6 = method9_zip(b"peer = fd00::5\n")
        with zipfile.ZipFile(io.BytesIO(raw_ipv6)) as zf:
            self.assertEqual(zf.infolist()[0].compress_type, 9)
            with self.assertRaises(NotImplementedError):
                zf.read("secret.txt")
        findings = self.scan(raw_ipv6, "method9.zip")
        self.assertIn(rc.fingerprint("fd00::5"), {f["fingerprint"] for f in findings if f["kind"] == "ipv6"})
        self.assertIn(("unreadable", "method9.zip!secret.txt"), self.kinds(findings))
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

        # Unreadable method-9 member with clean bytes must be at least INCOMPLETE (never PASS), even without binary-review
        raw_clean = method9_zip(b"public\n")
        findings = self.scan(raw_clean, "method9-clean.zip")
        self.assertIn(("unreadable", "method9-clean.zip!secret.txt"), self.kinds(findings))
        self.assertIn(self.outcome(findings)["outcome"], {"FAIL", "INCOMPLETE"})
        without_binary = [f for f in findings if f["kind"] != "binary-review"]
        self.assertEqual(self.outcome(without_binary)["outcome"], "INCOMPLETE")

    def test_zip_prefix_gap_local_header_and_trailing_ipv6_still_fail(self):
        # 1. ZIP with private IPv6 in prefix bytes (both PK\x03\x04-prefixed and plain-prefixed)
        for prefix, addr in ((b"PK\x03\x04prefix fd12::10\n", "fd12::10"), (b"prefix fd12::11\n", "fd12::11")):
            with self.subTest(case="zip-prefix", addr=addr):
                raw = prefix + zipped({"a.txt": b"public\n"})
                with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                    self.assertEqual(zf.read("a.txt"), b"public\n")
                findings = self.scan(raw, "prefixed.zip")
                self.assertIn(rc.fingerprint(addr), {f["fingerprint"] for f in findings if f["kind"] == "ipv6"})
                self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

        # 2. ZIP with private IPv6 in a gap between members
        with self.subTest(case="zip-gap"):
            base = zipped({"a.txt": b"one\n", "b.txt": b"two\n"})
            with zipfile.ZipFile(io.BytesIO(base)) as zf:
                infos = zf.infolist()
                offset2 = infos[1].header_offset
                cd_offset = zf.start_dir
            gap = b"gap fd12::12\n"
            eocd_offset = base.rfind(b"PK\x05\x06")
            cd = bytearray(base[cd_offset:eocd_offset])
            cd_entry2 = cd.find(b"PK\x01\x02", 4)
            struct.pack_into("<I", cd, cd_entry2 + 42, offset2 + len(gap))
            eocd = bytearray(base[eocd_offset:])
            struct.pack_into("<I", eocd, 16, cd_offset + len(gap))
            gapped = base[:offset2] + gap + base[offset2:cd_offset] + bytes(cd) + bytes(eocd)
            with zipfile.ZipFile(io.BytesIO(gapped)) as zf:
                self.assertEqual((zf.read("a.txt"), zf.read("b.txt")), (b"one\n", b"two\n"))
            findings = self.scan(gapped, "gapped.zip")
            self.assertIn(rc.fingerprint("fd12::12"), {f["fingerprint"] for f in findings if f["kind"] == "ipv6"})
            self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

        # 3. ZIP with private IPv6 in a local-header-only filename (central directory has clean name)
        with self.subTest(case="zip-local-header-name"):
            base = bytearray(zipped({"fd12::13.txt": b"public\n"}))
            cd_pos = base.find(b"PK\x01\x02")
            cd_name = base.find(b"fd12::13.txt", cd_pos)
            self.assertGreater(cd_name, cd_pos)
            base[cd_name:cd_name + 12] = b"clean_00.txt"
            local_only = bytes(base)
            with zipfile.ZipFile(io.BytesIO(local_only)) as zf:
                self.assertEqual(zf.namelist(), ["clean_00.txt"])
                with self.assertRaises(zipfile.BadZipFile):
                    zf.read("clean_00.txt")
            findings = self.scan(local_only, "local-header.zip")
            self.assertIn(rc.fingerprint("fd12::13"), {f["fingerprint"] for f in findings if f["kind"] == "ipv6"})
            self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

        # 4. ZIP with private IPv6 after EOCD
        with self.subTest(case="zip-after-eocd"):
            raw = zipped({"a.txt": b"public\n"}) + b"trailing fd12::14\n"
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                self.assertEqual(zf.read("a.txt"), b"public\n")
            findings = self.scan(raw, "trailing.zip")
            self.assertIn(rc.fingerprint("fd12::14"), {f["fingerprint"] for f in findings if f["kind"] == "ipv6"})
            self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_gzip_trailing_bytes_and_second_member_fname_ipv6_still_fail(self):
        # 5. GZIP with private IPv6 in trailing bytes
        with self.subTest(case="gzip-trailing"):
            raw = gzip.compress(b"public\n", mtime=0) + b"trailing fd12::15\n"
            findings = self.scan(raw, "trailing.gz")
            self.assertIn(rc.fingerprint("fd12::15"), {f["fingerprint"] for f in findings if f["kind"] == "ipv6"})
            self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

        # 6. Two-member GZIP whose second FNAME holds a private IPv6 address
        with self.subTest(case="gzip-second-member-fname"):
            member1 = gzip.compress(b"first\n", mtime=0)
            body2 = gzip.compress(b"second\n", mtime=0)[10:]
            member2 = bytes([0x1F, 0x8B, 8, 0x08, 0, 0, 0, 0, 0, 255]) + b"fd12::16.log\0" + body2
            raw = member1 + member2
            self.assertEqual(gzip.decompress(raw), b"first\nsecond\n")
            findings = self.scan(raw, "two-member.gz")
            self.assertIn(rc.fingerprint("fd12::16"), {f["fingerprint"] for f in findings if f["kind"] == "ipv6"})
            self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_too_many_members_is_incomplete(self):
        raw = zipped({f"m{i}.txt": b"" for i in range(rc.ARCHIVE_MAX_MEMBERS + 1)})
        findings = self.scan(raw, "many.zip")
        self.assertIn(("archive-limit", "many.zip"), self.kinds(findings))

    def test_undecodable_content_needs_binary_review_regardless_of_suffix(self):
        cbor = bytes.fromhex("83 f5 f4 f6")
        for raw, path in ((cbor, "flags.cbor"), (cbor, "sample.bin"), (cbor, "photo.jpg"),
                          (b"\xff\xfe\x01", "truncated.txt")):
            with self.subTest(path=path):
                findings = self.scan(raw, path)
                self.assertEqual([f["path"] for f in findings if f["kind"] == "binary-review"], [path])

    def test_supported_text_decodings_do_not_need_binary_review(self):
        for encoding in ("utf-8", "utf-16"):
            with self.subTest(encoding=encoding):
                self.assertEqual(self.scan("Résumé \ufffd\n".encode(encoding), "notes"), [])

    def test_extensionless_opaque_file_blocks_release(self):
        findings = self.scan(b"opaque\xffpayload", "assets/model")
        self.assertIn(("binary-review", "assets/model"), self.kinds(findings))
        self.assertEqual(self.outcome(findings)["outcome"], "FAIL")

    def test_unopenable_formats_keep_binary_review(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(zipfile.ZipInfo("x.txt", date_time=ZIP_DATE_TIME), b"public")
        encrypted = bytearray(buffer.getvalue())
        encrypted[6] |= 1
        central = encrypted.find(b"PK\x01\x02")
        encrypted[central + 8] |= 1
        for raw, path in ((b"binary\0bytes", "archive.zip"), (b"7z\xbc\xaf\x27\x1c\0\0", "a.7z"),
                          (b"PK\x03\x04truncated\0", "broken.zip"), (bytes(encrypted), "locked.zip"),
                          (b"PK\x03\x04truncated", "broken.docx"), (b"\x1f\x8bnot gzip", "notes.txt")):
            with self.subTest(path=path):
                findings = self.scan(raw, path)
                self.assertIn(("binary-review", path), self.kinds(findings))
                self.assertEqual(self.outcome(findings)["outcome"], "FAIL")


if __name__ == "__main__":
    unittest.main()
