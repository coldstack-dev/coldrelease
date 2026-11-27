import errno
from functools import partial
import os
import random
from pathlib import Path
import re
import subprocess
import tempfile
import tracemalloc
import unittest
from unittest.mock import patch

import release_check as rc


def buffered_identity_terms(repo):
    """The pre-streaming algorithm, kept as the reference the streamed scan must equal."""
    terms = set()
    fields = rc.git(repo, "log", "--all", "--reflog", "--format=%an%x00%ae%x00%cn%x00%ce%x00").decode("utf-8", "replace").split("\0")
    for name, email in zip(fields[0::2], fields[1::2]):
        name, email = name.strip(), email.strip()
        if name.endswith("[bot]") or email.casefold().split("@")[0] in {"noreply", "no-reply"}:
            continue
        terms.add(name)
        if "@" in email and "noreply" not in email.casefold():
            terms.add(email)
    patches = rc.git(repo, "log", "--all", "--reflog", "-p", "-m", "--no-ext-diff", "--no-textconv", "--format=").decode("utf-8", "replace")
    for match in re.finditer(rc.PATTERNS["home-path"], patches):
        user = re.match(r"[\w.-]*", re.split(r"[\\/]+", match.group())[-1]).group().rstrip(".")
        folded_user = user.casefold()
        if folded_user in rc.SANDBOX_HOME_COMPONENTS and re.fullmatch(r"[\w.$})/\\]", patches[match.start() - 1:match.start()]):
            continue
        if re.search(r"[^\W\d_]", user) and folded_user not in rc.GENERIC_HOME_USERS:
            terms.add(user)
    export_identity = {value.casefold() for value in rc.EXPORT_IDENTITY}
    return tuple(sorted(term for term in terms if len(term) >= 3 and "�" not in term and term.casefold() not in export_identity))


class HistoryStreamingTests(unittest.TestCase):
    def setUp(self):
        tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(tempdir.cleanup)
        self.repo = Path(tempdir.name) / "repo"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Streaming Fixture")
        self.git("config", "user.email", "streaming@example.invalid")
        self.popens = []
        real_popen = subprocess.Popen

        def recording_popen(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            self.popens.append(process)
            return process
        recorder = patch.object(rc.subprocess, "Popen", recording_popen)
        recorder.start()
        self.addCleanup(recorder.stop)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True).stdout.decode().strip()

    def commit(self, name, data, message):
        (self.repo / name).write_bytes(data)
        self.git("add", "--", name)
        self.git("commit", "-q", "-m", message)

    def assert_reaped(self):
        self.assertTrue(self.popens)
        self.assertTrue(all(process.returncode is not None for process in self.popens))

    def test_streamed_terms_equal_buffered_terms(self):
        self.commit("a.txt", b"/home/zorvek/src\n/Users/Quenbe/x\nC:\\Users\\Varnet\\y\n", "Paths")
        self.commit("b.txt", b'root="$root/home/tmp"\n/home/tmp/x\nx/home/cache\n/home/config\r\n', "Sandbox")
        self.commit("c.txt", b"bad \xff\xfe/home/mixed\xc3\n/home/caf\xc3\xa9-dev/ok\n", "Bytes")
        self.commit("spilled.txt", b"/home/" + b"y" * 100_000 + b"/x\n/home/" + b"7" * 100_000 + b"/x\n", "Spilled users")
        self.commit("e.min.js", b"x=1;" * 300 + b"\xe2\x82\xac/home/longline\xc3\xa9/a;C://Users\\winline/b;" * 50 + b"/Users/lastone", "One line")
        self.git("checkout", "-q", "-b", "side", "HEAD~1")
        self.commit("d.txt", b"/home/sidebranch/a\n", "Side")
        self.git("checkout", "-q", "main")
        self.git("-c", "user.name=Merge Person", "-c", "user.email=merger@example.invalid", "merge", "-q", "--no-ff", "side", "-m", "Merge")
        self.git("rm", "-q", "a.txt")
        self.git("commit", "-q", "-m", "Drop")

        expected = buffered_identity_terms(self.repo)
        self.assertEqual(rc.source_identity_terms(self.repo), expected)
        for size, limit in ((1, 0), (7, 3), (64, 16)):
            with (self.subTest(size=size, limit=limit),
                  patch.object(rc, "git_stream", partial(rc.git_stream, size=size)),
                  patch.object(rc, "home_path_users", partial(rc.home_path_users, limit=limit))):
                self.assertEqual(rc.source_identity_terms(self.repo), expected)
        self.assertTrue({"zorvek", "Quenbe", "Varnet", "config", "sidebranch", "café-dev", "longlineé", "winline", "lastone", "y" * 100_000} <= set(expected))
        self.assertNotIn("cache", expected)
        self.assert_reaped()

    def test_multi_megabyte_history_scans_in_bounded_memory(self):
        line = b"/home/" + b"a" * 120 + b"\n"
        self.commit("big.txt", line * (24 * 1024 * 1024 // len(line)) + b"/home/deepinside/x\n", "Large")
        tracemalloc.start()
        try:
            terms = rc.source_identity_terms(self.repo)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertIn("deepinside", terms)
        self.assertLess(peak, 8 * 1024 * 1024)
        self.assert_reaped()

    def test_single_line_multi_megabyte_patch_scans_in_bounded_memory(self):
        run = "q1w2€3r4/".encode() * 4096
        middle = run * (12 * 1024 * 1024 // len(run))
        self.commit("bundle.min.js", middle + b"/home/deepinside/x" + middle, "Single line")
        tracemalloc.start()
        try:
            terms = rc.source_identity_terms(self.repo)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertIn("deepinside", terms)
        self.assertLess(peak, 8 * 1024 * 1024)
        self.assert_reaped()

    def test_open_match_across_megabytes_scans_in_bounded_memory(self):
        self.commit("probe.min.js", b"/home/streamprobe!" + b"x" * (24 << 20) + b" /home/afterprobe/y", "Open match")
        self.commit("windows.txt", b"C:" + b"/" * (8 << 20) + b"Users/winprobe/z", "Separator run")
        expected = buffered_identity_terms(self.repo)
        tracemalloc.start()
        try:
            terms = rc.source_identity_terms(self.repo)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(terms, expected)
        self.assertTrue({"streamprobe", "afterprobe", "winprobe"} <= set(terms))
        self.assertLess(peak, 8 * 1024 * 1024)
        self.assert_reaped()

    def test_unterminated_user_across_megabytes_scans_in_bounded_memory(self):
        self.commit("reset.min.js", b"/home/" + b"x" * (24 << 20) + b"\\tailuser/z", "Backslash reset")
        self.commit("digits.min.js", b"/home/" + b"0" * (24 << 20) + b"/z", "Letterless user")
        expected = buffered_identity_terms(self.repo)
        tracemalloc.start()
        try:
            terms = rc.source_identity_terms(self.repo)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(terms, expected)
        self.assertIn("tailuser", terms)
        self.assertLess(peak, 8 * 1024 * 1024)
        self.assert_reaped()

    def test_long_users_are_exact_terms(self):
        self.commit("sharp.txt", "/home/{}/x\n".format("a" * 255 + "ß1").encode(), "Sharp s")
        self.commit("long.txt", "/home/{}/x\n".format("a" * 256 + "1").encode(), "Long user")
        self.assertEqual(rc.source_identity_terms(self.repo), buffered_identity_terms(self.repo))
        terms = rc.export_terms(["a" * 255 + "ss", "a" * 256], self.repo)
        self.assertTrue({"a" * 255 + "ß1", "a" * 256 + "1"} <= set(terms))

    def test_failed_stream_closes_spilled_user(self):
        spills = self.recorded_spills()

        def failing_blocks():
            yield b"/home/" + b"x" * (1 << 18)
            raise rc.AuditError("git-read-failed")
        with self.assertRaises(rc.AuditError):
            list(rc.home_path_users(failing_blocks()))
        self.assertTrue(spills)
        self.assertTrue(all(spill.closed for spill in spills))

    def recorded_spills(self, fail_writes=False):
        spills = []
        real_temporary_file = tempfile.TemporaryFile

        def no_space(text):
            raise OSError(errno.ENOSPC, "No space left on device")

        def recording_temporary_file(*args, **kwargs):
            spills.append(real_temporary_file(*args, **kwargs))
            if fail_writes:
                spills[-1].write = no_space
            return spills[-1]
        recorder = patch.object(rc.tempfile, "TemporaryFile", recording_temporary_file)
        recorder.start()
        self.addCleanup(recorder.stop)
        return spills

    def test_trailing_dots_across_megabytes_never_spill(self):
        self.commit("dots.min.js", b"/home/alice" + b"." * (24 << 20) + b"/z", "Trailing dots")
        spills = self.recorded_spills()
        tracemalloc.start()
        try:
            terms = rc.source_identity_terms(self.repo)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertIn("alice", terms)
        self.assertEqual(spills, [])
        self.assertLess(peak, 8 * 1024 * 1024)

    def test_failed_spill_write_closes_the_file(self):
        spills = self.recorded_spills(fail_writes=True)
        try:
            list(rc.home_path_users([b"/home/" + b"x" * (1 << 18), b"/z"]))
        except OSError:
            self.assertTrue(spills)
            self.assertTrue(all(spill.closed for spill in spills))
        else:
            self.fail("the failed spill write did not raise")

    def test_failed_spill_write_reaps_git_before_the_caller_sees_it(self):
        self.commit("spill.txt", b"/home/" + b"x" * (1 << 20) + b"/z\n" + b"y\n" * 1_000_000, "Spill")
        spills = self.recorded_spills(fail_writes=True)
        try:
            rc.source_identity_terms(self.repo)
        except OSError:
            self.assertTrue(spills)
            self.assertTrue(all(spill.closed for spill in spills))
            self.assert_reaped()
            self.assertTrue(all(process.stdout.closed for process in self.popens))
        else:
            self.fail("the failed spill write did not raise")

    def test_users_split_anywhere_equal_whole_text_matches(self):
        pieces = ["/", "\\", ":", "C", "h", "o", "m", "e", "U", "s", "r", "a", ".", "$", "!", " ", "\n", '"', "é", "€",
                  "/home/", "/Users/", "C:\\Users\\", "C://Users/", "\x85", "////", "\\\\\\", "xxxxxxxx", "0", "_", "..", "......"]
        rng = random.Random(258)
        for _ in range(3000):
            raw = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 80))).encode()
            cut = rng.randint(0, len(raw))
            raw = raw[:cut] + rng.choice([b"", b"\xff", b"\xc3", b"\xe2\x82", b"\xf0\x9f\x98"]) + raw[cut:]
            whole = raw.decode("utf-8", "replace")
            users = [(whole[m.start() - 1:m.start()], re.match(r"[\w.-]*", re.split(r"[\\/]+", m.group())[-1]).group().rstrip("."))
                     for m in rc.HOME_PATH.finditer(whole)]
            expected = [(preceding, user if re.search(r"[^\W\d_]", user) else "") for preceding, user in users]
            size = rng.randint(1, 9)
            blocks = (raw[i:i + size] for i in range(0, len(raw), size))
            with patch.object(rc, "HOME_USER_SPILL", rng.randint(0, 12)):
                self.assertEqual(list(rc.home_path_users(blocks, limit=rng.randint(0, 6))), expected, raw)

    def test_git_failure_mid_stream_fails_closed(self):
        self.commit("old.txt", b"/home/olduser/x\n", "Old")
        missing = self.git("rev-parse", "HEAD:old.txt")
        self.commit("new.txt", b"/home/newuser/x\n" * 2000, "New")
        os.remove(self.repo / ".git" / "objects" / missing[:2] / missing[2:])
        with self.assertRaises(rc.AuditError) as caught:
            rc.source_identity_terms(self.repo)
        self.assertEqual(caught.exception.args[0], "git-read-failed")
        self.assert_reaped()
        self.assertNotEqual(self.popens[-1].returncode, 0)

    def test_abandoned_stream_kills_and_reaps_git(self):
        self.commit("big.txt", b"x\n" * 1_000_000, "Large")
        blocks = rc.git_stream(self.repo, "log", "-p", "--format=", size=4096)
        self.assertEqual(len(next(blocks)), 4096)
        blocks.close()
        self.assert_reaped()
