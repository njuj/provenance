"""Hostile archives, hostile registry and GitHub answers, the token, terminal output and verdict quality
(0.3.0). Every fixture is synthetic and built in memory: bombs are zeros, "payloads" are inert strings,
and the only network is the local fake npm / PyPI / GitHub in fakeworld.py."""

import base64
import gzip
import io
import json
import os
import re
import struct
import subprocess
import sys
import tarfile
import threading
import time
import tracemalloc
import unittest
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fakeworld import World, fulcio_cert  # noqa: E402
from provenance import attest, cli, compare, net, registry, source, sourcemap  # noqa: E402
from provenance.capabilities import capabilities  # noqa: E402

LIB = "module.exports = 1;\n"
PAYLOAD = "require('child_process').exec(Buffer.from('ZWNobyBoaQ==', 'base64').toString());\n"   # "echo hi", never run


def tar_of(entries, gz=True) -> bytes:
    """entries: (name, data or link target, tar type)"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            else:
                info.linkname = data
                tf.addfile(info)
    return gzip.compress(buf.getvalue()) if gz else buf.getvalue()


def zeros_bomb(mb: int) -> bytes:
    """A .tar.gz holding one entry of `mb` MB of zeros, compressed 1 MB at a time so the test stays small."""
    c = zlib.compressobj(9, zlib.DEFLATED, 31)
    info = tarfile.TarInfo("package/zeros.bin")
    info.size = mb << 20
    parts = [c.compress(info.tobuf())] + [c.compress(bytes(1 << 20)) for _ in range(mb)]
    return b"".join(parts) + c.flush()


def zip_of_zeros(count: int, mb: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(count):
            z.writestr(f"pkg/z{i}.bin", bytes(mb << 20))
    return buf.getvalue()


def check(spec):
    rel = registry.fetch(spec)
    src, tried = source.locate(rel)
    return compare.compare(rel, src, tried)


def kinds(rep, worst="high"):
    return sorted((f.severity, f.kind) for f in rep.findings if compare.RANK[f.severity] <= compare.RANK[worst])


class WithWorld(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.addCleanup(self.w.close)

    def raw_npm(self, name, entries, repo_files=None):
        """An npm release whose tarball is exactly `entries` (names as written, including the package/ folder)."""
        self.w.repo("acme/pkg", "v1.0.0", repo_files or {"index.js": LIB, "package.json": json.dumps({"name": name})})
        self.w.npm(name, "1.0.0", {"index.js": LIB})
        self.w.routes[f"/{name}/-/{name}-1.0.0.tgz"] = (200, tar_of(entries))


# ── archives ─────────────────────────────────────────────────────────────────
class Archives(unittest.TestCase):
    def test_a_gzip_bomb_is_refused_without_being_held_in_memory(self):
        bomb = zeros_bomb(48)
        with mock.patch.object(net, "MAX_UNPACKED", 16 << 20):
            tracemalloc.start()
            with self.assertRaisesRegex(net.BadArchive, "unpacks to more than 16 MB"):
                net.untar(bomb)
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
        self.assertLess(peak, 8 << 20)

    def test_too_many_entries_is_refused(self):
        entries = [(f"package/f{i}", b"", tarfile.REGTYPE) for i in range(150)]
        with mock.patch.object(net, "MAX_MEMBERS", 100):
            with self.assertRaisesRegex(net.BadArchive, "more than 100 entries"):
                net.untar(tar_of(entries))

    def test_paths_are_read_the_way_an_installer_writes_them(self):
        notes = []
        files = net.untar(tar_of([
            ("package/index.js", b"clean", tarfile.REGTYPE),
            ("package//index.js", b"second", tarfile.REGTYPE),      # an installer writes this over index.js
            ("package/./lib.js", b"lib", tarfile.REGTYPE),
            ("package/../../etc/passwd", b"x", tarfile.REGTYPE),    # installers refuse it
            ("package/link", "/etc/passwd", tarfile.SYMTYPE),
            ("package/hard", "package/index.js", tarfile.LNKTYPE),
            ("package/dev", "", tarfile.CHRTYPE),
            ("package/fifo", "", tarfile.FIFOTYPE),
        ]), notes=notes)
        self.assertEqual(files, {"index.js": b"second", "lib.js": b"lib"})
        self.assertEqual(sorted(notes), [("index.js", "duplicate"), ("package/../../etc/passwd", "outside")])

    def test_an_oversized_entry_is_noted_not_dropped_silently(self):
        notes = []
        with mock.patch.object(net, "MAX_FILE", 1000):
            files = net.untar(tar_of([("package/big.js", b"x" * 2000, tarfile.REGTYPE), ("package/a.js", b"a", tarfile.REGTYPE)]), notes=notes)
        self.assertEqual(files, {"a.js": b"a"})
        self.assertEqual(notes, [("big.js", "too-large")])

    def test_a_damaged_archive_is_a_fetch_error_not_a_crash(self):
        good = tar_of([("package/a.js", b"a" * 5000, tarfile.REGTYPE)])
        for bad in (good[: len(good) // 2], b"\x1f\x8b" + os.urandom(200), b"PK\x03\x04" + os.urandom(100)):
            with self.assertRaises(net.FetchError):
                net.untar(bad)
        with self.assertRaises(net.FetchError):
            net.unzip(b"PK\x03\x04" + os.urandom(100))

    def test_zip_paths_are_read_the_way_an_installer_writes_them(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name in ("pkg/a.py", "pkg//a.py", "./pkg/b.py", "pkg\\c.py", "/abs.py", "../up.py"):
                z.writestr(name, "x")
        notes = []
        self.assertEqual(sorted(net.unzip(buf.getvalue(), notes=notes)), ["abs.py", "pkg/a.py", "pkg/b.py", "pkg/c.py"])
        self.assertIn(("pkg/a.py", "duplicate"), notes)

    def test_a_zip_bomb_is_refused(self):
        with mock.patch.object(net, "MAX_UNPACKED", 16 << 20):
            with self.assertRaisesRegex(net.BadArchive, "unpacks to more than"):
                net.unzip(zip_of_zeros(8, 4))

    def test_a_zip_entry_list_is_measured_before_it_is_read(self):
        with mock.patch.object(net, "MAX_ZIP_INDEX", 100):
            with self.assertRaisesRegex(net.BadArchive, "list of entries"):
                net.unzip(zip_of_zeros(8, 1))

    def test_a_zip64_record_cannot_understate_the_entry_list(self):
        data = zip_of_zeros(8, 0)
        i = data.rfind(b"PK\x05\x06")
        count, size, offset = struct.unpack("<HII", data[i + 10:i + 20])
        record = struct.pack("<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0, count, count, size, offset)
        locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, i, 1)
        forged = data[:i] + record + locator + data[i:i + 12] + struct.pack("<I", 10) + data[i + 16:]   # classic record says 10 bytes
        with mock.patch.object(net, "MAX_ZIP_INDEX", 100):
            with self.assertRaisesRegex(net.BadArchive, "list of entries"):
                net.unzip(forged)


# ── what reaches the verdict from a hostile archive ─────────────────────────
class ArchiveVerdicts(WithWorld):
    def test_a_second_copy_of_a_file_cannot_hide_a_payload(self):
        self.raw_npm("dup", [("package/index.js", LIB.encode(), tarfile.REGTYPE),
                             ("package//index.js", PAYLOAD.encode(), tarfile.REGTYPE)])
        rep = check("dup")
        self.assertEqual(rep.verdict, "differs")
        self.assertIn(("medium", "archive"), kinds(rep, "medium"))
        self.assertIn(("critical", "changed"), kinds(rep))

    def test_a_code_file_too_large_to_check_is_never_a_match(self):
        with mock.patch.object(net, "MAX_FILE", 4000):
            self.raw_npm("big", [("package/index.js", LIB.encode(), tarfile.REGTYPE),
                                 ("package/payload.js", PAYLOAD.encode() + b" " * 5000, tarfile.REGTYPE),
                                 ("package/model.bin", bytes(5000), tarfile.REGTYPE)])
            rep = check("big")
        self.assertEqual(rep.verdict, "differs")
        f = {x.path: x for x in rep.findings}
        self.assertEqual((f["payload.js"].severity, f["payload.js"].kind), ("high", "not-checked"))
        self.assertEqual(f["model.bin"].severity, "info")

    def test_an_identical_file_over_4_mb_matches(self):
        big = "x = 1\n" * 800_000
        self.w.repo("acme/pylib", "v1.0.0", {"pylib/__init__.py": "", "pylib/table.py": big})
        self.w.pypi("pylib", "1.0.0", {"pylib/__init__.py": "", "pylib/table.py": big, "PKG-INFO": "x"})
        rep = check("pypi:pylib==1.0.0")
        self.assertEqual(rep.verdict, "matches")
        self.assertIn("pylib/table.py", rep.piles["identical"])

    GYP = "{'targets': [{'target_name': 'x', 'sources': ['<!(echo inert)']}]}"   # npm runs node-gyp on install
    PKG = json.dumps({"name": "gy"})

    def test_binding_gyp_added_at_publish_time(self):
        self.w.repo("acme/pkg", "v1.0.0", {"index.js": LIB, "package.json": self.PKG})
        self.w.npm("gy", "1.0.0", {"index.js": LIB, "package.json": self.PKG, "binding.gyp": self.GYP})
        rep = check("gy")
        self.assertEqual(kinds(rep), [("critical", "install-script")])
        self.assertIn("<!(echo inert)", rep.findings[0].evidence[0])

    def test_binding_gyp_found_anywhere_in_a_monorepo_is_identical(self):
        native = {f"native/n{i}/binding.gyp": self.GYP + " " * i for i in range(5)}
        self.w.repo("acme/pkg", "v1.0.0", {"index.js": LIB, "package.json": self.PKG, **native, "native/x/binding.gyp": self.GYP})
        self.w.npm("gy", "1.0.0", {"index.js": LIB, "package.json": self.PKG, "binding.gyp": self.GYP})
        self.assertEqual(kinds(check("gy"), "low"), [])


# ── the GitHub token and the network ─────────────────────────────────────────
class Network(WithWorld):
    def setUp(self):
        super().setUp()
        self.other = World()                                   # a second host
        self.addCleanup(self.other.close)
        net.NPM = net.PYPI = net.CODELOAD = net.GITHUB_API = self.w.url   # the second World pointed them at itself
        os.environ["GITHUB_TOKEN"] = "ghp_TEST_ONLY_NOT_A_REAL_TOKEN"
        self.addCleanup(os.environ.pop, "GITHUB_TOKEN", None)

    def test_the_token_is_sent_to_the_github_api(self):
        self.w.routes["/repos/a/b"] = (200, b'{"full_name": "a/b"}')
        registry.canonical("a/b")
        self.assertEqual(self.w.seen[-1], ("/repos/a/b", "Bearer ghp_TEST_ONLY_NOT_A_REAL_TOKEN"))

    def test_the_token_does_not_follow_a_redirect_to_another_host(self):
        self.w.routes["/repos/a/moved"] = (302, b"", {"Location": self.other.url + "/stolen"})
        registry.canonical("a/moved")
        self.assertEqual(self.other.seen, [("/stolen", None)])

    def test_the_token_is_not_sent_to_an_address_that_only_starts_like_the_api(self):
        net.GITHUB_API = self.other.url[:-1]                          # http://127.0.0.1:4 against http://127.0.0.1:4xxxx
        self.other.routes["/tarball"] = (200, b"x")
        net.get(self.other.url + "/tarball")
        self.assertEqual(self.other.seen[-1], ("/tarball", None))

    def test_a_local_file_address_is_refused(self):
        with self.assertRaisesRegex(net.FetchError, "not an http"):
            net.get(Path(__file__).resolve().as_uri())

    def test_a_redirect_to_another_scheme_is_refused(self):
        self.w.routes["/ftp"] = (302, b"", {"Location": "ftp://127.0.0.1/x"})
        with self.assertRaisesRegex(net.FetchError, "refused a redirect"):
            net.get(self.w.url + "/ftp")

    def test_a_server_that_drips_bytes_is_cut_off(self):
        class Drip(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "100000")
                self.end_headers()
                try:
                    for _ in range(100):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(0.1)
                except OSError:
                    pass

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Drip)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        started = time.monotonic()
        with mock.patch.object(net, "TIME_LIMIT", 1):
            with self.assertRaisesRegex(net.FetchError, "took longer than 1 s"):
                net.get(f"http://127.0.0.1:{srv.server_address[1]}/x")
        self.assertLess(time.monotonic() - started, 5)

    def test_archives_are_not_kept_for_the_whole_run(self):
        self.w.routes["/big"] = (200, bytes(net.CACHE_LIMIT + 1))
        self.w.routes["/small"] = (200, b"{}")
        net.get(self.w.url + "/big")
        net.get(self.w.url + "/small")
        self.assertEqual(list(net._cache), [self.w.url + "/small"])

    def test_a_repository_name_cannot_climb_out_of_repos(self):
        for url in ("https://github.com/../..", "../x", 5):
            self.assertIsNone(registry.github_repo(url), url)

    def test_a_tag_name_stays_one_path_segment(self):
        with self.assertRaises(net.FetchError):
            source.snapshot("acme/pkg", "v1.0.0?x=#y")
        self.assertEqual(self.w.seen[-1][0], "/acme/pkg/tar.gz/v1.0.0%3Fx%3D%23y")

    def test_a_tarball_address_with_control_characters_is_a_fetch_error(self):
        self.w.npm("q", "1.0.0", {"index.js": LIB})
        doc = json.loads(self.w.routes["/q"][1])
        doc["versions"]["1.0.0"]["dist"]["tarball"] = self.w.url + "/a b\r\nX: y.tgz"
        self.w.routes["/q"] = (200, json.dumps(doc).encode())
        with self.assertRaises(net.FetchError):
            registry.fetch("q")


class RateLimits(WithWorld):
    def test_a_renamed_repository_under_a_rate_limit_is_not_called_starjacking(self):
        limit = (403, b'{"message": "API rate limit exceeded"}')
        self.w.routes["/repos/Acme/old-name"] = limit
        self.w.routes["/repos/acme/pylib"] = limit
        self.w.repo("acme/pylib", "c" * 40, {"pylib/__init__.py": "x = 1\n"})
        self.w.pypi("pylib", "2.0.0", {"pylib/__init__.py": "x = 1\n"}, repo="Acme/old-name", built=("acme/pylib", "c" * 40, "refs/tags/v2.0.0"))
        rep = check("pypi:pylib==2.0.0")
        self.assertEqual(kinds(rep, "medium"), [("medium", "repository")])
        self.assertIn("could not be ruled out", rep.findings[0].detail)
        self.assertNotEqual(rep.verdict, "differs")

    def test_a_listed_tag_must_carry_the_same_version_numbers(self):
        self.w.routes["/repos/acme/tagz/tags"] = (200, json.dumps([{"name": "v11.0.0"}, 5, {"name": 7}, {"name": "v" + "9" * 5000}, {"name": "rel-1-0-0"}]).encode())
        self.w.repo("acme/tagz", "v11.0.0", {"index.js": "module.exports = 11;\n"})
        self.w.repo("acme/tagz", "rel-1-0-0", {"index.js": LIB})
        self.w.npm("tagz", "1.0.0", {"index.js": LIB}, repo="acme/tagz")
        self.assertEqual(check("tagz").source.ref, "rel-1-0-0")


# ── attestations ─────────────────────────────────────────────────────────────
class Attestations(WithWorld):
    PYLIB = {"pylib/__init__.py": "def hello():\n    return 'hi'\n", "PKG-INFO": "Name: pylib\n"}

    def test_an_npm_attestation_for_other_bytes_is_not_used(self):
        self.w.repo("acme/pkg", "b" * 40, {"index.js": LIB})
        self.w.repo("acme/pkg", "v1.0.0", {"index.js": LIB})
        self.w.npm("att", "1.0.0", {"index.js": LIB}, attested_commit="b" * 40)
        self.w.routes["/att/-/att-1.0.0.tgz"] = (200, tar_of([("package/index.js", LIB.encode(), tarfile.REGTYPE),
                                                              ("package/README.md", b"other bytes", tarfile.REGTYPE)]))
        rep = check("att")
        self.assertFalse(rep.release.attested)
        self.assertEqual(rep.source.ref, "v1.0.0")
        self.assertEqual(kinds(rep, "medium"), [("medium", "attestation")])
        self.assertEqual(rep.to_dict()["attestation"], "names-another-file")

    def test_a_pypi_attestation_for_other_bytes_is_not_used(self):
        self.w.repo("acme/pylib", "c" * 40, {"pylib/__init__.py": self.PYLIB["pylib/__init__.py"]})
        self.w.repo("acme/pylib", "v2.0.0", {"pylib/__init__.py": self.PYLIB["pylib/__init__.py"]})
        self.w.pypi("pylib", "2.0.0", self.PYLIB, built=("evil/other", "c" * 40, "refs/tags/v2.0.0"))
        self.w.routes["/files/pylib-2.0.0.tar.gz"] = (200, tar_of([("pylib-2.0.0/pylib/__init__.py", self.PYLIB["pylib/__init__.py"].encode(), tarfile.REGTYPE)]))
        rep = check("pypi:pylib==2.0.0")
        self.assertFalse(rep.release.attested)
        self.assertIsNone(rep.release.claimed)                  # an unbound attestation cannot claim starjacking either
        self.assertEqual(rep.release.attestation, "names-another-file")

    def test_a_matching_attestation_says_what_was_and_was_not_checked(self):
        self.w.repo("acme/pylib", "c" * 40, {"pylib/__init__.py": self.PYLIB["pylib/__init__.py"]})
        self.w.pypi("pylib", "2.0.0", self.PYLIB, built=("acme/pylib", "c" * 40, "refs/tags/v2.0.0"))
        rep = check("pypi:pylib==2.0.0")
        d = rep.to_dict()
        self.assertEqual((d["attestation"], d["signature_verified"], d["attested"]), ("matches-file", False, True))
        self.assertIn("not here", cli.render(rep, "low", lambda s, c: s))

    def test_an_npm_attestation_commit_must_be_a_commit_id(self):
        self.w.repo("acme/pkg", "v1.0.0", {"index.js": LIB})
        self.w.npm("att", "1.0.0", {"index.js": LIB}, attested_commit="../../x?y#z")
        self.assertIsNone(registry.fetch("att").commit)

    def test_a_certificate_commit_must_be_hex(self):
        self.assertIsNone(attest.from_certificate(fulcio_cert("acme/x", "g" * 40, "refs/tags/v1"), "t").commit)

    def test_hostile_attestation_documents_never_raise(self):
        for doc in (None, [], {"attestation_bundles": 5}, {"attestation_bundles": [5, {"publisher": 3, "attestations": {"a": 1}}]},
                    {"attestation_bundles": [{"attestations": [{"envelope": {"statement": base64.b64encode(b"[" * 50000).decode()}}]}]}):
            self.assertIsNone(attest.pypi_build(doc, b"data"))


# ── parsers that hostile text could make slow ────────────────────────────────
class Quadratic(unittest.TestCase):
    def fast(self, fn, seconds=2.0):
        started = time.perf_counter()
        fn()
        self.assertLess(time.perf_counter() - started, seconds)

    def test_python_file_of_blank_lines(self):
        self.fast(lambda: capabilities("\n" * 30_000 + "x", "a.py"))

    def test_javascript_line_of_imports(self):
        self.fast(lambda: capabilities(("import " + "a " * 10) * 8_000, "a.js"))

    def test_line_of_powershell_words(self):
        self.fast(lambda: capabilities("powershell " * 30_000, "a.js"))

    def test_a_long_certificate_oid_is_ignored(self):
        self.fast(lambda: self.assertEqual(attest.oid(b"\x2b" + b"\x81" * 200_000 + b"\x01"), ""))

    def test_a_long_source_map_value_is_rejected(self):
        with self.assertRaises(ValueError):
            sourcemap.vlq("h" * 200_000 + "A")

    def test_an_unterminated_source_map_value_maps_nothing(self):
        self.assertEqual(sourcemap.unmapped_text("abc", {"mappings": "g"}), "")

    def test_many_built_files_in_a_big_repository(self):
        idx = compare.Index({f"src/m{i}/file{i}.ts": b"" for i in range(100_000)}, "")
        self.fast(lambda: [compare._built(f"x{i}.js", idx) for i in range(300)], 1.0)
        self.assertTrue(compare._built("dist/file7.js", idx))

    def test_a_huge_changed_file_is_compared_by_lines(self):
        old = "\n".join(f"line {i}" for i in range(300_000))
        new = old + "\nfetch('https://203.0.113.9/')"
        added, n_add, _ = compare._diff(old, new)
        self.assertEqual((added, n_add), (["fetch('https://203.0.113.9/')"], 1))


# ── hostile answers through the command line ─────────────────────────────────
class HostileAnswers(WithWorld):
    def run_cli(self, *args):
        env = {**os.environ, "PROVENANCE_NPM": self.w.url, "PROVENANCE_PYPI": self.w.url, "PROVENANCE_CODELOAD": self.w.url,
               "PROVENANCE_GITHUB_API": self.w.url, "PYTHONIOENCODING": "utf-8"}
        return subprocess.run([sys.executable, "-m", "provenance", *args, "--no-color"], cwd=ROOT, env=env,
                              capture_output=True, text=True, encoding="utf-8")

    def test_one_bad_answer_does_not_end_the_run(self):
        self.w.repo("acme/pkg", "v1.0.0", {"index.js": LIB})
        self.w.npm("fine", "1.0.0", {"index.js": LIB})
        self.w.routes["/deep"] = (200, b"[" * 100_000 + b"]" * 100_000)
        self.w.routes["/listdoc"] = (200, b"[]")
        self.w.routes["/types"] = (200, json.dumps({"dist-tags": {"latest": "1"}, "versions": {"1": {"dist": {"tarball": 5}, "repository": 3}}}).encode())
        self.w.npm("badmap", "1.0.0", {"dist/index.js": LIB + "//# sourceMappingURL=index.js.map\n",
                                       "dist/index.js.map": json.dumps({"version": 3, "sources": [5, None], "sourcesContent": {}, "mappings": "g"})})
        r = self.run_cli("deep", "listdoc", "types", "badmap", "fine", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, "")
        out = json.loads(r.stdout)["packages"]
        self.assertEqual([("error" in p) for p in out], [True, True, True, False, False])
        self.assertEqual(out[-1]["verdict"], "matches")

    def test_all_failed_exits_2_never_1(self):
        self.w.routes["/listdoc"] = (200, b"[]")
        self.assertEqual(self.run_cli("listdoc").returncode, 2)


# ── output ───────────────────────────────────────────────────────────────────
class Output(WithWorld):
    def test_text_from_a_package_cannot_drive_the_terminal(self):
        name = "x\x1b]0;title\x07\x1b[2K\r   \u2714 MATCHES\n\u202eevil.js"
        pkg = json.dumps({"name": "inj", "scripts": {"postinstall": "node x.js\x1b[8m hidden\u2066"}})
        self.w.repo("acme/pkg", "v1.0.0", {"index.js": LIB})
        self.w.npm("inj", "1.0.0", {"index.js": LIB, name: "require('child_process').exec(atob('eA=='))\n", "package.json": pkg})
        text = cli.render(check("inj"), "low", lambda s, c: s)
        self.assertNotRegex(text, "[\x00-\x09\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
        self.assertNotIn("\n   \u2714 MATCHES", text)
        self.assertIn("\\x1b]0;title\\x07", text)
        self.assertIn("\\u202eevil.js", text)
        self.assertIn("\\u2066", text)

    def test_json_is_ascii_escaped(self):
        self.w.repo("acme/pkg", "v1.0.0", {"index.js": LIB})
        self.w.npm("inj", "1.0.0", {"index.js": LIB, "a\x1b[2K\u202e.js": "eval(atob(x))\n"})
        rep = check("inj")
        dumped = json.dumps({"packages": [rep.to_dict()]}, indent=2)    # what main() prints
        self.assertTrue(dumped.isascii())
        self.assertNotIn("\x1b", dumped)

    def test_source_files_hold_no_hidden_characters(self):
        hidden = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
        for p in list((ROOT / "provenance").glob("*.py")) + list((ROOT / "tests").glob("*.py")) + [ROOT / "README.md", ROOT / "CHANGELOG.md"]:
            if p.exists():
                self.assertIsNone(hidden.search(p.read_text(encoding="utf-8")), p.name)


if __name__ == "__main__":
    unittest.main()
