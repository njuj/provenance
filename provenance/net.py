"""HTTP and archives: fetching registry metadata, package files and source snapshots, and unpacking
them in memory. Endpoints can be pointed elsewhere (a mirror, or the test suite's local server).

Everything here is untrusted: registry answers, archives and redirects are bounded in size, time and
count, nothing is ever written to disk or run, and the GitHub token only goes to the GitHub API."""

from __future__ import annotations

import gzip
import http.client
import io
import json
import os
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
import zlib
from urllib.parse import urlsplit

from . import __version__

NPM = os.environ.get("PROVENANCE_NPM", "https://registry.npmjs.org")
PYPI = os.environ.get("PROVENANCE_PYPI", "https://pypi.org")
CODELOAD = os.environ.get("PROVENANCE_CODELOAD", "https://codeload.github.com")
GITHUB_API = os.environ.get("PROVENANCE_GITHUB_API", "https://api.github.com")

MAX_DOWNLOAD = 200 << 20        # one download
MAX_FILE = 20 << 20             # one file inside an archive
MAX_UNPACKED = 1 << 30          # everything one archive unpacks to (the largest real repository seen: 275 MB)
MAX_MEMBERS = 500_000           # entries in one archive (webpack's repository: 160,000)
MAX_ZIP_INDEX = 16 << 20        # a zip's central directory, read whole before any entry (about 300,000 entries)
TIME_LIMIT = 300                # seconds for one download, however slowly the server sends it
CACHE_LIMIT = 1 << 20           # answers kept for reuse within a run: metadata, not archives


class FetchError(Exception):
    def __init__(self, url: str, status: int | None, msg: str = ""):
        super().__init__(f"{url}: {status or ''} {msg}".strip())
        self.url, self.status = url, status


class BadArchive(FetchError):
    """An archive that cannot be read, or is larger than any real package or repository."""

    def __init__(self, msg: str):
        super().__init__("archive", None, msg)


_cache: dict[str, bytes] = {}


def _origin(url: str) -> tuple:
    p = urlsplit(url)
    return p.scheme.lower(), (p.hostname or "").lower(), p.port


def _auth(req: urllib.request.Request) -> None:
    """The GitHub token, only for the GitHub API itself, and never carried along a redirect."""
    token = os.environ.get("GITHUB_TOKEN")
    if token and _origin(req.full_url) == _origin(GITHUB_API):
        req.add_unredirected_header("Authorization", f"Bearer {token}")


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urlsplit(req.full_url).scheme, urlsplit(newurl).scheme
        if new not in ("http", "https") or (old == "https" and new == "http"):
            raise urllib.error.HTTPError(req.full_url, code, f"refused a redirect to a {new or 'relative'} address", headers, fp)
        out = super().redirect_request(req, fp, code, msg, headers, newurl)
        if out is not None:
            _auth(out)
        return out


_opener = urllib.request.build_opener(_Redirects)


def get(url: str, *, accept: str = "*/*", limit: int = MAX_DOWNLOAD) -> bytes:
    if url in _cache:
        return _cache[url]
    if urlsplit(url).scheme not in ("http", "https"):
        raise FetchError(url, None, "not an http(s) address")
    req = urllib.request.Request(url, headers={"User-Agent": f"provenance/{__version__} (+https://github.com/njuj/provenance)",
                                               "Accept": accept})
    _auth(req)
    deadline = time.monotonic() + TIME_LIMIT
    buf = bytearray()
    try:
        with _opener.open(req, timeout=60) as r:
            while chunk := r.read1(1 << 16):                 # what has arrived: a drip cannot hold one read open
                buf += chunk
                if len(buf) > limit:
                    raise FetchError(url, None, f"larger than {limit >> 20} MB")
                if time.monotonic() >= deadline:
                    raise FetchError(url, None, f"took longer than {TIME_LIMIT} s")
    except urllib.error.HTTPError as e:
        raise FetchError(url, e.code, e.reason) from None
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException, ValueError) as e:
        raise FetchError(url, None, str(getattr(e, "reason", e))) from None
    data = bytes(buf)
    if len(data) <= CACHE_LIMIT:
        _cache[url] = data
    return data


def get_json(url: str):
    try:
        return json.loads(get(url, accept="application/json"))
    except RecursionError:
        raise ValueError(f"{url}: JSON nested too deeply") from None


class _Capped(io.RawIOBase):
    """A stream that refuses to give more than `left` bytes: a decompression bomb stops here."""

    def __init__(self, f, left: int):
        self.f, self.left = f, left

    def readable(self):
        return True

    def read(self, n=-1):
        b = self.f.read(self.left + 1 if n is None or n < 0 else n)
        self.left -= len(b)
        if self.left < 0:
            raise BadArchive(f"unpacks to more than {MAX_UNPACKED >> 20} MB")
        return b


def _member_path(name: str, strip: int) -> str | None:
    """The path an installer gives an archive entry: `package//x` and `package/./x` are both `package/x`."""
    parts = name.replace("\\", "/").split("/")
    while parts and parts[0] in ("", "."):              # ./package/x, /package/x
        parts.pop(0)
    parts = [p for p in parts[strip:] if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def _keep(out: dict, notes: list | None, path: str, data: bytes) -> None:
    if path in out and notes is not None:
        notes.append((path, "duplicate"))
    out[path] = data                                     # the last copy is the one an installer leaves on disk


def untar(data: bytes, strip: int = 1, notes: list | None = None) -> dict[str, bytes]:
    """{path: bytes} of the regular files in a .tar(.gz), the first `strip` path components removed.
    Streamed: the archive is never unpacked whole. Links, devices and folders are not read. Entries
    that are skipped or named twice are added to `notes` as (path, why): too-large, outside, duplicate."""
    out: dict[str, bytes] = {}
    raw = gzip.GzipFile(fileobj=io.BytesIO(data)) if data[:2] == b"\x1f\x8b" else io.BytesIO(data)
    try:
        with tarfile.open(fileobj=_Capped(raw, MAX_UNPACKED), mode="r|") as tf:
            count = 0
            while (m := tf.next()) is not None:
                tf.members.clear()                       # a stream is read once: no index of what went by
                count += 1
                if count > MAX_MEMBERS:
                    raise BadArchive(f"more than {MAX_MEMBERS} entries")
                if not m.isfile():
                    continue
                path = _member_path(m.name, strip)
                if path is None or m.size > MAX_FILE:
                    if notes is not None:
                        notes.append((path or m.name, "outside" if path is None else "too-large"))
                    continue
                f = tf.extractfile(m)
                if f is not None:
                    _keep(out, notes, path, f.read())
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
        raise BadArchive(f"not a readable tar archive ({e})") from None
    return out


def _zip_index_size(data: bytes) -> int:
    """The largest central directory size the end records declare: zipfile reads that many bytes of entries,
    and takes the zip64 record's size over the classic one's whenever a zip64 locator is present."""
    i = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if i < 0:
        return 0                                         # not a zip: zipfile says so
    sizes = [int.from_bytes(data[i + 12:i + 16], "little")]
    loc = i - 20
    if loc >= 0 and data[loc:loc + 4] == b"PK\x06\x07":
        for j in (loc - 56, int.from_bytes(data[loc + 8:loc + 16], "little")):   # where Python versions look for the record
            if j >= 0 and data[j:j + 4] == b"PK\x06\x06":
                sizes.append(int.from_bytes(data[j + 40:j + 48], "little"))
    return max(sizes)


def unzip(data: bytes, notes: list | None = None) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    budget = MAX_UNPACKED
    if _zip_index_size(data) > MAX_ZIP_INDEX:
        raise BadArchive(f"its list of entries is larger than {MAX_ZIP_INDEX >> 20} MB")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = z.infolist()
            if len(infos) > MAX_MEMBERS:
                raise BadArchive(f"more than {MAX_MEMBERS} entries")
            for info in infos:
                if info.is_dir():
                    continue
                path = _member_path(info.filename, 0)
                if path is None or info.file_size > MAX_FILE:
                    if notes is not None:
                        notes.append((path or info.filename, "outside" if path is None else "too-large"))
                    continue
                budget -= info.file_size                 # zipfile never reads past the size an entry declares
                if budget < 0:
                    raise BadArchive(f"unpacks to more than {MAX_UNPACKED >> 20} MB")
                _keep(out, notes, path, z.read(info))
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, zlib.error, NotImplementedError, RuntimeError) as e:
        raise BadArchive(f"not a readable zip archive ({e})") from None
    return out
