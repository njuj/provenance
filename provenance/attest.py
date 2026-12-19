"""Who built a release, from its signed attestation: the repository, commit and ref that a Sigstore
(Fulcio) certificate records for a trusted-publishing build. PyPI publishes these for every file
uploaded through Trusted Publishing (PEP 740); npm's SLSA provenance names the same facts.

What provenance checks: the attestation's statement names the very file that was downloaded (its
subject digest equals the file's sha512 on npm, sha256 on PyPI), and the commit is a full hex commit id.
What it does not check: the DSSE signature, the certificate's chain to Sigstore's root, the
transparency-log entry, or which identities may publish. It takes the registry's word for those (PyPI
and npm verify them at upload) and uses the attestation to pick the right commit, and to catch a
package whose signed build came from a different repository than the one it advertises."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass

# Fulcio certificate extensions (https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md)
FULCIO = {"1.3.6.1.4.1.57264.1.12": "repository", "1.3.6.1.4.1.57264.1.13": "commit",
          "1.3.6.1.4.1.57264.1.14": "ref", "1.3.6.1.4.1.57264.1.9": "workflow"}


@dataclass
class Build:
    repository: str | None = None      # owner/name on GitHub
    commit: str | None = None
    ref: str | None = None             # refs/tags/v1.2.3
    workflow: str | None = None        # the workflow file that ran the build
    source: str = ""


def _tlv(b: bytes, i: int) -> tuple[int, bytes, int]:
    if i + 2 > len(b):
        raise ValueError("truncated DER")
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if not 0 < k <= 4 or i + k > len(b):
            raise ValueError("bad DER length")
        n, i = int.from_bytes(b[i:i + k], "big"), i + k
    if i + n > len(b):
        raise ValueError("DER runs past its container")
    return tag, b[i:i + n], i + n


def _items(b: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i < len(b) and len(out) < 256:
        tag, val, i = _tlv(b, i)
        out.append((tag, val))
    return out


COMMIT = re.compile(r"[0-9a-f]{40}")


def oid(raw: bytes) -> str:
    if not raw or len(raw) > 32:                          # real OIDs are a few bytes; a long one would cost quadratic time
        return ""
    parts, n = [raw[0] // 40, raw[0] % 40], 0
    for byte in raw[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def extensions(der: bytes) -> dict[str, str]:
    """The Fulcio extensions of a certificate, by name."""
    _, cert, _ = _tlv(der, 0)
    _, tbs, _ = _tlv(cert, 0)
    out: dict[str, str] = {}
    for tag, val in _items(tbs):
        if tag != 0xA3:                                   # [3] extensions
            continue
        _, seq, _ = _tlv(val, 0)
        for _, ext in _items(seq):
            parts = _items(ext)
            if len(parts) < 2 or parts[0][0] != 0x06 or oid(parts[0][1]) not in FULCIO:
                continue
            value = parts[-1][1]                          # OCTET STRING holding a DER UTF8String
            try:
                t, inner, _ = _tlv(value, 0)
                text = inner if t in (0x0C, 0x16, 0x13) else value
            except ValueError:
                text = value
            out[FULCIO[oid(parts[0][1])]] = text.decode("utf-8", "replace")
    return out


def from_certificate(der: bytes, source: str) -> Build:
    from .registry import github_repo
    ext = extensions(der)
    commit = ext.get("commit", "")
    return Build(github_repo(ext.get("repository")), commit if COMMIT.fullmatch(commit) else None, ext.get("ref"),
                 ext.get("workflow"), source)


def statement(payload_b64) -> dict:
    """The in-toto statement inside a DSSE envelope (base64 JSON)."""
    try:
        st = json.loads(base64.b64decode(payload_b64))
    except RecursionError:
        raise ValueError("statement nested too deeply") from None
    if not isinstance(st, dict):
        raise ValueError("statement is not an object")
    return st


def names_file(st: dict, data: bytes, algo: str) -> bool:
    """True when the statement's subject is these very bytes (sha512 on npm, sha256 on PyPI)."""
    subjects = st.get("subject")
    if not isinstance(subjects, list):
        return False
    want = hashlib.new(algo, data).hexdigest()
    return any(isinstance(s, dict) and isinstance(s.get("digest"), dict) and s["digest"].get(algo) == want for s in subjects)


def pypi_build(doc: dict, data: bytes | None = None) -> Build | None:
    """The build behind a file, from PyPI's integrity API answer (PEP 740 provenance). With `data`, only
    an attestation whose statement names those very bytes is used."""
    from .registry import github_repo
    if not isinstance(doc, dict) or not isinstance(doc.get("attestation_bundles"), list):
        return None
    for bundle in doc["attestation_bundles"]:
        if not isinstance(bundle, dict):
            continue
        publisher = bundle.get("publisher") if isinstance(bundle.get("publisher"), dict) else {}
        bound = data is None
        for a in bundle.get("attestations") if isinstance(bundle.get("attestations"), list) else []:
            try:
                if data is not None and not names_file(statement(a["envelope"]["statement"]), data, "sha256"):
                    continue
                bound = True
                der = base64.b64decode(a["verification_material"]["certificate"])
                b = from_certificate(der, "signed PyPI attestation (Trusted Publishing)")
            except (KeyError, ValueError, TypeError):
                continue
            b.repository = b.repository or github_repo(publisher.get("repository"))
            if b.commit:
                return b
        if bound and publisher.get("kind") == "GitHub" and publisher.get("repository"):
            workflow = publisher.get("workflow")
            return Build(github_repo(publisher["repository"]), None, None, workflow if isinstance(workflow, str) else None,
                         "PyPI Trusted Publishing")
    return None

