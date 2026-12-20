"""What was published: the files of a release on npm or PyPI, and every clue to the commit it was built
from (a signed build attestation, the gitHead npm records, or the release's tag)."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field

from . import attest, net


class NotFound(Exception):
    pass


@dataclass
class Release:
    ecosystem: str                  # npm | pypi
    name: str
    version: str
    files: dict[str, bytes]         # path inside the package -> bytes
    artifact: str                   # what was downloaded (tarball / sdist / wheel name)
    repo: str | None = None         # owner/name on GitHub
    directory: str = ""             # the package's folder inside a monorepo
    commit: str | None = None       # the exact commit, when the registry knows it
    commit_source: str | None = None
    tags: list[str] = field(default_factory=list)
    attested: bool = False
    workflow: str | None = None     # the CI workflow that built it, from the signed attestation
    claimed: str | None = None      # the repository the package advertises, when its signed build ran elsewhere
    claim_unconfirmed: str | None = None   # why a rename could not be ruled out (GitHub's API did not answer)
    attestation: str | None = None  # "matches-file", or "names-another-file" (then it was not used)
    notes: list[tuple[str, str]] = field(default_factory=list)   # archive entries skipped or named twice: (path, why)


GITHUB = re.compile(r"github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?].*)?$", re.I)


def github_repo(url) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    url = url.strip()
    if re.fullmatch(r"(?:github:)?[\w.-]+/[\w.-]+", url):
        repo = url.split(":", 1)[-1]
    else:
        m = GITHUB.search(url)
        repo = f"{m.group(1)}/{m.group(2)}" if m else None
    if repo is None or any(part in (".", "..") for part in repo.split("/")):
        return None                                       # ../.. would point the API (and the token) at other endpoints
    return repo


def _dict(x) -> dict:
    return x if isinstance(x, dict) else {}


def _str(x) -> str:
    return x if isinstance(x, str) else ""


def _tags(name: str, version: str) -> list[str]:
    short = name.rsplit("/", 1)[-1]
    out = [f"v{version}", version, f"{name}@{version}", f"{short}@{version}", f"{short}-v{version}",
           f"{short}-{version}", f"release-{version}", f"release/{version}", f"{short}/v{version}",
           "rel_" + version.replace(".", "_"), f"{short}-v{version}".lower()]
    return list(dict.fromkeys(out))


def canonical(repo: str) -> str | None:
    """GitHub's own name for a repository: renamed and transferred repositories answer with where they live now.
    None when GitHub did not answer (rate limit, network), so a rename cannot be ruled out."""
    try:
        doc = net.get_json(f"{net.GITHUB_API}/repos/{repo}")
    except net.FetchError as e:
        return repo.lower() if e.status == 404 else None
    except ValueError:
        return None
    name = _dict(doc).get("full_name")
    return (name if isinstance(name, str) and name else repo).lower()


def _built_elsewhere(rel: Release, claimed: str | None, built: str | None) -> None:
    """Record the advertised repository when the signed build ran in a different one (starjacking, or a fork)."""
    if not (claimed and built and claimed.lower() != built.lower()):
        return
    a, b = canonical(claimed), canonical(built)
    if a is None or b is None:
        rel.claimed = claimed
        rel.claim_unconfirmed = "GitHub's API did not answer (rate limit or network; set GITHUB_TOKEN), so a renamed repository could not be ruled out"
    elif a != b:
        rel.claimed = claimed


def _attested_commit(name: str, version: str, tarball: bytes) -> tuple[str | None, str | None, bool]:
    """(commit, repo, names another file) from npm's SLSA provenance attestation, if the release has one.
    Only a statement whose subject is this very tarball (sha512) is used."""
    try:
        doc = net.get_json(f"{net.NPM}/-/npm/v1/attestations/{urllib.parse.quote(name, safe='@')}@{_q(version)}")
    except (net.FetchError, ValueError):
        return None, None, False
    other = False
    atts = _dict(doc).get("attestations")
    for a in atts if isinstance(atts, list) else []:
        if "slsa.dev/provenance" not in _str(_dict(a).get("predicateType")):
            continue
        try:
            st = attest.statement(a["bundle"]["dsseEnvelope"]["payload"])
            deps = st["predicate"]["buildDefinition"].get("resolvedDependencies") or []
        except (KeyError, ValueError, TypeError, AttributeError):
            continue
        if not attest.names_file(st, tarball, "sha512"):
            other = True
            continue
        for d in deps if isinstance(deps, list) else []:
            commit = _str(_dict(_dict(d).get("digest")).get("gitCommit"))
            if attest.COMMIT.fullmatch(commit):
                return commit, github_repo(_str(d.get("uri")).split("@", 1)[0]), False
    return None, None, other


def _q(part: str) -> str:
    """One path segment of a URL, as given by a registry: nothing in it can change the path or the host."""
    return urllib.parse.quote(part, safe="+@")


def npm(name: str, version: str | None = None) -> Release:
    quoted = urllib.parse.quote(name, safe="@")
    try:
        doc = _dict(net.get_json(f"{net.NPM}/{quoted}"))
    except net.FetchError as e:
        raise NotFound(f"npm package {name} not found ({e.status})") from None
    except ValueError as e:
        raise NotFound(f"npm answered with something that is not package metadata ({e})") from None
    version = version or _dict(doc.get("dist-tags")).get("latest")
    if not isinstance(version, str):
        raise NotFound(f"{name} has no latest version on npm")
    meta = _dict(_dict(doc.get("versions")).get(version))
    if not meta:
        if version in _dict(doc.get("time")):
            raise NotFound(f"{name}@{version} was published and then removed from npm")
        raise NotFound(f"{name}@{version} is not on npm")
    dist = _dict(meta.get("dist"))
    tarball = _str(dist.get("tarball"))
    if not tarball:
        raise NotFound(f"{name}@{version}: npm names no tarball")
    data = net.get(tarball)
    notes: list[tuple[str, str]] = []
    files = net.untar(data, notes=notes)
    repo_field = meta.get("repository") or doc.get("repository") or {}
    if isinstance(repo_field, str):
        repo_field = {"url": repo_field}
    repo_field = _dict(repo_field)
    rel = Release("npm", name, version, files, tarball.rsplit("/", 1)[-1], github_repo(repo_field.get("url")),
                  _str(repo_field.get("directory")).strip("/"), tags=_tags(name, version), notes=notes)
    if dist.get("attestations"):
        commit, repo, other = _attested_commit(name, version, data)
        if commit:
            rel.commit, rel.commit_source, rel.attested, rel.attestation = commit, "signed build provenance (SLSA)", True, "matches-file"
            _built_elsewhere(rel, rel.repo, repo)
            rel.repo = repo or rel.repo
        elif other:
            rel.attestation = "names-another-file"
    if not rel.commit and re.fullmatch(r"[0-9a-f]{40}", _str(meta.get("gitHead"))):
        rel.commit, rel.commit_source = meta["gitHead"], "gitHead recorded by npm at publish time"
    return rel


def pypi(name: str, version: str | None = None) -> Release:
    try:
        doc = _dict(net.get_json(f"{net.PYPI}/pypi/{_q(name)}/{_q(version)}/json" if version else f"{net.PYPI}/pypi/{_q(name)}/json"))
    except net.FetchError as e:
        raise NotFound(f"PyPI project {name}{'==' + version if version else ''} not found ({e.status})") from None
    except ValueError as e:
        raise NotFound(f"PyPI answered with something that is not project metadata ({e})") from None
    info = _dict(doc.get("info"))
    version, pname = _str(info.get("version")), _str(info.get("name")) or name
    if not version:
        raise NotFound(f"PyPI names no version for {name}")
    urls = [u for u in doc.get("urls") or [] if isinstance(u, dict) and _str(u.get("filename")) and _str(u.get("url"))] \
        if isinstance(doc.get("urls"), list) else []
    if not urls:
        raise NotFound(f"{name}=={version} has no files on PyPI (yanked or removed)")
    sdist = next((u for u in urls if u.get("packagetype") == "sdist"), None)
    wheel = next((u for u in urls if u["filename"].endswith("-none-any.whl")), None) or \
        next((u for u in urls if u.get("packagetype") == "bdist_wheel"), None)
    pick = sdist or wheel
    if pick is None:
        raise NotFound(f"{name}=={version} has neither an sdist nor a wheel on PyPI")
    data = net.get(pick["url"])
    notes: list[tuple[str, str]] = []
    files = net.untar(data, notes=notes) if pick["filename"].endswith((".tar.gz", ".tgz")) else net.unzip(data, notes=notes)
    repo = None
    links = {k: v for k, v in _dict(info.get("project_urls")).items() if isinstance(k, str)}
    for key in sorted(links, key=lambda k: (not re.search(r"source|code|repo|github", k, re.I), k)):
        repo = github_repo(links[key])
        if repo:
            break
    repo = repo or github_repo(info.get("home_page"))
    rel = Release("pypi", pname, version, files, pick["filename"], repo, tags=_tags(pname, version), notes=notes)
    try:                                                   # PEP 740: the signed build behind this very file
        prov = net.get_json(f"{net.PYPI}/integrity/{_q(pname)}/{_q(version)}/{_q(pick['filename'])}/provenance")
        build = attest.pypi_build(prov, data)
    except (net.FetchError, ValueError):
        prov, build = None, None
    if build is None and attest.pypi_build(prov) is not None:
        rel.attestation = "names-another-file"
    if build and build.repository:
        rel.attestation = "matches-file"
        _built_elsewhere(rel, repo, build.repository)
        rel.repo, rel.workflow = build.repository, build.workflow
        rel.attested = True
        if build.commit:
            rel.commit, rel.commit_source = build.commit, build.source
        if build.ref and build.ref.startswith("refs/tags/") and len(build.ref) > len("refs/tags/"):
            rel.tags.insert(0, build.ref[len("refs/tags/"):])
    return rel


def parse_spec(spec: str) -> tuple[str, str, str | None]:
    """'npm:react@18.3.1', 'pypi:requests==2.32.3', 'left-pad' -> (ecosystem, name, version)"""
    eco = "npm"
    if ":" in spec.split("@", 1)[0] or spec.startswith(("npm:", "pypi:", "pip:")):
        eco, spec = spec.split(":", 1)
        eco = "pypi" if eco in ("pypi", "pip") else eco
    if eco == "pypi":
        name, _, ver = spec.partition("==")
        return eco, name, ver or None
    if spec.startswith("@"):
        name, _, ver = spec[1:].partition("@")
        return eco, "@" + name, ver or None
    name, _, ver = spec.partition("@")
    return eco, name, ver or None


def fetch(spec: str) -> Release:
    eco, name, version = parse_spec(spec)
    if eco == "npm":
        return npm(name, version)
    if eco == "pypi":
        return pypi(name, version)
    raise NotFound(f"unknown ecosystem {eco!r} (use npm: or pypi:)")
