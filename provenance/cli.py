"""provenance: is the package on npm / PyPI the code in its repository?
Exit codes: 0 nothing at or above --fail-on · 1 findings · 2 could not check."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import traceback
import unicodedata

from . import __version__, compare, net, registry, source

COLOR = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2"}
VERDICT = {"matches": ("MATCHES", "1;32", "every published file is the file in the repository"),
           "consistent": ("CONSISTENT", "32", "files that differ are build output, and none of them can do anything its source cannot"),
           "differs": ("DIFFERS", "1;31", "the package contains code its repository does not explain"),
           "unverifiable": ("UNVERIFIABLE", "33", "no matching source could be found")}


# control characters, C1 controls, bidi overrides and invisible characters a package could hide text with: by Unicode
# category (Cc, Cf with zero-width and tag characters, Zl, Zp, lone surrogates Cs), not a list
_CANDIDATE = re.compile("[^\x20-\x7e]")         # printable ASCII is never unsafe: only the rest is looked up
UNSAFE = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs", "Cn"))   # Cn: unassigned in this Python's Unicode


def _escape(m: re.Match) -> str:
    c = m.group()
    if unicodedata.category(c) not in UNSAFE:
        return c
    n = ord(c)
    return f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}"


def clean(value) -> str:
    """Text from a package, registry or repository as printable escapes: \\x1b, \\x0a, \\u202e, \\U000e0041."""
    return _CANDIDATE.sub(_escape, str(value))


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(clean(message))     # argparse quotes the offending argument (a file name can start with -)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(prog="provenance", description="Check that a package on npm or PyPI is the code in its repository.")
    ap.add_argument("packages", nargs="+", help="npm:name[@version], pypi:name[==version], or a bare npm name")
    ap.add_argument("--repo", help="compare with this GitHub repository (owner/name) instead of the one the package names")
    ap.add_argument("--ref", help="compare with this commit, tag or branch")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--min-severity", choices=compare.SEVERITIES, default="low", help="hide findings below this (default: low)")
    ap.add_argument("--fail-on", choices=compare.SEVERITIES, default="high", help="exit 1 at or above this (default: high)")
    ap.add_argument("--no-color", action="store_true", help="plain output")
    ap.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def _paint(enabled: bool):
    if enabled and os.name == "nt":
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, mode.value | 0x4)
    return (lambda s, c: f"\x1b[{c}m{s}\x1b[0m") if enabled else (lambda s, c: s)


def render(rep: compare.Report, min_sev: str, paint) -> str:
    r = rep.release
    out = [paint(f" {r.ecosystem}:{clean(r.name)}@{clean(r.version)}", "1") + paint(f"  {clean(r.artifact)}  ·  {len(r.files)} files", "2")]
    if rep.source:
        ref = rep.source.ref[:12] if len(rep.source.ref) == 40 else rep.source.ref
        out.append(paint(f"   source  github.com/{clean(rep.source.repo)} @ {clean(ref)}  ({clean(rep.source.how)})", "2"))
    if r.workflow:
        out.append(paint(f"   built   {clean(r.workflow.removeprefix('https://'))}", "2"))
    if r.attestation == "matches-file":
        out.append(paint("   attest  names this exact file; its signature was verified by the registry at upload, not here", "2"))
    label, color, why = VERDICT[rep.verdict]
    serious = {f.kind for f in rep.findings if compare.RANK[f.severity] <= compare.RANK["high"]}
    if serious == {"repository"}:
        why = "its signed build ran in a different repository than the one it names"
    out.append(f"   {paint(label, color)}  {paint(why, '2')}")
    c = {k: len(v) for k, v in rep.piles.items()}
    out.append(paint(f"   {c['identical']} identical · {c['traced']} traced through source maps · {c['built']} built · "
                     f"{c['changed']} changed · {c['extra']} only in the package · {c['metadata']} metadata", "2"))
    shown = sorted((f for f in rep.findings if compare.RANK[f.severity] <= compare.RANK[min_sev]), key=lambda f: compare.RANK[f.severity])
    for f in shown[:40]:
        out.append(f"   {paint(f'{f.severity.upper():<8}', COLOR[f.severity])} {clean(f.title)}")
        out.append(paint(f"            └ {clean(f.detail)}", "2"))
        for e in f.evidence[:3] if compare.RANK[f.severity] <= compare.RANK["high"] else []:
            out.append(paint(f"              + {clean(e[:150])}", "35"))
    if len(shown) > 40:
        out.append(paint(f"   … and {len(shown) - 40} more (--json for all)", "2"))
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except Exception:  # noqa: BLE001 - a bug: Python's traceback, escaped (it can quote the input); 2, as 1 means findings
        for line in traceback.format_exc().rstrip("\n").split("\n"):   # not splitlines(): it also splits on \x1c, \x85, \u2028
            print(clean(line), file=sys.stderr)
        return 2


def _main(argv: list[str] | None) -> int:
    for s in (sys.stdout, sys.stderr):   # a piped Windows console is cp1252: never crash on a glyph
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    paint = _paint(color)
    reports, worst, failed, checked = [], 99, False, 0
    started = time.perf_counter()
    if not args.json:
        print(paint(f" provenance v{__version__}", "1;36") + "\n")
    for spec in args.packages:
        try:
            rel = registry.fetch(spec)
            src, tried = source.locate(rel, args.repo, args.ref)
            rep = compare.compare(rel, src, tried)
        except Exception as e:                       # one hostile answer must not end the run for the others
            failed = True
            msg = str(e) if isinstance(e, (registry.NotFound, net.FetchError)) else f"malformed answer ({type(e).__name__}: {e})"
            if args.json:
                reports.append({"spec": spec, "error": msg})
            else:
                print(paint(f" {clean(spec)}", "1") + f"\n   {paint('NOT CHECKED', '33')}  {clean(msg)}\n")
            continue
        checked += 1
        worst = min([worst] + [compare.RANK[f.severity] for f in rep.findings])
        if args.json:
            reports.append(rep.to_dict())
        else:
            print(render(rep, args.min_severity, paint))
    if args.json:
        print(json.dumps({"version": __version__, "packages": reports}, indent=2))
    else:
        print(paint(f" {len(args.packages)} package(s) in {time.perf_counter() - started:.1f}s", "2"))
    if worst <= compare.RANK[args.fail_on]:
        return 1
    return 2 if failed and not checked else 0
