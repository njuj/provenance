"""Terminal output escapes by Unicode category, not by a list (TT-3).

Synthetic inputs only: strings built in memory and packages served by the local fake registry (tests/fakeworld.py,
127.0.0.1) whose file names and fields are hostile. Nothing is run; no real registry is asked. Each test fails
before this change, which escaped a fixed list: tag characters (U+E0000-E007F), U+00AD, U+061C and other format
characters reached the terminal raw."""

import contextlib
import io
import json
import sys
import unicodedata
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fakeworld import World  # noqa: E402
from provenance import cli, compare, registry, source  # noqa: E402
from provenance.cli import clean  # noqa: E402

UNSAFE = {"Cc", "Cf", "Zl", "Zp", "Cs", "Cn"}
LONE = b"\xff".decode("utf-8", "surrogateescape")        # what a non-UTF-8 byte becomes under surrogateescape
# (raw, as printed)
HOSTILE = [
    ("\x1b[31mred", r"\x1b[31mred"),                     # CSI colour
    ("\x1b[10;5Hmoved", r"\x1b[10;5Hmoved"),             # CSI cursor move
    ("\x1b[2J\x1b[H", r"\x1b[2J\x1b[H"),                 # clear screen, cursor home
    ("\x1b]0;owned\x07", r"\x1b]0;owned\x07"),           # OSC 0 title, BEL terminator
    ("\x1b]52;c;ZXZpbA==\x1b\\", r"\x1b]52;c;ZXZpbA==\x1b" "\\"),   # OSC 52 clipboard, ST terminator
    ("\x9b2J", r"\x9b2J"),                               # C1 CSI
    ("ok\rFAKE", r"ok\x0dFAKE"),                         # carriage return overwrites the line
    ("abc\x08\x08\x08xyz", r"abc\x08\x08\x08xyz"),       # backspace
    ("\u202etxt.exe", r"\u202etxt.exe"),                 # right-to-left override
    ("\u2066\u2067\u2068\u2069", r"\u2066\u2067\u2068\u2069"),   # bidi isolates
    ("a\u2028b\u2029c", r"a\u2028b\u2029c"),             # line and paragraph separators
    ("a\u200bb\ufeffc", r"a\u200bb\ufeffc"),             # zero-width space, BOM
    ("x\U000e0041\U000e007f", r"x\U000e0041\U000e007f"),  # tag characters: invisible text
    ("a\U0001d173b", r"a\U0001d173b"),                   # musical format character
    ("lone" + LONE, r"lone\udcff"),                      # lone surrogate
    ("a\u2065b", r"a\u2065b"),                           # unassigned, inside the bidi block
    ("a\u0378\U00050000b", r"a\u0378\U00050000b"),        # unassigned in Unicode 15.0, 16.0 and 17.0
]
ORDINARY = ["plain ascii ~!@#$%^&*()", "\u0645\u0642\u0647\u0649 \u4e2d\u6587 caf\u00e9 e\u0301", "tab\tkept",
            "\U0001f600 emoji", "\u00a0nbsp and \u3000ideographic space"]


def raw_unsafe(text: str, allowed: str = "\n") -> list[str]:
    return sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) in UNSAFE and c not in allowed})




class Escaper(unittest.TestCase):
    def test_every_control_format_and_separator_character_is_escaped(self):
        bad = [f"U+{n:04X}" for n in range(0x110000)
               if unicodedata.category(chr(n)) in UNSAFE and raw_unsafe(clean(chr(n)), "")]
        self.assertEqual(bad, [])

    def test_hostile_sequences_print_as_escapes_and_ordinary_text_is_unchanged(self):
        for raw, shown in HOSTILE:
            with self.subTest(shown=shown):
                self.assertEqual(clean(f"<{raw}>"), f"<{shown}>")
        self.assertEqual(clean("a\tb\nc"), r"a\x09b\x0ac")
        for text in ORDINARY[:2] + ORDINARY[3:] + ["private use \ue000\U000f0000"]:
            self.assertEqual(clean(text), text)


LIB = "module.exports = 1;\n"
# in a tar member name: no backslash (read as a folder separator) and no lone surrogate
IN_TAR = [(raw, shown) for raw, shown in HOSTILE if "\\" not in raw and raw != "lone" + LONE]


def check(spec):
    rel = registry.fetch(spec)
    src, tried = source.locate(rel)
    return compare.compare(rel, src, tried)


class Packages(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.addCleanup(self.w.close)

    def test_file_names_from_a_package_are_escaped_and_json_keeps_them(self):
        names = [f"f{i}{raw}.js" for i, (raw, _) in enumerate(IN_TAR)]
        self.w.repo("acme/pkg", "v1.0.0", {"index.js": LIB})
        self.w.npm("inj", "1.0.0", {"index.js": LIB, **{n: "eval(atob(x))\n" for n in names}})
        rep = check("inj")
        text = cli.render(rep, "low", lambda s, c: s)
        self.assertEqual(raw_unsafe(text), [])
        for i, (_, shown) in enumerate(IN_TAR):
            self.assertIn(f"f{i}{shown}.js: evaluates decoded data", text)
        paths = {f["path"] for f in json.loads(json.dumps(rep.to_dict()))["findings"]}
        self.assertLessEqual(set(names), paths)                    # JSON keeps the names themselves

    def test_a_spec_that_cannot_be_checked_is_escaped(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["npm:gone\U000e0041\u202e\u2028\xad", "--no-color"])
        self.assertEqual(code, 2)
        self.assertEqual(raw_unsafe(out.getvalue()), [])
        self.assertIn(r"gone\U000e0041\u202e\u2028\xad", out.getvalue())


class UnexpectedError(unittest.TestCase):
    def test_the_traceback_of_an_unexpected_error_is_escaped(self):
        bad = "".join(raw for raw, _ in HOSTILE)
        shown = "".join(s for _, s in HOSTILE)
        err = io.StringIO()
        with mock.patch("provenance.cli._paint", side_effect=RuntimeError("boom " + bad)), \
                contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["left-pad@1.0.0"])                 # fails before any package is fetched
        err = err.getvalue()
        self.assertEqual(code, 2)                    # the tool's own error code: 1 means findings
        self.assertTrue(err.startswith("Traceback (most recent call last):"))
        self.assertIn("\nRuntimeError: boom " + shown + "\n", err)
        self.assertEqual(raw_unsafe(err), [])


class UsageError(unittest.TestCase):
    def test_the_argument_argparse_quotes_back_is_escaped(self):
        # argparse repeats an unknown option in its error; a file name can start with - (tool * in a folder)
        import contextlib, io
        from provenance.cli import build_parser
        bad = "--x" + "".join(raw for raw, _ in HOSTILE)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
            build_parser().parse_args(["x", bad])
        self.assertEqual(e.exception.code, 2)
        self.assertIn("unrecognized arguments: ", err.getvalue())
        self.assertIn("--x" + "".join(s for _, s in HOSTILE), err.getvalue())
        self.assertEqual(raw_unsafe(err.getvalue()), [])


if __name__ == "__main__":
    unittest.main()
