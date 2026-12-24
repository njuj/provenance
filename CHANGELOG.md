# Changelog

## Unreleased

### Changed
- **Breaking for scripts that read the exit code:** an unexpected error ended with Python's exit code 1, which reads
  as findings. It now exits `2`, the error code, with the traceback (escaped) on stderr.

### Security
- Text from a package or its repository (names, file paths, scripts, evidence lines) is escaped for the terminal by
  Unicode category, not by a list of ranges: every control (Cc), format (Cf: bidi marks, zero-width and tag
  characters, U+00AD, U+061C), line or paragraph separator (Zl, Zp), lone surrogate (Cs) and code point unassigned
  in the running Python's Unicode (Cn) is shown as `\xNN`, `\uNNNN` or `\UNNNNNNNN`. Before, among others, tag
  characters, U+00AD, U+061C, lone surrogates and unassigned code points reached the terminal raw. Private-use
  characters stay as they are; JSON output is unchanged.
- An unexpected error (a bug) printed Python's traceback raw, and a traceback can quote the input. Every line of it
  is now escaped the same way.
- A usage error repeated the offending argument raw (`unrecognized arguments: ...`), and a file name can start with
  `-`. The message is now escaped; argparse's wording and exit code 2 are unchanged.

## 0.3.1

### Output
- Text output: the symbols before verdicts and severities (check mark, heavy X, warning sign, bullet, `?`)
  are gone; the word carries the result (`MATCHES`, `DIFFERS`, `NOT CHECKED`, `HIGH`). Detail and evidence
  lines move two columns left to stay aligned. JSON output is unchanged.

## 0.3.0

### Security
- Decompression bombs: a 1 MB .tgz holding a 1 GiB entry peaked at 2 GB (gzip was inflated whole); a 1.1 MB
  wheel unpacked to 1.17 GB. Archives are now streamed, stop at 1 GiB unpacked and 500,000 entries, and a
  zip whose entry list is over 16 MB (by its classic or zip64 end record) is refused before it is read.
- Archive paths are read the way an installer writes them: `package//index.js` was dropped, so a clean first
  copy MATCHED while npm installed the second one. A name written twice is reported; links, devices and
  `..` entries are never read. Nothing is ever written to disk.
- A code file over 20 MB was skipped without a word (the release MATCHED); it is now a high
  "too large to check" finding.
- GitHub token: urllib carried it along a redirect to any host, and a host that merely started with the API's
  address got it too. It now goes to the exact API origin only, and never along a redirect off it.
- Only http(s) addresses are fetched (a registry answer could point at `file://`); redirects to other schemes
  or from https to http are refused; one download is stopped once 300 s have passed, however slowly it drips
  (one read waits at most 60 s).
- Hostile answers (deep JSON, wrong types, control characters in a version or tarball address, a broken
  source map) crashed the whole run with exit 1; each is now "NOT CHECKED" and the other packages are checked.
- Quadratic time: a 100 KB `.py` of blank lines took 72 s; 8,000 `import`s on one line 18.5 s; 30,000
  `powershell` words 8.6 s; a 200 KB certificate OID 5.2 s; a 200 KB source-map value 3.1 s; 1,000 built
  files against a 100,000-file repository 14.3 s. Each now takes under 0.3 s at those sizes.
- Terminal injection: file names, scripts and evidence lines could carry escape sequences, line breaks and
  bidi overrides (a fake "MATCHES" line). Text output escapes them; JSON was already ASCII-escaped.

### Detection
- An attestation is used only if its statement names the downloaded file (sha512 on npm, sha256 on PyPI);
  otherwise it is reported (medium) and ignored. A commit must be 40 hex characters.
- A renamed repository was called starjacking (high) when GitHub's API was rate-limited; it is now medium
  with the reason.
- The repository's tag list no longer matches `v11.0.0` for version 1.0.0.
- `binding.gyp` added or changed at publish time is reported: npm runs node-gyp on install.
- A file over 4 MB identical to the repository's was "extra" (high on PyPI); it now matches.

### Output
- JSON, additive: `attestation` (`matches-file` / `names-another-file`), `signature_verified` (always false:
  provenance does not verify Sigstore signatures), `claim_unconfirmed`.

### Known limitations
- Sigstore signatures, certificate chains and transparency-log entries are not verified.
- Only one PyPI file is compared (the sdist, else a wheel); other wheels of the release are not.
- Case-insensitive file systems: `Index.js` and `index.js` are two files here, one on Windows and macOS.
- Worst cases, measured: refusing an archive of 500,000 entries takes 29.6 s; a 20 MB code file of 740,000
  `import` words on one line takes 29 s to scan; a gzip header with a 100 MB file name takes 11 s to skip.
  One archive may hold up to its 1 GiB limit in memory. There is no time limit for a whole package.
