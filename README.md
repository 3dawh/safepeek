# safepeek

Fast static triage of suspicious or unfamiliar files.

`safepeek` inspects files on disk: magic bytes, hashes, entropy, strings,
URLs/IPs, a small pure-Python PE parser, and rule-based indicators.
It never executes, imports, or evaluates anything it scans.

Pure Python 3.10+ standard library only. Cross-platform.

## Install

```
pip install -e .
```

## CLI

```
safepeek <path> [--recursive] [--json out.json] [--md out.md]
         [--min-str 4] [--rules custom.json]
```

Examples:

```
safepeek file.exe
safepeek C:\data --recursive --json report.json --md report.md
safepeek notes.txt --min-str 6
```

Terminal output is plain text; ANSI colors are used only when stdout is a TTY (disable with `--no-color`).

## Sample output

```
safepeek 1.0.0 - static triage report

File: fake.jpg
  path: fake.jpg
  size: 512 bytes
  detected type: pe (from magic bytes)
  extension mismatch:
    - 'fake.jpg': extension '.jpg' does not match detected type 'pe'
  entropy: 4.512
  hashes: md5=... sha1=... sha256=...
  strings: 1 ascii, 0 utf16
  risk: Medium (score 2)
    reason: rule 'ext-mismatch': extension mismatch ('fake.jpg': ...)
```

## Adding rules

Edit `src/safepeek/data/rules.json`. Each rule is an object with:

- `id` (unique)
- `kind`: `regex` (with `pattern`, `score`), `extension`, or `entropy`
  (with `threshold`, `score`)
- `description` (one line)

PRs welcome. A `regex` rule scans the extracted strings; a score of 0 or
missing defaults to 1. Risk thresholds are exact: **Low** = score `0`,
**Medium** = score `1` to `3`, **High** = score `4` or greater. Every matched
rule contributes its score and its reason is listed under the result.

## Notes

- PE inspection is struct-only: optional-header `DataDirectory[1]` gives the
  import directory (DLL names), subsystem is read at optional-header offset
  `68` for both PE32 and PE32+, and `compile_time` is reported as ISO-8601
  UTC (the raw DWORD stays in `compile_time_raw` in JSON).
- IPv4 extraction skips dotted quads that directly follow a `*version="..."`
  attribute in XML/manifest strings (for example `version="5.1.0.0"`), so
  software version numbers are not reported as hosts.

## Tests

```
python -m pytest tests
```

Tests build harmless synthetic byte payloads at runtime; no real binaries.
