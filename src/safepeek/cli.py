"""safepeek command-line interface."""
from __future__ import annotations

import argparse
import sys

from . import analyzer
from .reporter import render_terminal, write_json, write_markdown


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="safepeek",
        description="Static triage of suspicious or unfamiliar files. "
                    "Never executes, imports, or evaluates scanned files.")
    p.add_argument("paths", nargs="+", help="file or directory to scan")
    p.add_argument("--recursive", action="store_true",
                   help="recurse into directories")
    p.add_argument("--json", metavar="FILE", help="write JSON report to FILE")
    p.add_argument("--md", metavar="FILE", help="write Markdown report to FILE")
    p.add_argument("--min-str", type=int, default=4,
                   help="minimum string length for extraction (default 4)")
    p.add_argument("--rules", metavar="FILE",
                   help="path to a custom rules JSON (default: bundled rules)")
    p.add_argument("--no-color", action="store_true",
                   help="disable ANSI colors even if stdout is a TTY")
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    rules = None
    if args.rules:
        from .rules import load_rules
        rules = load_rules(args.rules)
    results = []
    for path in args.paths:
        results.extend(analyzer.analyze_path(path, recursive=args.recursive,
                                             rules=rules,
                                             min_str=args.min_str))
    out = render_terminal(results, use_color=not args.no_color)
    print(out)
    if args.json:
        write_json(results, args.json)
    if args.md:
        write_markdown(results, args.md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
