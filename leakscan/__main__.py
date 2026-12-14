"""Command line entry point: python -m leakscan [path] [--json]"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .scanner import scan_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="leakscan",
        description="Scan a file or directory for leaked secrets. "
        "Exit code 0 = clean, 1 = findings, 2 = error.",
    )
    parser.add_argument("path", nargs="?", default=".", help="file or directory to scan (default: .)")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument("--version", action="version", version=f"leakscan {__version__}")
    args = parser.parse_args(argv)

    try:
        findings = scan_path(args.path)
    except FileNotFoundError as exc:
        print(f"leakscan: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: {f.rule} ({f.preview})")
        if findings:
            print(f"\n{len(findings)} potential secret(s) found. Rotate them, do not just delete the line.")
        else:
            print("No secrets found.")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
