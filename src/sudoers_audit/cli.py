"""Command line interface for sudoers-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sudoers_audit import __version__
from sudoers_audit.analyzer import audit
from sudoers_audit.parser import ParsedSudoers, merge, parse_text

SEVERITY_CHOICES = ("low", "medium", "high")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sudoers-audit",
        description="Audit exported sudoers files for risky privilege rules.",
    )
    parser.add_argument("files", nargs="+", help="Sudoers files to audit.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument(
        "--min-severity",
        choices=SEVERITY_CHOICES,
        default="low",
        help="Only report findings at or above this severity (default: low).",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with status 1 when at least one finding is reported.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['entries']} entry(ies), "
        f"{summary['aliases']} alias(es), {summary['defaults']} default(s), "
        f"{summary['includes']} include(s), {summary['malformed_lines']} malformed line(s)."
    ]
    if not result["findings"]:
        lines.append("No risky sudoers entries found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(result['findings'])}):")
    for item in result["findings"]:
        principals = ", ".join(item["principals"])
        target = f" command={item['command']}" if item["command"] else ""
        lines.append(
            f"  [{item['severity'].upper()}] {item['source']}:{item['line']} "
            f"{principals}: {item['rule']} - {item['message']}{target}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    parsed = ParsedSudoers()
    errors: list[dict[str, str]] = []
    scanned = 0
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        merge(parsed, parse_text(text, source=raw_path))
    result = audit(parsed, min_severity=args.min_severity)
    result["summary"]["files_scanned"] = scanned
    result["errors"] = errors
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(render_text(result))
    if scanned == 0 and errors:
        return 2
    if args.fail_on_findings and result["findings"]:
        return 1
    return 0
