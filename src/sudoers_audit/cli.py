"""Command line interface for sudoers-audit."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sudoers_audit import __version__
from sudoers_audit.analyzer import audit
from sudoers_audit.gate import (
    add_common_arguments,
    finish_output,
    load_config,
    resolve_min_severity,
)
from sudoers_audit.parser import (
    ParsedSudoers,
    looks_like_json,
    merge,
    parse_json,
    parse_sudo_list,
    parse_text,
)

PROG = "sudoers-audit"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Audit exported sudoers files for risky privilege rules.",
    )
    parser.add_argument("files", nargs="+", help="Sudoers files or sudo -l output to audit.")
    parser.add_argument(
        "--input-format",
        choices=("auto", "sudoers", "sudo-l", "json"),
        default="auto",
        help="Input format (default: auto).",
    )
    add_common_arguments(parser, __version__, PROG)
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
        principals = ", ".join(item["principals"]) or "(defaults)"
        target = f" command={item['command']}" if item["command"] else ""
        lines.append(
            f"  [{item['severity'].upper()}] {item['source']}:{item['line']} "
            f"{principals}: {item['rule']} - {item['message']}{target}"
        )
    return "\n".join(lines)


def _looks_like_sudo_list(text: str) -> bool:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("(") or "may run the following commands" in line:
            return True
    return False


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    min_severity = resolve_min_severity(args, config)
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
        use_json = args.input_format == "json" or (
            args.input_format == "auto" and looks_like_json(text)
        )
        use_sudo_list = args.input_format == "sudo-l" or (
            args.input_format == "auto" and _looks_like_sudo_list(text)
        )
        if use_json:
            merge(parsed, parse_json(text, source=raw_path))
        elif use_sudo_list:
            merge(parsed, parse_sudo_list(text, source=raw_path))
        else:
            merge(parsed, parse_text(text, source=raw_path))
    result = audit(parsed, min_severity=min_severity)
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    return finish_output(
        result,
        args,
        PROG,
        __version__,
        render_text,
        scanned=scanned,
        errors=errors,
        config=config,
    )
