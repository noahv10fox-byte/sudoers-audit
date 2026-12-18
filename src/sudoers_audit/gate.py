"""Shared report gate: ignores, baselines, SARIF and exit codes.

Copy this file into src/<package>/gate.py without changes. It has no
package-specific imports so the same implementation can be used everywhere.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
VOLATILE_FIELDS = {
    "baselined",
    "count",
    "event_time",
    "examples",
    "fingerprint",
    "line",
    "message",
    "severity",
    "source_ip",
}


def fingerprint(finding: dict[str, Any]) -> str:
    """Return a stable short fingerprint for a finding."""
    stable = {key: value for key, value in finding.items() if key not in VOLATILE_FIELDS}
    encoded = json.dumps(stable, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def load_baseline(path: str | Path) -> set[str]:
    """Load baseline fingerprints. Raise ValueError for invalid files."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read baseline: {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"baseline is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        raise ValueError("baseline must be an object with a findings list")
    result: set[str] = set()
    for item in payload["findings"]:
        if isinstance(item, dict) and isinstance(item.get("fingerprint"), str):
            result.add(item["fingerprint"])
        elif isinstance(item, str):
            result.add(item)
        else:
            raise ValueError("baseline findings need a fingerprint string")
    return result


def write_baseline(path: str | Path, tool: str, findings: list[dict[str, Any]]) -> None:
    """Write current finding fingerprints to a baseline file."""
    entries = [
        {
            "fingerprint": fingerprint(item),
            "rule": item.get("rule", ""),
            "severity": item.get("severity", ""),
        }
        for item in findings
    ]
    unique = {entry["fingerprint"]: entry for entry in entries}
    payload = {
        "version": 1,
        "tool": tool,
        "findings": [unique[key] for key in sorted(unique)],
    }
    target = Path(path)
    if target.parent != Path(""):
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def parse_ignore(values: list[str] | None) -> set[str]:
    """Split comma-separated ignore patterns into a set."""
    patterns: set[str] = set()
    for value in values or []:
        for part in value.split(","):
            cleaned = part.strip()
            if cleaned:
                patterns.add(cleaned)
    return patterns


def is_ignored(rule: str, patterns: set[str]) -> bool:
    """Return True when the rule matches any ignore pattern."""
    return any(fnmatch.fnmatchcase(rule, pattern) for pattern in patterns)


def apply_gate(
    result: dict[str, Any],
    *,
    ignore: set[str] | None = None,
    baseline: set[str] | None = None,
) -> dict[str, Any]:
    """Apply ignore rules and baseline, then recompute summary counts."""
    patterns = ignore or set()
    known = baseline or set()
    findings = result.get("findings", [])
    kept: list[dict[str, Any]] = []
    ignored_count = 0
    baselined_count = 0
    for item in findings:
        item["fingerprint"] = fingerprint(item)
        rule = str(item.get("rule", ""))
        if is_ignored(rule, patterns):
            ignored_count += 1
            continue
        if item["fingerprint"] in known:
            baselined_count += 1
            continue
        kept.append(item)
    result["findings"] = kept
    summary = result.setdefault("summary", {})
    summary["findings"] = len(kept)
    summary["ignored"] = ignored_count
    summary["baselined"] = baselined_count
    counts = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for item in kept:
        severity = str(item.get("severity", ""))
        if severity in counts:
            counts[severity] += 1
        rule = str(item.get("rule", ""))
        by_rule[rule] = by_rule.get(rule, 0) + int(item.get("count", 1) or 1)
    summary["by_severity"] = counts
    if "by_rule" in summary:
        summary["by_rule"] = dict(sorted(by_rule.items()))
    return result


def failure_exit(findings: list[dict[str, Any]], fail_on: str | None) -> int:
    """Return 1 when --fail-on is triggered, otherwise 0."""
    if fail_on is None:
        return 0
    if fail_on == "any":
        return 1 if findings else 0
    threshold = SEVERITY_RANK.get(fail_on, 0)
    for item in findings:
        severity = str(item.get("severity", ""))
        if SEVERITY_RANK.get(severity, 99) <= threshold:
            return 1
    return 0


def add_common_arguments(parser: argparse.ArgumentParser, version: str, prog: str) -> None:
    """Add output, gate and exit-code options shared by all tools."""
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default=None,
        help="Output format: text, json, or SARIF 2.1.0 (default: text).",
    )
    parser.add_argument("--json", action="store_true", help="Alias for --format json.")
    parser.add_argument(
        "--min-severity",
        choices=("low", "medium", "high"),
        default="low",
        help="Only report findings at or above this severity (default: low).",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULE",
        help="Ignore a rule name or glob pattern. Repeatable or comma-separated.",
    )
    parser.add_argument(
        "--baseline", metavar="FILE", help="Suppress findings stored in a baseline."
    )
    parser.add_argument(
        "--write-baseline",
        metavar="FILE",
        help="Write current findings to a baseline file and exit 0.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("any", "high", "medium", "low", "none"),
        default=None,
        help="Exit 1 when a finding at or above this severity remains (default: none).",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Alias for --fail-on any.",
    )
    parser.add_argument("--version", action="version", version=f"{prog} {version}")


def finish_output(
    result: dict[str, Any],
    args: argparse.Namespace,
    tool: str,
    version: str,
    render_text: Callable[[dict[str, Any]], str],
    *,
    scanned: int,
    errors: list[dict[str, str]],
) -> int:
    """Apply the gate, print the report and return the process exit code."""
    try:
        baseline = load_baseline(args.baseline) if args.baseline else set()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result["errors"] = errors
    apply_gate(result, ignore=parse_ignore(args.ignore), baseline=baseline)
    assert isinstance(result.get("summary"), dict)
    result["summary"]["files_scanned"] = scanned
    if args.write_baseline:
        try:
            write_baseline(args.write_baseline, tool, result["findings"])
        except OSError as exc:
            print(f"error: cannot write baseline: {exc}", file=sys.stderr)
            return 2
    output_format = args.format or ("json" if args.json else "text")
    if output_format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif output_format == "sarif":
        print(json.dumps(to_sarif(result, tool, version), indent=2, ensure_ascii=False))
    else:
        print(render_text(result))
    if scanned == 0 and errors:
        return 2
    if args.write_baseline:
        return 0
    fail_on = args.fail_on or ("any" if args.fail_on_findings else None)
    if fail_on == "none":
        fail_on = None
    return failure_exit(result["findings"], fail_on)


def to_sarif(result: dict[str, Any], tool: str, version: str) -> dict[str, Any]:
    """Render findings as SARIF 2.1.0."""
    findings = result.get("findings", [])
    descriptions: dict[str, str] = {}
    for item in findings:
        rule = str(item.get("rule", ""))
        descriptions.setdefault(rule, str(item.get("message", rule)))
    rules = [
        {
            "id": rule,
            "name": rule,
            "shortDescription": {"text": descriptions[rule]},
            "properties": {"tags": ["security"]},
        }
        for rule in sorted(descriptions)
    ]
    results: list[dict[str, Any]] = []
    for item in findings:
        rule = str(item.get("rule", ""))
        severity = str(item.get("severity", "low"))
        message = str(item.get("message", rule))
        entry: dict[str, Any] = {
            "ruleId": rule,
            "level": SARIF_LEVEL.get(severity, "note"),
            "message": {"text": message},
            "properties": {
                "severity": severity,
                "fingerprint": item.get("fingerprint", fingerprint(item)),
                "count": item.get("count", 1),
            },
        }
        source = item.get("source")
        line = item.get("line")
        if isinstance(source, str) and source and isinstance(line, int) and line > 0:
            entry["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": source},
                        "region": {"startLine": line},
                    }
                }
            ]
        results.append(entry)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool,
                        "version": version,
                        "informationUri": f"https://github.com/noahv10fox-byte/{tool}",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
