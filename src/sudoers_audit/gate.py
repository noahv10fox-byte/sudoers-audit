"""Shared report gate: ignores, baselines, SARIF, config and exit codes.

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
CONFIG_KEYS = {
    "correlate",
    "disabled_rules",
    "fail_on",
    "ignore",
    "min_severity",
    "severity_overrides",
}
FAIL_ON_CHOICES = ("any", "high", "medium", "low", "none")
MIN_SEVERITY_CHOICES = ("low", "medium", "high")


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


def _string_list(config: dict[str, Any], key: str) -> list[str]:
    value = config.get(key, [])
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        raise ValueError(f"config key '{key}' must be a list of non-empty strings")
    return [item.strip() for item in value]


def load_config(path: str | Path | None) -> dict[str, Any]:
    """Load and validate the optional JSON configuration file.

    Supported keys: min_severity, fail_on, ignore, disabled_rules,
    severity_overrides, correlate. Unknown keys are rejected.
    """
    if path is None:
        return {}
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read config: {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"config is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("config must be a JSON object")
    unknown = sorted(set(payload) - CONFIG_KEYS)
    if unknown:
        raise ValueError(f"unknown config key(s): {', '.join(unknown)}")
    if "min_severity" in payload and payload["min_severity"] not in MIN_SEVERITY_CHOICES:
        raise ValueError("config key 'min_severity' must be low, medium, or high")
    if "fail_on" in payload and payload["fail_on"] not in FAIL_ON_CHOICES:
        raise ValueError("config key 'fail_on' must be any, high, medium, low, or none")
    for key in ("ignore", "disabled_rules"):
        _string_list(payload, key)
    if "correlate" in payload and not isinstance(payload["correlate"], bool):
        raise ValueError("config key 'correlate' must be true or false")
    overrides = payload.get("severity_overrides", {})
    if not isinstance(overrides, dict):
        raise ValueError("config key 'severity_overrides' must be an object")
    for rule, severity in overrides.items():
        if not isinstance(rule, str) or not rule.strip():
            raise ValueError("severity_overrides keys must be rule names")
        if severity not in SEVERITY_RANK:
            raise ValueError(f"severity_overrides['{rule}'] must be high, medium, or low")
    return payload


def resolve_min_severity(args: argparse.Namespace, config: dict[str, Any]) -> str:
    """Return the CLI min severity, falling back to config, then low."""
    value = getattr(args, "min_severity", None)
    if isinstance(value, str) and value:
        return value
    configured = config.get("min_severity", "low")
    return str(configured)


def is_ignored(rule: str, patterns: set[str]) -> bool:
    """Return True when the rule matches any ignore pattern."""
    return any(fnmatch.fnmatchcase(rule, pattern) for pattern in patterns)


def finding_entity(item: dict[str, Any]) -> str | None:
    """Extract the actor, client, host, or identity a finding refers to."""
    for key in ("actor", "principal", "entity", "client", "source_ip", "user"):
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    identity = item.get("identity")
    if isinstance(identity, dict):
        for key in ("arn", "user_name", "type"):
            value = identity.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    principals = item.get("principals")
    if isinstance(principals, list):
        for value in principals:
            if isinstance(value, str) and value.strip():
                return value.strip()
    return None


def correlate_findings(result: dict[str, Any], min_rules: int = 2) -> dict[str, Any]:
    """Add a derived finding when one entity triggers several distinct rules."""
    findings = result.get("findings", [])
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in findings:
        if not isinstance(item, dict) or item.get("rule") == "correlated_entity":
            continue
        entity = finding_entity(item)
        if entity is None:
            continue
        grouped.setdefault(entity, []).append(item)
    existing = {
        (str(item.get("entity", "")), str(item.get("rule", "")))
        for item in findings
        if isinstance(item, dict)
    }
    derived: list[dict[str, Any]] = []
    for entity, items in sorted(grouped.items()):
        rules = sorted({str(item.get("rule", "")) for item in items if item.get("rule")})
        if len(rules) < min_rules or (entity, "correlated_entity") in existing:
            continue
        severities = [str(item.get("severity", "low")) for item in items]
        best = min(severities, key=lambda value: SEVERITY_RANK.get(value, 99))
        severity = "high" if "high" in severities or len(rules) >= 3 else best
        examples: list[str] = []
        for item in items:
            rule = str(item.get("rule", ""))
            message = str(item.get("message", rule))
            example = f"{rule}: {message}"
            if example not in examples:
                examples.append(example)
            if len(examples) >= 3:
                break
        derived.append(
            {
                "rule": "correlated_entity",
                "severity": severity,
                "entity": entity,
                "count": len(rules),
                "rules": rules,
                "examples": examples,
                "message": (
                    f"{len(rules)} distinct rules fired for entity {entity}: {', '.join(rules)}"
                ),
            }
        )
    if derived:
        findings.extend(derived)
        result["findings"] = findings
    return result


def apply_gate(
    result: dict[str, Any],
    *,
    ignore: set[str] | None = None,
    baseline: set[str] | None = None,
    severity_overrides: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Apply severity overrides, ignore rules and baseline, then recompute counts."""
    patterns = ignore or set()
    known = baseline or set()
    overrides = severity_overrides or {}
    findings = result.get("findings", [])
    kept: list[dict[str, Any]] = []
    ignored_count = 0
    baselined_count = 0
    for item in findings:
        rule = str(item.get("rule", ""))
        override = overrides.get(rule)
        if override in SEVERITY_RANK:
            item["severity"] = override
        item["fingerprint"] = fingerprint(item)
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
    """Add output, gate, config and exit-code options shared by all tools."""
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default=None,
        help="Output format: text, json, or SARIF 2.1.0 (default: text).",
    )
    parser.add_argument("--json", action="store_true", help="Alias for --format json.")
    parser.add_argument(
        "--min-severity",
        choices=MIN_SEVERITY_CHOICES,
        default=None,
        help="Only report findings at or above this severity (default: low or config).",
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
        choices=FAIL_ON_CHOICES,
        default=None,
        help="Exit 1 when a finding at or above this severity remains (default: none).",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Alias for --fail-on any.",
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        help="JSON config file with ignore, min_severity, fail_on, severity_overrides, correlate.",
    )
    parser.add_argument(
        "--correlate",
        action="store_true",
        help="Add correlated_entity findings when one entity triggers several rules.",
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
    config: dict[str, Any] | None = None,
) -> int:
    """Apply the gate, print the report and return the process exit code.

    Exit codes: 0 clean or below threshold, 1 gate triggered, 2 input/config error.
    """
    settings = config or {}
    try:
        baseline = load_baseline(args.baseline) if args.baseline else set()
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result["errors"] = errors
    patterns = parse_ignore(args.ignore)
    patterns |= set(_string_list(settings, "ignore"))
    patterns |= set(_string_list(settings, "disabled_rules"))
    overrides = settings.get("severity_overrides", {})
    correlate = bool(getattr(args, "correlate", False)) or bool(settings.get("correlate", False))
    if correlate:
        correlate_findings(result)
    apply_gate(result, ignore=patterns, baseline=baseline, severity_overrides=overrides)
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
        rendered = render_text(result)
        counts = result["summary"].get("by_severity", {})
        trailer = (
            f"Summary: {result['summary'].get('findings', 0)} finding(s) "
            f"[high={counts.get('high', 0)} medium={counts.get('medium', 0)} "
            f"low={counts.get('low', 0)}], ignored={result['summary'].get('ignored', 0)}, "
            f"baselined={result['summary'].get('baselined', 0)}"
        )
        print(f"{rendered}\n{trailer}" if rendered else trailer)
    if scanned == 0 and errors:
        return 2
    if args.write_baseline:
        return 0
    fail_on = args.fail_on or ("any" if args.fail_on_findings else None)
    if fail_on is None:
        configured = settings.get("fail_on")
        if isinstance(configured, str):
            fail_on = configured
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
        entity = finding_entity(item)
        if entity is not None:
            entry["properties"]["entity"] = entity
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
