import json
from pathlib import Path

import pytest

from sudoers_audit.gate import (
    apply_gate,
    failure_exit,
    fingerprint,
    is_ignored,
    load_baseline,
    parse_ignore,
    to_sarif,
    write_baseline,
)


def sample() -> dict[str, object]:
    return {
        "summary": {
            "findings": 3,
            "by_severity": {"high": 1, "medium": 1, "low": 1},
            "by_rule": {},
        },
        "findings": [
            {"rule": "alpha", "severity": "high", "message": "a", "source": "f", "line": 2},
            {"rule": "beta", "severity": "medium", "message": "b", "count": 4},
            {"rule": "gamma", "severity": "low", "message": "c"},
        ],
        "errors": [],
    }


def test_fingerprint_is_stable_and_ignores_volatile_fields() -> None:
    first = {"rule": "r", "severity": "high", "line": 1, "message": "x", "source": "s"}
    second = {"rule": "r", "severity": "low", "line": 9, "message": "y", "source": "s"}
    assert fingerprint(first) == fingerprint(second)
    assert fingerprint(first) != fingerprint({"rule": "other", "source": "s"})


def test_ignore_patterns_and_gate_counts() -> None:
    patterns = parse_ignore(["alpha, beta", " gam* ", ""])
    assert patterns == {"alpha", "beta", "gam*"}
    assert is_ignored("gamma", patterns)
    assert not is_ignored("alpha", {"beta"})
    result = apply_gate(sample(), ignore={"beta"}, baseline=set())
    assert [item["rule"] for item in result["findings"]] == ["alpha", "gamma"]
    assert result["summary"]["findings"] == 2
    assert result["summary"]["ignored"] == 1
    assert result["summary"]["baselined"] == 0
    assert result["summary"]["by_severity"] == {"high": 1, "medium": 0, "low": 1}
    assert result["summary"]["by_rule"] == {"alpha": 1, "gamma": 1}


def test_baseline_roundtrip_and_suppression(tmp_path: Path) -> None:
    target = tmp_path / "sub" / "baseline.json"
    result = sample()
    write_baseline(target, "tool", result["findings"])  # type: ignore[arg-type]
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["version"] == 1
    assert payload["tool"] == "tool"
    assert len(payload["findings"]) == 3
    known = load_baseline(target)
    gated = apply_gate(sample(), baseline=known)
    assert gated["findings"] == []
    assert gated["summary"]["baselined"] == 3
    assert gated["summary"]["by_severity"] == {"high": 0, "medium": 0, "low": 0}


def test_baseline_accepts_plain_strings_and_rejects_bad_files(tmp_path: Path) -> None:
    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps({"findings": ["abc", {"fingerprint": "def"}]}))
    assert load_baseline(plain) == {"abc", "def"}
    for content in ("not json", "[]", '{"findings": {}}', '{"findings": [1]}'):
        bad = tmp_path / "bad.json"
        bad.write_text(content)
        with pytest.raises(ValueError):
            load_baseline(bad)
    with pytest.raises(ValueError):
        load_baseline(tmp_path / "missing.json")


def test_failure_exit_thresholds() -> None:
    findings = [{"rule": "a", "severity": "medium"}, {"rule": "b", "severity": "low"}]
    assert failure_exit(findings, None) == 0
    assert failure_exit(findings, "high") == 0
    assert failure_exit(findings, "medium") == 1
    assert failure_exit(findings, "any") == 1
    assert failure_exit([], "any") == 0
    assert failure_exit(findings, "low") == 1


def test_to_sarif_shape_and_locations() -> None:
    result = apply_gate(sample())
    sarif = to_sarif(result, "tool", "0.3.0")
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "tool"
    assert run["tool"]["driver"]["version"] == "0.3.0"
    assert sorted(rule["id"] for rule in run["tool"]["driver"]["rules"]) == [
        "alpha",
        "beta",
        "gamma",
    ]
    levels = {item["ruleId"]: item["level"] for item in run["results"]}
    assert levels == {"alpha": "error", "beta": "warning", "gamma": "note"}
    with_location = [item for item in run["results"] if item["ruleId"] == "alpha"][0]
    assert with_location["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "f"
    assert with_location["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    beta = [item for item in run["results"] if item["ruleId"] == "beta"][0]
    assert "locations" not in beta
    assert beta["properties"]["count"] == 4
    assert beta["properties"]["fingerprint"]


def test_main_module_runs(capsys: object) -> None:
    import runpy
    import sys

    old = sys.argv
    sys.argv = ["tool", "--version"]
    try:
        runpy.run_module("sudoers_audit", run_name="__main__")
    except SystemExit as exc:
        assert exc.code == 0
    finally:
        sys.argv = old
