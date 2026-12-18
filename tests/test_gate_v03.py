import argparse
import json
import sys
from pathlib import Path

import pytest

from sudoers_audit.gate import (
    apply_gate,
    correlate_findings,
    failure_exit,
    finding_entity,
    finish_output,
    load_config,
    parse_ignore,
    resolve_min_severity,
    to_sarif,
)


def args_namespace(**overrides: object) -> argparse.Namespace:
    defaults: dict[str, object] = {
        "format": None,
        "json": False,
        "min_severity": None,
        "ignore": [],
        "baseline": None,
        "write_baseline": None,
        "fail_on": None,
        "fail_on_findings": False,
        "config": None,
        "correlate": False,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def sample_result() -> dict[str, object]:
    return {
        "summary": {"findings": 2, "by_severity": {"high": 1, "medium": 1, "low": 0}},
        "findings": [
            {
                "rule": "alpha",
                "severity": "high",
                "message": "a",
                "client": "10.0.0.1",
                "source": "f",
                "line": 1,
            },
            {
                "rule": "beta",
                "severity": "medium",
                "message": "b",
                "client": "10.0.0.1",
            },
        ],
        "errors": [],
    }


def test_load_config_valid_and_resolution(tmp_path: Path) -> None:
    assert load_config(None) == {}
    path = tmp_path / "config.json"
    payload = {
        "min_severity": "medium",
        "fail_on": "high",
        "ignore": ["alpha"],
        "disabled_rules": ["beta"],
        "severity_overrides": {"alpha": "low"},
        "correlate": True,
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert load_config(path) == payload
    args = args_namespace()
    assert resolve_min_severity(args, payload) == "medium"
    assert resolve_min_severity(args_namespace(min_severity="high"), payload) == "high"
    assert resolve_min_severity(args, {}) == "low"


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        '{"unknown": 1}',
        '{"min_severity": "critical"}',
        '{"fail_on": "sometimes"}',
        '{"ignore": "alpha"}',
        '{"disabled_rules": [1]}',
        '{"correlate": "yes"}',
        '{"severity_overrides": []}',
        '{"severity_overrides": {"a": "urgent"}}',
        '{"severity_overrides": {"": "high"}}',
    ],
)
def test_load_config_rejects_bad_values(tmp_path: Path, content: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(path)


def test_load_config_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        load_config(tmp_path / "missing.json")


def test_finding_entity_all_sources() -> None:
    assert finding_entity({"actor": "84"}) == "84"
    assert finding_entity({"principal": "root"}) == "root"
    assert finding_entity({"entity": "default/pod"}) == "default/pod"
    assert finding_entity({"client": "1.2.3.4"}) == "1.2.3.4"
    assert finding_entity({"source_ip": "5.6.7.8"}) == "5.6.7.8"
    assert finding_entity({"user": "alice"}) == "alice"
    assert finding_entity({"identity": {"arn": "arn:aws:iam::1:user/a"}}) == "arn:aws:iam::1:user/a"
    assert finding_entity({"principals": ["", "bob"]}) == "bob"
    assert finding_entity({"rule": "no-entity"}) is None


def test_correlate_findings_severity_and_idempotence() -> None:
    result = sample_result()
    correlate_findings(result)
    correlated = [item for item in result["findings"] if item["rule"] == "correlated_entity"]
    assert len(correlated) == 1
    assert correlated[0]["severity"] == "high"
    assert correlated[0]["entity"] == "10.0.0.1"
    assert correlated[0]["rules"] == ["alpha", "beta"]
    assert correlated[0]["count"] == 2
    correlate_findings(result)
    assert len([item for item in result["findings"] if item["rule"] == "correlated_entity"]) == 1


def test_correlate_medium_and_low_paths() -> None:
    medium = {
        "summary": {},
        "findings": [
            {"rule": "a", "severity": "medium", "message": "m", "client": "c"},
            {"rule": "b", "severity": "low", "message": "l", "client": "c"},
        ],
    }
    correlate_findings(medium)
    derived = [item for item in medium["findings"] if item["rule"] == "correlated_entity"][0]
    assert derived["severity"] == "medium"
    three = {
        "summary": {},
        "findings": [
            {"rule": "a", "severity": "low", "message": "a", "client": "x"},
            {"rule": "b", "severity": "low", "message": "b", "client": "x"},
            {"rule": "c", "severity": "low", "message": "c", "client": "x"},
        ],
    }
    correlate_findings(three)
    assert [item for item in three["findings"] if item["rule"] == "correlated_entity"][0][
        "severity"
    ] == "high"
    no_entity = {"summary": {}, "findings": [{"rule": "a", "severity": "high"}]}
    assert correlate_findings(no_entity)["findings"] == [{"rule": "a", "severity": "high"}]
    single = {"summary": {}, "findings": [{"rule": "a", "severity": "high", "client": "c"}]}
    assert len(correlate_findings(single)["findings"]) == 1


def test_apply_gate_overrides_and_sarif_entity() -> None:
    result = sample_result()
    apply_gate(result, severity_overrides={"alpha": "low"}, ignore=set(), baseline=set())
    severities = {item["rule"]: item["severity"] for item in result["findings"]}
    assert severities == {"alpha": "low", "beta": "medium"}
    sarif = to_sarif(result, "tool", "0.3.0")
    properties = sarif["runs"][0]["results"][0]["properties"]
    assert properties["entity"] == "10.0.0.1"
    assert failure_exit(result["findings"], "low") == 1
    assert parse_ignore(["a, b"]) == {"a", "b"}


def test_finish_output_config_and_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "ignore": ["alpha"],
                "fail_on": "medium",
                "severity_overrides": {"beta": "high"},
                "correlate": True,
            }
        ),
        encoding="utf-8",
    )
    config = load_config(config_path)
    args = args_namespace()
    code = finish_output(
        sample_result(),
        args,
        "tool",
        "0.3.0",
        lambda result: "rendered",
        scanned=1,
        errors=[],
        config=config,
    )
    out = capsys.readouterr().out
    assert "ignored=1" in out
    assert "Summary: 2 finding(s)" in out
    assert code == 1


def test_finish_output_fail_on_config_none_and_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = args_namespace(format="json")
    code = finish_output(
        sample_result(),
        args,
        "tool",
        "0.3.0",
        lambda result: "",
        scanned=1,
        errors=[],
        config={"fail_on": "none"},
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["findings"] == 2
    assert code == 0
    code = finish_output(
        {"summary": {}, "findings": []},
        args_namespace(),
        "tool",
        "0.3.0",
        lambda result: "",
        scanned=0,
        errors=[{"path": "x", "error": "missing"}],
        config=None,
    )
    assert code == 2
    code = finish_output(
        {"summary": {}, "findings": []},
        args_namespace(fail_on_findings=True),
        "tool",
        "0.3.0",
        lambda result: "",
        scanned=1,
        errors=[],
        config=None,
    )
    assert code == 0
    bad_baseline = args_namespace(baseline=str(tmp_path / "missing.json"))
    with pytest.MonkeyPatch.context():
        code = finish_output(
            {"summary": {}, "findings": []},
            bad_baseline,
            "tool",
            "0.3.0",
            lambda result: "",
            scanned=1,
            errors=[],
        )
    assert code == 2
    assert "error:" in capsys.readouterr().err


def test_finish_output_sarif_and_write_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = tmp_path / "sub" / "baseline.json"
    code = finish_output(
        sample_result(),
        args_namespace(format="sarif", write_baseline=str(baseline)),
        "tool",
        "0.3.0",
        lambda result: "",
        scanned=1,
        errors=[],
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["runs"][0]["tool"]["driver"]["version"] == "0.3.0"
    assert baseline.exists()


def test_finish_output_correlate_and_fail_on_alias(capsys: pytest.CaptureFixture[str]) -> None:
    result = sample_result()
    code = finish_output(
        result,
        args_namespace(correlate=True, fail_on="high"),
        "tool",
        "0.3.0",
        lambda item: "text",
        scanned=1,
        errors=[],
    )
    assert code == 1
    assert "correlated_entity" in [item["rule"] for item in result["findings"]]
    assert "Summary:" in capsys.readouterr().out


def test_finish_output_write_baseline_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = tmp_path / "adir"
    directory.mkdir()
    code = finish_output(
        sample_result(),
        args_namespace(write_baseline=str(directory)),
        "tool",
        "0.3.0",
        lambda item: "",
        scanned=1,
        errors=[],
    )
    assert code == 2
    assert "cannot write baseline" in capsys.readouterr().err
    assert sys.stderr is not None
