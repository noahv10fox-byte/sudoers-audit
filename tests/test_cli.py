import json
from pathlib import Path
from typing import Any

from sudoers_audit import __version__
from sudoers_audit.cli import main, render_text

SAMPLE = "\n".join(
    [
        "Defaults env_reset",
        "alice ALL = (ALL:ALL) NOPASSWD: ALL",
        "bob ALL = /usr/bin/vim /etc/hosts",
        "carol ALL = /bin/ls",
    ]
)


def test_cli_json_and_severity_filter(tmp_path: Path, capsys: Any) -> None:
    policy = tmp_path / "sudoers"
    policy.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(policy), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["errors"] == []
    assert payload["summary"]["by_severity"]["high"] == 3
    assert payload["summary"]["by_severity"]["medium"] == 1

    assert main([str(policy), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert all(item["severity"] == "high" for item in high["findings"])


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    policy = tmp_path / "sudoers"
    policy.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(policy)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 3 entry(ies)" in text
    assert "Findings (4):" in text
    assert "[HIGH]" in text
    assert "nopasswd" in text

    assert main([str(policy), "--fail-on-findings"]) == 1
    assert "Findings (4):" in capsys.readouterr().out


def test_cli_clean_policy_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "sudoers"
    clean.write_text("alice ALL = (root) /bin/ls\n", encoding="utf-8")
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No risky sudoers entries found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing")


def test_cli_version_and_bad_severity(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.2.0"
    assert "0.2.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 1,
            "entries": 0,
            "aliases": 0,
            "defaults": 0,
            "includes": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
        },
        "findings": [],
        "aliases": {},
    }
    assert "No risky sudoers entries found." in render_text(result)
