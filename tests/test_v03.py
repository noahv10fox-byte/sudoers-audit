import json
from pathlib import Path
from typing import Any

from sudoers_audit.analyzer import audit
from sudoers_audit.cli import main
from sudoers_audit.parser import looks_like_json, parse_json, parse_text


def test_json_export_aliases_defaults_and_entries() -> None:
    payload = {
        "aliases": {"Cmnd_Alias": {"SHELLS": ["/bin/sh", "SHELLS2"]}, "Bad": {"X": "no"}},
        "defaults": [
            {"line": 4, "raw": "Defaults !authenticate"},
            "Defaults env_reset",
            {"raw": 1},
        ],
        "entries": [
            {
                "line": 7,
                "principals": ["alice"],
                "tags": ["nopasswd"],
                "commands": ["ALL"],
            },
            {"commands": "bad"},
            {"principals": ["bob"], "commands": ["/bin/ls"]},
            "bad-entry",
        ],
    }
    parsed = parse_json(json.dumps(payload), source="export.json")
    assert parsed.aliases["SHELLS"] == ["/bin/sh", "SHELLS2"]
    assert len(parsed.entries) == 2
    assert parsed.entries[0].line == 7
    assert parsed.entries[0].tags == ("NOPASSWD",)
    assert len(parsed.defaults) == 2
    assert len(parsed.malformed_lines) == 3
    rules = {item["rule"] for item in audit(parsed)["findings"]}
    assert {"nopasswd_all_commands", "all_commands"} <= rules


def test_json_export_malformed_shapes() -> None:
    assert parse_json("{", source="s").malformed_lines[0][1] == 1
    assert parse_json("[]", source="s").malformed_lines[0][1] == 1
    parsed = parse_json(
        json.dumps({"defaults": 1, "entries": 2, "aliases": {"Cmnd_Alias": {"E": []}}}), source="s"
    )
    assert len(parsed.malformed_lines) == 3
    assert looks_like_json('{"entries": []}')
    assert not looks_like_json("{")
    assert not looks_like_json('{"other": []}')
    assert not looks_like_json("user ALL = ALL")


def test_sudoedit_wildcard_and_new_env_keep_tokens() -> None:
    text = "\n".join(
        [
            "Defaults env_keep += LD_AUDIT NODE_OPTIONS RUBYOPT",
            "alice ALL = (root) NOPASSWD: sudoedit /etc/nginx/*.conf",
        ]
    )
    result = audit(parse_text(text, source="sudoers"))
    rules = {item["rule"]: item for item in result["findings"]}
    assert rules["sudoedit_wildcard"]["severity"] == "high"
    assert rules["unsafe_defaults"]["severity"] == "medium"


def test_cli_json_input_format_config_and_errors(tmp_path: Path, capsys: Any) -> None:
    export = tmp_path / "export.json"
    export.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "principals": ["alice"],
                        "tags": ["NOPASSWD"],
                        "commands": ["/bin/vim"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert main([str(export), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["entries"] == 1
    assert payload["findings"]

    config = tmp_path / "config.json"
    config.write_text(
        json.dumps(
            {
                "ignore": ["dangerous_command"],
                "severity_overrides": {"nopasswd": "medium"},
                "fail_on": "high",
                "min_severity": "high",
            }
        ),
        encoding="utf-8",
    )
    assert main([str(export), "--config", str(config), "--json"]) == 0
    configured = json.loads(capsys.readouterr().out)
    assert [item["severity"] for item in configured["findings"]] == ["medium"]

    bad = tmp_path / "bad.json"
    bad.write_text('{"min_severity": "urgent"}', encoding="utf-8")
    assert main([str(export), "--config", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err
    assert main([str(export), "--input-format", "json", "--config", str(config)]) == 0
    capsys.readouterr()
