import json
from pathlib import Path
from typing import Any

from sudoers_audit.analyzer import audit
from sudoers_audit.cli import main, render_text
from sudoers_audit.gate import apply_gate
from sudoers_audit.parser import parse_sudo_list, parse_text

SUDO_LIST = """Matching Defaults entries for alice on host:
    env_reset, mail_badpass

User alice may run the following commands on host:
    (ALL : ALL) NOPASSWD: ALL
    (root) /bin/ls, /usr/bin/vim /etc/hosts
    (root)
    (broken
"""


def test_parse_sudo_list_entries_and_malformed() -> None:
    parsed = parse_sudo_list(SUDO_LIST, source="sudo-l.txt")
    assert len(parsed.entries) == 2
    first = parsed.entries[0]
    assert first.principals == ("alice",)
    assert first.hosts == ("localhost",)
    assert first.runas_users == ("ALL",)
    assert first.runas_groups == ("ALL",)
    assert first.tags == ("NOPASSWD",)
    assert first.commands == ("ALL",)
    second = parsed.entries[1]
    assert second.runas_users == ("root",)
    assert second.commands == ("/bin/ls", "/usr/bin/vim /etc/hosts")
    assert [item[1] for item in parsed.malformed_lines] == [7, 8]
    fallback = parse_sudo_list("(root) /bin/ls\n", source="plain")
    assert fallback.entries[0].principals == ("unknown",)


def test_unsafe_defaults_setenv_and_alias_expansion() -> None:
    text = "\n".join(
        [
            "Defaults !authenticate",
            "Defaults !env_reset",
            "Defaults !secure_path",
            "Defaults env_keep += LD_PRELOAD PYTHONPATH",
            "Defaults env_keep += LANG",
            "Defaults requiretty",
            "Defaults !authenticate, !env_reset",
            "User_Alias ADMINS = alice",
            "Cmnd_Alias SHELLS = /bin/bash, FILES",
            "Cmnd_Alias FILES = /usr/bin/vi, /bin/cat /var/log/*",
            "Cmnd_Alias LOOP = OTHER",
            "Cmnd_Alias OTHER = LOOP",
            "Cmnd_Alias EMPTY = ",
            "Cmnd_Alias GRANT = ALL",
            "ADMINS ALL = (root) SETENV: SHELLS, LOOP, EMPTY, GRANT",
        ]
    )
    result = audit(parse_text(text, source="sudoers"))
    rules = [(item["rule"], item["severity"]) for item in result["findings"]]
    assert rules.count(("unsafe_defaults", "high")) == 2
    assert rules.count(("unsafe_defaults", "medium")) == 3
    assert ("setenv_tag", "medium") in rules
    commands = {item["command"] for item in result["findings"] if item["command"]}
    assert "/bin/bash" in commands
    assert "/usr/bin/vi" in commands
    assert "/bin/cat /var/log/*" in commands
    assert "ALL" in commands
    render = render_text(result)
    assert "(defaults): unsafe_defaults" in render


def test_alias_cycles_and_clean_defaults() -> None:
    parsed = parse_text(
        "Cmnd_Alias A = B\nCmnd_Alias B = A\nDefaults env_reset\nbob ALL = (root) A\n",
        source="s",
    )
    assert audit(parsed)["findings"] == []
    assert audit(parse_text("Defaults !requiretty\n"))["findings"] == []


def test_cli_new_gate_flags(tmp_path: Path, capsys: Any) -> None:
    policy = tmp_path / "sudoers"
    policy.write_text(
        "Defaults !authenticate\nalice ALL = (ALL:ALL) NOPASSWD: /usr/bin/vim\n",
        encoding="utf-8",
    )
    assert main([str(policy), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 4

    assert main([str(policy), "--ignore", "nopasswd,broad_*", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["ignored"] == 2
    assert payload["summary"]["ignored"] + payload["summary"]["findings"] == 4

    baseline = tmp_path / "baseline.json"
    assert main([str(policy), "--write-baseline", str(baseline), "--fail-on", "any"]) == 0
    assert baseline.exists()
    capsys.readouterr()
    assert main([str(policy), "--baseline", str(baseline), "--fail-on", "any", "--json"]) == 0
    filtered = json.loads(capsys.readouterr().out)
    assert filtered["summary"]["baselined"] == 4
    assert filtered["findings"] == []

    assert main([str(policy), "--fail-on", "high"]) == 1
    capsys.readouterr()
    assert main([str(policy), "--fail-on", "none", "--fail-on-findings"]) == 0
    capsys.readouterr()

    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main([str(policy), "--baseline", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err
    assert main([str(policy), "--write-baseline", str(tmp_path)]) == 2
    assert "cannot write baseline" in capsys.readouterr().err


def test_cli_sudo_list_autodetect_and_explicit(tmp_path: Path, capsys: Any) -> None:
    listing = tmp_path / "listing.txt"
    listing.write_text(SUDO_LIST, encoding="utf-8")
    assert main([str(listing), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["entries"] == 2
    assert payload["summary"]["malformed_lines"] == 2
    assert payload["summary"]["by_severity"]["high"] == 4
    assert main([str(listing), "--input-format", "sudo-l"]) == 0
    assert "Findings (5):" in capsys.readouterr().out


def test_gate_counts_and_no_findings_text() -> None:
    result = audit(parse_text("alice ALL = /bin/ls\n"))
    result = apply_gate(result)
    assert result["summary"]["ignored"] == 0
    assert result["summary"]["baselined"] == 0
    assert "No risky sudoers entries found." in render_text(result)
