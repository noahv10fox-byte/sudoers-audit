from sudoers_audit.analyzer import audit
from sudoers_audit.parser import parse_text

SAMPLE = """
Defaults env_reset
alice ALL = (ALL:ALL) NOPASSWD: ALL
bob ALL = /usr/bin/vim /etc/hosts
carol ALL = /usr/bin/systemctl restart nginx*
dave ALL = (root) /bin/ls
"""


def test_detects_all_rules_and_sorts_by_severity() -> None:
    parsed = parse_text(SAMPLE, source="/etc/sudoers")
    result = audit(parsed)
    rules = [(item["rule"], item["severity"], item["principals"][0]) for item in result["findings"]]
    assert ("nopasswd", "high", "alice") in rules
    assert ("broad_runas", "medium", "alice") in rules
    assert ("all_commands", "high", "alice") in rules
    assert ("nopasswd_all_commands", "high", "alice") in rules
    assert ("dangerous_command", "high", "bob") in rules
    assert ("wildcard_command", "medium", "carol") in rules
    assert ("dangerous_command", "high", "carol") in rules
    assert result["summary"]["findings"] == len(rules)
    assert result["summary"]["by_severity"] == {"high": 5, "medium": 2, "low": 0}
    assert result["summary"]["entries"] == 4
    assert result["summary"]["defaults"] == 1
    assert result["findings"][0]["severity"] == "high"


def test_min_severity_filters_findings() -> None:
    parsed = parse_text(SAMPLE)
    high_only = audit(parsed, min_severity="high")
    assert all(item["severity"] == "high" for item in high_only["findings"])
    assert high_only["summary"]["by_severity"] == {"high": 5, "medium": 0, "low": 0}
    medium = audit(parsed, min_severity="medium")
    assert medium["summary"]["findings"] == 7


def test_negated_and_quoted_shell_commands() -> None:
    parsed = parse_text('alice ALL = !/bin/bash, "/usr/bin/python3 -c print(1)"\n')
    rules = [item["rule"] for item in audit(parsed)["findings"]]
    assert rules.count("dangerous_command") == 2


def test_clean_policy_has_no_findings() -> None:
    parsed = parse_text("alice ALL = (root) /bin/ls, /usr/bin/id\n")
    result = audit(parsed)
    assert result["findings"] == []
    assert result["summary"]["by_severity"] == {"high": 0, "medium": 0, "low": 0}
