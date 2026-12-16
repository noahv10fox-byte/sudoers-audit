from sudoers_audit.parser import ParsedSudoers, merge, parse_text


def test_parse_entries_aliases_defaults_and_includes() -> None:
    text = """
# global comment
Defaults env_reset
Defaults:alice !requiretty
User_Alias ADMINS = alice, bob
Cmnd_Alias WEB = /usr/bin/systemctl restart nginx, /usr/bin/journalctl -u nginx
Host_Alias SERVERS = web1, web2
#include /etc/sudoers.d/local
#includedir /etc/sudoers.d
@includedir /etc/sudoers.d/extra
ADMINS SERVERS = (root) NOPASSWD: /usr/bin/systemctl restart nginx, /usr/bin/journalctl
alice ALL = (ALL:ALL) ALL
"""
    parsed = parse_text(text, source="/etc/sudoers")
    assert len(parsed.entries) == 2
    first = parsed.entries[0]
    assert first.source == "/etc/sudoers"
    assert first.line == 11
    assert first.principals == ("ADMINS",)
    assert first.hosts == ("SERVERS",)
    assert first.runas_users == ("root",)
    assert first.tags == ("NOPASSWD",)
    assert first.commands == ("/usr/bin/systemctl restart nginx", "/usr/bin/journalctl")
    second = parsed.entries[1]
    assert second.runas_users == ("ALL",)
    assert second.runas_groups == ("ALL",)
    assert second.commands == ("ALL",)
    assert parsed.aliases["ADMINS"] == ["alice", "bob"]
    assert parsed.aliases["WEB"][0] == "/usr/bin/systemctl restart nginx"
    assert parsed.aliases["SERVERS"] == ["web1", "web2"]
    assert len(parsed.defaults) == 2
    assert len(parsed.includes) == 3
    assert parsed.malformed_lines == []


def test_continuations_escaped_commas_and_missing_runas() -> None:
    text = (
        "alice, bob ALL = /bin/ls \\\n"
        "    , /usr/bin/printf hello\\,world\n"
        "carol host1 = NOPASSWD:/bin/cat /var/log/syslog\n"
    )
    parsed = parse_text(text)
    assert len(parsed.entries) == 2
    first = parsed.entries[0]
    assert first.line == 1
    assert first.principals == ("alice", "bob")
    assert first.runas_users == ("root",)
    assert first.commands == ("/bin/ls", "/usr/bin/printf hello\\,world")
    second = parsed.entries[1]
    assert second.tags == ("NOPASSWD",)
    assert second.commands == ("/bin/cat /var/log/syslog",)


def test_malformed_lines_are_kept_not_raised() -> None:
    text = """
User_Alias
alice ALL
alice ALL = ()
alice ALL = (unclosed
bob host = (ops:wheel) PASSWD: /bin/true
"""
    parsed = parse_text(text, source="bad")
    assert parsed.entries[0].principals == ("bob",)
    assert parsed.entries[0].runas_users == ("ops",)
    assert parsed.entries[0].runas_groups == ("wheel",)
    assert parsed.entries[0].tags == ("PASSWD",)
    assert [item[1] for item in parsed.malformed_lines] == [2, 3, 4, 5]


def test_alias_without_equals_and_multiple_definitions() -> None:
    parsed = parse_text("User_Alias A = alice : B = bob\nHost_Alias BROKEN\n")
    assert parsed.aliases == {"A": ["alice"], "B": ["bob"]}
    assert parsed.malformed_lines[0][1] == 2


def test_merge_combines_results() -> None:
    target = ParsedSudoers()
    merge(target, parse_text("alice ALL = /bin/ls\n", source="a"))
    merge(target, parse_text("bob ALL = /bin/cat\n", source="b"))
    assert [entry.source for entry in target.entries] == ["a", "b"]
