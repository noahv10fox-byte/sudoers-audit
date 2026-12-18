"""Rule-based audit of parsed sudoers entries."""

from __future__ import annotations

from typing import Any

from sudoers_audit.parser import ParsedSudoers, SudoersEntry

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
DANGEROUS_BINARIES = {
    "apt",
    "apt-get",
    "ash",
    "awk",
    "bash",
    "busybox",
    "cat",
    "chattr",
    "chown",
    "chmod",
    "cp",
    "csh",
    "dash",
    "dd",
    "docker",
    "ed",
    "emacs",
    "env",
    "find",
    "fish",
    "ftp",
    "gawk",
    "gdb",
    "git",
    "gunzip",
    "gzip",
    "install",
    "irb",
    "ksh",
    "less",
    "lua",
    "ltrace",
    "make",
    "mawk",
    "more",
    "mount",
    "mv",
    "nano",
    "nc",
    "ncat",
    "netcat",
    "nvim",
    "nmap",
    "node",
    "nsenter",
    "perl",
    "php",
    "podman",
    "python",
    "python2",
    "python3",
    "pip",
    "pip3",
    "rsync",
    "ruby",
    "run-parts",
    "scp",
    "screen",
    "sftp",
    "sh",
    "socat",
    "ssh",
    "strace",
    "systemctl",
    "tar",
    "tcpdump",
    "tee",
    "visudo",
    "tmux",
    "unshare",
    "unzip",
    "vi",
    "vim",
    "xargs",
    "zsh",
    "zip",
    "chpasswd",
    "crontab",
    "journalctl",
    "passwd",
    "useradd",
    "userdel",
    "usermod",
}


def _binary_name(command: str) -> str:
    token = command.strip()
    while token.startswith("!"):
        token = token[1:].strip()
    if not token:
        return ""
    first = token.split()[0].strip("\"'")
    return first.rsplit("/", 1)[-1]


def _finding(
    entry: SudoersEntry, rule: str, severity: str, message: str, command: str | None
) -> dict[str, Any]:
    return {
        "rule": rule,
        "severity": severity,
        "source": entry.source,
        "line": entry.line,
        "principals": list(entry.principals),
        "hosts": list(entry.hosts),
        "runas_users": list(entry.runas_users),
        "runas_groups": list(entry.runas_groups),
        "command": command,
        "message": message,
    }


UNSAFE_ENV_TOKENS = (
    "ld_audit",
    "ld_library_path",
    "ld_preload",
    "bash_env",
    "node_options",
    "perl5lib",
    "pythonpath",
    "pythonstartup",
    "rubyopt",
)


def _expand_commands(
    command: str,
    aliases: dict[str, list[str]],
    seen: frozenset[str] = frozenset(),
) -> list[str]:
    """Expand command aliases recursively, guarding against cycles."""

    token = command.strip().lstrip("!").strip()
    if token in seen or token not in aliases:
        return [command]
    members = aliases[token]
    if not members:
        return [command]
    expanded: list[str] = []
    for member in members:
        expanded.extend(_expand_commands(member, aliases, seen | {token}))
    return expanded


def _unsafe_defaults(source: str, line: int, raw: str) -> tuple[str, str] | None:
    """Return (severity, message) when a Defaults line weakens security."""

    lowered = raw.lower()
    if "!authenticate" in lowered:
        return "high", "Defaults disables password authentication"
    if "!env_reset" in lowered:
        return "medium", "Defaults disables environment reset"
    if "!secure_path" in lowered:
        return "medium", "Defaults disables secure_path"
    if "env_keep" in lowered and any(token in lowered for token in UNSAFE_ENV_TOKENS):
        return "medium", "Defaults keeps a loader or interpreter environment variable"
    return None


def _default_finding(
    source: str, line: int, rule: str, severity: str, message: str
) -> dict[str, Any]:
    return {
        "rule": rule,
        "severity": severity,
        "source": source,
        "line": line,
        "principals": [],
        "hosts": [],
        "runas_users": [],
        "runas_groups": [],
        "command": None,
        "message": message,
    }


def audit(parsed: ParsedSudoers, min_severity: str = "low") -> dict[str, Any]:
    """Analyze parsed entries and return a JSON-ready report."""

    findings: list[dict[str, Any]] = []
    for source, line, raw in parsed.defaults:
        unsafe = _unsafe_defaults(source, line, raw)
        if unsafe is not None:
            severity, message = unsafe
            findings.append(_default_finding(source, line, "unsafe_defaults", severity, message))
    for entry in parsed.entries:
        if "NOPASSWD" in entry.tags:
            findings.append(
                _finding(
                    entry,
                    "nopasswd",
                    "high",
                    "passwordless sudo is configured",
                    None,
                )
            )
        if "SETENV" in entry.tags:
            findings.append(
                _finding(
                    entry,
                    "setenv_tag",
                    "medium",
                    "SETENV lets the caller control environment variables",
                    None,
                )
            )
        if any(value == "ALL" for value in (*entry.runas_users, *entry.runas_groups)):
            findings.append(
                _finding(
                    entry,
                    "broad_runas",
                    "medium",
                    "the command may run as any user or group",
                    None,
                )
            )
        expanded: list[str] = []
        for raw_command in entry.commands:
            expanded.extend(_expand_commands(raw_command, parsed.aliases))
        allowed_all = any(
            command.strip().upper() == "ALL" or _binary_name(command) == "ALL"
            for command in expanded
        )
        if allowed_all and "NOPASSWD" in entry.tags:
            findings.append(
                _finding(
                    entry,
                    "nopasswd_all_commands",
                    "high",
                    "passwordless sudo grants every command (NOPASSWD + ALL)",
                    "ALL",
                )
            )
        for command in expanded:
            binary = _binary_name(command)
            if command.strip().upper() == "ALL" or binary == "ALL":
                findings.append(
                    _finding(
                        entry,
                        "all_commands",
                        "high",
                        "the entry grants every command",
                        command,
                    )
                )
                continue
            if binary == "sudoedit" and any(char in command for char in ("*", "?", "[")):
                findings.append(
                    _finding(
                        entry,
                        "sudoedit_wildcard",
                        "high",
                        "sudoedit with a wildcard can edit unintended files as root",
                        command,
                    )
                )
            if binary in DANGEROUS_BINARIES:
                findings.append(
                    _finding(
                        entry,
                        "dangerous_command",
                        "high",
                        f"the binary '{binary}' can be used to escalate privileges",
                        command,
                    )
                )
            if any(char in command for char in ("*", "?", "[")):
                findings.append(
                    _finding(
                        entry,
                        "wildcard_command",
                        "medium",
                        "wildcards in a sudo command can widen the allowed arguments",
                        command,
                    )
                )

    threshold = SEVERITY_RANK.get(min_severity, 2)
    filtered = [item for item in findings if SEVERITY_RANK[item["severity"]] <= threshold]
    filtered.sort(
        key=lambda item: (
            SEVERITY_RANK[item["severity"]],
            item["source"],
            item["line"],
            item["rule"],
            item["command"] or "",
        )
    )
    counts = dict.fromkeys(SEVERITY_RANK, 0)
    for item in filtered:
        counts[item["severity"]] += 1
    return {
        "summary": {
            "files_scanned": 0,
            "entries": len(parsed.entries),
            "aliases": len(parsed.aliases),
            "defaults": len(parsed.defaults),
            "includes": len(parsed.includes),
            "malformed_lines": len(parsed.malformed_lines),
            "findings": len(filtered),
            "by_severity": counts,
        },
        "aliases": parsed.aliases,
        "findings": filtered,
    }
