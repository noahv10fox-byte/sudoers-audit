"""Rule-based audit of parsed sudoers entries."""

from __future__ import annotations

from typing import Any

from sudoers_audit.parser import ParsedSudoers, SudoersEntry

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
DANGEROUS_BINARIES = {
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
    "ruby",
    "scp",
    "screen",
    "sftp",
    "sh",
    "socat",
    "ssh",
    "strace",
    "tar",
    "tee",
    "tmux",
    "unshare",
    "unzip",
    "vi",
    "vim",
    "xargs",
    "zsh",
    "zip",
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


def audit(parsed: ParsedSudoers, min_severity: str = "low") -> dict[str, Any]:
    """Analyze parsed entries and return a JSON-ready report."""

    findings: list[dict[str, Any]] = []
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
        for command in entry.commands:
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
