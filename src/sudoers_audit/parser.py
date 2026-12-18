"""Parse common sudoers syntax into structured entries and aliases."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

ALIAS_TYPES = ("User_Alias", "Host_Alias", "Cmnd_Alias", "Runas_Alias")
TAG_NAMES = {
    "EXEC",
    "FOLLOW",
    "INTERCEPT",
    "LOG_INPUT",
    "LOG_OUTPUT",
    "MAIL",
    "NOEXEC",
    "NOFOLLOW",
    "NOINTERCEPT",
    "NOLOG_INPUT",
    "NOLOG_OUTPUT",
    "NOMAIL",
    "NOPASSWD",
    "NOSETENV",
    "PASSWD",
    "SETENV",
}

_ALIAS_RE = re.compile(r"^(User_Alias|Host_Alias|Cmnd_Alias|Runas_Alias)\s+(.+)$")
_USER_SPEC_RE = re.compile(r"^(\S+(?:\s*,\s*\S+)*)\s+(\S+(?:\s*,\s*\S+)*)\s*=\s*(.+)$")
_RUNAS_RE = re.compile(r"^\(([^)]*)\)\s*(.*)$")
_TAG_RE = re.compile(r"^([A-Z_]+):\s*(.*)$")


@dataclass(frozen=True)
class SudoersEntry:
    """One parsed user specification line."""

    source: str
    line: int
    principals: tuple[str, ...]
    hosts: tuple[str, ...]
    runas_users: tuple[str, ...]
    runas_groups: tuple[str, ...]
    tags: tuple[str, ...]
    commands: tuple[str, ...]
    raw: str


@dataclass
class ParsedSudoers:
    """Everything parsed from one or more sudoers files."""

    entries: list[SudoersEntry] = field(default_factory=list)
    aliases: dict[str, list[str]] = field(default_factory=dict)
    defaults: list[tuple[str, int, str]] = field(default_factory=list)
    includes: list[tuple[str, int, str]] = field(default_factory=list)
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def _split_list(text: str) -> list[str]:
    """Split a comma list while keeping escaped commas inside one item."""

    items: list[str] = []
    current: list[str] = []
    escaped = False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            current.append(char)
            escaped = True
        elif char == ",":
            items.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    items.append("".join(current).strip())
    return [item for item in items if item]


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash continuations and return (start_line, content) pairs."""

    result: list[tuple[int, str]] = []
    buffer: list[str] = []
    start = 1
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.rstrip()
        if not buffer:
            start = number
        if stripped.endswith("\\"):
            buffer.append(stripped[:-1].rstrip())
            continue
        buffer.append(stripped)
        result.append((start, " ".join(part for part in buffer if part).strip()))
        buffer = []
    if buffer:
        result.append((start, " ".join(part for part in buffer if part).strip()))
    return result


def _parse_alias_definitions(rest: str) -> list[tuple[str, list[str]]]:
    chunks = re.split(r"\s*:\s*(?=[A-Za-z][A-Za-z0-9_]*\s*=)", rest)
    parsed: list[tuple[str, list[str]]] = []
    for chunk in chunks:
        if "=" not in chunk:
            continue
        name, members = chunk.split("=", 1)
        name = name.strip()
        parsed.append((name, _split_list(members)))
    return parsed


def _parse_remainder(
    remainder: str,
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    runas_users: tuple[str, ...] = ("root",)
    runas_groups: tuple[str, ...] = ()
    if remainder.startswith("("):
        match = _RUNAS_RE.match(remainder)
        if match is None:
            return runas_users, runas_groups, (), ()
        runas_text, remainder = match.group(1), match.group(2)
        if ":" in runas_text:
            users_text, groups_text = runas_text.split(":", 1)
        else:
            users_text, groups_text = runas_text, ""
        parsed_users = tuple(_split_list(users_text)) or ("root",)
        parsed_groups = tuple(_split_list(groups_text))
        runas_users = parsed_users
        runas_groups = parsed_groups

    tags: list[str] = []
    commands: list[str] = []
    for segment in _split_list(remainder):
        tag_match = _TAG_RE.match(segment)
        if tag_match and tag_match.group(1) in TAG_NAMES:
            tags.append(tag_match.group(1))
            command = tag_match.group(2).strip()
            if command:
                commands.append(command)
        else:
            commands.append(segment)
    return runas_users, runas_groups, tuple(tags), tuple(commands)


def parse_text(text: str, source: str = "<stdin>") -> ParsedSudoers:
    """Parse sudoers text and keep recoverable lines instead of failing."""

    parsed = ParsedSudoers()
    for line_number, content in _logical_lines(text):
        if not content:
            continue
        stripped = content.strip()
        if stripped.startswith(("#include", "#includedir", "@include", "@includedir")):
            parsed.includes.append((source, line_number, stripped))
            continue
        if stripped.startswith("#"):
            continue

        alias_match = _ALIAS_RE.match(stripped)
        if alias_match:
            definitions = _parse_alias_definitions(alias_match.group(2))
            if definitions:
                for name, members in definitions:
                    parsed.aliases[name] = members
            else:
                parsed.malformed_lines.append((source, line_number, stripped))
            continue

        if stripped.startswith("Defaults"):
            parsed.defaults.append((source, line_number, stripped))
            continue

        spec_match = _USER_SPEC_RE.match(stripped)
        if spec_match is None:
            parsed.malformed_lines.append((source, line_number, stripped))
            continue
        principals = tuple(_split_list(spec_match.group(1)))
        hosts = tuple(_split_list(spec_match.group(2)))
        runas_users, runas_groups, tags, commands = _parse_remainder(spec_match.group(3))
        if not principals or not hosts or not commands:
            parsed.malformed_lines.append((source, line_number, stripped))
            continue
        parsed.entries.append(
            SudoersEntry(
                source=source,
                line=line_number,
                principals=principals,
                hosts=hosts,
                runas_users=runas_users,
                runas_groups=runas_groups,
                tags=tags,
                commands=commands,
                raw=stripped,
            )
        )
    return parsed


_SUDO_L_HEADER_RE = re.compile(r"\bUser\s+(\S+)\s+may run the following commands\b")


def parse_sudo_list(text: str, source: str = "<stdin>") -> ParsedSudoers:
    """Parse the command listing printed by ``sudo -l``."""

    parsed = ParsedSudoers()
    principal = "unknown"
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        header = _SUDO_L_HEADER_RE.search(line)
        if header is not None:
            principal = header.group(1).rstrip(":")
            continue
        if not line.startswith("("):
            continue
        match = _RUNAS_RE.match(line)
        if match is None:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        runas_text, remainder = match.group(1), match.group(2)
        if ":" in runas_text:
            users_text, groups_text = runas_text.split(":", 1)
        else:
            users_text, groups_text = runas_text, ""
        runas_users = tuple(_split_list(users_text)) or ("root",)
        runas_groups = tuple(_split_list(groups_text))
        _users, _groups, tags, commands = _parse_remainder(f"({runas_text}) {remainder}")
        if not commands:
            parsed.malformed_lines.append((source, number, line[:200]))
            continue
        parsed.entries.append(
            SudoersEntry(
                source=source,
                line=number,
                principals=(principal,),
                hosts=("localhost",),
                runas_users=runas_users,
                runas_groups=runas_groups,
                tags=tags,
                commands=commands,
                raw=line,
            )
        )
    return parsed


def looks_like_json(text: str) -> bool:
    """Return True for a normalized JSON sudoers export."""
    stripped = text.strip()
    if not stripped.startswith("{"):
        return False
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return False
    return isinstance(payload, dict) and ("entries" in payload or "defaults" in payload)


def parse_json(text: str, source: str = "<stdin>") -> ParsedSudoers:
    """Parse a JSON export with defaults, aliases and entry objects."""
    parsed = ParsedSudoers()
    try:
        payload: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        parsed.malformed_lines.append((source, 1, f"invalid JSON: {exc.msg}"))
        return parsed
    if not isinstance(payload, dict):
        parsed.malformed_lines.append((source, 1, "JSON export must be an object"))
        return parsed
    aliases = payload.get("aliases")
    if isinstance(aliases, dict):
        for keyword in ALIAS_TYPES:
            group = aliases.get(keyword)
            if not isinstance(group, dict):
                continue
            for name, members in group.items():
                if not isinstance(name, str) or not isinstance(members, list):
                    parsed.malformed_lines.append((source, 1, f"invalid alias {name}"))
                    continue
                cleaned = [str(item).strip() for item in members if str(item).strip()]
                if not cleaned:
                    parsed.malformed_lines.append((source, 1, f"empty alias {name}"))
                    continue
                parsed.aliases[name] = cleaned

    def as_line(item: dict[str, Any], fallback: int) -> int:
        value = item.get("line")
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
        return fallback

    def as_tuple(value: Any) -> tuple[str, ...]:
        if not isinstance(value, list):
            return ()
        return tuple(str(entry).strip() for entry in value if str(entry).strip())

    defaults = payload.get("defaults")
    if isinstance(defaults, list):
        for index, item in enumerate(defaults, start=1):
            if isinstance(item, str) and item.strip():
                parsed.defaults.append((source, index, item.strip()))
            elif isinstance(item, dict) and isinstance(item.get("raw"), str):
                parsed.defaults.append((source, as_line(item, index), item["raw"].strip()))
            else:
                parsed.malformed_lines.append((source, index, "invalid default entry"))
    elif defaults is not None:
        parsed.malformed_lines.append((source, 1, "defaults must be a list"))
    entries = payload.get("entries")
    if isinstance(entries, list):
        for index, item in enumerate(entries, start=1):
            if not isinstance(item, dict):
                parsed.malformed_lines.append((source, index, "entry must be an object"))
                continue
            commands = as_tuple(item.get("commands"))
            if not commands:
                parsed.malformed_lines.append((source, index, "entry has no commands"))
                continue
            line = as_line(item, index)
            principals = as_tuple(item.get("principals"))
            if not principals:
                parsed.malformed_lines.append((source, line, "entry has no principals"))
                continue
            hosts = as_tuple(item.get("hosts")) or ("ALL",)
            raw_value = item.get("raw")
            raw = raw_value if isinstance(raw_value, str) else ""
            parsed.entries.append(
                SudoersEntry(
                    source=source,
                    line=line,
                    principals=principals,
                    hosts=hosts,
                    runas_users=as_tuple(item.get("runas_users")),
                    runas_groups=as_tuple(item.get("runas_groups")),
                    tags=tuple(tag.upper() for tag in as_tuple(item.get("tags"))),
                    commands=commands,
                    raw=raw,
                )
            )
    elif entries is not None:
        parsed.malformed_lines.append((source, 1, "entries must be a list"))
    return parsed


def merge(parsed: ParsedSudoers, other: ParsedSudoers) -> None:
    """Merge another parse result into an existing result."""

    parsed.entries.extend(other.entries)
    parsed.defaults.extend(other.defaults)
    parsed.includes.extend(other.includes)
    parsed.malformed_lines.extend(other.malformed_lines)
    for name, members in other.aliases.items():
        parsed.aliases[name] = list(members)
