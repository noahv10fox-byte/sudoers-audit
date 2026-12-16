# sudoers-audit

`sudoers-audit` is an offline Python CLI that audits exported sudoers policy
files. It reports passwordless sudo, broad runas rules, all-command grants,
wildcard commands, and dangerous binaries that can be used to escalate
privileges. Version **0.1.0**.

It reads local files only. It never edits policy, runs `sudo`, or contacts the
network.

## What it checks

- Parses user specifications, `User_Alias`/`Host_Alias`/`Cmnd_Alias`/`Runas_Alias`,
  `Defaults`, `#include`/`#includedir`/`@include`/`@includedir`, comments, and
  backslash continuations.
- **high** – `nopasswd`: the entry has a `NOPASSWD` tag.
- **high** – `all_commands`: the entry grants `ALL` commands.
- **high** – `dangerous_command`: the command starts with a binary that can
  usually spawn a shell or read/write files (editors, shells, interpreters,
  `systemctl`, `docker`, `mount`, `find`, `awk`, `tar`, and similar).
- **medium** – `broad_runas`: the runas user or group is `ALL`.
- **medium** – `wildcard_command`: the command contains `*`, `?`, or `[`.

Malformed lines are counted and reported, not raised as errors. All findings
include the source path, line number, principals, hosts, runas fields, rule,
severity, and matching command when present.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
sudoers-audit /etc/sudoers /etc/sudoers.d/*
sudoers-audit sudoers.example --json
sudoers-audit sudoers.example --min-severity high
sudoers-audit sudoers.example --fail-on-findings
python -m sudoers_audit sudoers.example
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan with no failing condition, `1` when
`--fail-on-findings` is set and findings remain, `2` when no input file could
be read. Unreadable files produce warnings on stderr and entries in `errors`.

### Real output example

Input `sudoers.example`:

```text
Defaults env_reset
alice ALL = (ALL:ALL) NOPASSWD: ALL
bob ALL = (root) /usr/bin/vim /etc/hosts
carol ALL = /usr/bin/systemctl restart nginx*
dave ALL = (root) /bin/ls
```

Command:

```bash
sudoers-audit sudoers.example
```

Real output:

```text
Scanned 1 file(s): 4 entry(ies), 0 alias(es), 1 default(s), 0 include(s), 0 malformed line(s).
Findings (5):
  [HIGH] sudoers.example:2 alice: all_commands - the entry grants every command command=ALL
  [HIGH] sudoers.example:2 alice: nopasswd - passwordless sudo is configured
  [HIGH] sudoers.example:3 bob: dangerous_command - the binary 'vim' can be used to escalate privileges command=/usr/bin/vim /etc/hosts
  [MEDIUM] sudoers.example:2 alice: broad_runas - the command may run as any user or group
  [MEDIUM] sudoers.example:4 carol: wildcard_command - wildcards in a sudo command can widen the allowed arguments command=/usr/bin/systemctl restart nginx*
```

With `--json`, the report contains `summary`, `aliases`, `findings`, and
`errors`. Each finding has `rule`, `severity`, `source`, `line`, `principals`,
`hosts`, `runas_users`, `runas_groups`, `command`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=sudoers_audit --cov-branch --cov-fail-under=85
```

CI runs these checks on Python 3.10, 3.11, and 3.12. A `v*` tag runs the
release workflow, checks the tag against `pyproject.toml`, builds the wheel and
source distribution, and uploads both to a GitHub release.

## Honest limits

- The parser covers common sudoers syntax, not the full grammar. It does not
  resolve aliases, expand includes, or follow included files. Audit the main
  file and the included files explicitly.
- Multi-host specifications joined with `:` on one line are not split into
  separate host entries. They may be reported as malformed.
- Only full-line `#` comments and include directives are recognized. Inline
  comments are not stripped, so unusual quoting can affect command matching.
- Dangerous-binary detection is name-based and intentionally conservative.
  It reports the listed interpreters and utilities even when arguments restrict
  them. It does not prove exploitability and does not check file permissions.
- `broad_runas` flags `ALL` in runas users or groups. It does not flag
  `(root)` alone because running a specific command as root is common.
- Wildcard detection checks for `*`, `?`, and `[` anywhere in the command,
  including arguments. Review each hit.
- Configuration is reported per entry and command. The tool does not calculate
  a numeric risk score, deduplicate aliases, or compare against a baseline.
- Multiple files are merged into one report. Source paths and line numbers are
  preserved, and a later file with the same alias name replaces the earlier
  alias list.
