# sudoers-audit

`sudoers-audit` is an offline Python CLI that audits exported sudoers policy files and `sudo -l` output. It reports passwordless sudo, broad runas rules, all-command grants, wildcard commands, unsafe Defaults, and dangerous binaries. Version **0.3.0**.

It reads local files only. It never edits configuration, runs external tools, or contacts the network.

## What it checks

- Parses user specifications, `User_Alias`/`Host_Alias`/`Cmnd_Alias`/`Runas_Alias`, `Defaults` (including `Cmnd_Spec` and `@host` forms), includes, comments, line continuations, and escaped commas.
- Expands command aliases recursively with a cycle guard before checking each command.
- **high** – `nopasswd`: the entry has a `NOPASSWD` tag.
- **high** – `all_commands`: the entry grants `ALL` commands.
- **high** – `dangerous_command`: the command starts with a binary that can usually spawn a shell or read/write files.
- **high** – `unsafe_defaults`: `!authenticate`, or a Defaults list that disables `env_reset`/`secure_path` or keeps a loader variable such as `LD_PRELOAD`.
- **medium** – `broad_runas`: the runas user or group is `ALL`.
- **medium** – `wildcard_command`: the command contains `*`, `?`, or `[`.
- **medium** – `setenv_tag`: the entry carries `SETENV`, allowing the caller to pass environment variables.
- **high** – `nopasswd_all_commands`: privilege escalation correlation when one entry combines `NOPASSWD` with `ALL` commands; **high** – `sudoedit_wildcard`: `sudoedit` with wildcard arguments; expanded dangerous binary list and loader environment tokens (`LD_AUDIT`, `NODE_OPTIONS`, `PERL5LIB`, `RUBYOPT`).

Malformed or unreadable records are counted and reported, not raised as errors.

## Input formats

Auto-detected sudoers files and `sudo -l` output (`--input-format {auto,sudoers,sudo-l}`). The `sudo -l` parser reads the `User ... may run the following commands` preamble and skips explanatory text. Also reads a normalized JSON export (`--input-format json`, auto-detected) with `defaults`, `aliases`, and `entries` objects.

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
sudo -l > sudo-l.txt && sudoers-audit sudo-l.txt
sudoers-audit sudoers.example --format sarif --fail-on high
sudoers-audit sudoers.example --baseline sudoers-baseline.json --fail-on any
sudoers-audit sudoers.example --config policy.json --correlate --fail-on high
python -m sudoers_audit sudoers.example
```

### Common CI gate options

| Option | Meaning |
| --- | --- |
| `--format {text,json,sarif}` | Output format (default: `text`). `--json` is an alias for `--format json`. |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low` or the config value). |
| `--fail-on {any,high,medium,low,none}` | Exit with status 1 when a remaining finding meets the threshold (`--fail-on-findings` is an alias for `--fail-on any`). |
| `--ignore RULE[,RULE]` | Drop findings whose rule matches the comma-separated names or glob patterns. |
| `--baseline FILE` | Hide findings whose fingerprint exists in a baseline JSON file. |
| `--write-baseline FILE` | Write the current finding fingerprints to FILE and exit 0. |
| `--config FILE` | Read JSON settings: `ignore`, `disabled_rules`, `min_severity`, `fail_on`, `severity_overrides`, `correlate`. |
| `--correlate` | Add a `correlated_entity` finding when one entity (client, principal, actor, workload) triggers two or more rules. |
| `--version` | Print the version. |

Exit codes: `0` for a completed scan with no failing condition, `1` when a `--fail-on` condition (CLI or config) is met by findings that remain after ignore, baseline, and severity filtering, and `2` when no input file could be read, the baseline file is invalid, or the config file is missing or invalid. Unreadable files produce warnings on stderr and entries in `errors`. `--write-baseline` always exits `0` after a successful scan.

Text output ends with a severity summary line such as `Summary: 2 finding(s) [high=1 medium=1 low=0], ignored=0, baselined=0`.

### External config and correlation

A JSON config file can be kept next to your policy. CLI options override config values:

```json
{
  "min_severity": "medium",
  "fail_on": "high",
  "ignore": ["low-noise-rule"],
  "disabled_rules": ["accepted-rule"],
  "severity_overrides": {"some-rule": "medium"},
  "correlate": true
}
```

Use it with `--config policy.json`. `--correlate` (or `"correlate": true`) groups findings that share the same client, principal, actor, workload, or identity. When one entity triggers two or more distinct rules, the tool adds a `correlated_entity` finding that lists the rules and raises the combined severity.

Baseline entries store a truncated SHA-256 fingerprint of each finding, computed from stable fields only (rule, message, source, and similar values) and ignoring volatile fields such as line numbers, counts, examples, and timestamps. To refresh an accepted-risk baseline:

```bash
sudoers-audit sudoers.example --write-baseline baseline.json
sudoers-audit sudoers.example --baseline baseline.json --fail-on any --format sarif > report.sarif
```

### Real output example

Input `sudoers.example`:

```text
Defaults env_reset
Defaults !authenticate
alice ALL = (ALL:ALL) NOPASSWD: SETENV: ALL
bob ALL = (root) /usr/bin/vim /etc/hosts
carol ALL = /usr/bin/systemctl restart nginx*
dave ALL = (root) /bin/ls
```

Command:

```bash
sudoers-audit sudoers.example
```

Output:

```text
Scanned 1 file(s): 4 entry(ies), 0 alias(es), 2 default(s), 0 include(s), 0 malformed line(s).
Findings (6):
  [HIGH] /tmp/tmp3re4bdco/sudoers.example:2 (defaults): unsafe_defaults - Defaults disables password authentication
  [HIGH] /tmp/tmp3re4bdco/sudoers.example:3 alice: nopasswd - passwordless sudo is configured
  [HIGH] /tmp/tmp3re4bdco/sudoers.example:4 bob: dangerous_command - the binary 'vim' can be used to escalate privileges command=/usr/bin/vim /etc/hosts
  [HIGH] /tmp/tmp3re4bdco/sudoers.example:5 carol: dangerous_command - the binary 'systemctl' can be used to escalate privileges command=/usr/bin/systemctl restart nginx*
  [MEDIUM] /tmp/tmp3re4bdco/sudoers.example:3 alice: broad_runas - the command may run as any user or group
  [MEDIUM] /tmp/tmp3re4bdco/sudoers.example:5 carol: wildcard_command - wildcards in a sudo command can widen the allowed arguments command=/usr/bin/systemctl restart nginx*
Summary: 6 finding(s) [high=4 medium=2 low=0], ignored=0, baselined=0
```

## Tests and CI

```bash
ruff format --check .
ruff check .
mypy src
pytest -q --cov=sudoers_audit --cov-branch --cov-fail-under=90
python -m build
```

The GitHub Actions workflow runs the same checks on Python 3.10, 3.11, and 3.12 and enforces 90% branch coverage. Tests cover parsers, analyzers, CLI behavior, gate and baseline logic, corrupt input, and seeded fuzz cases.

## Honest limits

- Heuristic, not a sudoers parser replacement: include files are not followed automatically and complex nested aliases are expanded only when defined in the input.
- `sudo -l` output is parsed heuristically from command lines; localized output or custom prompts can reduce coverage.
- Severity reflects common privilege-escalation potential, not your local threat model. Use `--ignore` or `--baseline` for accepted rules.
- JSON export is a documented normalized schema, not the `visudo -x` format.
- Detection is heuristic and meant to speed up human review; it is not a compliance certification or a replacement for reading the configuration.
