# Coldrelease — Agent Guide

Local release gate for auditing and exporting Git repos before publication. No telemetry.

## Install and verify
```sh
python3 -m venv .venv && . .venv/bin/activate && python -m pip install .
coldrelease --build-info --json
```

## First command (offline, read-only)
```sh
coldrelease audit . --json
```
Inspect workflow state with `coldrelease status <repo> --run <id> --json`.

## Exit codes
- `0` (PASS / Green): no unresolved findings.
- `1` (FAIL / Red): at least one finding or policy refusal.
- `2` (INCOMPLETE / Yellow): bad arguments, missing prerequisite, or incomplete coverage.

## Safety rules
- Never run `release`, `approve`, `publish`, `ship`, `make-public`, `sanitize`, or a guarded `git push`, and never pass `--create`, `--apply`, or `--yes`, without the user's explicit go.
- Keep `--denylist` and `--reports` outside the target repository; use `coldrelease COMMAND --help` for flags.
