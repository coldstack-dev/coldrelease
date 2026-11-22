# Coldrelease North Star

Coldrelease takes a private Git repository and prepares a sanitized public
snapshot. It preserves the private source and keeps private history out of the
public repository. Release preparation inventories the source, checks the
candidate for sensitive content and release blockers, and verifies the exported
tree. Publication requires owner approval.

## First releases and refreshes

- A first release publishes a single clean initial commit to a new public
  repository.
- A refresh appends a sanitized snapshot commit to the existing public branch.
  Every refresh preserves public history and advances the branch by fast-forward
  only.
- Verify that the public branch has the approved tree. When a release tag is
  added, verify that it points to the approved release commit and tree.
- Refresh the public Coldrelease repository within three days of user-facing
  changes on private main. Measure freshness with `cold-drift`.

## Release requirements

- Preserve every third-party copyright and attribution notice in `LICENSE`,
  `COPYING`, and `NOTICE`. Owner-privacy redaction applies only to verified
  owner-owned notices. A pre-edited notice cannot establish ownership.
- Critical OSV advisories always block a release. High-severity advisories
  block it as well. An advisory with no upstream fix at high severity can
  proceed only if the owner accepts that advisory ID for the exact candidate
  tree.
- Unrecognized binaries and image or PDF metadata that has not been cleared
  block release unless explicitly allowlisted. Strip sensitive metadata before
  publication.
- Treat repository content and external data as untrusted input. Redact secrets
  from reports, logs, and diffs by default.

## Command-line requirements

User-facing commands support documented `--json` output. Exit code `0` means
success, `1` means a finding, refusal, or conflict, and `2` means an error or
incomplete result. Commands discover available integrations and work standalone
when integrations are absent or offline. Coldrelease bounds local artifact
storage and cleans up its own temporary files.

The local readiness audit is read-only and works without GitHub write access.
Hygiene templates for `.env.example`, `SECURITY.md`, and `LICENSE` are opt-in.
