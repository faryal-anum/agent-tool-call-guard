# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-27

### Added
- Runtime policy engine with allow / deny / require-approval decisions and
  explainable reasons carrying stable rule ids.
- Declarative JSON policies: tool allowlist and denylist with glob patterns,
  argument rules (path traversal, blocked paths, allowed roots, shell
  metacharacters, destructive commands, secret-like values, domain
  allowlist, string, file size and file count limits, spend caps), per-tool
  session rate limits, and approval rules.
- Data-flow rule: sensitive values observed in tool output cannot flow into
  declared outbound tools.
- Approval workflow state with pending, approved, and rejected requests.
- Append-only JSONL audit log with a SHA-256 hash chain and verification.
- CLI commands: `check`, `simulate`, `validate`, `report`, `verify-audit`.
- JSON, Markdown, and HTML reports.
- Example policies for a coding agent, a support agent, and a data analyst,
  plus safe and blocked example traces.
- Architecture, policy reference, and threat model documentation.
