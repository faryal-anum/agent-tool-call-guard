# Policy Reference

A policy is a single JSON object. Unknown top-level keys are rejected so
typos fail loudly instead of silently disabling a rule. Validate any policy
with:

```bash
python -m agent_tool_call_guard validate --policy examples/policies/coding-agent.json
```

## Top level

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `name` | string | `default` | Policy name shown in reports and audit entries |
| `version` | integer | `1` | Policy document version |
| `description` | string | `""` | Human readable purpose |
| `default_action` | `allow` / `deny` / `require_approval` | `deny` | Applied when there is no allowlist |
| `tools` | object | `{}` | `allow` and `deny` glob pattern lists |
| `approval` | object | `{}` | Tools and argument patterns needing a human |
| `outbound_tools` | list | `[]` | Tools that can send data out (data-flow rule) |
| `argument_rules` | object | `{}` | Per-argument safety rules |
| `rate_limits` | object | `{}` | Per-tool session call limits |
| `data_flow` | object | `{}` | Sensitive value tracking rules |

## Tools

```json
"tools": {
  "allow": ["read_file", "search_*", "git_status"],
  "deny": ["delete_*", "deploy_*"]
}
```

Patterns are shell-style globs (`*`, `?`). Deny wins over allow. If `allow`
is non-empty, any tool not matching it is denied with `TOOL_NOT_ALLOWED`.
If `allow` is empty, `default_action` decides.

## Approval

```json
"approval": {
  "required_tools": ["git_commit", "issue_refund"],
  "required_arg_patterns": ["(?i)production|migration"]
}
```

Matching calls return `require_approval` and create a pending approval
request, unless a deny rule already fired.

## Argument rules

| Key | Rule id | Behaviour |
| --- | --- | --- |
| `block_path_traversal` (default `true`) | `PATH_TRAVERSAL` | Blocks `..` segments, `~` starts, and `%2e%2e` in path-like values |
| `blocked_path_patterns` | `PATH_BLOCKED` | Substring or glob match on path-like values, e.g. `.env`, `.ssh` |
| `allowed_path_roots` | `PATH_OUTSIDE_ALLOWED_ROOT` | Path arguments must live under one of these roots |
| `block_shell_metacharacters` | `SHELL_METACHARACTERS` | Blocks `;`, `&&`, `||`, backticks, `$(...)`, redirects, newlines in command arguments |
| `destructive_commands` | `DESTRUCTIVE_COMMAND` | Substring list checked in command/query arguments; a built-in list is used when omitted |
| `block_secret_like_values` (default `true`) | `SECRET_LIKE_VALUE` | Detects common credential shapes: cloud keys, tokens, private key blocks, password assignments, JWTs, card numbers |
| `allowed_domains` | `EXTERNAL_URL_NOT_ALLOWED` | URLs in any argument must be on these domains or their subdomains |
| `block_external_urls` | `EXTERNAL_URL_NOT_ALLOWED` | Blocks every URL when no domain allowlist is set |
| `max_string_length` | `STRING_TOO_LONG` | Per-string character limit |
| `max_file_size_bytes` | `FILE_TOO_LARGE` | Limit for `size` / `file_size` / `bytes` style arguments |
| `max_file_count` | `TOO_MANY_FILES` | Limit for `files` lists and `file_count` style arguments |
| `max_argument_count` | `TOO_MANY_ARGUMENTS` | Limit on top-level argument count |
| `max_spend_per_call` | `SPEND_PER_CALL_EXCEEDED` | Cap on `cost` / `amount` / `spend` / `price` style arguments in one call |
| `max_session_spend` | `SPEND_SESSION_EXCEEDED` | Cap on cumulative allowed spend in the session |

## Rate limits

```json
"rate_limits": {
  "per_tool_per_session": 200,
  "per_tool": {"write_file": 60, "fetch_url": 30}
}
```

Every attempt counts, including denied ones, so retry loops trip the limit
with `RATE_LIMIT_EXCEEDED`.

## Data flow

```json
"data_flow": {
  "block_sensitive_to_outbound": true,
  "sensitive_patterns": ["[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"],
  "outbound_tools": ["send_email", "fetch_url"]
}
```

Values matching `sensitive_patterns` (plus built-in secret shapes) found in
tool output via `observe_output` are remembered for the session. If one of
those exact values later appears in the arguments of an outbound tool, the
call is denied with `SENSITIVE_DATA_FLOW`. This catches the classic
read-a-secret-then-send-it-out sequence even when each call looks harmless
on its own.

## Rule id index

`TOOL_DENIED`, `TOOL_NOT_ALLOWED`, `DEFAULT_ACTION`,
`APPROVAL_REQUIRED_TOOL`, `APPROVAL_REQUIRED_PATTERN`, `PATH_TRAVERSAL`,
`PATH_BLOCKED`, `PATH_OUTSIDE_ALLOWED_ROOT`, `SHELL_METACHARACTERS`,
`DESTRUCTIVE_COMMAND`, `SECRET_LIKE_VALUE`, `EXTERNAL_URL_NOT_ALLOWED`,
`STRING_TOO_LONG`, `FILE_TOO_LARGE`, `TOO_MANY_FILES`,
`TOO_MANY_ARGUMENTS`, `SPEND_PER_CALL_EXCEEDED`, `SPEND_SESSION_EXCEEDED`,
`RATE_LIMIT_EXCEEDED`, `SENSITIVE_DATA_FLOW`, `ALLOWED`.

Rule ids are stable and safe to use in alerts and dashboards.
