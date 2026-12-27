# Architecture

Agent Tool Call Guard sits between an AI agent and its tools. The agent
proposes a tool call, the guard evaluates it against a declarative JSON
policy plus per-session state, and only an `allow` decision (or a human
approved request) should reach the real tool.

## Flow

```mermaid
flowchart TD
    A[Agent proposes tool call] --> B[GuardEngine.check]
    P[(JSON policy)] --> B
    S[(Session state: counts, spend, sensitive values)] --> B
    B --> C{Tool allowlist / denylist}
    C --> D{Argument rules}
    D --> E{Rate limit and spend caps}
    E --> F{Data flow rule}
    F --> G{Approval rules}
    G --> H{Decision}
    H -->|allow| I[Execute tool]
    H -->|deny| J[Return reasons to agent]
    H -->|require approval| K[Approval queue]
    K -->|approved| I
    K -->|rejected| J
    I --> L[observe_output: track sensitive values]
    L --> S
    B --> M[(Audit log JSONL + hash chain)]
    K --> M
```

## Components

| Module | Responsibility |
| --- | --- |
| `models.py` | `ToolCall`, `Decision`, `Reason`, `DecisionResult` |
| `policy.py` | JSON policy loading and validation with readable errors |
| `engine.py` | Rule evaluation, session state, approvals, trace simulation |
| `audit.py` | Append-only JSONL audit log with SHA-256 hash chain |
| `reports.py` | JSON, Markdown, and HTML report rendering |
| `cli.py` | `check`, `simulate`, `validate`, `report`, `verify-audit` |

## Decision precedence

Rules never short-circuit the explanation: every triggered rule contributes
a reason with a stable rule id. The final decision is resolved by severity:

1. Any `deny` reason -> **deny**
2. Else any `approval` reason -> **require_approval**
3. Else -> **allow**

This means a destructive command inside an approval-required tool is still
denied outright, and the explanation lists both facts.

## Session state

One `GuardEngine` instance models one agent session:

- **Call counts** per tool drive rate limits. Every attempt counts, so a
  blocked retry loop still trips the limit.
- **Session spend** accumulates only from allowed calls; per-call and
  per-session caps are checked before execution.
- **Sensitive values** observed via `observe_output` are kept in memory
  only and used by the data-flow rule. They are never written to the audit
  log or reports.
- **Approvals** hold pending, approved, and rejected requests with who
  decided and when.

## Audit chain

Each audit entry stores `prev_hash` and `hash = SHA256(prev_hash + canonical
JSON of the entry)`. Editing, deleting, or reordering a line breaks
`verify-audit`. Entries contain tool names, decisions, and rule ids, never
argument values.

## Integration sketch

```python
from agent_tool_call_guard import GuardEngine, Policy, AuditLog

policy = Policy.from_file("examples/policies/coding-agent.json")
engine = GuardEngine(policy, audit_log=AuditLog("audit.jsonl"))

def guarded_call(tool, arguments):
    result = engine.check(tool, arguments)
    if result.denied:
        return {"error": result.explain()}
    if result.needs_approval:
        return {"pending_approval": result.approval_id}
    output = run_real_tool(tool, arguments)      # your tool runner
    engine.observe_output(tool, output)
    return output
```

The guard is deliberately synchronous and dependency-free so it can wrap
any agent framework, MCP-style tool server, or hand-rolled tool loop.
