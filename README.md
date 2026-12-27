# Agent Tool Call Guard

**AI agent security, tool call guardrails, and runtime policy enforcement for LLM agents.**

Agent Tool Call Guard checks **every AI agent tool call before execution** and
returns an explainable **allow / deny / require-approval** decision from a
declarative JSON policy. It is a dependency-free Python library and CLI you
can wrap around any agent framework, MCP-style tool server, or hand-rolled
tool loop.

![Dashboard preview](assets/dashboard.svg)

## Why

Agents get manipulated. A poisoned web page, ticket, or file can talk a model
into reading credential files, running destructive commands, sending data to
an attacker domain, or looping an expensive tool. Prompt-level instructions
are advice; a runtime guard is a checkpoint. This project gives that
checkpoint a policy language, session awareness, an approval workflow, and a
tamper-evident audit trail.

## Features

- **Tool allowlist and denylist** with glob patterns and a default action
  (deny by default).
- **Argument rules**: path traversal, blocked paths, allowed path roots,
  shell metacharacters, destructive commands, secret-like values, external
  URL and domain allowlist, string length, file size and file count limits,
  per-call and per-session spend caps.
- **Rate limits** per tool per session, counting every attempt so retry
  loops trip the limit.
- **Data-flow rule**: sensitive values seen in tool output cannot flow into
  declared outbound tools, catching read-then-send exfiltration.
- **Approval workflow**: risky tools and argument patterns pause for a human
  decision, with pending, approved, and rejected states.
- **Explainable decisions**: every result lists the rules that fired, with
  stable rule ids safe for alerts and dashboards.
- **Audit log**: append-only JSONL with a SHA-256 hash chain and a
  verification command. Argument values are never logged.
- **CLI**: `check`, `simulate` a trace file, `validate` a policy, `report`,
  and `verify-audit`.
- **Reports** in JSON, Markdown, and standalone HTML.
- **Example policies** for a coding agent, a support agent, and a data
  analyst, with safe and blocked example traces.
- Pure standard library Python 3.10+, zero dependencies, extensive tests.

## Quickstart

```bash
git clone https://github.com/faryal-anum/agent-tool-call-guard.git
cd agent-tool-call-guard
python -m pip install -e .
```

Check one call:

```bash
python -m agent_tool_call_guard check \
  --policy examples/policies/coding-agent.json \
  --tool read_file --args '{"path": "../../.env"}'
# DENY: read_file
#   [PATH_TRAVERSAL] argument 'path' contains a path traversal sequence
#   [PATH_BLOCKED] argument 'path' matches blocked path pattern '.env'
#   [PATH_OUTSIDE_ALLOWED_ROOT] argument 'path' is outside the allowed roots [...]
```

Simulate a recorded trace and generate a report:

```bash
python -m agent_tool_call_guard simulate \
  --policy examples/policies/coding-agent.json \
  --trace examples/traces/blocked-trace.jsonl

python -m agent_tool_call_guard report \
  --policy examples/policies/coding-agent.json \
  --trace examples/traces/blocked-trace.jsonl \
  --format html --output report.html
```

Use it in code:

```python
from agent_tool_call_guard import AuditLog, GuardEngine, Policy

policy = Policy.from_file("examples/policies/coding-agent.json")
engine = GuardEngine(policy, audit_log=AuditLog("audit.jsonl"))

result = engine.check("read_file", {"path": "src/app.py"})
if result.allowed:
    output = run_real_tool("read_file", {"path": "src/app.py"})
    engine.observe_output("read_file", output)   # feeds the data-flow rule
elif result.needs_approval:
    queue_for_human(result.approval_id)
else:
    print(result.explain())
```

Exit codes for `check`: `0` allow, `2` deny, `3` require approval, `1` error,
so the guard drops cleanly into shell pipelines and CI gates.

## How it works

```mermaid
flowchart LR
    A[Agent proposes<br/>tool call] --> B[GuardEngine]
    P[(JSON policy)] --> B
    S[(Session state)] --> B
    B -->|allow| C[Execute tool]
    B -->|deny| D[Reasons with rule ids]
    B -->|require approval| E[Human approval queue]
    E -->|approved| C
    C --> F[observe_output]
    F --> S
    B --> G[(Audit log<br/>hash chain)]
```

Decision precedence is strict: any deny rule wins over approval, and approval
wins over allow. Every triggered rule is listed in the explanation.

## Example policies

| Policy | Shape |
| --- | --- |
| [`coding-agent.json`](examples/policies/coding-agent.json) | Workspace-scoped file access, no shell or deploy tools, commits need approval, docs-only web access |
| [`support-agent.json`](examples/policies/support-agent.json) | Ticket tools, refunds and escalations need approval, spend caps, customer data cannot flow into outbound mail |
| [`data-analyst.json`](examples/policies/data-analyst.json) | Read-only query tools, exports need approval, bounded file sizes and spend |

## Documentation

- [Architecture](docs/architecture.md): components, session state, audit chain
- [Policy reference](docs/policy-reference.md): every key and rule id
- [Threat model](docs/threat-model.md): what is covered and honest limits

## Testing

```bash
python -m unittest discover -s tests -v
```

## Project layout

```text
src/agent_tool_call_guard/   library and CLI
examples/policies/           coding, support, and data analyst policies
examples/traces/             safe and blocked trace files
examples/quickstart.py       runnable demo
docs/                        architecture, policy reference, threat model
assets/dashboard.svg         dashboard preview artwork
tests/                       unittest suite
```

## License

MIT. See [LICENSE](LICENSE).

Built by Faryal Anum, Software Engineer and Graphic Designer.
