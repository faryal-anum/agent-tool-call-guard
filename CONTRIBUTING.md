# Contributing

Thanks for your interest in improving Agent Tool Call Guard.

## Development setup

```bash
git clone https://github.com/faryal-anum/agent-tool-call-guard.git
cd agent-tool-call-guard
python -m pip install -e .
python -m unittest discover -s tests -v
```

The project is pure standard library Python 3.10+, so there are no runtime
dependencies to install.

## Guidelines

- Keep the zero-dependency promise: new features use the standard library.
- Every new rule needs a stable rule id, an explainable reason message, a
  policy reference entry, and tests for both the blocking and passing case.
- Deny must always win over require-approval, and require-approval over
  allow. Add a precedence test if you touch decision logic.
- Never log argument values or sensitive values to the audit log; rule ids
  and tool names only.
- Run the full test suite and the example traces before opening a pull
  request:

```bash
python -m unittest discover -s tests
python -m agent_tool_call_guard simulate \
  --policy examples/policies/coding-agent.json \
  --trace examples/traces/blocked-trace.jsonl
```

## Reporting security issues

If you find a policy bypass (a call that should be denied but is allowed),
please open an issue with the policy, the tool call, and the decision you
received. A minimal reproduction trace is the most helpful thing you can
share.
