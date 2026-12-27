"""Command line interface.

Exit codes for `check`: 0 allow, 2 deny, 3 require approval, 1 usage or
policy error. Other commands exit 0 on success and 1 on error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import AuditLog, verify_audit_log
from .engine import GuardEngine, simulate
from .models import Decision, ToolCall
from .policy import Policy, PolicyError, validate_policy_file
from .reports import to_html, to_json, to_markdown


def _load_policy(path: str) -> Policy:
    return Policy.from_file(path)


def _load_trace(path: str) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8")
    stripped = text.strip()
    if stripped.startswith("["):
        data = json.loads(stripped)
        if not isinstance(data, list):
            raise ValueError("trace JSON must be a list of events")
        return data
    events = []
    for line in stripped.splitlines():
        if line.strip():
            events.append(json.loads(line))
    return events


def cmd_check(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    try:
        arguments = json.loads(args.args) if args.args else {}
    except json.JSONDecodeError as exc:
        print(f"error: --args is not valid JSON: {exc}", file=sys.stderr)
        return 1
    if not isinstance(arguments, dict):
        print("error: --args must be a JSON object", file=sys.stderr)
        return 1
    audit = AuditLog(args.audit_log) if args.audit_log else None
    engine = GuardEngine(policy, audit_log=audit)
    result = engine.check(ToolCall(tool=args.tool, arguments=arguments))
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(result.explain())
        if result.approval_id:
            print(f"  approval_id: {result.approval_id}")
    return {Decision.ALLOW: 0, Decision.DENY: 2, Decision.REQUIRE_APPROVAL: 3}[result.decision]


def cmd_simulate(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    events = _load_trace(args.trace)
    audit = AuditLog(args.audit_log) if args.audit_log else None
    engine, results = simulate(policy, events, audit_log=audit)
    for result in results:
        print(result.explain())
    summary = engine.summary()
    d = summary["decisions"]
    print(f"\nSummary: {summary['total']} calls | allow={d['allow']} "
          f"deny={d['deny']} require_approval={d['require_approval']} "
          f"| session_spend={summary['session_spend']:g} "
          f"| pending_approvals={summary['pending_approvals']}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    errors = validate_policy_file(args.policy)
    if errors:
        print(f"INVALID: {args.policy}")
        for err in errors:
            print(f"  - {err}")
        return 1
    policy = _load_policy(args.policy)
    print(f"OK: {args.policy} (policy '{policy.name}' v{policy.version}, "
          f"default_action={policy.default_action}, "
          f"allow={len(policy.allow_tools)} deny={len(policy.deny_tools)} "
          f"approval={len(policy.approval_tools)})")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    events = _load_trace(args.trace)
    engine, results = simulate(policy, events)
    summary = engine.summary()
    render = {"json": to_json, "markdown": to_markdown, "html": to_html}[args.format]
    content = render(policy.name, results, summary)
    if args.output:
        Path(args.output).write_text(content, encoding="utf-8")
        print(f"Wrote {args.format} report to {args.output} "
              f"({summary['total']} calls, policy '{policy.name}')")
    else:
        print(content)
    return 0


def cmd_verify_audit(args: argparse.Namespace) -> int:
    result = verify_audit_log(args.audit_log)
    if result["ok"]:
        print(f"OK: audit chain verified ({result['entries']} entries)")
        return 0
    print(f"BROKEN: audit chain verification failed ({result['entries']} entries)")
    for err in result["errors"]:
        print(f"  - {err}")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-tool-call-guard",
        description="Runtime policy guard that checks every AI agent tool call before execution.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="check a single tool call")
    p.add_argument("--policy", required=True)
    p.add_argument("--tool", required=True)
    p.add_argument("--args", default="{}", help="tool arguments as a JSON object")
    p.add_argument("--audit-log")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("simulate", help="replay a trace file (JSON list or JSONL)")
    p.add_argument("--policy", required=True)
    p.add_argument("--trace", required=True)
    p.add_argument("--audit-log")
    p.set_defaults(func=cmd_simulate)

    p = sub.add_parser("validate", help="validate a policy file")
    p.add_argument("--policy", required=True)
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("report", help="simulate a trace and write a report")
    p.add_argument("--policy", required=True)
    p.add_argument("--trace", required=True)
    p.add_argument("--format", choices=["json", "markdown", "html"], default="markdown")
    p.add_argument("--output")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("verify-audit", help="verify an audit log hash chain")
    p.add_argument("--audit-log", required=True)
    p.set_defaults(func=cmd_verify_audit)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (PolicyError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
