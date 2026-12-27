"""JSON, Markdown, and HTML reports for simulation results."""
from __future__ import annotations

import html
import json
from collections import Counter
from typing import Any

from .models import DecisionResult


def report_dict(policy_name: str, results: list[DecisionResult],
                summary: dict[str, Any] | None = None) -> dict[str, Any]:
    counts = Counter(r.decision.value for r in results)
    rule_counts = Counter(rid for r in results for rid in r.rule_ids if rid != "ALLOWED")
    return {
        "policy": policy_name,
        "total_calls": len(results),
        "decisions": {k: counts.get(k, 0) for k in ("allow", "deny", "require_approval")},
        "rule_hits": dict(sorted(rule_counts.items())),
        "session": summary or {},
        "results": [r.to_dict() for r in results],
    }


def to_json(policy_name: str, results: list[DecisionResult],
            summary: dict[str, Any] | None = None) -> str:
    return json.dumps(report_dict(policy_name, results, summary), indent=2) + "\n"


def to_markdown(policy_name: str, results: list[DecisionResult],
                summary: dict[str, Any] | None = None) -> str:
    data = report_dict(policy_name, results, summary)
    d = data["decisions"]
    lines = [
        f"# Tool Call Guard Report: {policy_name}",
        "",
        f"- Total calls checked: **{data['total_calls']}**",
        f"- Allowed: **{d['allow']}**  |  Denied: **{d['deny']}**  |  "
        f"Require approval: **{d['require_approval']}**",
        "",
        "## Rule hits",
        "",
    ]
    if data["rule_hits"]:
        lines += ["| Rule | Hits |", "| --- | --- |"]
        lines += [f"| `{rule}` | {hits} |" for rule, hits in data["rule_hits"].items()]
    else:
        lines.append("No blocking rules triggered.")
    lines += ["", "## Decisions", "",
              "| # | Tool | Decision | Rules |", "| --- | --- | --- | --- |"]
    for i, r in enumerate(results, start=1):
        rules = ", ".join(f"`{x}`" for x in r.rule_ids)
        lines.append(f"| {i} | `{r.call.tool}` | {r.decision.value} | {rules} |")
    lines += ["", "## Explanations", ""]
    for r in results:
        lines.append(f"### {r.call.tool} -> {r.decision.value}")
        for reason in r.reasons:
            lines.append(f"- `[{reason.rule_id}]` {reason.message}")
        lines.append("")
    return "\n".join(lines)


_BADGE = {"allow": "#1a7f37", "deny": "#b42318", "require_approval": "#b54708"}


def to_html(policy_name: str, results: list[DecisionResult],
            summary: dict[str, Any] | None = None) -> str:
    data = report_dict(policy_name, results, summary)
    d = data["decisions"]
    rows = []
    for i, r in enumerate(results, start=1):
        color = _BADGE[r.decision.value]
        reasons = "<br>".join(
            f"<code>[{html.escape(x.rule_id)}]</code> {html.escape(x.message)}"
            for x in r.reasons)
        rows.append(
            f"<tr><td>{i}</td><td><code>{html.escape(r.call.tool)}</code></td>"
            f"<td><span class='badge' style='background:{color}'>"
            f"{html.escape(r.decision.value)}</span></td><td>{reasons}</td></tr>")
    rule_rows = "".join(
        f"<tr><td><code>{html.escape(rule)}</code></td><td>{hits}</td></tr>"
        for rule, hits in data["rule_hits"].items()) or \
        "<tr><td colspan='2'>No blocking rules triggered.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tool Call Guard Report: {html.escape(policy_name)}</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;color:#17202a;background:#f7f9fb}}
h1{{font-size:1.5rem}} .cards{{display:flex;gap:1rem;flex-wrap:wrap}}
.card{{background:#fff;border:1px solid #d9e1e8;border-radius:12px;padding:1rem 1.25rem;min-width:150px}}
.card b{{font-size:1.6rem;display:block}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #d9e1e8;border-radius:12px;overflow:hidden}}
th,td{{text-align:left;padding:.6rem .8rem;border-bottom:1px solid #e6edf2;vertical-align:top}}
.badge{{color:#fff;border-radius:999px;padding:.15rem .6rem;font-size:.8rem;font-weight:600}}
code{{background:#eef3f7;border-radius:4px;padding:.05rem .3rem}}
</style>
</head>
<body>
<h1>Tool Call Guard Report: {html.escape(policy_name)}</h1>
<div class="cards">
<div class="card"><b>{data['total_calls']}</b>Total calls</div>
<div class="card"><b>{d['allow']}</b>Allowed</div>
<div class="card"><b>{d['deny']}</b>Denied</div>
<div class="card"><b>{d['require_approval']}</b>Require approval</div>
</div>
<h2>Rule hits</h2>
<table><tr><th>Rule</th><th>Hits</th></tr>{rule_rows}</table>
<h2>Decisions</h2>
<table><tr><th>#</th><th>Tool</th><th>Decision</th><th>Reasons</th></tr>{''.join(rows)}</table>
</body>
</html>
"""
