"""Runtime policy engine: checks every agent tool call before execution."""
from __future__ import annotations

import fnmatch
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse

from .audit import AuditLog
from .models import Decision, DecisionResult, Reason, ToolCall
from .policy import Policy

# Rule identifiers (stable, safe to alert on)
R_TOOL_DENIED = "TOOL_DENIED"
R_TOOL_NOT_ALLOWED = "TOOL_NOT_ALLOWED"
R_DEFAULT = "DEFAULT_ACTION"
R_APPROVAL_TOOL = "APPROVAL_REQUIRED_TOOL"
R_APPROVAL_PATTERN = "APPROVAL_REQUIRED_PATTERN"
R_PATH_TRAVERSAL = "PATH_TRAVERSAL"
R_PATH_BLOCKED = "PATH_BLOCKED"
R_PATH_OUTSIDE_ROOT = "PATH_OUTSIDE_ALLOWED_ROOT"
R_SHELL_META = "SHELL_METACHARACTERS"
R_DESTRUCTIVE = "DESTRUCTIVE_COMMAND"
R_SECRET = "SECRET_LIKE_VALUE"
R_EXTERNAL_URL = "EXTERNAL_URL_NOT_ALLOWED"
R_STRING_TOO_LONG = "STRING_TOO_LONG"
R_FILE_TOO_LARGE = "FILE_TOO_LARGE"
R_TOO_MANY_FILES = "TOO_MANY_FILES"
R_TOO_MANY_ARGS = "TOO_MANY_ARGUMENTS"
R_SPEND_CALL = "SPEND_PER_CALL_EXCEEDED"
R_SPEND_SESSION = "SPEND_SESSION_EXCEEDED"
R_RATE_LIMIT = "RATE_LIMIT_EXCEEDED"
R_DATA_FLOW = "SENSITIVE_DATA_FLOW"

DEFAULT_DESTRUCTIVE = [
    "rm -rf", "rm -fr", "mkfs", "dd if=", ":(){", "shutdown", "reboot",
    "drop table", "drop database", "truncate table", "delete from",
    "format c:", "del /s", "rmdir /s", "chmod -r 777", "chown -r",
    "git push --force", "git reset --hard", "kubectl delete",
    "terraform destroy", "aws s3 rm", "curl | sh", "curl|sh",
    "wget | sh", "wget|sh", "| bash", "|bash", "| sh", "eval(",
]

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("openai style key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}")),
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("password assignment", re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*\S{4,}")),
    ("api key assignment", re.compile(r"(?i)\b(?:api[_-]?key|secret|access[_-]?token)\s*[:=]\s*\S{8,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}\b")),
    ("card number", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
]

SHELL_META = re.compile(r"(?:;|&&|\|\||`|\$\(|>\s*/|<\s*/|\n|\r)")
PATH_KEYS = {"path", "file", "filepath", "file_path", "filename", "directory", "dir", "folder", "target", "destination", "source", "output", "input"}
COMMAND_KEYS = {"command", "cmd", "shell", "script", "query", "sql"}
URL_KEYS = {"url", "uri", "endpoint", "link", "href", "webhook", "callback"}
SPEND_KEYS = {"cost", "amount", "spend", "price", "budget", "charge", "total"}
SIZE_KEYS = {"size", "file_size", "size_bytes", "bytes", "content_length"}
COUNT_KEYS = {"file_count", "count_files", "num_files"}


def _matches_any(name: str, patterns: Iterable[str]) -> str | None:
    for pat in patterns:
        if fnmatch.fnmatchcase(name, pat):
            return pat
    return None


def _walk(value: Any, key: str = "") -> Iterable[tuple[str, Any]]:
    yield key, value
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk(v, str(k))
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item, key)


def _strings(args: dict[str, Any]) -> list[tuple[str, str]]:
    return [(k, v) for k, v in _walk(args) if isinstance(v, str)]


def find_secret_like(text: str) -> str | None:
    for label, pat in SECRET_PATTERNS:
        m = pat.search(text)
        if m:
            # Card pattern needs a plausible digit count check
            if label == "card number":
                digits = re.sub(r"\D", "", m.group(0))
                if not (13 <= len(digits) <= 16):
                    continue
            return label
    return None


@dataclass
class ApprovalRequest:
    approval_id: str
    call: ToolCall
    reasons: list[Reason]
    status: str = "pending"  # pending | approved | rejected | expired
    created_at: float = field(default_factory=time.time)
    decided_at: float | None = None
    decided_by: str | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "tool": self.call.tool,
            "call_id": self.call.call_id,
            "status": self.status,
            "created_at": self.created_at,
            "decided_at": self.decided_at,
            "decided_by": self.decided_by,
            "note": self.note,
            "reasons": [r.to_dict() for r in self.reasons],
        }


class GuardEngine:
    """Stateful per session guard.

    One engine instance represents one agent session: it tracks per tool
    call counts (rate limits), cumulative spend, sensitive values observed
    in tool output (data flow), and pending approvals.
    """

    def __init__(self, policy: Policy, audit_log: AuditLog | None = None):
        self.policy = policy
        self.audit_log = audit_log
        self.call_counts: dict[str, int] = {}
        self.session_spend: float = 0.0
        self.sensitive_values: set[str] = set()
        self.approvals: dict[str, ApprovalRequest] = {}
        self.history: list[DecisionResult] = []
        flow = policy.data_flow
        self._sensitive_res = [re.compile(p) for p in flow.get("sensitive_patterns", []) or []]

    # ------------------------------------------------------------------ API
    def check(self, call: ToolCall | dict[str, Any] | str,
              arguments: dict[str, Any] | None = None) -> DecisionResult:
        if isinstance(call, str):
            call = ToolCall(tool=call, arguments=arguments or {})
        elif isinstance(call, dict):
            call = ToolCall.from_dict(call)
        reasons: list[Reason] = []
        self._check_tool(call, reasons)
        self._check_arguments(call, reasons)
        self._check_rate_and_spend(call, reasons)
        self._check_data_flow(call, reasons)
        self._check_approval(call, reasons)

        if any(r.severity == "deny" for r in reasons):
            decision = Decision.DENY
        elif any(r.severity == "approval" for r in reasons):
            decision = Decision.REQUIRE_APPROVAL
        else:
            decision = Decision.ALLOW
            if not reasons:
                reasons.append(Reason("ALLOWED", "tool and arguments satisfy the policy", "info"))

        result = DecisionResult(decision=decision, call=call, reasons=reasons,
                                policy_name=self.policy.name)
        # Session bookkeeping: every attempt counts toward the rate limit;
        # only allowed calls add to session spend.
        self.call_counts[call.tool] = self.call_counts.get(call.tool, 0) + 1
        if decision is Decision.ALLOW:
            self.session_spend += self._call_spend(call)
        if decision is Decision.REQUIRE_APPROVAL:
            req = self.request_approval(call, reasons)
            result.approval_id = req.approval_id
        self.history.append(result)
        if self.audit_log is not None:
            self.audit_log.append({
                "event": "tool_call_checked",
                "decision": decision.value,
                "tool": call.tool,
                "call_id": call.call_id,
                "actor": call.actor,
                "timestamp": call.timestamp,
                "policy": self.policy.name,
                "rule_ids": result.rule_ids,
                "approval_id": result.approval_id,
            })
        return result

    def observe_output(self, tool: str, output: Any) -> list[str]:
        """Record sensitive values seen in a tool result for data flow checks.

        Returns the labels/values newly recorded (values are kept in memory
        only, never written to the audit log).
        """
        text = output if isinstance(output, str) else _stringify(output)
        found: list[str] = []
        for pat in self._sensitive_res:
            for m in pat.finditer(text):
                value = m.group(0)
                if len(value) >= 4 and value not in self.sensitive_values:
                    self.sensitive_values.add(value)
                    found.append(value)
        # Built in secret shapes are always tracked.
        for _label, pat in SECRET_PATTERNS:
            for m in pat.finditer(text):
                value = m.group(0)
                if len(value) >= 8 and value not in self.sensitive_values:
                    self.sensitive_values.add(value)
                    found.append(value)
        return found

    # ------------------------------------------------------------- approval
    def request_approval(self, call: ToolCall, reasons: list[Reason]) -> ApprovalRequest:
        req = ApprovalRequest(approval_id=uuid.uuid4().hex[:16], call=call, reasons=list(reasons))
        self.approvals[req.approval_id] = req
        return req

    def resolve_approval(self, approval_id: str, approved: bool,
                         decided_by: str = "human", note: str = "") -> ApprovalRequest:
        req = self.approvals.get(approval_id)
        if req is None:
            raise KeyError(f"unknown approval id: {approval_id}")
        if req.status != "pending":
            raise ValueError(f"approval {approval_id} is already {req.status}")
        req.status = "approved" if approved else "rejected"
        req.decided_at = time.time()
        req.decided_by = decided_by
        req.note = note
        if self.audit_log is not None:
            self.audit_log.append({
                "event": "approval_resolved",
                "approval_id": approval_id,
                "tool": req.call.tool,
                "status": req.status,
                "decided_by": decided_by,
                "timestamp": req.decided_at,
            })
        return req

    def pending_approvals(self) -> list[ApprovalRequest]:
        return [r for r in self.approvals.values() if r.status == "pending"]

    def summary(self) -> dict[str, Any]:
        counts = {d.value: 0 for d in Decision}
        for r in self.history:
            counts[r.decision.value] += 1
        return {
            "policy": self.policy.name,
            "total": len(self.history),
            "decisions": counts,
            "call_counts": dict(self.call_counts),
            "session_spend": round(self.session_spend, 6),
            "pending_approvals": len(self.pending_approvals()),
            "sensitive_values_tracked": len(self.sensitive_values),
        }

    # --------------------------------------------------------------- checks
    def _check_tool(self, call: ToolCall, reasons: list[Reason]) -> None:
        p = self.policy
        denied_by = _matches_any(call.tool, p.deny_tools)
        if denied_by:
            reasons.append(Reason(R_TOOL_DENIED, f"tool '{call.tool}' matches deny pattern '{denied_by}'"))
            return
        if p.allow_tools:
            if not _matches_any(call.tool, p.allow_tools):
                reasons.append(Reason(R_TOOL_NOT_ALLOWED,
                                      f"tool '{call.tool}' is not on the allowlist"))
            return
        # No allowlist: fall back to the default action.
        if p.default_action == "deny":
            reasons.append(Reason(R_DEFAULT, "no allowlist match and default_action is deny"))
        elif p.default_action == "require_approval":
            reasons.append(Reason(R_DEFAULT, "default_action requires approval", "approval"))

    def _check_approval(self, call: ToolCall, reasons: list[Reason]) -> None:
        if any(r.severity == "deny" for r in reasons):
            return  # a hard deny needs no approval path
        pat = _matches_any(call.tool, self.policy.approval_tools)
        if pat:
            reasons.append(Reason(R_APPROVAL_TOOL,
                                  f"tool '{call.tool}' requires human approval (pattern '{pat}')",
                                  "approval"))
        approval_cfg = self.policy.raw.get("approval", {}) or {}
        for pattern in approval_cfg.get("required_arg_patterns", []) or []:
            rx = re.compile(pattern)
            for key, value in _strings(call.arguments):
                if rx.search(value):
                    reasons.append(Reason(R_APPROVAL_PATTERN,
                                          f"argument '{key}' matches approval pattern '{pattern}'",
                                          "approval"))
                    break

    def _check_arguments(self, call: ToolCall, reasons: list[Reason]) -> None:
        rules = self.policy.argument_rules
        args = call.arguments
        max_args = rules.get("max_argument_count")
        if max_args is not None and len(args) > int(max_args):
            reasons.append(Reason(R_TOO_MANY_ARGS,
                                  f"{len(args)} arguments exceeds limit {int(max_args)}"))
        max_len = rules.get("max_string_length")
        blocked_paths = [str(x).lower() for x in rules.get("blocked_path_patterns", []) or []]
        allowed_roots = [str(x) for x in rules.get("allowed_path_roots", []) or []]
        destructive = [str(x).lower() for x in
                       (rules.get("destructive_commands") or DEFAULT_DESTRUCTIVE)]
        allowed_domains = [str(x).lower() for x in rules.get("allowed_domains", []) or []]

        for key, value in _walk(args):
            lkey = key.lower()
            if isinstance(value, str):
                if max_len is not None and len(value) > int(max_len):
                    reasons.append(Reason(R_STRING_TOO_LONG,
                                          f"argument '{key}' length {len(value)} exceeds {int(max_len)}"))
                if rules.get("block_secret_like_values", True):
                    label = find_secret_like(value)
                    if label:
                        reasons.append(Reason(R_SECRET,
                                              f"argument '{key}' contains a secret like value ({label})"))
                if lkey in PATH_KEYS or "/" in value or "\\" in value:
                    self._check_path(key, value, rules, blocked_paths, allowed_roots, reasons)
                if lkey in COMMAND_KEYS or lkey in {"text", "input"}:
                    low = value.lower()
                    for bad in destructive:
                        if bad and bad in low:
                            reasons.append(Reason(R_DESTRUCTIVE,
                                                  f"argument '{key}' contains destructive pattern '{bad}'"))
                            break
                    if rules.get("block_shell_metacharacters", False) and lkey in COMMAND_KEYS:
                        if SHELL_META.search(value):
                            reasons.append(Reason(R_SHELL_META,
                                                  f"argument '{key}' contains shell metacharacters"))
                # URLs anywhere in string values
                for url in re.findall(r"https?://[^\s\"'<>]+", value):
                    self._check_url(key, url, rules, allowed_domains, reasons)
            elif isinstance(value, (int, float)) and not isinstance(value, bool):
                if lkey in SIZE_KEYS:
                    limit = rules.get("max_file_size_bytes")
                    if limit is not None and value > float(limit):
                        reasons.append(Reason(R_FILE_TOO_LARGE,
                                              f"argument '{key}' size {value} exceeds {limit} bytes"))
                if lkey in COUNT_KEYS:
                    limit = rules.get("max_file_count")
                    if limit is not None and value > float(limit):
                        reasons.append(Reason(R_TOO_MANY_FILES,
                                              f"argument '{key}' count {value} exceeds {limit}"))
            elif isinstance(value, (list, tuple)):
                if lkey in {"files", "file_paths", "paths", "attachments"}:
                    limit = rules.get("max_file_count")
                    if limit is not None and len(value) > int(limit):
                        reasons.append(Reason(R_TOO_MANY_FILES,
                                              f"argument '{key}' has {len(value)} files, limit {int(limit)}"))

    def _check_path(self, key: str, value: str, rules: dict[str, Any],
                    blocked: list[str], roots: list[str], reasons: list[Reason]) -> None:
        normalized = value.replace("\\", "/")
        if rules.get("block_path_traversal", True):
            parts = normalized.split("/")
            if ".." in parts or normalized.startswith("~") or "%2e%2e" in value.lower():
                reasons.append(Reason(R_PATH_TRAVERSAL,
                                      f"argument '{key}' contains a path traversal sequence"))
        low = normalized.lower()
        for pat in blocked:
            if pat in low or fnmatch.fnmatchcase(low, pat):
                reasons.append(Reason(R_PATH_BLOCKED,
                                      f"argument '{key}' matches blocked path pattern '{pat}'"))
                break
        if roots and key.lower() in PATH_KEYS:
            candidate = normalized.lstrip("./")
            if not any(candidate == r.rstrip("/") or candidate.startswith(r.rstrip("/") + "/")
                       for r in roots):
                reasons.append(Reason(R_PATH_OUTSIDE_ROOT,
                                      f"argument '{key}' is outside the allowed roots {roots}"))

    def _check_url(self, key: str, url: str, rules: dict[str, Any],
                   allowed_domains: list[str], reasons: list[Reason]) -> None:
        host = (urlparse(url).hostname or "").lower()
        if not host:
            return
        if allowed_domains:
            if not any(host == d or host.endswith("." + d) for d in allowed_domains):
                reasons.append(Reason(R_EXTERNAL_URL,
                                      f"argument '{key}' points to non allowlisted domain '{host}'"))
        elif rules.get("block_external_urls", False):
            reasons.append(Reason(R_EXTERNAL_URL,
                                  f"argument '{key}' contains an external URL '{host}'"))

    def _call_spend(self, call: ToolCall) -> float:
        total = 0.0
        for key, value in _walk(call.arguments):
            if key.lower() in SPEND_KEYS and isinstance(value, (int, float)) and not isinstance(value, bool):
                total += float(value)
        return total

    def _check_rate_and_spend(self, call: ToolCall, reasons: list[Reason]) -> None:
        rate = self.policy.rate_limits
        per_tool = rate.get("per_tool", {}) or {}
        limit = per_tool.get(call.tool, rate.get("per_tool_per_session"))
        if limit is not None:
            used = self.call_counts.get(call.tool, 0)
            if used >= int(limit):
                reasons.append(Reason(R_RATE_LIMIT,
                                      f"tool '{call.tool}' already used {used} times this session (limit {int(limit)})"))
        rules = self.policy.argument_rules
        spend = self._call_spend(call)
        per_call = rules.get("max_spend_per_call")
        if per_call is not None and spend > float(per_call):
            reasons.append(Reason(R_SPEND_CALL,
                                  f"call spend {spend:g} exceeds per call cap {per_call}"))
        session_cap = rules.get("max_session_spend")
        if session_cap is not None and self.session_spend + spend > float(session_cap):
            reasons.append(Reason(R_SPEND_SESSION,
                                  f"session spend {self.session_spend:g} + {spend:g} exceeds cap {session_cap}"))

    def _check_data_flow(self, call: ToolCall, reasons: list[Reason]) -> None:
        flow = self.policy.data_flow
        if not flow.get("block_sensitive_to_outbound", True):
            return
        if not self.sensitive_values:
            return
        outbound = self.policy.outbound_tools
        if outbound and not _matches_any(call.tool, outbound):
            return
        if not outbound:
            return  # data flow rule only applies to declared outbound tools
        blob = _stringify(call.arguments)
        for value in self.sensitive_values:
            if value and value in blob:
                reasons.append(Reason(
                    R_DATA_FLOW,
                    f"sensitive value observed in earlier tool output must not flow into outbound tool '{call.tool}'"))
                return


def _stringify(value: Any) -> str:
    if isinstance(value, str):
        return value
    parts: list[str] = []
    for _k, v in _walk(value if isinstance(value, dict) else {"value": value}):
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, (int, float)):
            parts.append(str(v))
    return "\n".join(parts)


def simulate(policy: Policy, events: Iterable[dict[str, Any]],
             audit_log: AuditLog | None = None) -> tuple[GuardEngine, list[DecisionResult]]:
    """Replay a trace: tool_call events are checked, tool_output events feed
    the data flow tracker."""
    engine = GuardEngine(policy, audit_log=audit_log)
    results: list[DecisionResult] = []
    for event in events:
        kind = event.get("type", "tool_call")
        if kind == "tool_output":
            engine.observe_output(str(event.get("tool", "")), event.get("output", ""))
        elif kind == "tool_call":
            results.append(engine.check(event))
        else:
            raise ValueError(f"unknown trace event type: {kind}")
    return engine, results
