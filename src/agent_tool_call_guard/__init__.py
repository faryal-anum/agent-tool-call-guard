"""Agent Tool Call Guard: runtime policy guardrails for AI agent tool calls.

Check every tool call before execution and get an explainable
allow / deny / require-approval decision from a declarative JSON policy.
"""
from .audit import AuditLog, verify_audit_log
from .engine import ApprovalRequest, GuardEngine, find_secret_like, simulate
from .models import Decision, DecisionResult, Reason, ToolCall
from .policy import Policy, PolicyError, validate_policy_dict, validate_policy_file
from .reports import report_dict, to_html, to_json, to_markdown

__version__ = "1.0.0"

__all__ = [
    "ApprovalRequest",
    "AuditLog",
    "Decision",
    "DecisionResult",
    "GuardEngine",
    "Policy",
    "PolicyError",
    "Reason",
    "ToolCall",
    "find_secret_like",
    "report_dict",
    "simulate",
    "to_html",
    "to_json",
    "to_markdown",
    "validate_policy_dict",
    "validate_policy_file",
    "verify_audit_log",
    "__version__",
]
