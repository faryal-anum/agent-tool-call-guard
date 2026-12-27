"""Declarative JSON policy loading and validation."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VALID_DEFAULTS = {"allow", "deny", "require_approval"}


class PolicyError(ValueError):
    """Raised when a policy document is invalid."""


@dataclass
class Policy:
    name: str = "default"
    version: int = 1
    description: str = ""
    default_action: str = "deny"
    allow_tools: list[str] = field(default_factory=list)
    deny_tools: list[str] = field(default_factory=list)
    approval_tools: list[str] = field(default_factory=list)
    outbound_tools: list[str] = field(default_factory=list)
    argument_rules: dict[str, Any] = field(default_factory=dict)
    rate_limits: dict[str, Any] = field(default_factory=dict)
    data_flow: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        errors = validate_policy_dict(data)
        if errors:
            raise PolicyError("; ".join(errors))
        tools = data.get("tools", {}) or {}
        approval = data.get("approval", {}) or {}
        data_flow = data.get("data_flow", {}) or {}
        outbound = data.get("outbound_tools") or data_flow.get("outbound_tools") or []
        return cls(
            name=str(data.get("name", "default")),
            version=int(data.get("version", 1)),
            description=str(data.get("description", "")),
            default_action=str(data.get("default_action", "deny")),
            allow_tools=list(tools.get("allow", []) or []),
            deny_tools=list(tools.get("deny", []) or []),
            approval_tools=list(approval.get("required_tools", []) or []),
            outbound_tools=list(outbound or []),
            argument_rules=dict(data.get("argument_rules", {}) or {}),
            rate_limits=dict(data.get("rate_limits", {}) or {}),
            data_flow=dict(data_flow),
            raw=data,
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise PolicyError(f"cannot read policy file {p}: {exc}") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise PolicyError(f"policy file {p} is not valid JSON: {exc}") from exc
        return cls.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        return self.raw


def _check_str_list(errors: list[str], value: Any, label: str) -> None:
    if value is None:
        return
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        errors.append(f"{label} must be a list of non-empty strings")


def _check_non_negative_number(errors: list[str], value: Any, label: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        errors.append(f"{label} must be a non-negative number")


def validate_policy_dict(data: Any) -> list[str]:
    """Return a list of validation errors (empty means valid)."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["policy must be a JSON object"]
    if "name" in data and (not isinstance(data["name"], str) or not data["name"].strip()):
        errors.append("name must be a non-empty string")
    if "version" in data and (isinstance(data["version"], bool) or not isinstance(data["version"], int) or data["version"] < 1):
        errors.append("version must be a positive integer")
    default = data.get("default_action", "deny")
    if default not in VALID_DEFAULTS:
        errors.append(f"default_action must be one of {sorted(VALID_DEFAULTS)}")
    tools = data.get("tools", {})
    if not isinstance(tools, dict):
        errors.append("tools must be an object")
    else:
        _check_str_list(errors, tools.get("allow"), "tools.allow")
        _check_str_list(errors, tools.get("deny"), "tools.deny")
    approval = data.get("approval", {})
    if not isinstance(approval, dict):
        errors.append("approval must be an object")
    else:
        _check_str_list(errors, approval.get("required_tools"), "approval.required_tools")
        _check_str_list(errors, approval.get("required_arg_patterns"), "approval.required_arg_patterns")
        for pat in approval.get("required_arg_patterns", []) or []:
            if isinstance(pat, str):
                try:
                    re.compile(pat)
                except re.error as exc:
                    errors.append(f"approval.required_arg_patterns invalid regex {pat!r}: {exc}")
    _check_str_list(errors, data.get("outbound_tools"), "outbound_tools")
    rules = data.get("argument_rules", {})
    if not isinstance(rules, dict):
        errors.append("argument_rules must be an object")
    else:
        for key in ("blocked_path_patterns", "allowed_path_roots", "destructive_commands", "allowed_domains"):
            _check_str_list(errors, rules.get(key), f"argument_rules.{key}")
        for key in ("block_path_traversal", "block_shell_metacharacters", "block_secret_like_values", "block_external_urls"):
            if key in rules and not isinstance(rules[key], bool):
                errors.append(f"argument_rules.{key} must be a boolean")
        for key in ("max_string_length", "max_file_size_bytes", "max_file_count",
                    "max_spend_per_call", "max_session_spend", "max_argument_count"):
            _check_non_negative_number(errors, rules.get(key), f"argument_rules.{key}")
    rate = data.get("rate_limits", {})
    if not isinstance(rate, dict):
        errors.append("rate_limits must be an object")
    else:
        _check_non_negative_number(errors, rate.get("per_tool_per_session"), "rate_limits.per_tool_per_session")
        per_tool = rate.get("per_tool", {})
        if not isinstance(per_tool, dict):
            errors.append("rate_limits.per_tool must be an object")
        else:
            for tool, limit in per_tool.items():
                _check_non_negative_number(errors, limit, f"rate_limits.per_tool.{tool}")
    flow = data.get("data_flow", {})
    if not isinstance(flow, dict):
        errors.append("data_flow must be an object")
    else:
        _check_str_list(errors, flow.get("sensitive_patterns"), "data_flow.sensitive_patterns")
        _check_str_list(errors, flow.get("outbound_tools"), "data_flow.outbound_tools")
        if "block_sensitive_to_outbound" in flow and not isinstance(flow["block_sensitive_to_outbound"], bool):
            errors.append("data_flow.block_sensitive_to_outbound must be a boolean")
        for pat in flow.get("sensitive_patterns", []) or []:
            if isinstance(pat, str):
                try:
                    re.compile(pat)
                except re.error as exc:
                    errors.append(f"data_flow.sensitive_patterns invalid regex {pat!r}: {exc}")
    known = {"name", "version", "description", "default_action", "tools", "approval",
             "outbound_tools", "argument_rules", "rate_limits", "data_flow"}
    for key in data:
        if key not in known:
            errors.append(f"unknown top level key: {key}")
    return errors


def validate_policy_file(path: str | Path) -> list[str]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except OSError as exc:
        return [f"cannot read policy file {p}: {exc}"]
    except json.JSONDecodeError as exc:
        return [f"policy file {p} is not valid JSON: {exc}"]
    return validate_policy_dict(data)
