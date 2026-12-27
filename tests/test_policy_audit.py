import json
import tempfile
import unittest
from pathlib import Path

from agent_tool_call_guard import (
    AuditLog, GuardEngine, Policy, PolicyError,
    validate_policy_dict, validate_policy_file, verify_audit_log,
)

ROOT = Path(__file__).resolve().parent.parent


class TestPolicyValidation(unittest.TestCase):
    def test_minimal_policy_valid(self):
        self.assertEqual(validate_policy_dict({"name": "x"}), [])

    def test_defaults(self):
        p = Policy.from_dict({})
        self.assertEqual(p.default_action, "deny")
        self.assertEqual(p.name, "default")

    def test_not_an_object(self):
        self.assertTrue(validate_policy_dict([1, 2]))

    def test_bad_default_action(self):
        errors = validate_policy_dict({"default_action": "maybe"})
        self.assertTrue(any("default_action" in e for e in errors))

    def test_bad_version(self):
        self.assertTrue(validate_policy_dict({"version": 0}))
        self.assertTrue(validate_policy_dict({"version": "1"}))

    def test_empty_name(self):
        self.assertTrue(validate_policy_dict({"name": "  "}))

    def test_allow_must_be_string_list(self):
        self.assertTrue(validate_policy_dict({"tools": {"allow": "read_file"}}))
        self.assertTrue(validate_policy_dict({"tools": {"allow": [1]}}))

    def test_unknown_key_rejected(self):
        errors = validate_policy_dict({"alow_tools": []})
        self.assertTrue(any("unknown" in e for e in errors))

    def test_negative_limit_rejected(self):
        self.assertTrue(validate_policy_dict(
            {"argument_rules": {"max_string_length": -5}}))

    def test_bool_is_not_a_number(self):
        self.assertTrue(validate_policy_dict(
            {"argument_rules": {"max_spend_per_call": True}}))

    def test_non_bool_flag_rejected(self):
        self.assertTrue(validate_policy_dict(
            {"argument_rules": {"block_path_traversal": "yes"}}))

    def test_bad_sensitive_regex(self):
        self.assertTrue(validate_policy_dict(
            {"data_flow": {"sensitive_patterns": ["("]}}))

    def test_bad_approval_regex(self):
        self.assertTrue(validate_policy_dict(
            {"approval": {"required_arg_patterns": ["["]}}))

    def test_bad_rate_limit(self):
        self.assertTrue(validate_policy_dict(
            {"rate_limits": {"per_tool": {"x": -1}}}))

    def test_from_dict_raises_with_errors(self):
        with self.assertRaises(PolicyError):
            Policy.from_dict({"default_action": "maybe"})

    def test_missing_file(self):
        with self.assertRaises(PolicyError):
            Policy.from_file("/nonexistent/policy.json")
        self.assertTrue(validate_policy_file("/nonexistent/policy.json"))

    def test_invalid_json_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(PolicyError):
                Policy.from_file(path)
            self.assertTrue(validate_policy_file(path))

    def test_example_policies_valid(self):
        for path in sorted((ROOT / "examples" / "policies").glob("*.json")):
            with self.subTest(policy=path.name):
                self.assertEqual(validate_policy_file(path), [])
                policy = Policy.from_file(path)
                self.assertTrue(policy.allow_tools)
                self.assertTrue(policy.deny_tools)


class TestAuditLog(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "audit.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_append_and_verify(self):
        log = AuditLog(self.path)
        log.append({"event": "a", "n": 1})
        log.append({"event": "b", "n": 2})
        result = verify_audit_log(self.path)
        self.assertTrue(result["ok"])
        self.assertEqual(result["entries"], 2)

    def test_genesis_prev_hash(self):
        log = AuditLog(self.path)
        entry = log.append({"event": "a"})
        self.assertEqual(entry["prev_hash"], "0" * 64)
        self.assertEqual(len(entry["hash"]), 64)

    def test_chain_links(self):
        log = AuditLog(self.path)
        first = log.append({"event": "a"})
        second = log.append({"event": "b"})
        self.assertEqual(second["prev_hash"], first["hash"])

    def test_tamper_detected(self):
        log = AuditLog(self.path)
        log.append({"event": "a", "decision": "deny"})
        log.append({"event": "b", "decision": "allow"})
        lines = self.path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["decision"] = "allow"
        lines[0] = json.dumps(record, sort_keys=True)
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result = verify_audit_log(self.path)
        self.assertFalse(result["ok"])
        self.assertTrue(result["errors"])

    def test_deleted_line_detected(self):
        log = AuditLog(self.path)
        for i in range(3):
            log.append({"event": "x", "n": i})
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
        self.assertFalse(verify_audit_log(self.path)["ok"])

    def test_reopen_continues_chain(self):
        AuditLog(self.path).append({"event": "a"})
        AuditLog(self.path).append({"event": "b"})
        result = verify_audit_log(self.path)
        self.assertTrue(result["ok"])
        self.assertEqual(result["entries"], 2)

    def test_missing_log(self):
        result = verify_audit_log(self.path)
        self.assertFalse(result["ok"])
        self.assertEqual(result["entries"], 0)

    def test_engine_writes_audit_without_arguments(self):
        policy = Policy.from_file(ROOT / "examples" / "policies" / "coding-agent.json")
        engine = GuardEngine(policy, audit_log=AuditLog(self.path))
        engine.check("read_file", {"path": "src/secret_plan.py"})
        engine.check("git_commit", {"message": "hello"})
        text = self.path.read_text(encoding="utf-8")
        self.assertNotIn("secret_plan", text)
        self.assertTrue(verify_audit_log(self.path)["ok"])
        entries = AuditLog(self.path).entries()
        self.assertEqual(entries[0]["decision"], "allow")
        self.assertEqual(entries[1]["decision"], "require_approval")

    def test_approval_resolution_audited(self):
        policy = Policy.from_file(ROOT / "examples" / "policies" / "coding-agent.json")
        engine = GuardEngine(policy, audit_log=AuditLog(self.path))
        result = engine.check("git_commit", {"message": "fix"})
        engine.resolve_approval(result.approval_id, True, decided_by="ops")
        events = [e["event"] for e in AuditLog(self.path).entries()]
        self.assertEqual(events, ["tool_call_checked", "approval_resolved"])
        self.assertTrue(verify_audit_log(self.path)["ok"])


if __name__ == "__main__":
    unittest.main()
