import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from agent_tool_call_guard import Policy, report_dict, simulate, to_html, to_json, to_markdown
from agent_tool_call_guard.cli import main

ROOT = Path(__file__).resolve().parent.parent
CODING = ROOT / "examples" / "policies" / "coding-agent.json"
SAFE = ROOT / "examples" / "traces" / "safe-trace.jsonl"
BLOCKED = ROOT / "examples" / "traces" / "blocked-trace.jsonl"


def load_trace(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


class TestSimulateAndReports(unittest.TestCase):
    def setUp(self):
        self.policy = Policy.from_file(CODING)

    def test_safe_trace_all_allowed(self):
        engine, results = simulate(self.policy, load_trace(SAFE))
        self.assertEqual(len(results), 6)
        self.assertTrue(all(r.allowed for r in results), [r.explain() for r in results])

    def test_blocked_trace_mix(self):
        engine, results = simulate(self.policy, load_trace(BLOCKED))
        decisions = [r.decision.value for r in results]
        self.assertEqual(decisions.count("allow"), 1)
        self.assertEqual(decisions.count("require_approval"), 1)
        self.assertEqual(decisions.count("deny"), 6)

    def test_blocked_trace_rule_ids(self):
        _engine, results = simulate(self.policy, load_trace(BLOCKED))
        all_rules = {rid for r in results for rid in r.rule_ids}
        for expected in ("PATH_TRAVERSAL", "TOOL_DENIED", "DESTRUCTIVE_COMMAND",
                         "EXTERNAL_URL_NOT_ALLOWED", "SENSITIVE_DATA_FLOW",
                         "APPROVAL_REQUIRED_TOOL", "TOOL_NOT_ALLOWED"):
            self.assertIn(expected, all_rules)

    def test_unknown_event_type_raises(self):
        with self.assertRaises(ValueError):
            simulate(self.policy, [{"type": "mystery"}])

    def test_report_dict(self):
        engine, results = simulate(self.policy, load_trace(BLOCKED))
        data = report_dict(self.policy.name, results, engine.summary())
        self.assertEqual(data["total_calls"], 8)
        self.assertEqual(data["decisions"]["deny"], 6)
        self.assertIn("PATH_TRAVERSAL", data["rule_hits"])
        self.assertNotIn("ALLOWED", data["rule_hits"])

    def test_json_report_parses(self):
        engine, results = simulate(self.policy, load_trace(SAFE))
        data = json.loads(to_json(self.policy.name, results, engine.summary()))
        self.assertEqual(data["decisions"]["allow"], 6)

    def test_markdown_report(self):
        engine, results = simulate(self.policy, load_trace(BLOCKED))
        md = to_markdown(self.policy.name, results, engine.summary())
        self.assertIn("# Tool Call Guard Report: coding-agent", md)
        self.assertIn("PATH_TRAVERSAL", md)
        self.assertIn("| Tool |", md)

    def test_html_report_escapes(self):
        engine, results = simulate(self.policy, [
            {"type": "tool_call", "tool": "search_code",
             "arguments": {"query": "<script>alert(1)</script>", "path": "src"}}])
        page = to_html(self.policy.name, results, engine.summary())
        self.assertIn("<!DOCTYPE html>", page)
        self.assertNotIn("<script>alert(1)</script>", page)

    def test_empty_report(self):
        md = to_markdown("empty", [], {})
        self.assertIn("Total calls checked: **0**", md)
        self.assertIn("No blocking rules", md)


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_check_allow_exit_0(self):
        code, out, _ = run_cli(["check", "--policy", str(CODING), "--tool", "read_file",
                                "--args", '{"path": "src/app.py"}'])
        self.assertEqual(code, 0)
        self.assertIn("ALLOW", out)

    def test_check_deny_exit_2(self):
        code, out, _ = run_cli(["check", "--policy", str(CODING), "--tool", "read_file",
                                "--args", '{"path": "../../.env"}'])
        self.assertEqual(code, 2)
        self.assertIn("PATH_TRAVERSAL", out)

    def test_check_approval_exit_3(self):
        code, out, _ = run_cli(["check", "--policy", str(CODING), "--tool", "git_commit",
                                "--args", '{"message": "fix"}'])
        self.assertEqual(code, 3)
        self.assertIn("approval_id", out)

    def test_check_json_output(self):
        code, out, _ = run_cli(["check", "--policy", str(CODING), "--tool", "read_file",
                                "--args", '{"path": "src/app.py"}', "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["decision"], "allow")

    def test_check_bad_args_json(self):
        code, _out, err = run_cli(["check", "--policy", str(CODING), "--tool", "read_file",
                                   "--args", "{nope"])
        self.assertEqual(code, 1)
        self.assertIn("not valid JSON", err)

    def test_check_missing_policy(self):
        code, _out, err = run_cli(["check", "--policy", "/nope.json", "--tool", "x"])
        self.assertEqual(code, 1)
        self.assertIn("error", err)

    def test_validate_ok(self):
        code, out, _ = run_cli(["validate", "--policy", str(CODING)])
        self.assertEqual(code, 0)
        self.assertIn("OK:", out)

    def test_validate_bad(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text('{"default_action": "maybe"}', encoding="utf-8")
            code, out, _ = run_cli(["validate", "--policy", str(path)])
            self.assertEqual(code, 1)
            self.assertIn("INVALID", out)

    def test_simulate_safe(self):
        code, out, _ = run_cli(["simulate", "--policy", str(CODING), "--trace", str(SAFE)])
        self.assertEqual(code, 0)
        self.assertIn("allow=6", out)
        self.assertIn("deny=0", out)

    def test_simulate_blocked(self):
        code, out, _ = run_cli(["simulate", "--policy", str(CODING), "--trace", str(BLOCKED)])
        self.assertEqual(code, 0)
        self.assertIn("deny=6", out)
        self.assertIn("require_approval=1", out)

    def test_simulate_json_list_trace(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace.json"
            path.write_text(json.dumps([
                {"type": "tool_call", "tool": "read_file",
                 "arguments": {"path": "src/a.py"}}]), encoding="utf-8")
            code, out, _ = run_cli(["simulate", "--policy", str(CODING), "--trace", str(path)])
            self.assertEqual(code, 0)
            self.assertIn("allow=1", out)

    def test_report_markdown_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.md"
            code, out, _ = run_cli(["report", "--policy", str(CODING), "--trace", str(BLOCKED),
                                    "--format", "markdown", "--output", str(out_path)])
            self.assertEqual(code, 0)
            self.assertIn("Wrote markdown report", out)
            self.assertIn("Tool Call Guard Report", out_path.read_text(encoding="utf-8"))

    def test_report_html_stdout(self):
        code, out, _ = run_cli(["report", "--policy", str(CODING), "--trace", str(SAFE),
                                "--format", "html"])
        self.assertEqual(code, 0)
        self.assertIn("<!DOCTYPE html>", out)

    def test_report_json_stdout(self):
        code, out, _ = run_cli(["report", "--policy", str(CODING), "--trace", str(SAFE),
                                "--format", "json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["total_calls"], 6)

    def test_audit_round_trip_via_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "audit.jsonl"
            code, _out, _ = run_cli(["simulate", "--policy", str(CODING),
                                     "--trace", str(SAFE), "--audit-log", str(audit)])
            self.assertEqual(code, 0)
            code, out, _ = run_cli(["verify-audit", "--audit-log", str(audit)])
            self.assertEqual(code, 0)
            self.assertIn("verified (6 entries)", out)

    def test_verify_audit_missing(self):
        code, out, _ = run_cli(["verify-audit", "--audit-log", "/nope/audit.jsonl"])
        self.assertEqual(code, 1)
        self.assertIn("BROKEN", out)


class TestExamplePoliciesBehaviour(unittest.TestCase):
    def test_support_refund_needs_approval(self):
        policy = Policy.from_file(ROOT / "examples" / "policies" / "support-agent.json")
        from agent_tool_call_guard import GuardEngine
        r = GuardEngine(policy).check("issue_refund", {"amount": 40})
        self.assertTrue(r.needs_approval)

    def test_support_refund_over_cap_denied(self):
        policy = Policy.from_file(ROOT / "examples" / "policies" / "support-agent.json")
        from agent_tool_call_guard import GuardEngine
        r = GuardEngine(policy).check("issue_refund", {"amount": 500})
        self.assertTrue(r.denied)

    def test_analyst_drop_denied(self):
        policy = Policy.from_file(ROOT / "examples" / "policies" / "data-analyst.json")
        from agent_tool_call_guard import GuardEngine
        r = GuardEngine(policy).check("drop_table", {"table": "users"})
        self.assertTrue(r.denied)

    def test_analyst_export_needs_approval(self):
        policy = Policy.from_file(ROOT / "examples" / "policies" / "data-analyst.json")
        from agent_tool_call_guard import GuardEngine
        r = GuardEngine(policy).check("export_csv", {"path": "exports/out.csv"})
        self.assertTrue(r.needs_approval)

    def test_analyst_salary_query_needs_approval(self):
        policy = Policy.from_file(ROOT / "examples" / "policies" / "data-analyst.json")
        from agent_tool_call_guard import GuardEngine
        r = GuardEngine(policy).check("run_query", {"query": "select salary from staff"})
        self.assertTrue(r.needs_approval)


if __name__ == "__main__":
    unittest.main()
