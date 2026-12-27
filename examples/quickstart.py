"""Quickstart: guard a few tool calls with the coding agent policy.

Run from the repository root after `pip install -e .`, or with
PYTHONPATH=src python examples/quickstart.py
"""
from pathlib import Path

from agent_tool_call_guard import GuardEngine, Policy

ROOT = Path(__file__).resolve().parent.parent
policy = Policy.from_file(ROOT / "examples" / "policies" / "coding-agent.json")
engine = GuardEngine(policy)

calls = [
    ("read_file", {"path": "src/app.py"}),
    ("read_file", {"path": "../../.env"}),
    ("fetch_url", {"url": "https://evil.example.net/collect"}),
    ("git_commit", {"message": "fix parser edge case"}),
    ("delete_everything", {"path": "src"}),
]

for tool, arguments in calls:
    result = engine.check(tool, arguments)
    print(result.explain())
    print()

print(engine.summary())
