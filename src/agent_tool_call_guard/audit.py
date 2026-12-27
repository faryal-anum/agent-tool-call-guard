"""Append only JSONL audit log with a SHA 256 hash chain.

Each entry stores the hash of the previous entry, so editing, deleting, or
reordering a line breaks verification. This is tamper evidence for a local
log file, not a substitute for shipping logs to an external system.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(entry: dict[str, Any]) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(prev_hash: str, entry_without_hash: dict[str, Any]) -> str:
    payload = prev_hash + _canonical(entry_without_hash)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._last_hash = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                last = str(json.loads(line).get("hash") or last)
            except json.JSONDecodeError:
                break
        return last

    @property
    def last_hash(self) -> str:
        return self._last_hash

    def append(self, entry: dict[str, Any]) -> dict[str, Any]:
        record = dict(entry)
        record["prev_hash"] = self._last_hash
        record["hash"] = entry_hash(self._last_hash, record)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(_canonical(record) + "\n")
        self._last_hash = record["hash"]
        return record

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out


def verify_audit_log(path: str | Path) -> dict[str, Any]:
    """Verify the hash chain. Returns {ok, entries, errors}."""
    p = Path(path)
    if not p.exists():
        return {"ok": False, "entries": 0, "errors": [f"audit log not found: {p}"]}
    errors: list[str] = []
    prev = GENESIS
    count = 0
    for lineno, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        count += 1
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"line {lineno}: invalid JSON: {exc}")
            break
        if record.get("prev_hash") != prev:
            errors.append(f"line {lineno}: prev_hash does not match previous entry hash")
        stored = record.pop("hash", None)
        expected = entry_hash(prev, record)
        if stored != expected:
            errors.append(f"line {lineno}: hash mismatch (entry was modified)")
        prev = str(stored or expected)
    return {"ok": not errors, "entries": count, "errors": errors}
