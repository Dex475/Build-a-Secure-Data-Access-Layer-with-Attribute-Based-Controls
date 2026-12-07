"""Append-only JSON-lines audit log with a SHA-256 hash chain so tampering is detectable."""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _digest(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLogger:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        records = self.read()
        self._last_hash = records[-1]["hash"] if records else GENESIS_HASH

    def log(self, record: dict[str, Any]) -> None:
        with self._lock:
            entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                     **record, "prev_hash": self._last_hash}
            entry["hash"] = _digest(entry)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
            self._last_hash = entry["hash"]

    def read(self, last: int | None = None) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        records = [json.loads(ln) for ln in lines]
        return records[-last:] if last else records

    def verify(self) -> tuple[bool, int | None]:
        """Return (ok, first_bad_line_number). Line numbers are 1-based."""
        prev = GENESIS_HASH
        for number, entry in enumerate(self.read(), start=1):
            if entry.get("prev_hash") != prev or entry.get("hash") != _digest(entry):
                return False, number
            prev = entry["hash"]
        return True, None
