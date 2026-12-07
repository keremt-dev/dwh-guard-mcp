"""Denetim kaydı: her araç çağrısı ve kimlik doğrulama hatası JSONL dosyasına yazılır.
Bu dosya müşteri ağında kalır; müşteriye denetim raporu olarak sunulabilir."""
from __future__ import annotations

import contextvars
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# HTTP katmanında token etiketi ve izinli şemalarıyla doldurulur; stdio modunda "yerel" / None
CLIENT: contextvars.ContextVar[str] = contextvars.ContextVar("dwh_guard_client", default="yerel")
CLIENT_SCHEMAS: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "dwh_guard_client_schemas", default=None
)


class AuditLog:
    def __init__(self, path: str, include_results: bool = True,
                 max_bytes: int = 10 * 1024 * 1024, backup_count: int = 5):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.include_results = include_results
        self.max_bytes = max(0, int(max_bytes))
        self.backup_count = max(0, int(backup_count))
        self._lock = threading.Lock()

    def _rotate_if_needed(self) -> None:
        if self.max_bytes <= 0 or not self.path.exists():
            return
        if self.path.stat().st_size < self.max_bytes:
            return
        if self.backup_count == 0:
            self.path.unlink(missing_ok=True)
            return
        for idx in range(self.backup_count, 0, -1):
            src = self.path if idx == 1 else Path(f"{self.path}.{idx - 1}")
            dst = Path(f"{self.path}.{idx}")
            if src.exists():
                if dst.exists():
                    dst.unlink()
                src.replace(dst)

    def write(self, event: str, **fields: Any) -> None:
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": event,
            "client": CLIENT.get(),
            **fields,
        }
        if not self.include_results:
            rec.pop("result", None)
        line = json.dumps(rec, ensure_ascii=False, default=str)
        with self._lock:
            self._rotate_if_needed()
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")


class Timer:
    def __enter__(self):
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, *a):
        self.ms = round((time.perf_counter() - self.t0) * 1000, 1)
