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

# HTTP katmanında token etiketiyle doldurulur; stdio modunda "yerel"
CLIENT: contextvars.ContextVar[str] = contextvars.ContextVar("dwh_guard_client", default="yerel")


class AuditLog:
    def __init__(self, path: str, include_results: bool = True):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.include_results = include_results
        self._lock = threading.Lock()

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
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")


class Timer:
    def __enter__(self):
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, *a):
        self.ms = round((time.perf_counter() - self.t0) * 1000, 1)
