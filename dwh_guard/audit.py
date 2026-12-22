"""Denetim kaydı: her araç çağrısı ve kimlik doğrulama hatası JSONL dosyasına yazılır.
Bu dosya müşteri ağında kalır; müşteriye denetim raporu olarak sunulabilir."""
from __future__ import annotations

import contextvars
import json
import logging
import os
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping, TextIO

# HTTP katmanında token etiketi ve izinli şemalarıyla doldurulur; stdio modunda "yerel" / None
CLIENT: contextvars.ContextVar[str] = contextvars.ContextVar("dwh_guard_client", default="yerel")
CLIENT_SCHEMAS: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "dwh_guard_client_schemas", default=None
)
# Çoklu kurulumda danışmanın bağlantıları -> şemaları. None = kimliksiz yerel kullanım (stdio), kısıt yok.
CLIENT_CONNECTIONS: contextvars.ContextVar[Mapping[str, tuple[str, ...] | None] | None] = contextvars.ContextVar(
    "dwh_guard_client_connections", default=None
)
# Çoklu kurulumda çağrının çalıştığı bağlantı; tek bağlantılı kurulumda None ve kayda yazılmaz
CONNECTION: contextvars.ContextVar[str | None] = contextvars.ContextVar("dwh_guard_connection", default=None)
# Çağrının geldiği yer: "ajan" (MCP) ya da "web" (danışman çalışma alanı)
SOURCE: contextvars.ContextVar[str] = contextvars.ContextVar("dwh_guard_source", default="ajan")



@contextmanager
def bound(*pairs: tuple[contextvars.ContextVar, Any]) -> Iterator[None]:
    """Bağlam değişkenlerini blok boyunca ayarlar; kimlik sonraki isteğe taşmaz."""
    resets = [(var, var.set(value)) for var, value in pairs]
    try:
        yield
    finally:
        for var, token in reversed(resets):
            var.reset(token)


def acting_as(access: Any, source: str = "ajan"):
    """Çağrıları bu danışmanın (access.Access) kimliği ve yetkisiyle çalıştırır. Bağlantı yetkisi yazılmamışsa hiçbiri açılmaz."""
    return bound((CLIENT, access.label), (SOURCE, source), (CLIENT_CONNECTIONS, dict(access.connections or {})),
                 (CLIENT_SCHEMAS, None if access.schemas is None else list(access.schemas)))


logger = logging.getLogger(__name__)
_LOCK_WAIT_S = 1.0          # döndürme ve yazma milisaniyeler sürer
_OPEN_RETRY_S = 1.0


def _try_lock(fd: int) -> bool:
    """Süreçler arası, beklemeyen kilit. İşletim sistemi tutar: süreç ölürse kendiliğinden bırakılır."""
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _move_if_absent(src: Path, dst: Path) -> None:
    """Hedef varsa DOKUNMADAN taşır: o arada başka bir süreç yeni kayıt dosyası açmış olabilir.
    Taşınamazsa kaynak yerinde kalır; sonraki döndürme onu yedeğe çevirir."""
    try:
        if os.name == "nt":
            os.rename(src, dst)                      # Windows'ta hedef varsa hata verir
        else:
            os.link(src, dst)                        # POSIX rename hedefin üzerine yazar, link yazmaz
            os.unlink(src)
    except OSError:
        pass


class AuditLog:
    with_source = True

    def __init__(self, path: str, include_results: bool = True,
                 max_bytes: int = 10 * 1024 * 1024, backup_count: int = 5):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.include_results = include_results
        self.max_bytes = max(0, int(max_bytes))
        self.backup_count = max(0, int(backup_count))
        self._lock = threading.Lock()
        self._warned = False

    def _sibling(self, suffix: int | str) -> Path:
        return Path(f"{self.path}.{suffix}")

    def _rotate_if_needed(self) -> None:
        """Dosya sınırı aştıysa yedeğe çevirir; çeviremiyorsa mevcut dosyaya yazılmaya devam edilir (#54).

        Windows'ta başka bir süreçte (panel, log toplayıcı, yedekleme) açık olan dosya taşınamaz. Bu yüzden asıl dosya
        yedeklere dokunulmadan ÖNCE ayrılır; olmazsa hiçbir şey değişmez ve sonraki yazmada yeniden denenir. Döndürme
        hatası araç çağrısını düşürmez; yazma hatası (kayıt tutulamıyor) ise eskisi gibi yükselir."""
        if self.max_bytes <= 0 or not self._rotation_due():
            return
        try:
            self._rotate()
        except OSError as e:
            if not self._warned:
                self._warned = True
                logger.warning("Denetim kaydı döndürülemedi (%s); dosya başka bir süreçte açık olabilir. Kayıt mevcut "
                               "dosyaya yazılmaya devam ediyor, döndürme yeniden denenecek.", type(e).__name__)

    def _rotation_due(self) -> bool:
        try:
            return self._sibling("rotating").exists() or self.path.stat().st_size >= self.max_bytes
        except OSError:
            return False

    @contextmanager
    def _process_lock(self) -> Iterator[bool]:
        """Aynı kaydı kullanan süreçleri sıraya sokar (`<kayıt>.lock`; boş dosya, kalıcıdır).

        Windows'ta sona ekleme bölünmez değildir: iki süreç aynı anda eklerse kayıtlar birbirini ezer. Kilit
        alınamazsa False döner; kayıt yine yazılır, döndürme yapılmaz."""
        try:
            fd = os.open(self._sibling("lock"), os.O_CREAT | os.O_RDWR)
        except OSError:
            yield False
            return
        try:
            deadline = time.monotonic() + _LOCK_WAIT_S
            while not (locked := _try_lock(fd)) and time.monotonic() < deadline:
                time.sleep(0.002)
            yield locked
        finally:
            os.close(fd)                             # kilidi de bırakır

    def _rotate(self) -> None:
        if self.backup_count == 0:
            self.path.unlink(missing_ok=True)
            return
        pending = self._sibling("rotating")          # varsa: önceki döndürme yarıda kalmış
        if not pending.exists():
            os.replace(self.path, pending)
        try:
            # .1'i boşaltmak için yalnızca ilk boş sıraya kadar kaydır: yeniden denemede yedek kaybolmaz.
            free = next((n for n in range(1, self.backup_count) if not self._sibling(n).exists()), self.backup_count)
            for n in range(free, 1, -1):
                os.replace(self._sibling(n - 1), self._sibling(n))
            os.replace(pending, self._sibling(1))
        except OSError:
            _move_if_absent(pending, self.path)      # bir yedek açık: asıl dosyayı yerine koy
            raise

    def write(self, event: str, **fields: Any) -> None:
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": event,
            "client": CLIENT.get(),
            **({"source": SOURCE.get()} if self.with_source else {}),
            **({"connection": CONNECTION.get()} if CONNECTION.get() else {}),
            **fields,
        }
        if not self.include_results:
            rec.pop("result", None)
        line = json.dumps(rec, ensure_ascii=False, default=str)
        with self._lock:
            with self._process_lock() as locked:
                if locked:
                    self._rotate_if_needed()
                with self._open_for_append() as f:
                    f.write(line + "\n")

    def _open_for_append(self) -> TextIO:
        """Windows'ta başka bir süreç dosyayı tam o anda taşıyorsa açma kısa süre reddedilir; sınırlı süre denenir.
        Engel kalıcıysa hata yükselir: kayıt tutulamadan araç sonucu dönmemelidir."""
        deadline = time.monotonic() + _OPEN_RETRY_S
        while True:
            try:
                return self.path.open("a", encoding="utf-8")
            except PermissionError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)


class Timer:
    def __enter__(self):
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, *a):
        self.ms = round((time.perf_counter() - self.t0) * 1000, 1)
