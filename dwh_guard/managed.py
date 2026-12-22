"""Yönetim uygulamasının yazdığı bağlantılar ve danışman erişimleri (JSON dosyası).

config.yaml elle yazılır ve buradan değiştirilmez; bu dosya ona EKLENİR. Aynı adda config.yaml kazanır. Dosyaya parola, token
ya da serbest SQL girmez: parola için yalnızca kayıt adı, token için yalnızca SHA-256 özeti tutulur. Oturum ayarları (salt
okunur işlem, zaman aşımı) motor türünden üretilir. Koruma ayarları (maskeleme, k-anonimlik, risk) burada yer almaz.

MCP sunucusu dosyayı izler (`ManagedSource`): değişiklik yeniden başlatmadan geçerli olur. Dosya okunamıyorsa ya da bozuksa ondan
gelen bütün bağlantı ve erişimler kapanır; config.yaml'dakiler çalışmaya devam eder.
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from sqlalchemy.engine import URL, make_url

from .access import DIGEST, Access, AccessTable
from .audit import AuditLog
from .config import Config, _database_fields, _expiry, connection_name


@dataclass(frozen=True)
class Engine:
    label: str
    driver: str                # SQLAlchemy URL şeması
    port: int
    dialect: str               # sqlglot lehçesi
    extra: str                 # pip ek adı (sürücü kurulu değilse gösterilir)


ENGINES = {
    "postgres": Engine("PostgreSQL", "postgresql+psycopg", 5432, "postgres", "postgres"),
    "mssql": Engine("SQL Server", "mssql+pyodbc", 1433, "tsql", "mssql"),
    "oracle": Engine("Oracle", "oracle+oracledb", 1521, "oracle", "oracle"),
    "trino": Engine("Trino", "trino", 443, "trino", "trino"),
    "sqlite": Engine("SQLite", "sqlite", 0, "sqlite", ""),        # yalnızca admin.sqlite_dir verilmişse
}
# Yönetim yalnızca dwh-guard için ayrılmış parola kayıtlarını kullanabilir: makinedeki başka bir kaydın ya da ortam değişkeninin
# değeri, sunucu adresi olarak yazılan bir makineye gönderilemesin.
KEYRING_NAME = re.compile(r"dwh-guard-[a-z0-9][a-z0-9_-]{0,60}")
ENV_NAME = re.compile(r"DWH_DB_PASSWORD_[A-Z0-9_]{1,60}")     # eksiz ad config.yaml örneğinde kullanılır
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?")
_NAME = re.compile(r"[\w$#.@-]{1,128}")                            # veritabanı, kullanıcı: ODBC dizgisini bölen ; { } = yok
_FILE = re.compile(r"[A-Za-z0-9_-]{1,60}\.(?:db|sqlite)")
_LABEL = re.compile(r"[\w.-]{2,64}")
CONNECTION_KEYS = {"name", "type", "host", "port", "database", "username", "password", "schemas", "default_schema",
                   "timeout_s", "pii_columns"}
_EMPTY = {"version": 1, "connections": [], "access": [], "checks": {}, "records": {}}


class FieldError(ValueError):
    """Formdaki bir alanın hatası; `field` alanın adıdır."""

    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field = field


class FileError(ValueError):
    """Bağlantı dosyası bozuk ya da elle geçersiz biçimde değiştirilmiş."""


def _strings(value: Any, field: str, label: str, limit: int = 128) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(x, str) or not 0 < len(x) <= 400 for x in value) or len(value) > 5000:
        raise FieldError(field, f"{label}: liste olmalı.")
    return list(dict.fromkeys(x.strip().lower() for x in value))


def _int(value: Any, field: str, label: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise FieldError(field, f"{label}: {low} ile {high} arasında bir tam sayı olmalı.")
    return value


def clean_connection(raw: Any, sqlite_dir: str = "", *, complete: bool = True) -> dict:
    """Bağlantı kaydını denetler ve yalnızca bilinen alanlarla döndürür. complete=False: şemalar henüz seçilmemiş."""
    if not isinstance(raw, dict) or set(raw) - CONNECTION_KEYS:
        raise FieldError("", "Bağlantı kaydında tanınmayan alan var.")

    def text(key: str, label: str, pattern: re.Pattern, hint: str) -> str:
        v = raw.get(key)
        if not isinstance(v, str) or not pattern.fullmatch(v.strip()):
            raise FieldError(key, f"{label}: {hint}")
        return v.strip()

    try:
        name = connection_name(raw.get("name"), "Bağlantı adı")
    except ValueError as e:
        raise FieldError("name", str(e)) from None
    kind = raw.get("type")
    if kind not in ENGINES or (kind == "sqlite" and not sqlite_dir):
        raise FieldError("type", "Veritabanı türü: listeden seçin.")
    out: dict[str, Any] = {"name": name, "type": kind}
    if kind == "sqlite":
        out["database"] = text("database", "Veritabanı", _FILE, "deneme klasöründeki dosyanın adı (ör. demo.db)")
    else:
        out["host"] = text("host", "Sunucu", _HOST, "yalnızca ad ya da IP adresi; http://, boşluk ve / yazmayın")
        out["port"] = _int(raw.get("port"), "port", "Port", 1, 65535)
        out["database"] = text("database", "Veritabanı", _NAME, "harf, rakam ve _ $ # . @ - içerebilir")
        out["username"] = text("username", "Kullanıcı", _NAME, "harf, rakam ve _ $ # . @ - içerebilir")
        pw = raw.get("password")
        source, record = (pw.get("source"), pw.get("name")) if isinstance(pw, dict) and set(pw) == {"source", "name"} else (None, None)
        if source not in ("keyring", "env"):
            raise FieldError("password", "Parola kaynağını seçin.")
        pattern, hint = (KEYRING_NAME, "dwh-guard- ile başlamalı; küçük harf, rakam, _ ve - içerebilir") if source == "keyring" \
            else (ENV_NAME, "DWH_DB_PASSWORD_ ile başlamalı; büyük harf, rakam ve _ içerebilir")
        if not isinstance(record, str) or not pattern.fullmatch(record.strip()):
            raise FieldError("password", f"Parola kaydının adı {hint}.")
        out["password"] = {"source": source, "name": record.strip()}
    if not complete:
        return out
    out["schemas"] = _strings(raw.get("schemas"), "schemas", "Şemalar")
    if not out["schemas"]:
        raise FieldError("schemas", "En az bir şema seçin.")
    default = raw.get("default_schema")
    if not isinstance(default, str) or default.strip().lower() not in out["schemas"]:
        raise FieldError("default_schema", "Varsayılan şema seçili şemalardan biri olmalı.")
    out["default_schema"] = default.strip()
    out["timeout_s"] = _int(raw.get("timeout_s"), "timeout_s", "Sorgu zaman aşımı", 1, 3600)
    out["pii_columns"] = _strings(raw.get("pii_columns", []), "pii_columns", "Kişisel veri kolonları")
    if any(c.count(".") < 2 for c in out["pii_columns"]):
        raise FieldError("pii_columns", "Kolonu şema.tablo.kolon biçiminde yazın.")
    return out


def to_config(base: Config, item: dict) -> Config:
    """Denetlenmiş kayıttan bağlantının Config'i. Ortak PII kuralları ve bütün koruma ayarları `base`'ten gelir."""
    kind, engine = item["type"], ENGINES[item["type"]]
    schemas = item.get("schemas") or []
    db: dict[str, Any] = {"allowed_schemas": schemas, "allow_all_schemas": not schemas, "default_schema": item.get("default_schema")}
    timeout = item.get("timeout_s") or 30
    query: dict[str, str] = {}
    if kind == "sqlite":
        # Salt okunur açılır: SQLite'ta kullanıcı yetkisi yoktur
        path = (Path(base.managed_sqlite_dir) / item["database"]).resolve().as_posix()
        url = f"sqlite:///file:{path}?mode=ro&uri=true"
    else:
        database: str | None = item["database"]
        if kind == "postgres":
            db["session_init_sql"] = ["SET TRANSACTION READ ONLY", f"SET LOCAL statement_timeout = '{timeout}s'"]
            db["connect_args"] = {"connect_timeout": 10}
        elif kind == "mssql":
            query["driver"] = "ODBC Driver 18 for SQL Server"
            db["session_init_sql"] = [f"SET LOCK_TIMEOUT {timeout * 1000}"]
            db["connect_args"], db["query_timeout_s"] = {"timeout": 10}, timeout
        elif kind == "oracle":
            query["service_name"], database = item["database"], None
            db["connect_args"], db["query_timeout_s"] = {"tcp_connect_timeout": 10}, timeout
        elif kind == "trino":
            db["allowed_catalogs"] = [item["database"].lower()]
            db["connect_args"] = {"http_scheme": "https", "session_properties": {"query_max_execution_time": f"{timeout}s"}}
        url = URL.create(engine.driver, username=item["username"], host=item["host"], port=item["port"], database=database,
                         query=query).render_as_string(hide_password=False)
        if item["password"]["source"] == "keyring":
            db["credentials"] = {"keyring_service": item["password"]["name"], "username": item["username"]}
        else:
            db["password_env"] = item["password"]["name"]
    pii = {"column_patterns": base.pii_patterns, "columns": [*base.pii_columns, *item.get("pii_columns", [])],
           "allow_no_pii_rules": True}               # ortak kuralların boş olması Config.load'da denetlenir
    fields = _database_fields(db, url, [pii], Path("."), f"connections.{item['name']}")
    return replace(base, connections=None, access=[], managed_file="", name=item["name"], **fields)


def clean_access(raw: Any, connections: dict[str, Config]) -> Access:
    if not isinstance(raw, dict) or set(raw) - {"label", "token_sha256", "expires", "connections"}:
        raise FieldError("", "Erişim kaydında tanınmayan alan var.")
    if not isinstance(raw.get("label"), str) or not _LABEL.fullmatch(raw["label"]):
        raise FieldError("label", "Danışman adı: 2-64 karakter; harf, rakam, nokta, - ve _ içerebilir.")
    if not isinstance(raw.get("token_sha256"), str) or not DIGEST.fullmatch(raw["token_sha256"]):
        raise FieldError("", "Erişim kaydında token özeti geçersiz.")
    grants = raw.get("connections")
    if not isinstance(grants, dict) or not grants:
        raise FieldError("connections", "En az bir bağlantı seçin.")
    # Artık tanımlı olmayan bağlantının yetkisi düşer; kayıt geçerli kalır
    return Access(raw["label"], raw["token_sha256"], expires=_expiry(raw.get("expires"), "Bitiş tarihi"), connections={
        n: tuple(_strings(s, "connections", "Şemalar")) for n, s in grants.items() if n in connections})


# ---------------------------------------------------------------- dosya
def _patient(action: Callable[[], Any], seconds: float) -> Any:
    """Windows: dosya tam o anda değiştiriliyor ya da okunuyorsa PermissionError geçicidir; kısa süre yeniden denenir."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            return action()
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


class ManagedFile:
    def __init__(self, path: str | Path, sqlite_dir: str = ""):
        self.path, self.sqlite_dir = Path(path), sqlite_dir
        self._lock = threading.Lock()

    def read(self) -> dict:
        """Denetlenmiş içerik; dosya yoksa boş. Bozuk ya da tanınmayan içerikte FileError."""
        try:
            data = json.loads(_patient(lambda: self.path.read_text(encoding="utf-8"), 0.5))
        except FileNotFoundError:
            return json.loads(json.dumps(_EMPTY))
        except (ValueError, RecursionError) as e:
            raise FileError(f"Bağlantı dosyası çözümlenemedi ({type(e).__name__}).") from None
        if not isinstance(data, dict) or set(data) != set(_EMPTY) or data["version"] != 1 \
                or not isinstance(data["checks"], dict) or not isinstance(data["records"], dict) \
                or not isinstance(data["connections"], list) or not isinstance(data["access"], list):
            raise FileError("Bağlantı dosyasının yapısı tanınmıyor.")
        try:
            data["connections"] = [clean_connection(c, self.sqlite_dir) for c in data["connections"]]
        except FieldError as e:
            raise FileError(f"Bağlantı dosyasındaki bir kayıt geçersiz: {e}") from None
        if len({c["name"] for c in data["connections"]}) != len(data["connections"]):
            raise FileError("Bağlantı dosyasında aynı ad iki kez var.")
        return data

    def edit(self, change: Callable[[dict], Any]) -> Any:
        """Oku, değiştir, yerine koy. `change` hata verirse dosya değişmez."""
        with self._lock:
            data = self.read()
            result = change(data)
            tmp = self.path.with_name(self.path.name + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with open(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            _patient(lambda: os.replace(tmp, self.path), 2)
            return result

    def signature(self) -> tuple | None:
        try:
            st = _patient(self.path.stat, 0.5)
        except FileNotFoundError:
            return None
        return st.st_mtime_ns, st.st_size, st.st_ino


def resolve(cfg: Config, data: dict) -> tuple[dict[str, Config], list[Access]]:
    """(bütün bağlantılar, dosyadaki erişimler). config.yaml'daki bağlantı aynı adlı kaydı gölgeler."""
    connections = {**{c["name"]: to_config(cfg, c) for c in data["connections"]}, **(cfg.connections or {})}
    try:
        return connections, [clean_access(a, connections) for a in data["access"]]
    except ValueError as e:
        raise FileError(f"Bağlantı dosyasındaki bir erişim geçersiz: {e}") from None


class ManagedSource:
    """MCP sunucusunda: dosya değiştikçe bağlantı listesini ve erişim tablosunu yeniler. Her istekte yalnızca dosya bilgisine bakılır."""

    def __init__(self, cfg: Config, hub, audit: AuditLog):
        self._cfg, self._hub, self._audit = cfg, hub, audit
        self._file = ManagedFile(cfg.managed_file, cfg.managed_sqlite_dir)
        self._lock = threading.Lock()
        self._seen: Any = object()
        self._failed = False
        self.access = AccessTable(cfg.access)
        self.refresh()
        self.access._refresh = hub.refresh = self.refresh

    def refresh(self) -> None:
        try:
            now = self._file.signature()
        except OSError:
            now = ("okunamadı",)
        if now == self._seen:
            return
        with self._lock:
            if now == self._seen:
                return
            try:
                connections, accesses = resolve(self._cfg, self._file.read())
                seen, self._failed = now, False
            except (OSError, ValueError, TypeError) as e:
                connections, accesses = dict(self._cfg.connections or {}), []
                seen = object() if isinstance(e, OSError) else now      # okunamayan dosya bir sonraki istekte yeniden denenir
                if not self._failed:
                    self._failed = True
                    self._audit.write("managed_config_error", error=type(e).__name__)
                    print("UYARI: yönetim uygulamasının bağlantı dosyası okunamadı; dosyadan gelen bağlantı ve erişimler kapatıldı "
                          f"({type(e).__name__}).", file=sys.stderr)
            self._hub.update(connections)
            self.access.replace([*accesses, *self._cfg.access])
            self._seen = seen                        # en son: eski tabloyla çalışan istek kalmasın


def record_key(cfg: Config) -> str:
    """Bağlantının parola kaydı. Dosyadaki `records` her kaydın hangi sunucuya ait olduğunu tutar; bağlantı silinse de kalır."""
    return f"env:{cfg.password_env}" if cfg.password_env else f"keyring:{cfg.credentials[0]}" if cfg.credentials else ""


def location(cfg: Config) -> str:
    """Listede gösterilen adres: sunucu ya da (SQLite) dosya adı. Kullanıcı adı ve parola içermez."""
    url = make_url(cfg.db_url)
    return url.host or Path(url.database or "").name
