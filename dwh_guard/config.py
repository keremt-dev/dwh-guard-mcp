"""YAML yapılandırma yükleyici. ${ENV_VAR} ifadeleri ortam değişkenlerinden doldurulur."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from urllib.parse import quote

import yaml

from .risk import RiskConfig

_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

# SQLAlchemy URL şeması -> sqlglot lehçesi
_DIALECTS = {
    "postgresql": "postgres",
    "postgres": "postgres",
    "trino": "trino",
    "mssql": "tsql",
    "oracle": "oracle",
    "sqlite": "sqlite",
    "mysql": "mysql",
    "snowflake": "snowflake",
    "bigquery": "bigquery",
}


def _expand(value, url_quote: bool = False):
    """${VAR} -> ortam değişkeni. url_quote=True iken (veritabanı URL'si) değişken metnin
    TAMAMI değilse değeri URL-kodlanır: parola/kullanıcı adındaki & @ : / gibi karakterler
    URL'yi bozmaz (SQLAlchemy make_url geri çözer)."""
    if isinstance(value, str):
        whole = _ENV.fullmatch(value) is not None

        def repl(m):
            v = os.environ.get(m.group(1))
            if v is None:
                raise ValueError(f"Ortam değişkeni tanımlı değil: {m.group(1)}")
            return quote(v, safe="") if url_quote and not whole else v
        return _ENV.sub(repl, value)
    if isinstance(value, dict):
        return {k: _expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand(v) for v in value]
    return value


def _with_keyring_credentials(url: str, service: str, username: str | None) -> str:
    import keyring
    from sqlalchemy.engine import make_url

    cred = keyring.get_credential(service, username)
    if cred is None or not cred.password:
        raise ValueError(f"keyring'de kimlik bilgisi bulunamadı: servis={service!r}"
                         + (f", kullanıcı={username!r}" if username else ""))
    u = make_url(url).set(username=cred.username, password=cred.password)
    return u.render_as_string(hide_password=False)


@dataclass
class Config:
    db_url: str = field(repr=False)        # parola içerebilir; loglara/hata çıktısına düşmesin
    dialect: str
    allowed_schemas: list[str]
    default_schema: str | None
    session_init_sql: list[str]
    query_timeout_note: str
    pii_patterns: list[str]
    pii_columns: list[str]                 # "schema.tablo.kolon" biçiminde
    k_anonymity: int = 5
    run_check_min_rows: int = 0            # >0 ise değer agregatı (SUM/AVG/MIN/MAX) için min satır
    max_distinct_for_distribution: int = 200
    max_top_n: int = 50
    audit_log: str = "audit.jsonl"
    audit_include_results: bool = True
    audit_max_bytes: int = 10 * 1024 * 1024
    audit_backup_count: int = 5
    tokens: dict[str, str] = field(default_factory=dict)   # token -> etiket
    token_schemas: dict[str, list[str]] = field(default_factory=dict)  # token -> izinli şemalar (RBAC)
    allowed_hosts: list[str] = field(default_factory=list)
    auth_rate_limit: int = 10              # IP başına pencere içi en fazla başarısız 401 denemesi
    auth_rate_window_s: int = 60
    allowed_catalogs: list[str] = field(default_factory=list)   # Trino: catalog.schema.tablo
    # Oracle: run_check'te izinli nitelikli fonksiyonlar, tam adıyla (ör. dwh.pkg_dq.temizle)
    allowed_qualified_functions: list[str] = field(default_factory=list)
    # run_check'te yerleşik izin listesine ek fonksiyonlar (kuruluma özgü; şemasız ya da tam ad, #38)
    allowed_functions: list[str] = field(default_factory=list)
    connect_args: dict = field(default_factory=dict)            # sürücüye geçen ek bağlantı ayarları
    validate_prefix: str | None = None                          # validate_sql için EXPLAIN öneki
    pool_size: int | None = None
    max_overflow: int | None = None
    pool_timeout: int | None = None
    risk: RiskConfig = field(default_factory=RiskConfig)   # çok-turlu çıkarım koruması
    findings_path: str = ""                                # DQ bulgu defteri (boşsa denetim kaydının yanında)

    @staticmethod
    def load(path: str | os.PathLike) -> "Config":
        base = Path(path).resolve().parent
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        db_url_raw = (raw.get("database") or {}).get("url", "")
        raw = _expand(raw)
        db = raw.get("database", {})
        url = _expand(db_url_raw, url_quote=True)
        # Kimlik bilgisi Windows Kimlik Bilgisi Yöneticisi / macOS Keychain'den (keyring):
        #   database.credentials.keyring_service: dwh-trino
        # Parola dosyaya ya da ortam değişkenine yazılmaz; URL'ye bellekte eklenir.
        kr = (db.get("credentials") or {}).get("keyring_service")
        if kr:
            url = _with_keyring_credentials(url, kr, (db.get("credentials") or {}).get("username"))
        # Göreli SQLite yolu ve denetim kaydı yolu config dosyasına göre çözülür
        if url.startswith("sqlite:///") and not Path(url[10:]).is_absolute():
            url = "sqlite:///" + (base / url[10:]).as_posix()
        aud_path = raw.get("audit", {}).get("path", "audit.jsonl")
        if not Path(aud_path).is_absolute():
            raw.setdefault("audit", {})["path"] = str(base / aud_path)
        fnd_path = (raw.get("findings") or {}).get("path") or str(
            Path(raw["audit"]["path"]).with_name("findings.jsonl"))
        if not Path(fnd_path).is_absolute():
            fnd_path = str(base / fnd_path)
        scheme = url.split(":", 1)[0].split("+", 1)[0].lower()
        dialect = db.get("sqlglot_dialect") or _DIALECTS.get(scheme)
        if not dialect:
            raise ValueError(f"Lehçe belirlenemedi, database.sqlglot_dialect verin: {scheme}")
        pii = raw.get("pii", {})
        lim = raw.get("limits", {})
        aud = raw.get("audit", {})
        http = raw.get("http", {})
        tokens = {}
        token_schemas: dict[str, list[str]] = {}
        for item in http.get("tokens", []) or []:
            if item.get("token"):
                tok = item["token"]
                tokens[tok] = item.get("label", "anonim")
                if item.get("allowed_schemas"):
                    token_schemas[tok] = [s.lower() for s in item["allowed_schemas"]]
        pool = db.get("pool") or {}
        return Config(
            db_url=url,
            dialect=dialect,
            allowed_schemas=[s.lower() for s in db.get("allowed_schemas", [])],
            default_schema=(db.get("default_schema") or None),
            session_init_sql=db.get("session_init_sql", []) or [],
            query_timeout_note=db.get("query_timeout_note", ""),
            pii_patterns=pii.get("column_patterns", []) or [],
            pii_columns=[c.lower() for c in pii.get("columns", []) or []],
            k_anonymity=int(lim.get("k_anonymity", 5)),
            run_check_min_rows=int(lim.get("run_check_min_rows", 0)),
            max_distinct_for_distribution=int(lim.get("max_distinct_for_distribution", 200)),
            max_top_n=int(lim.get("max_top_n", 50)),
            audit_log=aud.get("path", "audit.jsonl"),
            audit_include_results=bool(aud.get("include_results", True)),
            audit_max_bytes=int(aud.get("max_bytes", 10 * 1024 * 1024)),
            audit_backup_count=int(aud.get("backup_count", 5)),
            tokens=tokens,
            token_schemas=token_schemas,
            allowed_hosts=http.get("allowed_hosts", []) or [],
            auth_rate_limit=int(http.get("auth_rate_limit", 10)),
            auth_rate_window_s=int(http.get("auth_rate_window_s", 60)),
            allowed_catalogs=[s.lower() for s in db.get("allowed_catalogs", []) or []],
            allowed_qualified_functions=[
                str(f).lower() for f in db.get("allowed_qualified_functions", []) or []],
            allowed_functions=[str(f).lower() for f in db.get("allowed_functions", []) or []],
            connect_args=db.get("connect_args", {}) or {},
            validate_prefix=db.get("validate_prefix"),
            pool_size=int(pool["size"]) if "size" in pool else None,
            max_overflow=int(pool["max_overflow"]) if "max_overflow" in pool else None,
            pool_timeout=int(pool["timeout"]) if "timeout" in pool else None,
            risk=RiskConfig.from_dict(raw.get("risk")),
            findings_path=fnd_path,
        )
