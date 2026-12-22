"""YAML yapılandırma yükleyici. ${ENV_VAR} ifadeleri ortam değişkenlerinden doldurulur."""
from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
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

# Bölüm -> tanınan anahtarlar. İç içe dict bir alt bölüm, [dict] bölüm listesidir; None serbest içeriktir.
# `risk` anahtarlarını RiskConfig.from_dict denetler.
_KEYS: dict[str, Any] = {
    "database": {
        "url": None, "sqlglot_dialect": None, "allowed_schemas": None, "allow_all_schemas": None, "default_schema": None,
        "allowed_catalogs": None, "allowed_qualified_functions": None, "allowed_functions": None, "session_init_sql": None,
        "query_timeout_note": None, "connect_args": None, "validate_prefix": None,
        "credentials": {"keyring_service": None, "username": None},
        "pool": {"size": None, "max_overflow": None, "timeout": None},
    },
    "pii": {"column_patterns": None, "columns": None, "allow_no_pii_rules": None},
    "limits": {"k_anonymity": None, "run_check_min_rows": None, "max_distinct_for_distribution": None, "max_top_n": None},
    "risk": None,
    "audit": {"path": None, "include_results": None, "max_bytes": None, "backup_count": None},
    "findings": {"path": None},
    "http": {"tokens": [{"label": None, "token": None, "allowed_schemas": None}], "allowed_hosts": None,
             "auth_rate_limit": None, "auth_rate_window_s": None},
    "workspace": {"enabled": None},
    "panel": {"tokens": [{"label": None, "token": None}], "allowed_hosts": None, "auth_rate_limit": None,
              "auth_rate_window_s": None, "recent_limit": None, "audit_path": None},
}


class _UniqueKeyLoader(yaml.SafeLoader):
    """YAML'da aynı anahtar iki kez yazılırsa sonuncusu sessizce kazanır (ör. ikinci `column_patterns`); hata verir."""

    def compose_mapping_node(self, anchor):
        node = super().compose_mapping_node(anchor)          # `<<` birleştirmesi henüz uygulanmamıştır
        seen = set()
        for key, _ in node.value:
            if not isinstance(key, yaml.ScalarNode):
                continue
            if key.value in seen:
                raise ValueError(f"Config'te anahtar iki kez yazılmış: {key.value} (satır {key.start_mark.line + 1})")
            seen.add(key.value)
        return node


def read_config(path: str | os.PathLike) -> dict:
    """YAML'ı okur ve yapısını denetler. Tanınmayan anahtar yok sayılmaz: tek harflik yazım hatası şema sınırını ya da
    PII kurallarını kapatabilir (#59). Mesajda yalnızca anahtar adları yer alır, değerler yazılmaz."""
    raw = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)  # noqa: S506 (SafeLoader alt sınıfı)
    errors: list[str] = []

    def walk(value: Any, spec: Any, where: str) -> None:
        if spec is None or value is None:
            return
        if isinstance(spec, list):
            if not isinstance(value, list):
                errors.append(f"{where}: liste olmalı")
                return
            for i, item in enumerate(value):
                if isinstance(item, dict):
                    walk(item, spec[0], f"{where}[{i}]")
                else:
                    errors.append(f"{where}[{i}]: anahtar: değer bölümü olmalı")
            return
        if not isinstance(value, dict):
            errors.append(f"{where or 'config'}: anahtar: değer bölümü olmalı")
            return
        for k, v in value.items():
            name = f"{where}.{k}" if where else str(k)
            if k in spec:
                walk(v, spec[k], name)
                continue
            near = difflib.get_close_matches(str(k), spec, n=1)
            errors.append(f"{name}: bilinmeyen anahtar" + (f" ({near[0]} mı?)" if near else ""))

    walk(raw, _KEYS, "")
    if errors:
        raise ValueError("Config hatalı, sunucu başlatılmadı: " + "; ".join(errors))
    return {k: v for k, v in (raw or {}).items() if v is not None}


def _list(section: dict, key: str, where: str) -> list[str]:
    """Metin listesi. `allowed_schemas: dwh` gibi liste olmayan değer harf harf bölünmesin diye reddedilir."""
    v = section.get(key)
    if v is None:
        return []
    if not isinstance(v, list) or any(isinstance(x, (dict, list)) or x is None for x in v):
        raise ValueError(f"{where}.{key}: liste olmalı (ör. [a, b])")
    return [str(x) for x in v]


def _bool(section: dict, key: str, where: str, default: bool) -> bool:
    """bool("false") True olduğu için tırnaklı ve ortam değişkeninden gelen değer açıkça çözülür."""
    v = section.get(key, default)
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):
        return v.strip().lower() == "true"
    if not isinstance(v, bool):
        raise ValueError(f"{where}.{key}: true ya da false olmalı")
    return v


def log_base(config_dir: Path) -> Path:
    """Göreli denetim kaydı / bulgu defteri yollarının klasörü: DWH_GUARD_LOG_DIR varsa o, yoksa config'in klasörü.

    Container'da config salt okunur bağlanır (/etc/dwh-guard); kayıtlar yazılabilir ve kalıcı bir klasöre gitmelidir."""
    d = os.environ.get("DWH_GUARD_LOG_DIR", "").strip()
    if d and not Path(d).is_absolute():
        raise ValueError("DWH_GUARD_LOG_DIR mutlak bir yol olmalı.")
    return Path(d) if d else config_dir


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
    workspace_enabled: bool = False        # danışman çalışma alanı (web); HTTP modunda aynı adreste açılır
    findings_path: str = ""                                # DQ bulgu defteri (boşsa denetim kaydının yanında)

    @staticmethod
    def load(path: str | os.PathLike) -> "Config":
        base = Path(path).resolve().parent
        raw = read_config(path)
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
        # Göreli SQLite yolu config dosyasına göre, denetim kaydı yolu log_base'e göre çözülür
        if url.startswith("sqlite:///") and not Path(url[10:]).is_absolute():
            url = "sqlite:///" + (base / url[10:]).as_posix()
        aud_path = raw.get("audit", {}).get("path", "audit.jsonl")
        if not Path(aud_path).is_absolute():
            raw.setdefault("audit", {})["path"] = str(log_base(base) / aud_path)
        fnd_path = (raw.get("findings") or {}).get("path") or str(
            Path(raw["audit"]["path"]).with_name("findings.jsonl"))
        if not Path(fnd_path).is_absolute():
            fnd_path = str(log_base(base) / fnd_path)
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
        for i, item in enumerate(http.get("tokens") or []):
            if item.get("token"):
                tok = item["token"]
                tokens[tok] = item.get("label", "anonim")
                if "allowed_schemas" in item:            # [] = hiçbir şema (sınırsız değil)
                    where = f"http.tokens[{i}]"
                    if item["allowed_schemas"] is None:
                        raise ValueError(f"{where}.allowed_schemas: boş bırakılmış; şemaları yazın ya da satırı silin")
                    token_schemas[tok] = [s.lower() for s in _list(item, "allowed_schemas", where)]
        pool = db.get("pool") or {}
        allowed_schemas = [s.lower() for s in _list(db, "allowed_schemas", "database")]
        allow_all = _bool(db, "allow_all_schemas", "database", False)
        if not allowed_schemas and not allow_all:
            raise ValueError("database.allowed_schemas boş: ajan DB kullanıcısının gördüğü bütün şemalara erişirdi. İzinli "
                             "şemaları yazın; sınırsız erişim bilinçliyse database.allow_all_schemas: true ekleyin.")
        pii_patterns, pii_columns = _list(pii, "column_patterns", "pii"), _list(pii, "columns", "pii")
        allow_no_pii = _bool(pii, "allow_no_pii_rules", "pii", False)
        if not pii_patterns and not pii_columns and not allow_no_pii:
            raise ValueError("pii.column_patterns ve pii.columns boş: hiçbir kolon PII sayılmazdı. Desenleri "
                             "config.example.yaml'dan alın; veride kişisel bilgi yoksa pii.allow_no_pii_rules: true ekleyin.")
        return Config(
            db_url=url,
            dialect=dialect,
            allowed_schemas=allowed_schemas,
            default_schema=(db.get("default_schema") or None),
            session_init_sql=_list(db, "session_init_sql", "database"),
            query_timeout_note=db.get("query_timeout_note", ""),
            pii_patterns=pii_patterns,
            pii_columns=[c.lower() for c in pii_columns],
            k_anonymity=int(lim.get("k_anonymity", 5)),
            run_check_min_rows=int(lim.get("run_check_min_rows", 0)),
            max_distinct_for_distribution=int(lim.get("max_distinct_for_distribution", 200)),
            max_top_n=int(lim.get("max_top_n", 50)),
            audit_log=aud.get("path", "audit.jsonl"),
            audit_include_results=_bool(aud, "include_results", "audit", True),
            audit_max_bytes=int(aud.get("max_bytes", 10 * 1024 * 1024)),
            audit_backup_count=int(aud.get("backup_count", 5)),
            tokens=tokens,
            token_schemas=token_schemas,
            allowed_hosts=_list(http, "allowed_hosts", "http"),
            auth_rate_limit=int(http.get("auth_rate_limit", 10)),
            auth_rate_window_s=int(http.get("auth_rate_window_s", 60)),
            allowed_catalogs=[s.lower() for s in _list(db, "allowed_catalogs", "database")],
            allowed_qualified_functions=[
                f.lower() for f in _list(db, "allowed_qualified_functions", "database")],
            allowed_functions=[f.lower() for f in _list(db, "allowed_functions", "database")],
            connect_args=db.get("connect_args", {}) or {},
            validate_prefix=db.get("validate_prefix"),
            pool_size=int(pool["size"]) if "size" in pool else None,
            max_overflow=int(pool["max_overflow"]) if "max_overflow" in pool else None,
            pool_timeout=int(pool["timeout"]) if "timeout" in pool else None,
            risk=RiskConfig.from_dict(raw.get("risk")),
            workspace_enabled=_bool(raw.get("workspace") or {}, "enabled", "workspace", False),
            findings_path=fnd_path,
        )
