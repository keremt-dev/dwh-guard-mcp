"""YAML yapılandırma yükleyici. ${ENV_VAR} ifadeleri ortam değişkenlerinden doldurulur."""
from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass, field, replace
from datetime import date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

from .access import DIGEST, Access, token_digest
from .risk import RiskConfig

CONNECTION_NAME = re.compile(r"[a-z][a-z0-9_-]{0,39}")
ALL_SCHEMAS = "hepsi"                     # http.tokens[].connections: bağlantının bütün izinli şemaları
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
_DATABASE = {
    "url": None, "sqlglot_dialect": None, "allowed_schemas": None, "allow_all_schemas": None, "default_schema": None,
    "allowed_catalogs": None, "allowed_qualified_functions": None, "allowed_functions": None, "session_init_sql": None,
    "query_timeout_note": None, "connect_args": None, "validate_prefix": None,
    "credentials": {"keyring_service": None, "username": None},
    "pool": {"size": None, "max_overflow": None, "timeout": None},
}
_PII = {"column_patterns": None, "columns": None, "allow_no_pii_rules": None}
_KEYS: dict[str, Any] = {
    "database": _DATABASE,
    "connections": [{"name": None, "database": _DATABASE, "pii": _PII}],
    "pii": _PII,
    "limits": {"k_anonymity": None, "run_check_min_rows": None, "max_distinct_for_distribution": None, "max_top_n": None},
    "risk": None,
    "audit": {"path": None, "include_results": None, "max_bytes": None, "backup_count": None},
    "findings": {"path": None},
    "http": {"tokens": [{"label": None, "token": None, "token_sha256": None, "expires": None, "allowed_schemas": None,
                         "connections": None}], "allowed_hosts": None,
             "auth_rate_limit": None, "auth_rate_window_s": None},
    "workspace": {"enabled": None},
    "admin": {"enabled": None, "tokens": [{"label": None, "token": None, "token_sha256": None, "expires": None}], "file": None,
              "audit_path": None, "auth_rate_limit": None, "auth_rate_window_s": None, "sqlite_dir": None},
    "panel": {"tokens": [{"label": None, "token": None, "token_sha256": None}], "allowed_hosts": None, "auth_rate_limit": None,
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
    access: list[Access] = field(default_factory=list)     # danışman erişimleri (http.tokens); token'ın yalnızca özeti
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

    name: str = ""                         # çoklu kurulumda bağlantının adı
    credentials: tuple[str, str | None] | None = None      # (keyring servisi, kullanıcı): ilk bağlantıda okunur
    password_env: str | None = None        # parola bu ortam değişkeninden (yönetim uygulamasıyla eklenen bağlantı)
    query_timeout_s: int | None = None     # sürücü tarafında sorgu zaman aşımı (SQL Server, Oracle)
    managed_file: str = ""                 # yönetim uygulamasının yazdığı bağlantı/erişim dosyası; boş = kapalı
    managed_sqlite_dir: str = ""           # yalnızca yerel deneme: yönetimden eklenebilen SQLite dosyalarının klasörü
    connections: dict[str, "Config"] | None = None         # çoklu kurulum; None = tek bağlantı (`database` bölümü)

    def with_credentials(self) -> "Config":
        """Parolası parola kasasından eklenmiş hâli. Kayıt yoksa ValueError."""
        if self.password_env:
            password = os.environ.get(self.password_env)
            if not password:
                raise ValueError(f"Ortam değişkeni tanımlı değil: {self.password_env}")
            from sqlalchemy.engine import make_url
            url = make_url(self.db_url).set(password=password).render_as_string(hide_password=False)
            return replace(self, db_url=url, password_env=None)
        if not self.credentials:
            return self
        return replace(self, db_url=_with_keyring_credentials(self.db_url, *self.credentials), credentials=None)

    def template(self) -> "Config":
        """Araç imzalarını çıkarmak için: bellekte boş bir SQLite; hiçbir gerçek veritabanına bağlanmaz."""
        return replace(self, db_url="sqlite://", dialect="sqlite", allowed_schemas=[], default_schema=None, connections=None)

    @staticmethod
    def load(path: str | os.PathLike) -> "Config":
        base = Path(path).resolve().parent
        source = read_config(path)
        # Bu iki bölümün token'larını yalnızca kendi süreçleri okur; burada ortam değişkenleri aranmaz
        admin = source.pop("admin", None) or {}
        source.pop("panel", None)
        managed = managed_path(admin, base)
        multi = source.get("connections") is not None or managed is not None
        if managed and source.get("database") is not None:
            raise ValueError("admin.enabled çoklu kurulum ister: database bölümünü connections altında adlandırılmış bir "
                             "bağlantıya taşıyın.")
        if multi and source.get("database") is not None:
            raise ValueError("Config'te hem database hem connections var. Çoklu kurulumda database bölümünü connections "
                             "altında adlandırılmış bir bağlantıya taşıyın.")
        raw = _expand(source)
        aud_path = raw.get("audit", {}).get("path", "audit.jsonl")
        if not Path(aud_path).is_absolute():
            raw.setdefault("audit", {})["path"] = str(log_base(base) / aud_path)
        fnd_path = (raw.get("findings") or {}).get("path") or str(
            Path(raw["audit"]["path"]).with_name("findings.jsonl"))
        if not Path(fnd_path).is_absolute():
            fnd_path = str(log_base(base) / fnd_path)
        pii = raw.get("pii", {})
        lim = raw.get("limits", {})
        aud = raw.get("audit", {})
        http = raw.get("http", {})
        if multi:
            fields = {"db_url": "", "dialect": "", "allowed_schemas": [], "default_schema": None, "session_init_sql": [],
                      "query_timeout_note": "", "pii_patterns": _list(pii, "column_patterns", "pii"),
                      "pii_columns": [c.lower() for c in _list(pii, "columns", "pii")]}
        else:
            fields = _database_fields(raw.get("database", {}), (source.get("database") or {}).get("url", ""), [pii], base,
                                      "database")
        cfg = Config(
            **fields,
            k_anonymity=int(lim.get("k_anonymity", 5)),
            run_check_min_rows=int(lim.get("run_check_min_rows", 0)),
            max_distinct_for_distribution=int(lim.get("max_distinct_for_distribution", 200)),
            max_top_n=int(lim.get("max_top_n", 50)),
            audit_log=aud.get("path", "audit.jsonl"),
            audit_include_results=_bool(aud, "include_results", "audit", True),
            audit_max_bytes=int(aud.get("max_bytes", 10 * 1024 * 1024)),
            audit_backup_count=int(aud.get("backup_count", 5)),
            allowed_hosts=_list(http, "allowed_hosts", "http"),
            auth_rate_limit=int(http.get("auth_rate_limit", 10)),
            auth_rate_window_s=int(http.get("auth_rate_window_s", 60)),
            risk=RiskConfig.from_dict(raw.get("risk")),
            workspace_enabled=_bool(raw.get("workspace") or {}, "enabled", "workspace", False),
            findings_path=fnd_path,
            managed_file=str(managed or ""),
            managed_sqlite_dir=str(base / str(admin["sqlite_dir"])) if managed and admin.get("sqlite_dir") else "",
        )
        if managed and not (cfg.pii_patterns or cfg.pii_columns or _bool(pii, "allow_no_pii_rules", "pii", False)):
            raise ValueError("pii.column_patterns boş: yönetim uygulamasından eklenen bağlantılar ortak kişisel veri "
                             "kurallarını kullanır. Desenleri config.example.yaml'dan alın.")
        if multi:
            cfg.connections = {}
            for i, item in enumerate(raw.get("connections") or []):
                name = connection_name(item.get("name"), f"connections[{i}].name")
                if name in cfg.connections:
                    raise ValueError(f"connections[{i}].name: {name} iki kez yazılmış")
                url_raw = ((source["connections"][i].get("database") or {}).get("url") or "")
                cfg.connections[name] = replace(cfg, connections=None, name=name, **_database_fields(
                    item.get("database") or {}, url_raw, [pii, item.get("pii") or {}], base, f"connections[{i}].database"))
        else:
            cfg = cfg.with_credentials()          # parola kaydı yoksa sunucu açılışta durur
        cfg.access = [a for i, item in enumerate(http.get("tokens") or [])
                      if (a := _access(item, f"http.tokens[{i}]", cfg.connections))]
        return cfg


def managed_path(admin: dict, base: Path) -> Path | None:
    """Yönetim uygulaması açıksa bağlantı/erişim dosyasının yolu (göreli yol config'in klasörüne göredir)."""
    if not _bool(admin, "enabled", "admin", False):
        return None
    return base / str(_expand(admin.get("file") or "connections.json"))


def connection_name(value: Any, where: str) -> str:
    name = str(value or "").strip().lower()
    if not CONNECTION_NAME.fullmatch(name):
        raise ValueError(f"{where}: küçük harfle başlamalı; yalnızca a-z, 0-9, _ ve - içerebilir (en çok 40 karakter)")
    return name


def _database_fields(db: dict, url_raw: str, pii_sections: list[dict], base: Path, where: str) -> dict[str, Any]:
    """Bir veritabanı bağlantısının Config alanları. PII kuralları birleşir: bağlantı ek kural yazar, ortak kuralı kaldıramaz."""
    url = _expand(url_raw, url_quote=True)
    # Göreli SQLite yolu config dosyasına göre çözülür
    if url.startswith("sqlite:///") and not url.startswith("sqlite:///file:") and not Path(url[10:]).is_absolute():
        url = "sqlite:///" + (base / url[10:]).as_posix()
    scheme = url.split(":", 1)[0].split("+", 1)[0].lower()
    dialect = db.get("sqlglot_dialect") or _DIALECTS.get(scheme)
    if not dialect:
        raise ValueError(f"Lehçe belirlenemedi, {where}.sqlglot_dialect verin: {scheme}")
    allowed_schemas = [s.lower() for s in _list(db, "allowed_schemas", where)]
    allow_all = _bool(db, "allow_all_schemas", where, False)
    if not allowed_schemas and not allow_all:
        raise ValueError(f"{where}.allowed_schemas boş: ajan DB kullanıcısının gördüğü bütün şemalara erişirdi. İzinli "
                         f"şemaları yazın; sınırsız erişim bilinçliyse {where}.allow_all_schemas: true ekleyin.")
    patterns = [p for s in pii_sections for p in _list(s, "column_patterns", "pii")]
    columns = [c.lower() for s in pii_sections for c in _list(s, "columns", "pii")]
    allow_no_pii = [_bool(s, "allow_no_pii_rules", "pii", False) for s in pii_sections]
    if not patterns and not columns and not any(allow_no_pii):
        raise ValueError("pii.column_patterns ve pii.columns boş: hiçbir kolon PII sayılmazdı. Desenleri "
                         "config.example.yaml'dan alın; veride kişisel bilgi yoksa pii.allow_no_pii_rules: true ekleyin.")
    pool = db.get("pool") or {}
    # Kimlik bilgisi Windows Kimlik Bilgisi Yöneticisi / macOS Keychain'den (keyring):
    #   credentials.keyring_service: dwh-trino
    # Parola dosyaya ya da ortam değişkenine yazılmaz; URL'ye bellekte eklenir.
    cred = db.get("credentials") or {}
    return {
        "db_url": url, "dialect": dialect, "allowed_schemas": allowed_schemas,
        "default_schema": db.get("default_schema") or None,
        "session_init_sql": _list(db, "session_init_sql", where),
        "query_timeout_note": db.get("query_timeout_note", ""),
        "pii_patterns": patterns, "pii_columns": columns,
        "allowed_catalogs": [s.lower() for s in _list(db, "allowed_catalogs", where)],
        "allowed_qualified_functions": [f.lower() for f in _list(db, "allowed_qualified_functions", where)],
        "allowed_functions": [f.lower() for f in _list(db, "allowed_functions", where)],
        "connect_args": db.get("connect_args", {}) or {},
        "validate_prefix": db.get("validate_prefix"),
        "pool_size": int(pool["size"]) if "size" in pool else None,
        "max_overflow": int(pool["max_overflow"]) if "max_overflow" in pool else None,
        "pool_timeout": int(pool["timeout"]) if "timeout" in pool else None,
        "query_timeout_s": db.get("query_timeout_s"), "password_env": db.get("password_env"),
        "credentials": (cred["keyring_service"], cred.get("username")) if cred.get("keyring_service") else None,
    }


def _access(item: dict, where: str, connections: dict[str, Config] | None) -> Access | None:
    """http.tokens satırı. Mesajlarda token ya da özeti yer almaz."""
    token, digest = item.get("token"), item.get("token_sha256")
    if not token and not digest:
        return None
    if token and digest:
        raise ValueError(f"{where}: token ve token_sha256 birlikte yazılmış; yalnızca birini bırakın")
    if digest and not DIGEST.fullmatch(str(digest).strip().lower()):
        raise ValueError(f"{where}.token_sha256: 64 haneli onaltılık SHA-256 özeti olmalı (python -m dwh_guard.access üretir)")

    def schemas(section: dict, key: str, at: str) -> tuple[str, ...]:
        if section[key] is None:                 # [] = hiçbir şema (sınırsız değil)
            raise ValueError(f"{at}.{key}: boş bırakılmış; şemaları yazın ya da satırı silin")
        return tuple(s.lower() for s in _list(section, key, at))

    own, grants = None, None
    if connections is None:
        if "connections" in item:
            raise ValueError(f"{where}.connections: yalnızca çoklu kurulumda (connections bölümü varken) kullanılır")
        if "allowed_schemas" in item:
            own = schemas(item, "allowed_schemas", where)
    else:
        if "allowed_schemas" in item:
            raise ValueError(f"{where}.allowed_schemas: çoklu kurulumda şemaları {where}.connections altında bağlantıya göre yazın")
        raw = item.get("connections")
        if not isinstance(raw, dict):
            raise ValueError(f"{where}.connections: gerekli; bağlantı adı ve şemalarını yazın (ör. satis: [dwh], ya da "
                             "bağlantının bütün izinli şemaları için satis: hepsi)")
        grants = {}
        for key in raw:
            name = str(key).strip().lower()
            if name not in connections:
                raise ValueError(f"{where}.connections: tanımlı olmayan bağlantı: {name}")
            grants[name] = None if raw[key] == ALL_SCHEMAS else schemas(raw, key, f"{where}.connections")
    return Access(label=str(item.get("label", "anonim")), digest=str(digest).strip().lower() if digest else token_digest(str(token)),
                  schemas=own, expires=_expiry(item.get("expires"), f"{where}.expires"), connections=grants)


def _expiry(value: Any, where: str) -> date | None:
    if value is None:
        return None
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    try:
        return date.fromisoformat(str(value).strip())
    except ValueError:
        raise ValueError(f"{where}: YYYY-AA-GG biçiminde bir tarih olmalı (o gün dahil geçerlidir)") from None
