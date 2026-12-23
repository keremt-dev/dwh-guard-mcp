"""Bağlantının yetki denetimi: yalnızca katalog ve metadata okunur, veritabanına deneme amaçlı hiçbir şey yazılmaz.

Her madde dört durumdan biridir: `uygun`, `dikkat`, `engel` (yazma yetkisi var; kaydedilemez) ve `belirsiz`. Katalogdan kesin
sonuç çıkmıyorsa ya da katalog okunamıyorsa durum `belirsiz` olur; hiçbir hata `uygun` sayılmaz.

Yetki yalnızca doğrudan verilenlerden değil, kullanıcının üyesi olduğu rollerden ve PUBLIC'ten de gelir; sorgular bunları kapsar.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, replace

from .config import Config
from .db import Database
from .guard import SqlGuard
from .web import is_loopback

OK, WARN, BLOCK, UNKNOWN = "uygun", "dikkat", "engel", "belirsiz"
_MAX_ROWS = 200_000
_SHOWN = 5                       # ayrıntıda adı yazılan nesne sayısı

# ---------------------------------------------------------------- PostgreSQL
# MEMBER: doğrudan ya da dolaylı üyelik. SET ROLE ile geçilebilen rolün yetkisi de kullanıcınındır.
_PG_USER = "n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'"
_PG = {
    "schemas": f"""SELECT n.nspname, count(c.oid) FROM pg_namespace n
        LEFT JOIN pg_class c ON c.relnamespace = n.oid AND c.relkind IN ('r','p','v','m','f')
        WHERE {_PG_USER} AND has_schema_privilege(n.oid, 'USAGE') GROUP BY 1 ORDER BY 1""",
    "columns": """SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod),
          EXISTS (SELECT 1 FROM pg_roles r WHERE pg_has_role(current_user, r.oid, 'MEMBER')
                  AND has_column_privilege(r.oid, c.oid, a.attnum, 'SELECT'))
        FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f') AND lower(CAST(n.nspname AS text) COLLATE "C") = :s
        ORDER BY c.relname, a.attnum""",
    "readable_schemas": f"""SELECT DISTINCT n.nspname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, pg_roles r
        WHERE {_PG_USER} AND c.relkind IN ('r','p','v','m','f') AND pg_has_role(current_user, r.oid, 'MEMBER')
          AND has_schema_privilege(r.oid, n.oid, 'USAGE') AND has_any_column_privilege(r.oid, c.oid, 'SELECT')""",
    "roles": """SELECT CASE WHEN r.rolsuper THEN 'SUPERUSER' WHEN r.rolcreaterole THEN 'CREATEROLE' WHEN r.rolcreatedb THEN 'CREATEDB'
          WHEN r.rolreplication THEN 'REPLICATION' ELSE r.rolname END FROM pg_roles r WHERE pg_has_role(current_user, r.oid, 'MEMBER')
          AND (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolname IN
               ('pg_write_all_data', 'pg_write_server_files', 'pg_execute_server_program', 'pg_maintain'))""",
    "tables": f"""SELECT DISTINCT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, pg_roles r
        WHERE {_PG_USER} AND pg_has_role(current_user, r.oid, 'MEMBER') AND (c.relowner = r.oid
          OR (c.relkind IN ('r','p','v','m','f') AND (has_table_privilege(r.oid, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER')
                                                    OR has_any_column_privilege(r.oid, c.oid, 'INSERT, UPDATE'))))
          AND c.relkind IN ('r','p','v','m','f','S')""",
    "sequences": f"""SELECT DISTINCT n.nspname || '.' || c.relname FROM (SELECT * FROM pg_class WHERE relkind = 'S') c
          JOIN pg_namespace n ON n.oid = c.relnamespace, pg_roles r
        WHERE {_PG_USER} AND pg_has_role(current_user, r.oid, 'MEMBER') AND has_sequence_privilege(r.oid, c.oid, 'USAGE, UPDATE')""",
    "create": f"""SELECT 'şema ' || n.nspname FROM pg_namespace n, pg_roles r WHERE {_PG_USER}
          AND pg_has_role(current_user, r.oid, 'MEMBER') AND has_schema_privilege(r.oid, n.oid, 'CREATE')
        UNION SELECT 'veritabanı ' || current_database() FROM pg_roles r
          WHERE pg_has_role(current_user, r.oid, 'MEMBER') AND has_database_privilege(r.oid, current_database(), 'CREATE')""",
    "definer": f"""SELECT DISTINCT n.nspname || '.' || p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace, pg_roles r
        WHERE {_PG_USER} AND p.prosecdef AND pg_has_role(current_user, r.oid, 'MEMBER')
          AND has_function_privilege(r.oid, p.oid, 'EXECUTE')""",
    # PUBLIC'e kapalı bir sistem fonksiyonuna (ör. lo_export) ayrıca verilmiş yetki; hazır pg_* rollerininki sayılmaz
    "system_functions": """SELECT DISTINCT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
          CROSS JOIN LATERAL aclexplode(p.proacl) x JOIN pg_roles r ON r.oid = x.grantee
        WHERE n.nspname = 'pg_catalog' AND x.privilege_type = 'EXECUTE' AND r.oid <> p.proowner AND r.rolname !~ '^pg_'
          AND pg_has_role(current_user, r.oid, 'MEMBER')""",
    "parameters": """SELECT DISTINCT a.parname FROM pg_parameter_acl a CROSS JOIN LATERAL aclexplode(a.paracl) x
        WHERE x.privilege_type = 'ALTER SYSTEM'
          AND (x.grantee = 0 OR x.grantee IN (SELECT oid FROM pg_roles r WHERE pg_has_role(current_user, r.oid, 'MEMBER')))""",  # 15+
    "file_roles": """SELECT rolname FROM pg_roles r WHERE rolname = 'pg_read_server_files' AND pg_has_role(current_user, r.oid, 'MEMBER')""",
    "tls": "SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
}
# ---------------------------------------------------------------- SQL Server
# Sabit rol şemaları tek tek sayılır: db_stage gibi bir kullanıcı şeması denetim dışı kalmasın
_MS_USER = ("s.name NOT IN ('sys', 'INFORMATION_SCHEMA', 'db_owner', 'db_accessadmin', 'db_securityadmin', 'db_ddladmin', "
            "'db_backupoperator', 'db_datareader', 'db_datawriter', 'db_denydatareader', 'db_denydatawriter')")
_MS_OBJ = "QUOTENAME(s.name) + '.' + QUOTENAME(o.name)"
_MS = {
    "schemas": f"""SELECT s.name, COUNT(o.object_id) FROM sys.schemas s LEFT JOIN sys.objects o ON o.schema_id = s.schema_id
        AND o.type IN ('U', 'V') WHERE {_MS_USER} AND s.name <> 'guest' GROUP BY s.name ORDER BY s.name""",
    "columns": f"""SELECT o.name, c.name, t.name, HAS_PERMS_BY_NAME({_MS_OBJ}, 'OBJECT', 'SELECT', c.name, 'COLUMN')
        FROM sys.columns c JOIN sys.objects o ON o.object_id = c.object_id JOIN sys.schemas s ON s.schema_id = o.schema_id
        JOIN sys.types t ON t.user_type_id = c.user_type_id WHERE o.type IN ('U', 'V') AND LOWER(s.name COLLATE Latin1_General_100_CI_AS) = :s
        ORDER BY o.name, c.column_id""",
    "readable_schemas": f"""SELECT DISTINCT s.name FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
        WHERE o.type IN ('U', 'V') AND {_MS_USER} AND (HAS_PERMS_BY_NAME({_MS_OBJ}, 'OBJECT', 'SELECT') = 1 OR EXISTS (
          SELECT 1 FROM sys.columns c WHERE c.object_id = o.object_id
          AND HAS_PERMS_BY_NAME({_MS_OBJ}, 'OBJECT', 'SELECT', c.name, 'COLUMN') = 1))""",
    # Üç parçalı adla aynı bağlantıdan başka veritabanına yazılabilir; oradaki yetki buradan denetlenmez
    "databases": """SELECT name FROM sys.databases WHERE HAS_DBACCESS(name) = 1 AND name <> DB_NAME()
        AND name NOT IN ('master', 'tempdb', 'model', 'msdb')""",
    "database": "SELECT DISTINCT permission_name FROM sys.fn_my_permissions(NULL, 'DATABASE')",
    "server": "SELECT DISTINCT permission_name FROM sys.fn_my_permissions(NULL, 'SERVER')",
    "tables": f"""SELECT s.name + '.' + o.name FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
        WHERE o.type IN ('U', 'V', 'SO') AND {_MS_USER} AND 1 IN (
          HAS_PERMS_BY_NAME({_MS_OBJ}, 'OBJECT', 'INSERT'), HAS_PERMS_BY_NAME({_MS_OBJ}, 'OBJECT', 'UPDATE'),
          HAS_PERMS_BY_NAME({_MS_OBJ}, 'OBJECT', 'DELETE'), HAS_PERMS_BY_NAME({_MS_OBJ}, 'OBJECT', 'ALTER'))
        UNION SELECT s.name + '.' + o.name FROM sys.columns c JOIN sys.objects o ON o.object_id = c.object_id
        JOIN sys.schemas s ON s.schema_id = o.schema_id WHERE o.type IN ('U', 'V') AND {_MS_USER}
          AND HAS_PERMS_BY_NAME({_MS_OBJ}, 'OBJECT', 'UPDATE', c.name, 'COLUMN') = 1""",
    "create": f"""SELECT 'şema ' + s.name FROM sys.schemas s WHERE {_MS_USER} AND 1 IN (
          HAS_PERMS_BY_NAME(QUOTENAME(s.name), 'SCHEMA', 'ALTER'), HAS_PERMS_BY_NAME(QUOTENAME(s.name), 'SCHEMA', 'INSERT'),
          HAS_PERMS_BY_NAME(QUOTENAME(s.name), 'SCHEMA', 'UPDATE'), HAS_PERMS_BY_NAME(QUOTENAME(s.name), 'SCHEMA', 'DELETE'))""",
    # Yazabilen bir kimliğe geçme yolları: EXECUTE AS ya da kendini bir role ekleme. fn_my_permissions bunları göstermez
    "users": """SELECT CASE type WHEN 'R' THEN 'rol ' ELSE 'kullanıcı ' END + name FROM sys.database_principals
        WHERE (type = 'R' AND HAS_PERMS_BY_NAME(QUOTENAME(name), 'ROLE', 'ALTER') = 1)
           OR (type <> 'R' AND name <> USER_NAME() AND HAS_PERMS_BY_NAME(QUOTENAME(name), 'USER', 'IMPERSONATE') = 1)""",
    "logins": """SELECT CASE type WHEN 'R' THEN 'sunucu rolü ' ELSE 'oturum ' END + name FROM sys.server_principals
        WHERE (type = 'R' AND HAS_PERMS_BY_NAME(QUOTENAME(name), 'SERVER ROLE', 'ALTER') = 1)
           OR (type <> 'R' AND name <> SUSER_NAME() AND HAS_PERMS_BY_NAME(QUOTENAME(name), 'LOGIN', 'IMPERSONATE') = 1)""",
    "definer": f"""SELECT s.name + '.' + o.name FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
        WHERE o.type IN ('P', 'PC', 'X') AND {_MS_USER} AND HAS_PERMS_BY_NAME({_MS_OBJ}, 'OBJECT', 'EXECUTE') = 1""",
}
# ---------------------------------------------------------------- Oracle
_ORA_MINE = "(p.grantee IN (USER, 'PUBLIC') OR p.grantee IN (SELECT role FROM session_roles))"
_ORA_USER = "IN (SELECT username FROM all_users WHERE oracle_maintained = 'N')"
_ORA = {
    "schemas": f"""SELECT owner, COUNT(*) FROM (SELECT owner FROM all_tables UNION ALL SELECT owner FROM all_views)
        WHERE owner {_ORA_USER} GROUP BY owner ORDER BY owner""",
    "columns": f"""SELECT c.table_name, c.column_name, c.data_type, CASE WHEN c.owner = USER
          OR EXISTS (SELECT 1 FROM session_privs WHERE privilege IN ('SELECT ANY TABLE', 'READ ANY TABLE'))
          OR EXISTS (SELECT 1 FROM all_tab_privs p WHERE p.table_schema = c.owner AND p.table_name = c.table_name
                     AND p.privilege IN ('SELECT', 'READ') AND {_ORA_MINE}) THEN 1 ELSE 0 END
        FROM all_tab_columns c WHERE LOWER(c.owner) = :s ORDER BY c.table_name, c.column_id""",
    "readable_schemas": f"""SELECT DISTINCT p.table_schema FROM all_tab_privs p WHERE p.privilege IN ('SELECT', 'READ')
        AND {_ORA_MINE} AND p.table_schema {_ORA_USER}
        UNION SELECT owner FROM all_tables WHERE owner {_ORA_USER}
          AND EXISTS (SELECT 1 FROM session_privs WHERE privilege IN ('SELECT ANY TABLE', 'READ ANY TABLE'))""",
    "system": "SELECT privilege FROM session_privs",
    "schema_privileges": "SELECT DISTINCT privilege FROM session_schema_privs",      # Oracle 23+
    "tables": f"""SELECT DISTINCT p.table_schema || '.' || p.table_name FROM all_tab_privs p
          WHERE p.privilege IN ('INSERT', 'UPDATE', 'DELETE', 'ALTER', 'INDEX') AND {_ORA_MINE} AND p.table_schema {_ORA_USER}
        UNION SELECT DISTINCT p.table_schema || '.' || p.table_name FROM all_col_privs p
          WHERE p.privilege IN ('INSERT', 'UPDATE') AND {_ORA_MINE} AND p.table_schema {_ORA_USER}
        UNION SELECT USER || '.' || table_name FROM user_tables""",
    "definer": f"""SELECT DISTINCT p.table_schema || '.' || p.table_name FROM all_tab_privs p
          WHERE p.privilege = 'EXECUTE' AND {_ORA_MINE} AND (p.table_schema {_ORA_USER} OR p.grantee <> 'PUBLIC')""",
    "proxies": "SELECT client FROM user_proxies",
    "disabled_roles": "SELECT granted_role FROM user_role_privs WHERE granted_role NOT IN (SELECT role FROM session_roles)",
}
# ---------------------------------------------------------------- Trino
_TRINO = {
    "schemas": """SELECT table_schema, count(*) FROM information_schema.tables WHERE table_schema <> 'information_schema'
        GROUP BY table_schema ORDER BY table_schema""",
    "columns": """SELECT table_name, column_name, data_type, NULL FROM information_schema.columns
        WHERE lower(table_schema) = :s ORDER BY table_name, ordinal_position""",
    "tables": """SELECT DISTINCT p.table_schema || '.' || p.table_name FROM information_schema.table_privileges p
        WHERE p.privilege_type IN ('INSERT', 'UPDATE', 'DELETE') AND (p.grantee = current_user
          OR (p.grantee_type = 'ROLE' AND p.grantee IN (SELECT role_name FROM information_schema.enabled_roles)))""",
}
_SQL = {"postgresql": _PG, "mssql": _MS, "oracle": _ORA, "trino": _TRINO}
_WRITES = re.compile(r"^(INSERT|UPDATE|DELETE|MERGE|ALTER|CREATE|DROP|TRUNCATE|CONTROL|TAKE OWNERSHIP|GRANT|BACKUP|RESTORE|IMPERSONATE|"
                     r"ADMINISTER|EXECUTE ANY|BECOME|LOCK ANY|COMMENT ANY|ANALYZE ANY|SHUTDOWN|EXTERNAL ACCESS|UNSAFE|KILL|SYS)")
_HARMLESS = re.compile(r"^(CONNECT|SELECT|READ|SHOWPLAN|REFERENCES|UNMASK|VIEW|CREATE SESSION$|ALTER SESSION$|SET CONTAINER$|"
                       r"UNLIMITED TABLESPACE$)")


@dataclass(frozen=True)
class Column:
    schema: str
    table: str
    name: str
    type: str
    readable: bool | None

    @property
    def qualified(self) -> str:
        return f"{self.schema}.{self.table}.{self.name}".lower()


def open_db(cfg: Config) -> Database:
    return Database(cfg.db_url, cfg.session_init_sql, cfg.connect_args, pool_size=1, max_overflow=1, pool_timeout=10,
                    query_timeout_s=cfg.query_timeout_s)


def _engine(db: Database) -> str:
    return db.engine.dialect.name


def _rows(db: Database, key: str, **params: str) -> list[tuple]:
    return db.query(_SQL[_engine(db)][key], params, _MAX_ROWS)[1]


def _names(db: Database, key: str) -> list[str]:
    return sorted({str(r[0]) for r in _rows(db, key) if r[0] is not None})


def _shown(names: list[str]) -> str:
    return ", ".join(names[:_SHOWN]) + (f" ve {len(names) - _SHOWN} nesne daha" if len(names) > _SHOWN else "")


def _plain(db: Database, name: str) -> str:
    """Oracle tırnaksız adları büyük harfle saklar; araçlar ve config küçük harfle gösterir."""
    return name.lower() if _engine(db) == "oracle" and name.isupper() else name


def schemas(db: Database) -> list[dict]:
    """Kullanıcının gördüğü şemalar ve tablo (+ view) sayıları."""
    if _engine(db) not in _SQL:
        insp = db.inspector()
        return [{"ad": s, "tablo": len(insp.get_table_names(schema=s)) + len(insp.get_view_names(schema=s))}
                for s in insp.get_schema_names()]
    return [{"ad": _plain(db, str(n)), "tablo": int(c)} for n, c in _rows(db, "schemas")]


def columns(db: Database, wanted: list[str]) -> list[Column]:
    """Seçilen şemaların bütün kolonları. PostgreSQL'de okunamayanlar da listelenir; diğer motorlar yalnızca görülenleri verir."""
    out: list[Column] = []
    for s in wanted:
        if _engine(db) in _SQL:
            rows = [(_plain(db, t), _plain(db, c), str(ty), None if r is None else bool(r)) for t, c, ty, r in _rows(db, "columns", s=s)]
        else:
            insp = db.inspector()
            rows = [(t, c["name"], str(c["type"]), True) for t in insp.get_table_names(schema=s) + insp.get_view_names(schema=s)
                    for c in insp.get_columns(t, schema=s)]
        out += [Column(s, *r) for r in rows]
    if any(c.readable is False for c in out) and _reads_beyond_tables(db):
        out = [replace(c, readable=c.readable or None) for c in out]
    return out


def _version(db: Database) -> int:
    return (getattr(db.engine.dialect, "server_version_info", None) or (0,))[0]


def _schema_privileges(db: Database) -> list[str] | None:
    """Oracle 23+: `GRANT ... ANY TABLE ON SCHEMA` yetkileri (session_privs'te görünmeyebilir). None = okunamadı."""
    if _engine(db) != "oracle" or _version(db) < 23:
        return []
    try:
        return _names(db, "schema_privileges")
    except Exception:  # noqa: BLE001
        return None


def _reads_beyond_tables(db: Database) -> bool:
    """Tablo yetkisi olmasa da okuma olabilir mi (ya da bilinemiyor mu): Oracle şema yetkisi, PostgreSQL veri dosyalarını okuma."""
    if _engine(db) == "postgresql":
        try:
            return bool(_names(db, "file_roles"))
        except Exception:  # noqa: BLE001
            return True
    found = _schema_privileges(db)
    return found is None or any(p.startswith(("SELECT ANY", "READ ANY")) for p in found)


def is_pii(cfg: Config) -> Callable[[Column], bool]:
    guard = SqlGuard(cfg.dialect, cfg.pii_patterns, cfg.pii_columns, cfg.allowed_schemas, cfg.default_schema)
    return lambda c: guard.is_pii_column(c.schema, c.table, c.name)


# ---------------------------------------------------------------- maddeler
def _item(state: str, title: str, detail: str) -> dict:
    return {"durum": state, "ad": title, "ayrinti": detail}


def _connected(db: Database, cfg: Config) -> dict:
    with db.engine.connect():                         # sürüm bilgisi ilk bağlantıda okunur
        pass
    names = {"postgresql": "PostgreSQL", "mssql": "SQL Server", "oracle": "Oracle", "trino": "Trino", "sqlite": "SQLite"}
    version = ".".join(str(v) for v in (getattr(db.engine.dialect, "server_version_info", None) or ())[:2])
    label = f"{names.get(_engine(db), _engine(db))} {version}".strip()
    host, tls = db.engine.url.host or "", None
    try:
        if _engine(db) == "postgresql":
            tls = bool(_rows(db, "tls")[0][0])
        elif _engine(db) == "trino":
            tls = cfg.connect_args.get("http_scheme") == "https"
        elif _engine(db) == "oracle":
            tls = db.query("SELECT SYS_CONTEXT('USERENV', 'NETWORK_PROTOCOL') FROM dual", {}, 1)[1][0][0] == "tcps"
        elif _engine(db) == "mssql":
            q = {k.lower(): str(v).lower() for k, v in db.engine.url.query.items()}
            driver = re.search(r"odbc driver (\d+)", q.get("driver", ""))
            if "encrypt" in q:
                tls = q["encrypt"] in ("yes", "true", "mandatory", "strict")
            elif driver and int(driver[1]) >= 18:     # 18'den beri varsayılan şifreli; önceki sürümlerde değil
                tls = True
    except Exception:  # noqa: BLE001 (belirlenemedi olarak gösterilir)
        tls = None
    if _engine(db) == "sqlite":
        return _item(OK, "Bağlantı kuruldu", f"{label}, yerel dosya")
    if tls:
        return _item(OK, "Bağlantı kuruldu", f"{label}, TLS açık")
    if tls is None:
        return _item(UNKNOWN, "Bağlantı kuruldu", f"{label}; bağlantının şifreli olup olmadığı belirlenemedi")
    local = is_loopback(host)
    return _item(OK if local else WARN, "Bağlantı kuruldu" if local else "Bağlantı şifresiz",
                 f"{label}, TLS kapalı" + (" (aynı makine)" if local else ". Parola ve sonuçlar ağda açık gider."))


def _permissions(names: list[str]) -> tuple[list[str], list[str]]:
    """Yetki adları -> (yazma yetkileri, tanınmayanlar). EXECUTE ayrıca ele alınır."""
    rest = [n for n in names if not _HARMLESS.match(n) and n != "EXECUTE"]
    writes = [n for n in rest if _WRITES.match(n)]
    return writes, [n for n in rest if n not in writes]


def _write_access(db: Database, cfg: Config) -> dict:
    engine, user = _engine(db), db.engine.url.username or "Kullanıcı"
    if engine == "sqlite":
        if db.engine.url.query.get("mode") == "ro":
            return _item(OK, "Yazma kapalı", "SQLite'ta kullanıcı yetkisi yoktur; dosya salt okunur açılır")
        return _item(UNKNOWN, "Yazma yetkisi belirlenemedi", "SQLite'ta kullanıcı yetkisi yoktur ve dosya salt okunur açılmıyor")
    if engine not in _SQL:
        return _item(UNKNOWN, "Yazma yetkisi belirlenemedi", "Bu motorun yetki kataloğu tanınmıyor")
    if engine == "trino":
        # Dosya ya da OPA tabanlı erişim denetimi katalogda görünmez: boş liste "yetki yok" anlamına gelmez
        try:
            tables = _names(db, "tables")
        except Exception:  # noqa: BLE001
            tables = []
        if tables:
            return _item(BLOCK, "Kullanıcı yazabiliyor", f"{user} şu tablolara yazabilir: {_shown(tables)}")
        return _item(UNKNOWN, "Yazma yetkisi belirlenemedi", "Trino, erişim kurallarını katalogda göstermez. Salt okunur erişimi "
                     "Trino yöneticisiyle doğrulayın.")
    found: list[str] = []
    unknown: list[str] = []

    def names(key: str) -> list[str]:
        """Bir sorgunun hatası, başka bir sorgunun bulduğu yazma yetkisini gizlemesin."""
        try:
            return _names(db, key)
        except Exception as e:  # noqa: BLE001
            unknown.append(f"katalog okunamadı ({key}: {type(e).__name__})")
            return []

    def add(label: str, key: str) -> None:
        if values := names(key):
            found.append(f"{label}: {_shown(values)}")

    if engine == "postgresql":
        add("rol", "roles")
        add("yazma yetkisi", "tables")
        add("sıra (sequence) değiştirme", "sequences")
        add("nesne oluşturma", "create")
        if _version(db) >= 15:
            add("sunucu ayarı değiştirme (ALTER SYSTEM)", "parameters")
        if functions := names("system_functions"):
            unknown.append(f"ayrıca yetki verilmiş sistem fonksiyonları: {_shown(functions)}")
    elif engine == "mssql":
        for scope, key in (("veritabanı", "database"), ("sunucu", "server")):
            permissions = names(key)
            writes, others = _permissions(permissions)
            if "EXECUTE" in permissions:
                unknown.append("bütün yordamları çalıştırma (EXECUTE)")
            if not permissions:
                unknown.append(f"{scope} yetkileri okunamadı")
            found += [f"{scope} yetkisi: {_shown(writes)}"] if writes else []
            unknown += [f"tanınmayan yetki: {p}" for p in others]
        add("yazma yetkisi", "tables")
        add("şema üzerinde yetki", "create")
        add("başka kimliğe geçme", "users")
        add("başka oturuma geçme", "logins")
        if others := names("databases"):
            unknown.append(f"aynı sunucudaki başka veritabanlarına erişim: {_shown(others)}")
    else:
        by_schema = _schema_privileges(db)
        if by_schema is None:
            unknown.append("şema düzeyindeki yetkiler okunamadı")
        writes, others = _permissions(sorted({*names("system"), *(by_schema or [])}))
        found += [f"sistem yetkisi: {_shown(writes)}"] if writes else []
        unknown += [f"tanınmayan yetki: {p}" for p in others]
        add("yazma yetkisi ya da kendi tablosu", "tables")
        unknown += [f"etkin olmayan rol: {r}" for r in names("disabled_roles")]
        unknown += [f"adına bağlanabildiği kullanıcı: {c}" for c in names("proxies")]
    if found:
        return _item(BLOCK, "Kullanıcı yazabiliyor", f"{user}: " + "; ".join(found))
    if definer := names("definer"):
        unknown.append(f"sahibinin yetkisiyle çalışan yordamlar: {_shown(definer)}")
    if unknown:
        return _item(UNKNOWN, "Yazma yetkisi belirlenemedi", f"{user} için yazma yetkisi bulunmadı, ama şunlar kesin sonuca engel: "
                     + "; ".join(unknown[:_SHOWN]))
    return _item(OK, "Kullanıcı yazamıyor", f"{user} için INSERT, UPDATE, DELETE ve DDL yetkisi yok")


def _schema_scope(db: Database, cfg: Config) -> dict:
    chosen = {s.lower() for s in cfg.allowed_schemas}
    if _engine(db) == "trino":
        others = [s["ad"] for s in schemas(db) if s["ad"].lower() not in chosen]
        return _item(UNKNOWN if others else OK, "Seçilmeyen şemalar görünüyor" if others else "Yalnızca seçilen şemalar açık",
                     f"{_shown(others)}. Okuma yetkisi olup olmadığı katalogdan belirlenemez; dwh-guard bu şemaları reddeder."
                     if others else ", ".join(cfg.allowed_schemas))
    names = _names(db, "readable_schemas") if _engine(db) in _SQL else [s["ad"] for s in schemas(db)]
    others = [_plain(db, n) for n in names if n.lower() not in chosen]
    if not others and _reads_beyond_tables(db):
        return _item(UNKNOWN, "Şema yetkisi belirlenemedi", "Kullanıcının tablo yetkisi dışında bir okuma yetkisi var (şema "
                     "düzeyinde ya da sunucu dosyaları) ya da bu yetkiler okunamıyor.")
    if others:
        return _item(WARN, "Seçilmeyen şemalar da okunabiliyor", f"{_shown(others)}. dwh-guard bunları reddeder; veritabanında da "
                     "yetkiyi kaldırın.")
    return _item(OK, "Yalnızca seçilen şemalar açık", ", ".join(cfg.allowed_schemas))


def _timeout(db: Database, cfg: Config) -> dict:
    missing = _item(WARN, "Zaman aşımı yok", "Uzun süren sorgu veritabanını yorabilir.")
    engine = _engine(db)
    if engine == "postgresql":
        value = str(db.query("SHOW statement_timeout", {}, 1)[1][0][0])
        return _item(OK, "Zaman aşımı var", value) if value != "0" else missing
    if engine == "trino":
        rows = db.query("SHOW SESSION LIKE 'query_max_execution_time'", {}, 1)[1]
        value, default = (str(rows[0][1]), str(rows[0][2])) if rows else ("", "")
        return _item(OK, "Zaman aşımı var", value) if value and value != default else missing
    seconds = db.client_timeout_s()
    if seconds:
        return _item(OK, "Zaman aşımı var", f"{seconds:g} saniye (sürücü tarafında)")
    return _item(UNKNOWN, "Zaman aşımı belirlenemedi", "SQLite sorgu zaman aşımı desteklemez") if engine == "sqlite" else missing


def _pii_access(cols: list[Column], pii: Callable[[Column], bool], wanted: list[str]) -> dict:
    """Kolonu hiç görünmeyen şema "kişisel veri yok" demek değildir: çoğu motor yalnızca yetki verilmiş nesneleri listeler."""
    seen = {c.schema.lower() for c in cols}
    if empty := [s for s in wanted if s.lower() not in seen] or ([] if cols else ["izinli şemalar"]):
        return _item(UNKNOWN, "Kişisel veri kolonları denetlenemedi", f"Hiç kolon görünmüyor: {_shown(empty)}. Şema boş olabilir ya da "
                     "kullanıcının okuma yetkisi yoktur.")
    marked = [c for c in cols if pii(c)]
    readable = [c for c in marked if c.readable]
    if not marked:
        return _item(OK, "Kişisel veri kolonu bulunmadı", "Seçilen şemalarda kurallara uyan kolon yok")
    if any(c.readable is None for c in marked):
        return _item(UNKNOWN, f"{len(marked)} kişisel veri kolonu görünüyor", "Okunup okunamadıkları katalogdan belirlenemez. "
                     "Yetkiyi veritabanı yöneticisiyle doğrulayın.")
    if readable:
        return _item(WARN, f"{len(marked)} kişisel veri kolonunun {len(readable)} tanesi okunabiliyor", "Veritabanında bu kolonların "
                     "SELECT yetkisini kaldırın. dwh-guard tek koruma katmanı olmamalı.")
    return _item(OK, "Kişisel veri kolonları okunamıyor", f"{len(marked)} kolonun SELECT yetkisi yok")


def check(db: Database, cfg: Config, cols: list[Column]) -> list[dict]:
    """Denetim maddeleri. Bağlantı kurulamıyorsa hata yükselir; sonraki maddelerden biri okunamazsa o madde `belirsiz` olur."""
    items = [_connected(db, cfg)]
    for title, fn in (("Yazma yetkisi", lambda: _write_access(db, cfg)), ("Şema yetkisi", lambda: _schema_scope(db, cfg)),
                      ("Zaman aşımı", lambda: _timeout(db, cfg)), ("Kişisel veri yetkisi", lambda: _pii_access(cols, is_pii(cfg), cfg.allowed_schemas))):
        try:
            items.append(fn())
        except Exception as e:  # noqa: BLE001 (okunamayan katalog "uygun" sayılmaz)
            items.append(_item(UNKNOWN, f"{title} belirlenemedi", f"Katalog okunamadı ({type(e).__name__})"))
    return items


def hides_columns(db: Database) -> bool:
    """Yetki verilmemiş kolonu ya da tabloyu listelemeyen motorlar."""
    return _engine(db) in ("mssql", "oracle", "trino")


def hidden_columns(names: list[str]) -> dict:
    return _item(UNKNOWN, f"{len(names)} kişisel veri kolonu görünmüyor", f"{_shown(names)}. Okuma yetkisi kaldırılmış ya da adı değişmiş "
                 "olabilir; koruma işareti korunur.")


def overall(items: list[dict]) -> str:
    states = {i["durum"] for i in items}
    return BLOCK if BLOCK in states else WARN if states & {WARN, UNKNOWN} else OK


# ---------------------------------------------------------------- yetki komutları
def commands(db: Database, cfg: Config, cols: list[Column]) -> str:
    """Veritabanı yöneticisinin çalıştıracağı örnek komutlar. dwh-guard bunları ÇALIŞTIRMAZ."""
    engine, prep = _engine(db), db.engine.dialect.identifier_preparer
    user, pii = db.engine.url.username or "ai_readonly", is_pii(cfg)

    def q(*names: str) -> str:
        return ".".join(prep.quote(n) for n in names)
    tables: dict[tuple[str, str], list[Column]] = {}
    for c in cols:
        tables.setdefault((c.schema, c.table), []).append(c)
    marked = {k: v for k, v in tables.items() if any(pii(c) for c in v)}
    head = "-- Veritabanı yöneticisi gözden geçirip çalıştırmalı; dwh-guard bu komutları çalıştırmaz.\n"
    lines: list[str] = []
    if engine == "postgresql":
        u = q(user)
        for s in cfg.allowed_schemas:
            lines += [f"REVOKE ALL ON SCHEMA {q(s)} FROM {u};", f"GRANT USAGE ON SCHEMA {q(s)} TO {u};",
                      f"REVOKE ALL ON ALL TABLES IN SCHEMA {q(s)} FROM {u};", f"GRANT SELECT ON ALL TABLES IN SCHEMA {q(s)} TO {u};"]
        lines.append("REVOKE CREATE ON SCHEMA public FROM PUBLIC;")
        for (s, t), cs in marked.items():
            lines += [f"REVOKE SELECT ON {q(s, t)} FROM {u};"]
            if visible := [q(c.name) for c in cs if not pii(c)]:
                lines.append(f"GRANT SELECT ({', '.join(visible)}) ON {q(s, t)} TO {u};")
    elif engine == "mssql":
        u = q(user)
        for s in cfg.allowed_schemas:
            lines += [f"DENY INSERT, UPDATE, DELETE, ALTER ON SCHEMA::{q(s)} TO {u};", f"GRANT SELECT ON SCHEMA::{q(s)} TO {u};"]
        for (s, t), cs in marked.items():
            lines.append(f"DENY SELECT ON {q(s, t)} ({', '.join(q(c.name) for c in cs if pii(c))}) TO {u};")
    elif engine == "oracle":
        lines.append("-- Oracle'da kolon düzeyinde SELECT yetkisi yoktur: kişisel veri kolonlarını içermeyen view'lara yetki verin.")
        for (s, t), cs in tables.items():
            if (s, t) in marked:
                visible = ", ".join(q(c.name) for c in cs if not pii(c)) or "NULL AS bos"
                view = q(s, (t + "_acik")[:128])
                lines += [f"REVOKE SELECT ON {q(s, t)} FROM {q(user)};",
                          f"CREATE OR REPLACE VIEW {view} AS SELECT {visible} FROM {q(s, t)};", f"GRANT SELECT ON {view} TO {q(user)};"]
            else:
                lines.append(f"GRANT SELECT ON {q(s, t)} TO {q(user)};")
    elif engine == "trino":
        lines += ["-- Trino'da yetki, sunucunun erişim denetimi dosyasında (access-control) tanımlanır. Bu kullanıcı için:",
                  "--   * izinli şemalarda yalnızca SELECT ayrıcalığı verin",
                  "--   * aşağıdaki kolonlar için columns: [{name: ..., allow: false}] yazın"]
        lines += [f"--   {c.qualified}" for v in marked.values() for c in v if pii(c)]
    else:
        lines.append("-- SQLite'ta kullanıcı yetkisi yoktur.")
    return head + "\n".join(lines) + "\n"
