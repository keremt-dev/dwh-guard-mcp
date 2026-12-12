"""Şemasız adların varsayılan şema DIŞINA çözülmesi (#37). #30'un (Oracle) diğer lehçelerdeki karşılığı.

Guard şemasız adı `default_schema` içinde sayar; veritabanı ise:
  - PostgreSQL: pg_catalog'u arama yolunda örtük olarak İLK sırada arar (pg_class, pg_roles ...) ve
    search_path'teki diğer şemalara (ör. public) düşer;
  - SQL Server: kullanıcının varsayılan şemasından sonra dbo'ya düşer; sysobjects gibi uyumluluk
    görünümleri her şemadan (dbo.sysobjects dahil) görünür; #geçici tablolar tempdb'dedir;
  - SQLite: sqlite_master her veritabanında vardır (main.sqlite_master dahil), pragma_* tablo
    değerli fonksiyonları parantezsiz de çağrılır.
Veritabanı gerektirmeyen testler; SQLite için ayrıca demo veritabanında uçtan uca.
"""
import re

import pytest
import sqlglot

from conftest import PII_PATTERNS
from dwh_guard.guard import GuardViolation, SqlGuard
from test_server import _call
from test_validate_compile import TSQL_URL, call, fake_db, make_cfg


def guard(dialect: str, schemas=("dwh",), default="dwh") -> SqlGuard:
    return SqlGuard(dialect, PII_PATTERNS, ["dwh.musteri.notlar"], list(schemas), default)


def rejected(g: SqlGuard, sql: str, why: str) -> None:
    with pytest.raises(GuardViolation) as ei:
        g.check(sql)
    assert re.search(why, str(ei.value)), str(ei.value)


# ====================================================================================
# PostgreSQL
# ====================================================================================
PG_CATALOG = [
    "SELECT COUNT(*) AS n FROM pg_class",
    "SELECT COUNT(*) AS n FROM pg_roles",
    "SELECT COUNT(*) AS n FROM pg_shadow",
    "SELECT COUNT(*) AS n FROM pg_settings",
    "SELECT COUNT(*) AS n FROM pg_stat_activity",
    "SELECT COUNT(*) AS n FROM PG_CLASS",
    'SELECT COUNT(*) AS n FROM "pg_class"',
    "SELECT COUNT(*) AS n FROM pg_class c WHERE c.relname LIKE 'maas%'",
    "SELECT COUNT(*) AS n FROM dwh.musteri m WHERE EXISTS (SELECT 1 FROM pg_roles r WHERE r.oid = m.musteri_id)",
    "SELECT COUNT(*) AS n FROM dwh.musteri m, LATERAL (SELECT 1 AS c FROM pg_roles) l",
    "WITH d AS (SELECT relname FROM pg_class) SELECT COUNT(*) AS n FROM d",
    # CTE adıyla gölgeleme: 'a' gövdesi kendinden SONRA tanımlanan pg_class CTE'sini göremez
    "WITH a AS (SELECT COUNT(*) AS c FROM pg_class), pg_class AS (SELECT 1 AS x) SELECT MAX(c) AS m FROM a",
]


@pytest.mark.parametrize("sql", PG_CATALOG)
def test_postgres_unqualified_catalog_rejected(sql):
    rejected(guard("postgres"), sql, "Sistem kataloğu")


def test_postgres_unqualified_names_are_pinned_to_default_schema():
    """Şemasız ad varsayılan şemayla nitelenir: search_path'teki başka bir şemaya (public) ya da
    pg_catalog'a düşemez. Bilinmeyen ad da nitelenir (dwh'de yoksa veritabanı hata verir)."""
    g = guard("postgres")
    r = g.check("SELECT COUNT(*) AS n FROM musteri")
    assert r.sql == "SELECT COUNT(*) AS n FROM dwh.musteri" and r.tables == ["dwh.musteri"]
    assert g.check("SELECT COUNT(*) AS n FROM gizli_tablo").sql == "SELECT COUNT(*) AS n FROM dwh.gizli_tablo"
    j = g.check("SELECT COUNT(*) AS n FROM siparis s LEFT JOIN musteri m ON m.musteri_id = s.musteri_id")
    assert "FROM dwh.siparis AS s LEFT JOIN dwh.musteri AS m" in j.sql
    assert g.check("SELECT COUNT(*) AS n FROM ONLY musteri").sql == "SELECT COUNT(*) AS n FROM ONLY dwh.musteri"
    # nitelikli kolonlar çalışmaya devam eder
    g.check("SELECT COUNT(musteri.musteri_id) AS n FROM musteri")
    # validate_sql yolu
    tree = sqlglot.parse_one("INSERT INTO hedef (a) SELECT a FROM kaynak", read="postgres")
    g.check_explain_safety(tree)
    assert tree.sql(dialect="postgres") == "INSERT INTO dwh.hedef (a) SELECT a FROM dwh.kaynak"


def test_postgres_temp_table_target_is_not_pinned():
    """validate_sql yolu: geçici tablo şemayla nitelenemez (pg_temp'te oluşur); kaynak yine nitelenir."""
    tree = sqlglot.parse_one("CREATE TEMP TABLE gecici AS SELECT a FROM kaynak", read="postgres")
    guard("postgres").check_explain_safety(tree)
    assert tree.sql(dialect="postgres") == "CREATE TEMPORARY TABLE gecici AS SELECT a FROM dwh.kaynak"
    tree = sqlglot.parse_one("CREATE TABLE yeni AS SELECT a FROM kaynak", read="postgres")
    guard("postgres").check_explain_safety(tree)
    assert tree.sql(dialect="postgres") == "CREATE TABLE dwh.yeni AS SELECT a FROM dwh.kaynak"


def test_postgres_cte_and_qualified_names_left_alone():
    g = guard("postgres")
    cte = "WITH d AS (SELECT musteri_id FROM dwh.musteri) SELECT COUNT(*) AS n FROM d"
    assert g.check(cte).sql == cte
    g.check("WITH pg_class AS (SELECT musteri_id FROM dwh.musteri) SELECT COUNT(*) AS n FROM pg_class")
    g.check("SELECT COUNT(*) AS n FROM dwh.pg_arsiv")            # şemayla yazılan ad desene takılmaz
    rejected(g, "SELECT COUNT(*) AS n FROM pg_catalog.pg_class", "Şema izinli değil")
    rejected(g, "SELECT COUNT(*) AS n FROM information_schema.tables", "Şema izinli değil")


def test_postgres_pinned_schema_keeps_configured_case():
    """Büyük/küçük harfli şema ("DWH_Karma") tırnaklanarak yazılır; tırnaksız yazım küçük harfe iner."""
    g = SqlGuard("postgres", PII_PATTERNS, [], ["dwh_karma"], "DWH_Karma")
    assert g.check("SELECT COUNT(*) AS n FROM urun").sql == 'SELECT COUNT(*) AS n FROM "DWH_Karma".urun'


# ====================================================================================
# SQL Server
# ====================================================================================
TSQL_SYSTEM = [
    "SELECT COUNT(*) AS n FROM sysobjects",
    "SELECT COUNT(*) AS n FROM syscolumns",
    "SELECT COUNT(*) AS n FROM sysusers",
    "SELECT COUNT(*) AS n FROM SYSOBJECTS",
    "SELECT COUNT(*) AS n FROM [sysobjects]",
    "SELECT COUNT(*) AS n FROM sysobjects o WHERE o.name LIKE 'maas%'",
    "SELECT COUNT(*) AS n FROM sysusers u JOIN dwh.musteri m ON m.musteri_id = u.uid",
    "SELECT COUNT(*) AS n FROM dwh.sysobjects",        # izinli şema önekiyle de
    "SELECT COUNT(*) AS n FROM dbo.sysobjects",        # dbo izinliyse: uyumluluk görünümü dbo'dan da görünür
    "SELECT COUNT(*) AS n FROM dbo.syscolumns c WHERE c.name = 'tckn'",
]


@pytest.mark.parametrize("sql", TSQL_SYSTEM)
def test_tsql_system_views_rejected(sql):
    rejected(guard("tsql", schemas=("dwh", "dbo")), sql, "Sistem görünümü")


@pytest.mark.parametrize("sql", ["SELECT COUNT(*) AS n FROM #gecici", "SELECT COUNT(*) AS n FROM ##genel",
                                 "SELECT COUNT(*) AS n FROM dwh.#gecici"])
def test_tsql_temp_tables_rejected(sql):
    """Geçici tablolar tempdb'dedir (## olanlar bütün oturumlara açıktır); şema sınırının dışındadır."""
    rejected(guard("tsql"), sql, "Geçici tablo")


def test_tsql_unqualified_names_are_pinned_to_default_schema():
    """Şemasız ad, kullanıcının varsayılan şemasında bulunamazsa dbo'ya düşer; nitelenince düşemez."""
    g = guard("tsql")
    r = g.check("SELECT COUNT(*) AS n FROM musteri")
    assert r.sql == "SELECT COUNT(*) AS n FROM dwh.musteri" and r.tables == ["dwh.musteri"]
    assert g.check("SELECT TOP 1 COUNT(*) AS n FROM gizli_tablo WITH (NOLOCK)").sql == \
        "SELECT TOP 1 COUNT(*) AS n FROM dwh.gizli_tablo WITH (NOLOCK)"
    g.check("SELECT COUNT(musteri.musteri_id) AS n FROM musteri")
    g.check("SELECT COUNT(*) AS n FROM dwh.system_log")          # 'sys' ile başlayan her ad değil
    g.check("SELECT COUNT(*) AS n FROM sysdate_boyut")            # yalnızca bilinen uyumluluk görünümleri
    rejected(g, "SELECT COUNT(*) AS n FROM sys.objects", "Şema izinli değil")
    tree = sqlglot.parse_one("INSERT INTO hedef (a) SELECT a FROM kaynak", read="tsql")
    g.check_explain_safety(tree)
    assert tree.sql(dialect="tsql") == "INSERT INTO dwh.hedef (a) SELECT a FROM dwh.kaynak"


@pytest.mark.parametrize("sql,expected", [
    ("UPDATE t SET sehir = 'x' FROM musteri t WHERE t.musteri_id = 1",
     "UPDATE t SET sehir = 'x' FROM dwh.musteri AS t WHERE t.musteri_id = 1"),
    ("UPDATE t SET sehir = 'x' FROM dwh.musteri AS t JOIN siparis s ON s.musteri_id = t.musteri_id",
     "UPDATE t SET sehir = 'x' FROM dwh.musteri AS t JOIN dwh.siparis AS s ON s.musteri_id = t.musteri_id"),
    ("UPDATE s SET tutar = 0 FROM musteri t JOIN siparis s ON s.musteri_id = t.musteri_id",
     "UPDATE s SET tutar = 0 FROM dwh.musteri AS t JOIN dwh.siparis AS s ON s.musteri_id = t.musteri_id"),
    ("DELETE t FROM musteri t WHERE t.musteri_id = 1",
     "DELETE t FROM dwh.musteri AS t WHERE t.musteri_id = 1"),
    # hedef bir alias değilse gerçek tablodur: nitelenir
    ("UPDATE musteri SET sehir = 'x' WHERE musteri_id = 1",
     "UPDATE dwh.musteri SET sehir = 'x' WHERE musteri_id = 1"),
    ("UPDATE hedef SET a = k.a FROM kaynak k WHERE k.id = hedef.id",
     "UPDATE dwh.hedef SET a = k.a FROM dwh.kaynak AS k WHERE k.id = hedef.id"),
    ("DELETE FROM musteri WHERE musteri_id = 1", "DELETE FROM dwh.musteri WHERE musteri_id = 1"),
])
def test_tsql_dml_alias_targets_are_not_pinned(sql, expected):
    """validate_sql yolu: `UPDATE t ... FROM tablo t` hedefi alias'tır; dwh.t diye nitelenirse derlenmez."""
    tree = sqlglot.parse_one(sql, read="tsql")
    guard("tsql").check_explain_safety(tree)
    assert tree.sql(dialect="tsql") == expected


def test_tsql_dml_alias_target_still_checks_the_real_table():
    tree = sqlglot.parse_one("UPDATE t SET name = 'x' FROM sysobjects t", read="tsql")
    with pytest.raises(GuardViolation, match="Sistem görünümü"):
        guard("tsql").check_explain_safety(tree)
    tree = sqlglot.parse_one("DELETE t FROM gizli.musteri t", read="tsql")
    with pytest.raises(GuardViolation, match="Şema izinli değil"):
        guard("tsql").check_explain_safety(tree)


def test_tsql_pinned_schema_is_bracketed_when_needed():
    g = SqlGuard("tsql", PII_PATTERNS, [], ["veri ambari"], "veri ambari")
    assert g.check("SELECT COUNT(*) AS n FROM musteri").sql == "SELECT COUNT(*) AS n FROM [veri ambari].musteri"


def test_tsql_run_check_and_validate_send_pinned_sql(tmp_path):
    """Sunucu düzeyi (sahte bağlantı): veritabanına giden ifade nitelenmiş olandır; reddedilen gitmez."""
    db, eng = fake_db()
    cfg = make_cfg(tmp_path, TSQL_URL)
    assert call(cfg, db, "run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri"})["durum"] == "OK"
    assert eng.sent() == ["SELECT COUNT(*) AS n FROM dwh.musteri"]
    db2, eng2 = fake_db()
    for sql in ("SELECT COUNT(*) AS n FROM sysobjects", "SELECT COUNT(*) AS n FROM ##genel"):
        assert call(cfg, db2, "run_check", {"sql": sql})["durum"] == "REDDEDILDI"
        assert call(cfg, db2, "validate_sql", {"sql": sql})["durum"] == "REDDEDILDI"
    assert eng2.log == []


# ====================================================================================
# SQLite
# ====================================================================================
SQLITE_SYSTEM = [
    "SELECT COUNT(*) AS n FROM sqlite_master",
    "SELECT COUNT(*) AS n FROM sqlite_schema",
    "SELECT COUNT(*) AS n FROM main.sqlite_master",     # şema önekiyle de
    "SELECT COUNT(*) AS n FROM sqlite_sequence",
    'SELECT COUNT(*) AS n FROM "sqlite_master"',
    "SELECT COUNT(*) AS n FROM SQLITE_MASTER",
    "SELECT COUNT(*) AS n FROM sqlite_master WHERE sql LIKE '%tckn%'",
    "SELECT COUNT(*) AS n FROM pragma_database_list",   # tablo değerli pragma, parantezsiz
    "SELECT COUNT(*) AS n FROM dbstat",
    "SELECT COUNT(*) AS n FROM musteri m WHERE EXISTS (SELECT 1 FROM sqlite_master s WHERE s.rootpage = m.musteri_id)",
]


@pytest.mark.parametrize("sql", SQLITE_SYSTEM)
def test_sqlite_system_tables_rejected(sql):
    rejected(guard("sqlite", schemas=("main",), default="main"), sql, "Sistem tablosu")


def test_sqlite_user_tables_unchanged():
    g = guard("sqlite", schemas=("main",), default="main")
    r = g.check("SELECT COUNT(*) AS n FROM musteri")
    assert r.sql == "SELECT COUNT(*) AS n FROM musteri" and r.tables == ["main.musteri"]
    g.check("WITH sqlite_master AS (SELECT musteri_id FROM musteri) SELECT COUNT(*) AS n FROM sqlite_master")


@pytest.mark.parametrize("sql", ["SELECT COUNT(*) AS n FROM sqlite_master",
                                 "SELECT COUNT(*) AS n FROM main.sqlite_master WHERE sql LIKE '%tckn%'",
                                 "SELECT COUNT(*) AS n FROM pragma_database_list"])
def test_sqlite_end_to_end_rejected(cfg, sql):
    """Gerçek motor (demo veritabanı): düzeltmeden önce bu sorgular çalışıp şema bilgisi sayıyordu."""
    r = _call(cfg, "run_check", {"sql": sql})
    assert r["durum"] == "REDDEDILDI" and "Sistem tablosu" in r["neden"], r


# ====================================================================================
# Kapsam: sınır yoksa ve geri düşüşü olmayan lehçelerde değişiklik yok
# ====================================================================================
@pytest.mark.parametrize("dialect,sql", [
    ("postgres", "SELECT COUNT(*) AS n FROM pg_class"),
    ("tsql", "SELECT COUNT(*) AS n FROM sysobjects"),
    ("sqlite", "SELECT COUNT(*) AS n FROM sqlite_master"),
    ("postgres", "SELECT COUNT(*) AS n FROM musteri"),
])
def test_no_schema_restriction_changes_nothing(dialect, sql):
    """allowed_schemas boşsa şema sınırı yoktur: sistem adları geçer, SQL yeniden yazılmaz."""
    assert guard(dialect, schemas=(), default="dwh").check(sql).sql == sql


@pytest.mark.parametrize("dialect", ["trino", "mysql", "sqlite"])
def test_dialects_without_fallback_are_not_pinned(dialect):
    """Trino ve MySQL şemasız adı yalnızca oturum şemasında çözer; SQLite'ta tek şema vardır."""
    r = guard(dialect).check("SELECT COUNT(*) AS n FROM musteri")
    assert r.sql == "SELECT COUNT(*) AS n FROM musteri" and r.tables == ["dwh.musteri"]


def test_token_schema_override_also_applies():
    g = guard("postgres", schemas=(), default="dwh")
    tree = sqlglot.parse_one("SELECT COUNT(*) FROM pg_class", read="postgres")
    with pytest.raises(GuardViolation, match="Sistem kataloğu"):
        g.check_tables(tree, {"dwh"})
    tree = sqlglot.parse_one("SELECT COUNT(*) AS n FROM musteri", read="postgres")
    g.check_tables(tree, {"dwh"})
    assert tree.sql(dialect="postgres") == "SELECT COUNT(*) AS n FROM dwh.musteri"
