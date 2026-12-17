"""#38: run_check'te fonksiyonlar için izin listesi.

- sqlglot'un tanımadığı (exp.Anonymous) fonksiyon yalnızca yerleşik izin listesinde (BUILTIN_FUNCTIONS) ya da
  database.allowed_functions'ta ise çalışır; kuruluma özgü kullanıcı fonksiyonları varsayılan olarak kapalıdır.
- Oturum/sunucu bilgisi döndüren düğümler (CURRENT_USER, VERSION(), CURRENT_DATABASE ...), @@değişkenler ve
  parantezsiz sözde kolonlar (Oracle USER, UID, SESSIONTIMEZONE ...) reddedilir.
- validate_sql ifadeyi çalıştırmadığı için orada yalnızca yasak listesi uygulanır.
Veritabanı gerektirmez."""
import json

import pytest
import sqlglot

from conftest import PII_PATTERNS
from dwh_guard.config import Config
from dwh_guard.guard import BUILTIN_FUNCTIONS, DANGEROUS_FUNC, GuardViolation, SqlGuard

T = "FROM dwh.musteri"


def guard(dialect: str, **kw) -> SqlGuard:
    return SqlGuard(dialect, PII_PATTERNS, ["dwh.musteri.notlar"], ["dwh"], "dwh", **kw)


# Issue'daki tablo ("Kabul" satırları) ve benzerleri: hepsi reddedilmeli
REJECTED = [
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE sehir = USER"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE sehir = SYS_CONTEXT('USERENV', 'SESSION_USER')"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE SUBSTR(SYS_CONTEXT('USERENV', 'DB_NAME'), 1, 1) = 'F'"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE musteri_id = USERENV('SID')"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE musteri_id = UID"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE sehir = SESSIONTIMEZONE"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE sehir = DBTIMEZONE"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE SUBSTR(ORA_DATABASE_NAME, 1, 1) = 'F'"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE sehir = current_user"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE sehir = session_user"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE sehir = user"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE sehir = version()"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE sehir = current_database()"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE sehir = current_schema"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE sehir = current_catalog"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE sehir = inet_server_addr()::text"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE sehir = current_setting('server_version')"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = SUSER_SNAME()"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = @@VERSION"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = @@SERVERNAME"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = HOST_NAME()"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = DB_NAME()"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = USER_NAME()"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = APP_NAME()"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = ORIGINAL_LOGIN()"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = SYSTEM_USER"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = USER"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = CAST(SERVERPROPERTY('MachineName') AS VARCHAR(50))"),
    ("trino", f"SELECT COUNT(*) AS n {T} WHERE sehir = current_user"),
    ("trino", f"SELECT COUNT(*) AS n {T} WHERE sehir = version()"),
    ("trino", f"SELECT COUNT(*) AS n {T} WHERE sehir = current_catalog"),
    # Tanınmayan kullanıcı fonksiyonu: bütün lehçelerde
    *[(d, f"SELECT MAX(ozel_fonksiyon(sehir)) AS s {T}")
      for d in ("oracle", "postgres", "tsql", "trino", "sqlite", "mysql", "snowflake")],
    *[(d, f"SELECT COUNT(*) AS n {T} WHERE ozel_fonksiyon(sehir) = 1") for d in ("postgres", "tsql")],
    # Şema nitelikli kullanıcı fonksiyonu (Oracle dışı; Oracle'da allowed_qualified_functions kuralı)
    *[(d, f"SELECT MAX(dwh.temizle(sehir)) AS s {T}") for d in ("postgres", "tsql", "trino", "sqlite")],
    ("oracle", f"SELECT MAX(dwh.temizle(sehir)) AS s {T}"),
]


@pytest.mark.parametrize("dialect,sql", REJECTED)
def test_session_info_and_unknown_functions_rejected(dialect, sql):
    with pytest.raises(GuardViolation):
        guard(dialect).check(sql)


# Veri kalitesi kontrollerinde yaygın yerleşik fonksiyonlar: kabul edilmeye devam eder
ALLOWED = [
    ("oracle", f"SELECT SUM(CASE WHEN NVL(sehir, '-') = '-' THEN 1 ELSE 0 END) AS bos, "
               f"COUNT(NVL2(segment, 1, NULL)) AS dolu {T}"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE NOT REGEXP_LIKE(sehir, '^[A-Z]')"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE TRIM(sehir) <> sehir OR LENGTH(TRIM(segment)) = 0"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE kayit_tarihi > TRUNC(SYSDATE) OR kayit_tarihi < ADD_MONTHS(SYSDATE, -600)"),
    ("oracle", f"SELECT MAX(MONTHS_BETWEEN(SYSDATE, kayit_tarihi)) AS ay, MIN(LAST_DAY(kayit_tarihi)) AS g {T}"),
    ("oracle", f"SELECT SUM(DECODE(segment, 'KOBİ', 1, 0)) AS kobi, COUNT(TO_CHAR(kayit_tarihi, 'YYYY')) AS y {T}"),
    ("oracle", "SELECT COUNT(*) AS n FROM dwh.siparis WHERE VALIDATE_CONVERSION(durum AS NUMBER) = 0"),
    ("oracle", "SELECT SUM(TO_NUMBER(tutar)) AS t, MAX(ROUND(tutar, 2)) AS m FROM dwh.siparis"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE INITCAP(sehir) <> sehir OR UPPER(sehir) = LOWER(sehir)"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE kayit_tarihi > SYSTIMESTAMP OR kayit_tarihi > CURRENT_DATE"),
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE TRANSLATE(sehir, 'x', 'y') <> sehir"),
    ("oracle", "SELECT STDDEV(tutar) AS s, MAX(ABS(tutar)) AS m, SUM(MOD(siparis_id, 2)) AS t FROM dwh.siparis"),
    ("tsql", f"SELECT SUM(CASE WHEN ISNULL(sehir, '') = '' THEN 1 ELSE 0 END) AS bos {T}"),
    ("tsql", "SELECT COUNT(*) AS n FROM dwh.siparis WHERE ISNUMERIC(durum) = 1 OR TRY_CONVERT(INT, durum) IS NULL"),
    ("tsql", f"SELECT MAX(DATEDIFF(day, kayit_tarihi, GETDATE())) AS g, MIN(EOMONTH(kayit_tarihi)) AS ay {T}"),
    ("tsql", f"SELECT SUM(IIF(segment = 'KOBİ', 1, 0)) AS kobi, COUNT_BIG(*) AS n {T}"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE LTRIM(RTRIM(sehir)) <> sehir OR LEN(segment) = 0"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE kayit_tarihi > SYSDATETIME() OR kayit_tarihi > CURRENT_TIMESTAMP"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE ISDATE(CONVERT(VARCHAR(10), kayit_tarihi, 120)) = 0"),
    ("tsql", f"SELECT MAX(DATEPART(year, kayit_tarihi)) AS y, MAX(DATEADD(day, 1, kayit_tarihi)) AS d {T}"),
    ("postgres", f"SELECT MAX(date_part('year', kayit_tarihi)) AS y, MIN(date_trunc('month', kayit_tarihi)) AS m {T}"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE age(kayit_tarihi) > interval '100 years' OR kayit_tarihi > now()"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE btrim(sehir) <> sehir OR char_length(segment) = 0"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE split_part(sehir, ' ', 2) <> '' "
                 "OR regexp_replace(sehir, '[0-9]', '', 'g') <> sehir"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE to_char(kayit_tarihi, 'YYYY') < '1900'"),
    ("postgres", f"SELECT SUM(num_nulls(sehir, segment)) AS bos {T}"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE kayit_tarihi > current_date OR kayit_tarihi > current_timestamp"),
    ("trino", f"SELECT MAX(date_diff('day', kayit_tarihi, current_date)) AS g {T}"),
    ("trino", f"SELECT count_if(regexp_like(sehir, '^[A-Z]')) AS n, approx_distinct(segment) AS d {T}"),
    ("trino", f"SELECT COUNT(*) AS n {T} WHERE try(CAST(segment AS INTEGER)) IS NULL"),
    ("trino", f"SELECT COUNT(*) AS n {T} WHERE date_format(kayit_tarihi, '%Y') < '1900'"),
    ("trino", f"SELECT COUNT(*) AS n {T} WHERE date_add('year', 100, kayit_tarihi) < current_date"),
    ("sqlite", f"SELECT COUNT(*) AS n {T} WHERE ifnull(sehir, '') = '' OR trim(segment) = ''"),
    # Aynı adlı gerçek kolon: tırnaklı ya da nitelikli yazılırsa sözde kolon sayılmaz; alias da öyle
    ("tsql", f"SELECT COUNT([user]) AS n {T}"),
    ("postgres", f'SELECT COUNT("user") AS n {T}'),
    ("postgres", f"SELECT COUNT(m.user) AS n FROM dwh.musteri m"),
    ("oracle", 'SELECT COUNT("UID") AS n FROM dwh.musteri'),
    ("oracle", f"WITH x AS (SELECT musteri_id AS dbtimezone {T}) SELECT COUNT(dbtimezone) AS n FROM x"),
]


@pytest.mark.parametrize("dialect,sql", ALLOWED)
def test_builtin_dq_functions_allowed(dialect, sql):
    guard(dialect).check(sql)


def test_allowed_functions_opens_specific_function_only():
    sql = f"SELECT MAX(ozel_fonksiyon(sehir)) AS s {T}"
    g = guard("postgres", allowed_functions=["OZEL_FONKSIYON"])
    g.check(sql)
    with pytest.raises(GuardViolation):
        g.check(f"SELECT MAX(baska_fonksiyon(sehir)) AS s {T}")
    # İzin listesi yasak listesini ve PII kurallarını aşmaz
    with pytest.raises(GuardViolation):
        guard("postgres", allowed_functions=["pg_read_file"]).check(
            f"SELECT MAX(pg_read_file('/etc/passwd')) AS s {T}")
    with pytest.raises(GuardViolation):
        g.check(f"SELECT MAX(ozel_fonksiyon(tckn)) AS s {T}")


def test_allowed_functions_qualified_name():
    sql = f"SELECT MAX(dwh.temizle(sehir)) AS s {T}"
    guard("tsql", allowed_functions=["dwh.temizle"]).check(sql)
    with pytest.raises(GuardViolation):
        guard("tsql", allowed_functions=["temizle"]).check(sql)      # şemasız ad nitelikli çağrıyı açmaz


def test_config_key_reaches_guard(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(json.dumps({
        "database": {"url": "sqlite://", "allowed_schemas": ["dwh"], "default_schema": "dwh",
                     "allowed_functions": ["Ozel_Fonksiyon", "dwh.Temizle"]},
        "pii": {"column_patterns": PII_PATTERNS}, "audit": {"path": "a.jsonl"}}), encoding="utf-8")
    cfg = Config.load(p)
    assert cfg.allowed_functions == ["ozel_fonksiyon", "dwh.temizle"]
    assert Config.load(p).allowed_functions and not hasattr(cfg, "unknown")


@pytest.mark.parametrize("dialect,sql", [
    ("oracle", f"SELECT COUNT(*) AS n {T} WHERE sehir = SYS_CONTEXT('USERENV', 'SESSION_USER')"),
    ("postgres", f"SELECT COUNT(*) AS n {T} WHERE sehir = version()"),
    ("tsql", f"SELECT COUNT(*) AS n {T} WHERE sehir = @@VERSION"),
    ("tsql", "UPDATE dwh.musteri SET sehir = dbo.temizle(sehir)"),
])
def test_validate_sql_keeps_denylist_only(dialect, sql):
    """validate_sql ifadeyi çalıştırmaz: ETL'in kendi fonksiyonları ve oturum ifadeleri derlenebilir kalır."""
    guard(dialect).check_explain_safety(sqlglot.parse_one(sql, read=dialect))


def test_builtin_list_does_not_contain_denylisted_or_session_functions():
    assert not [f for f in BUILTIN_FUNCTIONS if DANGEROUS_FUNC.match(f)]
    for f in ("sys_context", "userenv", "db_name", "host_name", "suser_sname", "user_name", "app_name",
              "serverproperty", "datalength", "inet_server_addr", "version", "current_database"):
        assert f not in BUILTIN_FUNCTIONS, f


def test_rejection_reason_names_the_config_key():
    with pytest.raises(GuardViolation, match="allowed_functions"):
        guard("tsql").check(f"SELECT MAX(ozel_fonksiyon(sehir)) AS s {T}")
    with pytest.raises(GuardViolation, match="Oturum ya da sunucu bilgisi"):
        guard("postgres").check(f"SELECT COUNT(*) AS n {T} WHERE sehir = version()")
