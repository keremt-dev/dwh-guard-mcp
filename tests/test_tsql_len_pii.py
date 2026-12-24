"""#34: SQL Server LEN(pii) — sqlglot LEN(x)'i LENGTH(CAST(x AS TEXT)) olarak ayrıştırır; araya giren
dönüşüm PII bağlam denetiminde saydam sayılır. Açık dönüşüm ve değer karşılaştırması reddedilmeye devam eder."""
import pytest

from conftest import PII_PATTERNS
from dwh_guard.guard import GuardViolation, SqlGuard


def guard(dialect: str) -> SqlGuard:
    return SqlGuard(dialect, PII_PATTERNS, ["dwh.musteri.notlar"], ["dwh"], "dwh")


ALLOWED = [
    ("tsql", "SELECT MAX(LEN(tckn)) AS l FROM dwh.musteri"),
    ("tsql", "SELECT MIN(LEN(tckn)) AS l1, MAX(LEN(email)) AS l2 FROM dwh.musteri"),
    ("tsql", "SELECT COUNT(*) AS n FROM dwh.musteri WHERE LEN(tckn) <> 11"),
    ("tsql", "SELECT SUM(CASE WHEN LEN(telefon) = 10 THEN 1 ELSE 0 END) AS gecerli FROM dwh.musteri"),
    ("tsql", "WITH u AS (SELECT LEN(tckn) AS uzunluk FROM dwh.musteri) SELECT MAX(uzunluk) AS l FROM u"),
    ("tsql", "SELECT MAX(LEN(m.tckn)) AS l FROM dwh.musteri AS m"),
    ("tsql", "SELECT MAX(LEN(sehir)) AS l FROM dwh.musteri"),
    # Diğer lehçelerde LENGTH zaten izinliydi; açık TEXT dönüşümü de yalnızca uzunluk döndürür.
    ("postgres", "SELECT MAX(LENGTH(tckn)) AS l FROM dwh.musteri"),
    ("postgres", "SELECT MAX(LENGTH(CAST(tckn AS TEXT))) AS l FROM dwh.musteri"),
    ("oracle", "SELECT MAX(LENGTH(tckn)) AS l FROM dwh.musteri"),
    ("trino", "SELECT MAX(LENGTH(tckn)) AS l FROM dwh.musteri"),
]

REJECTED = [
    # Açık dönüşüm: değer döner ya da karşılaştırılır
    ("tsql", "SELECT MAX(CAST(tckn AS VARCHAR(20))) AS t FROM dwh.musteri"),
    ("tsql", "SELECT MAX(CAST(tckn AS TEXT)) AS t FROM dwh.musteri"),
    ("tsql", "SELECT COUNT(*) AS n FROM dwh.musteri WHERE CAST(tckn AS TEXT) = '10000000146'"),
    ("tsql", "SELECT COUNT(*) AS n FROM dwh.musteri WHERE TRY_CAST(tckn AS BIGINT) > 5"),
    # LEN içinde açık dönüşüm de saydam değildir (yalnızca sqlglot'un eklediği tek TEXT dönüşümü)
    ("tsql", "SELECT MAX(LEN(CAST(tckn AS NVARCHAR(20)))) AS l FROM dwh.musteri"),
    ("tsql", "SELECT MAX(LEN(SUBSTRING(tckn, 1, 1))) AS l FROM dwh.musteri"),
    ("tsql", "SELECT MAX(LEN(REPLACE(tckn, '1', ''))) AS l FROM dwh.musteri"),
    # Değer karşılaştırması
    ("tsql", "SELECT COUNT(*) AS n FROM dwh.musteri WHERE tckn = '10000000146'"),
    ("tsql", "SELECT COUNT(*) AS n FROM dwh.musteri WHERE tckn LIKE '1%'"),
    # DATALENGTH: bayt uzunluğu; LEN yeterli, karar: reddedilir (docs/guard-kurallari.md)
    ("tsql", "SELECT MAX(DATALENGTH(tckn)) AS l FROM dwh.musteri"),
    # Dış SELECT'te uzunluk toplanmadan dönmez
    ("tsql", "SELECT LEN(tckn) AS l FROM dwh.musteri"),
]


@pytest.mark.parametrize("dialect,sql", ALLOWED)
def test_length_of_pii_allowed(dialect, sql):
    guard(dialect).check(sql)


@pytest.mark.parametrize("dialect,sql", REJECTED)
def test_value_use_still_rejected(dialect, sql):
    with pytest.raises(GuardViolation):
        guard(dialect).check(sql)


def test_engine_sql_keeps_len():
    """Veritabanına giden SQL yine LEN(...) olmalı; araya CAST eklenmemeli."""
    r = guard("tsql").check("SELECT MAX(LEN(tckn)) AS l FROM dwh.musteri")
    sql = (getattr(r, "sql", None) or "").upper()
    assert "LEN(" in sql and "CAST" not in sql, sql
