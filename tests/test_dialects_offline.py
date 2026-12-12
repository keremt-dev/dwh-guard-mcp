"""Veritabanına bağlanmadan doğrulanabilenler: PostgreSQL, SQL Server ve Oracle lehçelerinde guard
kararları (TOP, ROWNUM, FETCH FIRST, ILIKE, CONVERT/TRY_CAST, NVL ...). Aynı sorgular container
entegrasyon testlerinde gerçek motor üzerinde de çalıştırılır (tests/test_*_integration.py)."""
import re

import pytest

from conftest import PII_PATTERNS
from dwh_guard.guard import GuardViolation, SqlGuard


def guard(dialect: str) -> SqlGuard:
    return SqlGuard(dialect, PII_PATTERNS, ["dwh.musteri.notlar"], ["dwh"], "dwh")


ALLOWED = [
    # PostgreSQL
    ("postgres", "SELECT COUNT(*) AS n FROM dwh.musteri WHERE sehir ILIKE 'ank%'"),
    ("postgres", "SELECT COUNT(*) AS n FROM dwh.musteri FETCH FIRST 1 ROWS ONLY"),
    ("postgres", "SELECT MAX(sehir::text) AS s, COUNT(*) FILTER (WHERE segment = 'KOBİ') AS kobi FROM dwh.musteri"),
    ("postgres", "SELECT SUM(tutar::double precision) AS toplam FROM dwh.siparis"),
    # SQL Server
    ("tsql", "SELECT TOP 1 COUNT(*) AS n FROM dwh.musteri"),
    ("tsql", "SELECT SUM(TRY_CAST(tutar AS FLOAT)) AS toplam FROM dwh.siparis"),
    ("tsql", "SELECT MAX(CONVERT(VARCHAR(50), durum)) AS d FROM dwh.siparis"),
    ("tsql", "SELECT COUNT(*) FROM dwh.musteri WITH (NOLOCK)"),
    # Oracle
    ("oracle", "SELECT COUNT(*) AS n FROM dwh.musteri WHERE ROWNUM <= 5"),
    ("oracle", "SELECT COUNT(*) AS n FROM dwh.musteri FETCH FIRST 1 ROWS ONLY"),
    ("oracle", "SELECT MAX(NVL(tutar, 0)) AS m, SUM(NVL(tutar, 0)) AS t FROM dwh.siparis"),
    ("oracle", "SELECT MAX(LENGTH(tckn)) AS l FROM dwh.musteri"),
    ("oracle", "SELECT COUNT(*) FROM dual"),
]

REJECTED = [
    # PostgreSQL
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri WHERE ad ILIKE 'a%'", "PII"),
    ("postgres", "SELECT musteri_id FROM dwh.musteri FETCH FIRST 5 ROWS ONLY", "toplama"),
    ("postgres", "SELECT musteri_id FROM dwh.musteri LIMIT 5", "toplama"),
    ("postgres", "SELECT COUNT(*) FROM pg_catalog.pg_class", "Şema"),
    ("postgres", "SELECT COUNT(*) FROM information_schema.columns", "Şema"),
    ("postgres", "SELECT pg_sleep(1)", "Fonksiyon"),
    ("postgres", "SELECT MAX(pg_read_file('/etc/passwd'))", "Fonksiyon"),
    ("postgres", "SELECT MAX(strpos(sehir, 'a')) FROM dwh.musteri", "Fonksiyon"),
    ("postgres", "COPY dwh.musteri TO '/tmp/x'", "Yasak"),
    # SQL Server
    ("tsql", "SELECT TOP 5 musteri_id FROM dwh.musteri", "toplama"),
    ("tsql", "SELECT COUNT(*) FROM dwh.musteri WHERE CONVERT(VARCHAR(20), tckn) = '10000000146'", "PII"),
    ("tsql", "SELECT COUNT(*) FROM dwh.musteri WHERE TRY_CAST(tckn AS BIGINT) > 5", "PII"),
    ("tsql", "SELECT MAX(CHARINDEX('a', sehir)) FROM dwh.musteri", "Fonksiyon"),
    ("tsql", "SELECT MAX(PATINDEX('%a%', sehir)) FROM dwh.musteri", "Fonksiyon"),
    ("tsql", "SELECT COUNT(*) FROM sys.objects", "Şema"),
    ("tsql", "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS", "Şema"),
    ("tsql", "SELECT COUNT(*) FROM OPENROWSET('SQLNCLI', 'x', 'SELECT 1')", "Fonksiyon"),
    ("tsql", "SELECT sehir INTO dwh.kopya FROM dwh.musteri", "Yasak"),
    ("tsql", "SET SHOWPLAN_XML OFF", "Yasak"),
    ("tsql", "EXEC sp_who", "SELECT olmalı"),
    # Oracle
    ("oracle", "SELECT musteri_id FROM dwh.musteri WHERE ROWNUM <= 5", "toplama"),
    ("oracle", "SELECT musteri_id FROM dwh.musteri FETCH FIRST 5 ROWS ONLY", "toplama"),
    ("oracle", "SELECT COUNT(*) FROM dwh.musteri WHERE NVL(tckn, 'x') = 'x'", "PII"),
    ("oracle", "SELECT MAX(NVL(tckn, 'yok')) FROM dwh.musteri", "PII"),
    ("oracle", "SELECT MAX(INSTR(sehir, 'a')) FROM dwh.musteri", "Fonksiyon"),
    ("oracle", "SELECT COUNT(*) FROM sys.all_users", "Şema"),
    ("oracle", "ALTER SESSION SET CURRENT_SCHEMA = SYS", "Yasak"),
    ("oracle", "EXPLAIN PLAN FOR SELECT 1 FROM dual", "Yasak"),
]


@pytest.mark.parametrize("dialect,sql", ALLOWED)
def test_dialect_allowed(dialect, sql):
    guard(dialect).check(sql)


@pytest.mark.parametrize("dialect,sql,why", REJECTED)
def test_dialect_rejected(dialect, sql, why):
    with pytest.raises(GuardViolation) as ei:
        guard(dialect).check(sql)
    assert re.search(why, str(ei.value)), str(ei.value)


def test_limit_syntax_is_kept_in_target_dialect():
    """Guard'ın veritabanına gönderdiği SQL hedef lehçede kalır (TOP / ROWNUM / FETCH FIRST)."""
    assert guard("tsql").check("SELECT TOP 1 COUNT(*) AS n FROM dwh.musteri").sql.startswith("SELECT TOP 1 ")
    assert "ROWNUM <= 5" in guard("oracle").check("SELECT COUNT(*) AS n FROM dwh.musteri WHERE ROWNUM <= 5").sql
    assert guard("oracle").check(
        "SELECT COUNT(*) AS n FROM dwh.musteri FETCH FIRST 1 ROWS ONLY").sql.endswith("FETCH FIRST 1 ROWS ONLY")
    assert "NVL(tutar, 0)" in guard("oracle").check("SELECT MAX(NVL(tutar, 0)) AS m FROM dwh.siparis").sql
    assert "ILIKE" in guard("postgres").check("SELECT COUNT(*) FROM dwh.musteri WHERE sehir ILIKE 'a%'").sql
