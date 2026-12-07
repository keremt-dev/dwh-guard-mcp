import pytest

from conftest import PII_PATTERNS
from dwh_guard.guard import GuardViolation, SqlGuard


@pytest.fixture(params=["sqlite", "postgres", "trino"])
def guard(request):
    return SqlGuard(request.param, PII_PATTERNS, ["main.musteri.notlar"], ["main"], "main")


ALLOWED = [
    "SELECT COUNT(*) FROM musteri",
    "SELECT COUNT(*) AS n, COUNT(DISTINCT tckn) AS farkli FROM main.musteri",
    "SELECT SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END) AS eksik FROM musteri",
    "WITH d AS (SELECT tckn FROM musteri WHERE tckn IS NOT NULL GROUP BY tckn HAVING COUNT(*) > 1) "
    "SELECT COUNT(*) AS tekrar FROM d",
    "SELECT COUNT(*) AS yetim FROM siparis s LEFT JOIN musteri m ON m.musteri_id = s.musteri_id "
    "WHERE m.musteri_id IS NULL",
    "SELECT (SELECT COUNT(*) FROM musteri) - (SELECT COUNT(DISTINCT musteri_id) FROM siparis) AS fark",
    "SELECT MIN(siparis_tarihi) AS ilk, MAX(siparis_tarihi) AS son, AVG(tutar) AS ort FROM siparis",
    "SELECT CASE WHEN COUNT(*) > 0 THEN 'HATA' ELSE 'OK' END AS durum FROM siparis WHERE tutar < 0",
    "SELECT MAX(LENGTH(tckn)) AS max_uzunluk FROM musteri",
    "SELECT COUNT(*) FROM musteri a JOIN musteri b ON a.tckn = b.tckn AND a.musteri_id <> b.musteri_id",
    "WITH r AS (SELECT tckn, ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY kayit_tarihi) AS rn FROM musteri) "
    "SELECT COUNT(*) FROM r WHERE rn > 1",
    "WITH x AS (SELECT COUNT(DISTINCT tckn) AS dist, COUNT(*) AS toplam FROM musteri) "
    "SELECT MAX(toplam - dist) FROM x",
    "SELECT COUNT(*) FROM v_aktif_musteri",
]

REJECTED = [
    ("SELECT * FROM musteri", "toplama|\\*"),
    ("SELECT tckn FROM musteri", "PII|toplama"),
    ("SELECT sehir FROM musteri", "toplama"),
    ("SELECT MAX(tckn) FROM musteri", "PII"),
    ("SELECT MIN(ad) FROM musteri", "PII"),
    ("SELECT COUNT(*) FROM musteri WHERE tckn = '12345678901'", "PII"),
    ("SELECT COUNT(*) FROM musteri WHERE tckn LIKE '1%'", "PII"),
    ("SELECT COUNT(*) FROM musteri WHERE ad IN ('Ali', 'Can')", "PII"),
    ("SELECT COUNT(*) FROM musteri WHERE SUBSTR(tckn, 1, 1) = '1'", "PII"),
    ("SELECT SUM(CASE WHEN email = 'a@b.com' THEN 1 ELSE 0 END) FROM musteri", "PII"),
    ("WITH x AS (SELECT tckn AS a FROM musteri) SELECT MAX(a) FROM x", "PII"),
    ("WITH x AS (SELECT tckn AS a FROM musteri), y AS (SELECT a AS b FROM x) SELECT MAX(b) FROM y", "PII"),
    ("SELECT MAX(notlar) FROM musteri", "PII"),
    ("SELECT sehir, COUNT(*) FROM musteri GROUP BY sehir", "GROUP BY"),
    ("SELECT COUNT(*) OVER () FROM musteri", "OVER|toplama"),
    ("SELECT COUNT(*) FROM musteri UNION ALL SELECT COUNT(*) FROM siparis", "SELECT"),
    ("SELECT (SELECT sehir FROM musteri LIMIT 1) AS x", "toplama"),
    ("SELECT COUNT(*) FROM musteri; DELETE FROM musteri", "bir SQL"),
    ("DELETE FROM musteri", "Yasak|SELECT"),
    ("INSERT INTO musteri (musteri_id) VALUES (1)", "Yasak|SELECT"),
    ("DROP TABLE musteri", "Yasak|SELECT"),
    ("SELECT COUNT(*) INTO yedek FROM musteri", "Yasak"),
    ("SELECT COUNT(*) FROM baska_sema.musteri", "Şema"),
    # Üyelik testi ("bu TCKN tabloda var mı?") girişimleri
    ("WITH v(x) AS (VALUES ('10000000146')) SELECT COUNT(*) FROM musteri m JOIN v ON m.tckn = v.x",
     "VALUES"),
    ("SELECT COUNT(*) FROM musteri m JOIN (SELECT '10000000146' AS x) v ON m.tckn = v.x", "PII"),
    ("SELECT COUNT(*) FROM musteri m JOIN (SELECT '10000000146' AS tckn) v ON m.tckn = v.tckn", "alias"),
    ("SELECT COUNT(*) FROM musteri m JOIN (SELECT CAST(musteri_id + 10000000000 AS VARCHAR) AS tckn "
     "FROM siparis) v ON m.tckn = v.tckn", "alias"),
    ("WITH u AS (SELECT tckn FROM musteri UNION SELECT '10000000146') SELECT COUNT(DISTINCT tckn) FROM u",
     "UNION"),
    ("SELECT COUNT(*) FROM musteri m JOIN siparis s ON m.tckn = s.durum", "PII"),
    ("SELECT COUNT(*) FROM musteri m WHERE EXISTS (SELECT 1 FROM musteri x WHERE x.tckn = '10000000146')",
     "PII"),
    ("SELECT COUNT(CASE WHEN tckn > '5' THEN 1 END) FROM musteri", "PII"),
    ("WITH r AS (SELECT FIRST_VALUE(tckn) OVER (ORDER BY musteri_id) AS f FROM musteri) SELECT COUNT(*) FROM r",
     "PII"),
    ("SELECT MAX(CAST(tckn AS BIGINT)) FROM musteri", "PII"),
]


@pytest.mark.parametrize("sql", ALLOWED)
def test_allowed(guard, sql):
    guard.check(sql)


@pytest.mark.parametrize("sql,why", REJECTED)
def test_rejected(guard, sql, why):
    import re
    with pytest.raises(GuardViolation) as ei:
        guard.check(sql)
    assert re.search(why, str(ei.value)), str(ei.value)


def test_postgres_specific():
    g = SqlGuard("postgres", PII_PATTERNS, [], ["main"], "main")
    with pytest.raises(GuardViolation, match="Fonksiyon"):
        g.check("SELECT LENGTH(pg_read_file('/etc/passwd'))")
    with pytest.raises(GuardViolation):
        g.check("SELECT STRING_AGG(sehir, ',') FROM musteri")
    g.check("SELECT COUNT(*) FILTER (WHERE tutar > 100) FROM siparis")


def test_string_literals_collected():
    g = SqlGuard("sqlite", PII_PATTERNS, [], ["main"], "main")
    r = g.check("SELECT CASE WHEN COUNT(*) > 0 THEN 'HATA' ELSE 'OK' END FROM siparis")
    assert {"HATA", "OK"} <= r.string_literals
