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
    # FROM'suz sabit/skaler alt sorgu ifadeleri ve agregatla birlikte sabit kolon tek satır döner
    "SELECT 1 AS bir",
    "SELECT COUNT(*) AS n, 'OK' AS durum FROM musteri",
    "SELECT COUNT(*) FROM musteri a JOIN musteri b ON a.tckn = b.tckn AND a.musteri_id <> b.musteri_id",
    "WITH r AS (SELECT tckn, ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY kayit_tarihi) AS rn FROM musteri) "
    "SELECT COUNT(*) FROM r WHERE rn > 1",
    "WITH x AS (SELECT COUNT(DISTINCT tckn) AS dist, COUNT(*) AS toplam FROM musteri) "
    "SELECT MAX(toplam - dist) FROM x",
    "SELECT COUNT(*) FROM v_aktif_musteri",
    # PII-PII eşitsizlik join'i (sıralama değil) izinli kalır
    "SELECT COUNT(*) FROM musteri a JOIN musteri b ON a.musteri_id = b.musteri_id AND a.tckn <> b.tckn",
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
    # Issue #13.3: FROM içeren ama agregatsız sabitsel SELECT (çok satır döner)
    ("SELECT 1 FROM musteri", "toplama"),
    ("SELECT 'OK' AS durum FROM musteri WHERE sehir = 'Ankara'", "toplama"),
    ("SELECT (SELECT COUNT(*) FROM siparis) AS n FROM musteri", "toplama"),
    ("SELECT (SELECT 1 FROM siparis) AS n", "toplama"),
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
    # Issue #1: SELECT * + TableAlias ile PII takibini atlatma girişimleri
    ("WITH a AS (SELECT tckn FROM musteri) SELECT COUNT(*) FROM (SELECT * FROM a) AS b(x) WHERE x LIKE '100%'",
     "\\*"),
    ("WITH a AS (SELECT * FROM musteri) SELECT MAX(CAST(c2 AS BIGINT)) FROM (SELECT * FROM a) AS t(c1, c2)",
     "\\*"),
    # Issue #1: Alt sorgu ve pencerede ORDER BY <pii> sıralama/kimlik sızıntısı
    ("SELECT MAX(musteri_id) FROM (SELECT musteri_id FROM musteri ORDER BY maas DESC LIMIT 1) t", "PII"),
    ("WITH r AS (SELECT musteri_id, ROW_NUMBER() OVER (ORDER BY tckn) AS rn FROM musteri) "
     "SELECT MAX(musteri_id) FROM r WHERE rn = 1", "PII"),
    # Issue #1: Dış SELECT'te HAVING, özyinelemeli CTE ve karışık OVER() hatası
    ("SELECT COUNT(*) FROM musteri HAVING MAX(sehir) = 'Ankara'", "HAVING"),
    ("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 10) SELECT COUNT(*) FROM r",
     "RECURSIVE"),
    ("SELECT (SELECT COUNT(*) FROM (SELECT ROW_NUMBER() OVER (ORDER BY musteri_id) AS rn FROM musteri) s) "
     "+ COUNT(*) OVER () FROM musteri", "OVER"),
    # Issue #2: Karakter kodlama fonksiyonları ile suppress_free_text atlatma
    ("SELECT MAX(ASCII(SUBSTR(sehir, 1, 1))) FROM musteri", "Fonksiyon"),
    ("SELECT MAX(HEX(sehir)) FROM musteri", "Fonksiyon"),
    # Issue #11.1: PII-PII sıralama karşılaştırması (self-join ile sıra/rank çıkarımı)
    ("SELECT COUNT(*) AS n FROM musteri a JOIN musteri b ON a.dogum_tarihi < b.dogum_tarihi "
     "WHERE a.musteri_id = 42", "PII"),
    ("SELECT COUNT(*) FROM musteri a JOIN musteri b ON a.tckn > b.tckn WHERE a.musteri_id = 42", "PII"),
    ("SELECT COUNT(*) FROM musteri a JOIN musteri b ON a.ad <= b.ad WHERE a.musteri_id = 42", "PII"),
    ("SELECT COUNT(*) FROM musteri a, musteri b WHERE a.tckn >= b.tckn AND a.musteri_id = 42", "PII"),
    # Issue #11.3: Metni karakter indeksine çeviren arama fonksiyonları
    ("SELECT MAX(INSTR('ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ', SUBSTR(sehir, 1, 1))) FROM musteri", "Fonksiyon"),
    ("SELECT MAX(STRPOS('ABC', SUBSTR(sehir, 1, 1))) FROM musteri", "Fonksiyon"),
    ("SELECT MAX(POSITION(SUBSTR(sehir, 1, 1) IN 'ABC')) FROM musteri", "Fonksiyon"),
    ("SELECT MAX(LOCATE(SUBSTR(sehir, 1, 1), 'ABC')) FROM musteri", "Fonksiyon"),
    ("SELECT MAX(CHARINDEX(SUBSTR(sehir, 1, 1), 'ABC')) FROM musteri", "Fonksiyon"),
    ("SELECT MAX(FIND_IN_SET(sehir, 'Ankara,Bursa')) FROM musteri", "Fonksiyon"),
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


def test_explain_safety_blocks_inner_dml_and_commands():
    import sqlglot
    g = SqlGuard("postgres", PII_PATTERNS, [], ["main"], "main")
    tree = sqlglot.parse_one("WITH d AS (DELETE FROM musteri RETURNING musteri_id) SELECT COUNT(*) FROM d",
                             read="postgres")
    with pytest.raises(GuardViolation, match="DML"):
        g.check_explain_safety(tree)
    tree_rec = sqlglot.parse_one("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r) SELECT * FROM r",
                                 read="postgres")
    with pytest.raises(GuardViolation, match="RECURSIVE"):
        g.check_explain_safety(tree_rec)
