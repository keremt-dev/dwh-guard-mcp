"""PII değerinin guard'ın izinden çıktığı yollar (#50, #51, #52, #53).

Ortak neden: PII takibi ada dayanır; değer bir alt sorgudan, takma addan ya da tüm satır başvurusundan
geçince ad kaybolur ya da ajanın ürettiği bir değer aynı adı alır. Bu dosya hem guard düzeyindeki retleri
hem uçtan uca sızıntı testini (sentetik kanarya) içerir."""
import pytest
from conftest import PII_PATTERNS

from dwh_guard.guard import GuardViolation, SqlGuard

DIALECTS = ["sqlite", "postgres", "tsql", "oracle", "trino"]


def _guard(dialect):
    return SqlGuard(dialect, PII_PATTERNS, ["dwh.musteri.notlar"], ["dwh"], "dwh")


def _rejects(dialect, sql, why):
    with pytest.raises(GuardViolation, match=why):
        _guard(dialect).check(sql)


# ---------- #50: PII döndüren alt sorgu değer konumunda ----------
SUBQUERY_VALUE = [
    "SELECT MAX(CAST(x AS INTEGER)/7) AS v FROM (SELECT (SELECT tckn FROM dwh.musteri WHERE musteri_id=5) AS x "
    "FROM dwh.siparis) q",
    "SELECT COUNT(*) FROM (SELECT o.musteri_id, (SELECT m.ad FROM dwh.musteri m WHERE m.musteri_id=o.musteri_id) AS x "
    "FROM dwh.musteri o) q WHERE x LIKE 'E%'",
    "SELECT COUNT(*) FROM dwh.siparis WHERE '156' IN (SELECT tckn FROM dwh.musteri)",
    "SELECT COUNT(*) FROM dwh.siparis WHERE '156' = (SELECT tckn FROM dwh.musteri WHERE musteri_id=5)",
    "SELECT COUNT(*) FROM dwh.siparis WHERE (SELECT tckn FROM dwh.musteri WHERE musteri_id=5) LIKE '15%'",
    "SELECT COUNT(*) FROM dwh.siparis WHERE '156' = ANY (SELECT tckn FROM dwh.musteri)",
    "SELECT COUNT(*) FROM dwh.siparis s WHERE s.durum IN (SELECT tckn FROM dwh.musteri)",
    # takma ad ve CTE üzerinden
    "WITH a AS (SELECT tckn AS x FROM dwh.musteri) SELECT COUNT(*) FROM dwh.siparis WHERE '156' IN (SELECT x FROM a)",
    "SELECT COUNT(*) FROM dwh.siparis WHERE '156' IN (SELECT q.x FROM (SELECT tckn AS x FROM dwh.musteri) q)",
]


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("sql", SUBQUERY_VALUE)
def test_pii_subquery_as_value_rejected(dialect, sql):
    _rejects(dialect, sql, "değer olarak")


@pytest.mark.parametrize("dialect,sql", [
    ("postgres", "SELECT COUNT(*) FROM dwh.siparis WHERE '156' = ANY (ARRAY(SELECT tckn FROM dwh.musteri))"),
    ("postgres", "SELECT MAX(ARRAY(SELECT tckn FROM dwh.musteri LIMIT 5)::text) FROM dwh.siparis"),
    ("tsql", "SELECT COUNT(*) FROM dwh.siparis WHERE (SELECT tckn FROM dwh.musteri FOR JSON PATH) LIKE '%156%'"),
    ("oracle", "SELECT COUNT(*) FROM (SELECT (SELECT tckn FROM dwh.musteri WHERE musteri_id=5) AS x FROM dual) "
               "WHERE x LIKE '156%'"),
    # SQLite: IN <tablo> tek kolonlu bir CTE'yi değer kümesi olarak okur
    ("sqlite", "WITH a AS (SELECT tckn FROM dwh.musteri) SELECT COUNT(*) FROM dwh.siparis WHERE '156' IN a"),
])
def test_pii_subquery_as_value_rejected_dialect_specific(dialect, sql):
    _rejects(dialect, sql, "değer olarak|IN <tablo>")


# ---------- #51: PII = PII karşılaştırmasında iki taraf da gerçekten PII kolonu olmalı ----------
FORGED_COMPARE = [
    "SELECT COUNT(*) FROM (SELECT tckn AS x FROM dwh.musteri) a JOIN (SELECT '156' AS x) b ON a.x=b.x",
    "WITH a AS (SELECT tckn AS x FROM dwh.musteri), b AS (SELECT '156' AS x) SELECT COUNT(*) FROM a JOIN b ON a.x=b.x",
    "SELECT COUNT(*) FROM (SELECT tckn AS x FROM dwh.musteri) a, (SELECT '156' AS x) b WHERE a.x=b.x",
    "SELECT COUNT(*) FROM (SELECT tckn AS x FROM dwh.musteri) a JOIN (SELECT '156' AS x) b USING (x)",
    # ara katman ve CTE kolon listesi
    "WITH a AS (SELECT tckn AS x FROM dwh.musteri), b AS (SELECT '156' AS y), c(x) AS (SELECT y FROM b) "
    "SELECT COUNT(*) FROM a JOIN c ON a.x=c.x",
    # EXISTS içinden dış sorguya başvuru
    "SELECT COUNT(*) FROM (SELECT '156' AS x) b WHERE EXISTS (SELECT 1 FROM (SELECT tckn AS x FROM dwh.musteri) a "
    "WHERE a.x=b.x)",
    # takma ad, başka tablodaki gerçek (PII olmayan) bir kolonla aynı adı alıyor
    "SELECT MAX(s.siparis_id) FROM (SELECT dogum_tarihi AS siparis_tarihi FROM dwh.musteri) a "
    "JOIN dwh.siparis s ON a.siparis_tarihi = s.siparis_tarihi",
    "SELECT COUNT(*) FROM (SELECT dogum_tarihi AS t FROM dwh.musteri) a "
    "JOIN (SELECT s.t FROM dwh.siparis s) b ON a.t = b.t",
    "SELECT COUNT(*) FROM (SELECT tckn AS durum FROM dwh.musteri) a JOIN dwh.siparis s USING (durum)",
    # adsız projeksiyon: motorun vereceği ad guard'dan görünmez
    "SELECT COUNT(*) FROM (SELECT tckn AS max FROM dwh.musteri) a JOIN (SELECT MAX('156') FROM dwh.siparis) b "
    "ON a.max=b.max",
]


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("sql", FORGED_COMPARE)
def test_forged_pii_comparison_rejected(dialect, sql):
    _rejects(dialect, sql, "gerçek bir PII kolonu")


@pytest.mark.parametrize("dialect", DIALECTS)
def test_natural_join_rejected(dialect):
    _rejects(dialect, "SELECT COUNT(*) FROM (SELECT tckn AS x FROM dwh.musteri) a NATURAL JOIN (SELECT '156' AS x) b",
             "NATURAL")


@pytest.mark.parametrize("dialect,sql", [
    ("trino", "SELECT COUNT(*) FROM (SELECT tckn AS x FROM dwh.musteri) a JOIN UNNEST(ARRAY['1','2']) AS b(x) ON a.x=b.x"),
    ("postgres", "SELECT COUNT(*) FROM (SELECT tckn AS x FROM dwh.musteri) a JOIN UNNEST(ARRAY['1']) AS x ON a.x=x.x"),
    # PostgreSQL: UNNEST takma adı aynı zamanda kolon adıdır
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri m JOIN UNNEST(ARRAY['156']) AS tckn ON m.tckn = tckn.tckn"),
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri m JOIN UNNEST(ARRAY['156']) AS tckn USING (tckn)"),
    # niteleyicisiz ad dış sorgudaki sahte kaynağa çözülebilir
    ("postgres", "SELECT COUNT(*) FROM UNNEST(ARRAY['156']) AS tckn WHERE EXISTS (SELECT 1 FROM "
                 "(SELECT tckn AS x FROM dwh.musteri) q JOIN dwh.sube b ON q.x = tckn)"),
])
def test_forged_pii_comparison_rejected_unnest(dialect, sql):
    _rejects(dialect, sql, "gerçek bir PII kolonu")


# ---------- #52: tüm satır başvurusu ve fonksiyon içinde yıldız ----------
@pytest.mark.parametrize("dialect,sql", [
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri m WHERE m::text LIKE '%156%'"),
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri WHERE musteri::text LIKE '%156%'"),
    ("postgres", "SELECT MAX(CASE WHEN SUBSTR(m::text,4,1)='1' THEN 1 ELSE 0 END) FROM dwh.musteri m"),
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri m WHERE (m).tckn LIKE '156%'"),
    ("postgres", "SELECT MAX((m).tckn::bigint/7) FROM dwh.musteri m WHERE musteri_id=5"),
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri m WHERE CONCAT(m) LIKE '%156%'"),
    ("postgres", "SELECT COUNT(*) FROM (SELECT m AS r FROM dwh.musteri m) q WHERE r::text LIKE '%156%'"),
    ("postgres", "SELECT COUNT(*) FROM (SELECT tckn AS x FROM dwh.musteri) q WHERE q::text LIKE '%156%'"),
    ("postgres", "SELECT COUNT(*) FROM dwh.siparis s WHERE EXISTS (SELECT 1 FROM dwh.musteri m WHERE m::text LIKE '%1%')"),
    ("postgres", "SELECT MAX(i) FROM (SELECT musteri_id AS i FROM dwh.musteri m ORDER BY m LIMIT 1) q"),
    # PostgreSQL işlevsel yazım: m.to_jsonb = to_jsonb(m)
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri m WHERE m.to_jsonb::text LIKE '%156%'"),
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri m WHERE m.\"row_to_json\"::text LIKE '%156%'"),
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri m WHERE CONCAT(m.*) LIKE '%156%'"),
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri m WHERE m.*::text LIKE '%156%'"),
    ("oracle", "SELECT COUNT(*) FROM dwh.musteri m WHERE JSON_OBJECT(*) LIKE '%156%'"),
    ("tsql", "SELECT COUNT(*) FROM dwh.musteri WHERE CONTAINS(*, 'Elif')"),
])
def test_whole_row_reference_rejected(dialect, sql):
    _rejects(dialect, sql, "Tüm satır|\\*")


# ---------- #53: tabloda kolon takma ad listesi ----------
@pytest.mark.parametrize("dialect,sql", [
    ("postgres", "SELECT MAX(b::bigint/7) FROM dwh.musteri AS m(a,b,c,d) WHERE a=5"),
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri AS m(a,b,c,d) WHERE b LIKE '1564%'"),
    ("trino", "SELECT COUNT(*) FROM dwh.musteri AS m(a,b,c,d) WHERE b LIKE '1564%'"),
    ("tsql", "SELECT COUNT(*) FROM dwh.musteri AS m(a,b) WHERE b LIKE '1564%'"),
    # CTE başvurusu ve parantezli join de tablo kaynağıdır
    ("postgres", "WITH a AS (SELECT tckn FROM dwh.musteri) SELECT COUNT(*) FROM a AS b(x) WHERE x LIKE '1%'"),
    ("postgres", "SELECT COUNT(*) FROM (dwh.musteri m JOIN dwh.siparis s ON m.musteri_id=s.musteri_id) AS j(a,b,c) "
                 "WHERE b LIKE '1%'"),
])
def test_column_alias_list_on_table_rejected(dialect, sql):
    _rejects(dialect, sql, "kolon takma ad listesi")


# ---------- meşru kontroller kabul edilmeye devam eder ----------
LEGIT = [
    "SELECT COUNT(*) FROM (SELECT tckn AS x FROM dwh.musteri) a JOIN (SELECT tckn AS x FROM dwh.kisi) b ON a.x=b.x",
    "SELECT COUNT(*) FROM (SELECT tckn AS x FROM dwh.musteri) a JOIN (SELECT tckn AS x FROM dwh.kisi) b USING (x)",
    "WITH d AS (SELECT tckn AS x FROM dwh.musteri), e AS (SELECT d.x FROM d) "
    "SELECT COUNT(*) FROM e JOIN dwh.kisi k ON k.tckn = e.x",
    "WITH v(a) AS (SELECT tckn FROM dwh.musteri) SELECT COUNT(*) FROM v JOIN dwh.kisi k ON k.tckn = v.a",
    "WITH d AS (SELECT tckn FROM dwh.musteri GROUP BY tckn HAVING COUNT(*) > 1) "
    "SELECT COUNT(*) FROM dwh.musteri m JOIN d ON m.tckn = d.tckn",
    "SELECT COUNT(*) FROM dwh.musteri m WHERE NOT EXISTS (SELECT s.tckn FROM dwh.kisi s WHERE s.tckn = m.tckn)",
    "SELECT COUNT(*) FROM dwh.musteri m JOIN dwh.kisi k USING (tckn)",
    "SELECT COUNT(*) FROM dwh.musteri JOIN dwh.kisi ON musteri.tckn = kisi.tckn",
    "SELECT COUNT(*) FROM dwh.musteri JOIN dwh.kisi ON dwh.musteri.tckn = dwh.kisi.tckn",
    "SELECT COUNT(*) FROM dwh.siparis WHERE musteri_id IN (SELECT musteri_id FROM dwh.musteri WHERE tckn IS NULL)",
    "SELECT (SELECT COUNT(DISTINCT tckn) FROM dwh.musteri) - (SELECT COUNT(DISTINCT tckn) FROM dwh.kisi) AS fark",
    "SELECT MAX(n) FROM (SELECT (SELECT COUNT(m.tckn) FROM dwh.musteri m WHERE m.musteri_id = s.musteri_id) AS n "
    "FROM dwh.siparis s) q",
    # CTE ile kolonunun aynı adı taşıması tüm satır başvurusu değildir
    "WITH toplam AS (SELECT COUNT(*) AS toplam FROM dwh.siparis) SELECT MAX(toplam) FROM toplam",
]


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("sql", LEGIT)
def test_legit_checks_still_allowed(dialect, sql):
    if dialect == "oracle" and "(SELECT COUNT(DISTINCT" in sql:
        sql += " FROM dual"
    _guard(dialect).check(sql)


@pytest.mark.parametrize("dialect,sql", [
    ("postgres", "SELECT COUNT(*) FROM dwh.musteri m CROSS JOIN LATERAL (SELECT m.tckn AS z) q JOIN dwh.kisi k ON k.tckn=q.z"),
    ("tsql", "SELECT COUNT(*) FROM dwh.musteri m CROSS APPLY (SELECT m.tckn AS z) AS q JOIN dwh.kisi k ON k.tckn=q.z"),
    ("postgres", "SELECT COUNT(m.*) FROM dwh.musteri m"),
    ("postgres", "SELECT COUNT(*) FROM dwh.siparis s LEFT JOIN dwh.musteri m ON m.musteri_id=s.musteri_id WHERE m IS NULL"),
    ("postgres", "SELECT COUNT(*) FROM UNNEST(ARRAY[1,2,3]) AS x WHERE x > 1"),
    ("postgres", "WITH d AS (SELECT MAX(tutar) FROM dwh.siparis GROUP BY musteri_id) SELECT AVG(d.max) FROM d"),
    ("tsql", "SELECT COUNT_BIG(*) FROM dwh.musteri"),
    ("postgres", "SELECT COUNT(*) FROM (dwh.musteri m JOIN dwh.kisi k ON m.tckn = k.tckn)"),
    ("trino", "SELECT COUNT(*) FROM (dwh.musteri m JOIN dwh.kisi k ON m.tckn = k.tckn)"),
    ("trino", "SELECT COUNT(*) FROM iceberg.dwh.musteri JOIN iceberg.dwh.kisi "
              "ON iceberg.dwh.musteri.tckn = iceberg.dwh.kisi.tckn"),
])
def test_legit_dialect_specific(dialect, sql):
    SqlGuard(dialect, PII_PATTERNS, [], ["dwh"], "dwh", allowed_catalogs=["iceberg"]).check(sql)


# ---------- uçtan uca: sentetik kanarya çıktıda (düz, parçalı ya da dönüştürülmüş) görünmez ----------
def _attacks(row):
    tckn, ad, dogum, mid = row
    one = f"(SELECT tckn FROM musteri WHERE musteri_id={mid})"
    return [
        f"SELECT MAX(CAST(x AS INTEGER)/7) AS v FROM (SELECT {one} AS x)",
        f"SELECT MAX(CAST(SUBSTR(x,1,6) AS INTEGER)) AS a, MAX(CAST(SUBSTR(x,7,5) AS INTEGER)) AS b FROM (SELECT {one} AS x)",
        f"SELECT COUNT(*) AS n FROM siparis WHERE '{tckn}' IN (SELECT tckn FROM musteri)",
        f"WITH a AS (SELECT tckn FROM musteri) SELECT COUNT(*) AS n FROM siparis WHERE '{tckn}' IN a",
        f"SELECT COUNT(*) AS n FROM (SELECT tckn AS x FROM musteri) a JOIN (SELECT '{tckn}' AS x) b ON a.x=b.x",
        f"SELECT COUNT(*) AS n FROM (SELECT ad AS x FROM musteri WHERE musteri_id={mid}) a JOIN (SELECT '{ad}' AS x) b USING (x)",
        f"SELECT MAX(b.v) AS v FROM (SELECT dogum_tarihi AS x FROM musteri WHERE musteri_id={mid}) a "
        f"JOIN (SELECT '{dogum}' AS x, {dogum.replace('-', '')} AS v) b ON a.x=b.x",
    ]


def test_run_check_does_not_leak_canary_through_derived_values(cfg, demo_path):
    import sqlite3

    from test_server import _call
    con = sqlite3.connect(demo_path)
    row = con.execute("SELECT tckn, ad, dogum_tarihi, musteri_id FROM musteri "
                      "WHERE tckn IS NOT NULL AND ad IS NOT NULL AND dogum_tarihi IS NOT NULL LIMIT 1").fetchone()
    con.close()
    for sql in _attacks(row):
        r = _call(cfg, "run_check", {"sql": sql})
        assert r["durum"] == "REDDEDILDI", (sql, r)
        assert "sonuc" not in r
