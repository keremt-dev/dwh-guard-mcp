"""Örtük sıralama: `ORDER BY <PII>` yazılmadan, motorun satırları PII sırasında vermesiyle kişi bulma."""
import time

import pytest

from dwh_guard.guard import GuardViolation, SqlGuard

from conftest import PII_PATTERNS
from test_server import _call

M = "dwh.musteri"
G = f"SELECT MIN(musteri_id) AS i FROM {M} WHERE dogum_tarihi IS NOT NULL GROUP BY dogum_tarihi"


def _check(sql, dialect="postgres"):
    return SqlGuard(dialect, PII_PATTERNS, [], ["dwh"], "dwh").check(sql)


def _max(inner):
    return f"SELECT MAX(i) AS i FROM ({inner}) x"


LIMITS = {"postgres": " LIMIT 1", "sqlite": " LIMIT 1", "trino": " LIMIT 1", "mysql": " LIMIT 1",
          "oracle": " FETCH FIRST 1 ROWS ONLY", "tsql": " ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH NEXT 1 ROWS ONLY"}


@pytest.mark.parametrize("dialect", LIMITS)
@pytest.mark.parametrize("inner", [
    G,
    f"SELECT i FROM ({G}) a",
    f"SELECT i FROM (SELECT DISTINCT dogum_tarihi, musteri_id AS i FROM {M}) a",
    f"SELECT musteri_id AS i FROM {M} WHERE dogum_tarihi IS NOT NULL",
    f"SELECT musteri_id AS i, dogum_tarihi FROM {M}",
    f"SELECT musteri_id AS i, LENGTH(tckn) AS u FROM {M}",
    f"SELECT a.musteri_id AS i FROM {M} a JOIN {M} b ON a.tckn = b.tckn",
], ids=["group", "ic-ice", "distinct", "is-null", "projeksiyon", "length", "join"])
def test_limit_without_full_order_is_rejected(dialect, inner):
    with pytest.raises(GuardViolation):
        _check(_max(inner + LIMITS[dialect]), dialect)


@pytest.mark.parametrize("dialect,sql", [
    ("tsql", _max(f"SELECT TOP 1 i FROM ({G}) a")),
    ("postgres", _max(f"{G} OFFSET 3")),
    ("postgres", _max(f"({G}) LIMIT 1")),
    ("postgres", f"WITH a AS ({G}), b AS (SELECT i FROM a LIMIT 1) SELECT MAX(i) AS i FROM b"),
    ("oracle", _max(f"SELECT i FROM ({G}) a WHERE ROWNUM = 1")),
    ("oracle", f"SELECT MAX(i) AS i FROM ({G}) a WHERE ROWNUM <= 1"),
    ("postgres", _max(f"SELECT DISTINCT ON (k) i, k FROM (SELECT i, 1 AS k FROM ({G}) a) b")),
    # beraberlik: sıralama var ama satırı belirlemiyor
    ("postgres", _max(f"{G} ORDER BY COUNT(*) LIMIT 1")),
    ("postgres", _max(f"{G} ORDER BY MIN(musteri_id) * 0 LIMIT 1")),
    ("postgres", _max(f"SELECT musteri_id AS i, sehir FROM {M} WHERE dogum_tarihi IS NOT NULL ORDER BY sehir LIMIT 1")),
    # takma ad kolon adını gizliyor: sıralama aslında sabite göre
    ("postgres", _max(f"SELECT 1 AS musteri_id, musteri_id AS i FROM {M} WHERE dogum_tarihi IS NOT NULL ORDER BY musteri_id LIMIT 1")),
    # iki tablonun aynı adlı kolonu
    ("postgres", _max(f"SELECT a.musteri_id AS i, b.musteri_id AS j FROM {M} a JOIN {M} b ON a.tckn = b.tckn ORDER BY b.musteri_id LIMIT 1")),
    # sıralamada eşit kalanlardan seçilen PII sonradan kişiye bağlanıyor
    ("postgres", f"WITH e AS (SELECT sehir, dogum_tarihi FROM {M} ORDER BY sehir LIMIT 1) "
                 f"SELECT MAX(m.musteri_id) AS i FROM {M} m JOIN e ON e.dogum_tarihi = m.dogum_tarihi"),
    ("postgres", f"WITH e AS (SELECT dogum_tarihi FROM {M} LIMIT 1) "
                 f"SELECT MAX(m.musteri_id) AS i FROM {M} m JOIN e USING (dogum_tarihi)"),
])
def test_other_row_limits_are_rejected(dialect, sql):
    with pytest.raises(GuardViolation):
        _check(sql, dialect)


@pytest.mark.parametrize("dialect", ["sqlite", "postgres", "tsql", "oracle", "trino"])
@pytest.mark.parametrize("window", [
    "ROW_NUMBER() OVER (ORDER BY 1)", "NTILE(100) OVER (ORDER BY 1)", "LAG(i) OVER (ORDER BY 1)",
    "FIRST_VALUE(i) OVER (ORDER BY 1)", "LAST_VALUE(i) OVER (ORDER BY 1)",
    "COUNT(*) OVER (ORDER BY 1 ROWS UNBOUNDED PRECEDING)", "SUM(i) OVER (ORDER BY 1 ROWS UNBOUNDED PRECEDING)",
    "ROW_NUMBER() OVER (PARTITION BY MOD(i, 1) ORDER BY 1)",
])
def test_order_dependent_window_is_rejected(dialect, window):
    with pytest.raises(GuardViolation, match="geliş sırası"):
        _check(f"SELECT MAX(CASE WHEN r = 1 THEN i END) AS i FROM (SELECT i, {window} AS r FROM ({G}) a) b", dialect)


@pytest.mark.parametrize("sql", [
    # adlandırılmış pencere
    f"SELECT MAX(i) AS i FROM (SELECT i, COUNT(*) OVER w AS r FROM ({G}) a WINDOW w AS (ORDER BY 1 ROWS UNBOUNDED PRECEDING)) b WHERE r = 1",
    f"SELECT MAX(i) AS i FROM (SELECT CASE WHEN ROW_NUMBER() OVER (ORDER BY 1) = 1 THEN i END AS i FROM ({G}) a) b",
    f"SELECT MAX(i) AS i FROM (SELECT i FROM ({G}) a ORDER BY ROW_NUMBER() OVER (ORDER BY 1), i LIMIT 1) b",
    # bölüm anahtarı PII ama satırları başka PII sıralıyor
    f"SELECT MAX(i) AS i FROM (SELECT musteri_id AS i, dogum_tarihi, ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY 1) AS r FROM {M}) b WHERE r = 1",
    # bölümdeki PII ile satırları sıralayan PII farklı tablolardan
    f"SELECT MAX(i) AS i FROM (SELECT b.i, ROW_NUMBER() OVER (PARTITION BY a.tckn ORDER BY 1) AS r FROM {M} a CROSS JOIN "
    f"(SELECT MIN(musteri_id) AS i, tckn FROM {M} GROUP BY tckn) b) c WHERE r = 1",
])
def test_window_evasions_are_rejected(sql):
    with pytest.raises(GuardViolation):
        _check(sql)


@pytest.mark.parametrize("dialect,expr", [
    ("postgres", "ANY_VALUE(i)"), ("postgres", "(ARRAY_AGG(i))[1]"), ("trino", "ARBITRARY(i)"), ("trino", "MAX_BY(i, k)"),
    ("sqlite", "i"), ("mysql", "i"),
])
def test_order_dependent_aggregate_is_rejected(dialect, expr):
    with pytest.raises(GuardViolation):
        _check(_max(f"SELECT {expr} AS i FROM (SELECT i, 1 AS k FROM ({G}) a) b GROUP BY k"), dialect)


@pytest.mark.parametrize("dialect,sql", [
    # tekilleştirme: bölüm içinde PII sabit
    *[(d, f"SELECT COUNT(*) AS n FROM (SELECT musteri_id, sehir, ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY kayit_tarihi DESC) AS rn "
          f"FROM {M} WHERE tckn IS NOT NULL) x WHERE rn > 1") for d in ("sqlite", "postgres", "tsql", "oracle", "trino")],
    ("postgres", f"WITH t AS (SELECT musteri_id, tckn, kayit_tarihi FROM {M}), r AS (SELECT musteri_id, ROW_NUMBER() OVER "
                 f"(PARTITION BY t.tckn ORDER BY kayit_tarihi) AS rn FROM t) SELECT COUNT(*) AS n FROM r WHERE rn > 1"),
    ("postgres", f"SELECT COUNT(*) AS n FROM (SELECT tckn, ANY_VALUE(sehir) AS s FROM {M} GROUP BY tckn) x WHERE s IS NULL"),
    ("sqlite", f"SELECT COUNT(*) AS n FROM (SELECT tckn, sehir FROM {M} GROUP BY tckn) x WHERE sehir IS NULL"),
    # geçerli sürüm: RANK beraberlikten etkilenmez, seçilen PII eşleştirilebilir
    ("postgres", f"WITH s AS (SELECT musteri_id, tckn, sehir, RANK() OVER (PARTITION BY musteri_id ORDER BY kayit_tarihi DESC) AS r FROM {M}) "
                 f"SELECT COUNT(*) AS n FROM s JOIN {M} m ON m.tckn = s.tckn WHERE s.r = 1"),
    ("postgres", f"SELECT MAX(n) AS n FROM (SELECT sehir, COUNT(*) OVER (PARTITION BY dogum_tarihi) AS n FROM {M}) x"),
    # sıralama döndürülen her kolonu belirliyor
    ("postgres", _max(f"SELECT musteri_id AS i, sehir FROM {M} WHERE tckn IS NULL ORDER BY i, sehir LIMIT 10")),
    ("postgres", _max(f"SELECT m.musteri_id AS i, sehir FROM {M} m WHERE tckn IS NULL ORDER BY 2, musteri_id LIMIT 10")),
    ("postgres", f"SELECT MAX(n) AS n FROM (SELECT COUNT(*) AS n FROM {M} GROUP BY tckn ORDER BY COUNT(*) DESC LIMIT 5) x"),
    # bölüm anahtarı olan PII döndürülebilir
    ("postgres", f"SELECT COUNT(DISTINCT tckn) AS n FROM (SELECT tckn, ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY kayit_tarihi) AS rn "
                 f"FROM {M}) x WHERE rn > 1"),
    ("postgres", f"SELECT COUNT(*) AS n FROM {M} m WHERE EXISTS (SELECT 1 FROM {M} b WHERE b.tckn = m.tckn LIMIT 1)"),
    # en dış toplama tek satırdır
    ("postgres", f"SELECT COUNT(*) AS n FROM {M} WHERE tckn IS NULL LIMIT 1"),
    ("tsql", f"SELECT TOP 1 COUNT(*) AS n FROM {M} WHERE tckn IS NULL"),
    # PII yalnızca sayılıyor ya da hiç geçmiyor
    ("postgres", f"SELECT MAX(n) AS n FROM (SELECT sehir, COUNT(tckn) AS n FROM {M} GROUP BY sehir ORDER BY 2 LIMIT 3) x"),
    ("postgres", f"SELECT MAX(r) AS n FROM (SELECT musteri_id, ROW_NUMBER() OVER (ORDER BY sehir) AS r FROM {M} LIMIT 5) x"),
    ("oracle", f"SELECT COUNT(*) AS n FROM {M} WHERE ROWNUM <= 1000"),
    # sıraya bağlı sorgu PII'ye dokunmuyor, PII başka CTE'de
    ("postgres", f"WITH a AS (SELECT musteri_id FROM {M} LIMIT 5), b AS (SELECT tckn FROM {M} GROUP BY tckn HAVING COUNT(*) > 1) "
                 "SELECT (SELECT COUNT(*) FROM a) AS x, COUNT(*) AS y FROM b"),
])
def test_legitimate_queries_are_accepted(dialect, sql):
    _check(sql, dialect)


def _pair(limited):
    """Biri 3 kez, öbürü bir kez çoğaltılmış iki kişi; PII sırasındaki ilk 3 satır hangisinin yaşlı olduğunu söyler."""
    src = (f"SELECT m.dogum_tarihi AS p, s.musteri_id AS k FROM {M} m JOIN {M} s ON s.musteri_id <= CASE WHEN m.musteri_id = 10 "
           f"THEN 3 ELSE 1 END WHERE m.musteri_id IN (10, 11) GROUP BY m.dogum_tarihi, s.musteri_id")
    return limited.format(src=src)


@pytest.mark.parametrize("outer", [
    "SELECT COUNT(DISTINCT p) AS n FROM ({q}) z", "SELECT COUNT(p) AS n FROM ({q}) z", "SELECT MAX(LENGTH(p)) AS n FROM ({q}) z",
    "SELECT COUNT(*) AS n FROM ({q}) z WHERE p IS NULL", "SELECT COUNT(*) AS n FROM (SELECT p FROM ({q}) y GROUP BY p) z",
])
@pytest.mark.parametrize("dialect,limited", [
    ("postgres", "SELECT p FROM ({src}) x LIMIT 3"), ("tsql", "SELECT TOP 3 p FROM ({src}) x"),
    ("oracle", "SELECT p FROM ({src}) x FETCH FIRST 3 ROWS ONLY"), ("oracle", "SELECT p FROM ({src}) x WHERE ROWNUM <= 3"),
    ("postgres", "SELECT p, ROW_NUMBER() OVER (ORDER BY 1) AS r FROM ({src}) x"),
    ("tsql", "SELECT p, NTILE(3) OVER (ORDER BY (SELECT NULL)) AS r FROM ({src}) x"),
])
def test_pii_picked_by_row_order_cannot_be_returned(dialect, limited, outer):
    """SQL Server ve Oracle'da `COUNT(DISTINCT p)` iki kişinin yaş sırasını 30 denemenin 30'unda doğru veriyordu."""
    with pytest.raises(GuardViolation, match="PII"):
        _check(outer.format(q=_pair(limited)), dialect)


def test_partition_by_forged_pii_name_is_not_trusted():
    """Sabit bir değere PII adı verilirse bölüm tek parça kalır ve satırlar gerçek PII sırasında gelir."""
    g = SqlGuard("postgres", PII_PATTERNS, [], ["dwh"], "dwh")
    from sqlglot import exp, parse_one
    sel = parse_one(f"SELECT i, ROW_NUMBER() OVER (PARTITION BY tckn) AS r FROM (SELECT MIN(musteri_id) AS i, 1 AS tckn FROM {M} "
                    "GROUP BY tckn) a", read="postgres")
    part = sel.find(exp.Window).args["partition_by"]
    assert not g._pii_fixed_within(sel, part, {"tckn"})
    with pytest.raises(GuardViolation):
        g.check(f"SELECT MAX(i) AS i FROM ({sel.sql('postgres')}) x WHERE r = 1")


@pytest.mark.parametrize("inner", [
    f"{G} LIMIT 1", f"SELECT i FROM (SELECT i, ROW_NUMBER() OVER () AS r FROM ({G}) a) b WHERE r = 1",
    "SELECT musteri_id AS i, ROW_NUMBER() OVER (PARTITION BY dogum_tarihi ORDER BY musteri_id) AS r FROM musteri "
    "WHERE dogum_tarihi IS NOT NULL LIMIT 1",
])
def test_run_check_does_not_reveal_oldest_customer(cfg, inner):
    r = _call(cfg, "run_check", {"sql": _max(inner.replace("dwh.", ""))})
    assert r["durum"] == "REDDEDILDI" and "sonuc" not in r


FILTERED_COUNTS = [
    f"SELECT COUNT(*) FILTER (WHERE tckn IS NULL) AS n FROM {M}",
    f"SELECT SUM(musteri_id) FILTER (WHERE sehir = 'Ankara' AND NOT tckn IS NULL) AS n FROM {M}",
    f"SELECT MAX(n) AS n FROM (SELECT sehir, COUNT(*) FILTER (WHERE tckn IS NULL) AS n FROM {M} GROUP BY sehir) x",
]


@pytest.mark.parametrize("dialect", ["sqlite", "mysql", "postgres", "trino"])
@pytest.mark.parametrize("sql", FILTERED_COUNTS)
def test_filtered_aggregate_is_not_an_ungrouped_column(dialect, sql):
    """FILTER koşulu grubun bütün satırlarında okunur; sonuç satır sırasına bağlı değildir."""
    _check(sql, dialect)


@pytest.mark.parametrize("dialect", ["sqlite", "mysql"])
@pytest.mark.parametrize("expr", [
    "COUNT(*) FILTER (WHERE i > 50) OVER ()",         # pencerede koşul gruplanmış satırda okunur
    "COUNT(*) FILTER (WHERE i > 50) + i",
])
def test_filter_does_not_hide_an_ungrouped_column(dialect, expr):
    with pytest.raises(GuardViolation, match="GROUP BY'da yazılmalı"):
        _check(_max(f"SELECT {expr} AS i FROM (SELECT i, 1 AS k FROM ({G}) a) b GROUP BY k"), dialect)


def test_filtered_count_returns_the_same_as_case(cfg):
    a, b = (_call(cfg, "run_check", {"sql": s.replace("dwh.", "")}) for s in (
        FILTERED_COUNTS[0], f"SELECT SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END) AS n FROM {M}"))
    assert a["durum"] == b["durum"] == "OK" and a["sonuc"] == b["sonuc"]


# ---------- gruplanmamış kolon: SELECT listesindeki çıplak kolon dışındaki yollar ----------
B1 = f"(SELECT i, 1 AS k FROM ({G}) a) b"
B7 = f"(SELECT i, i % 7 AS k FROM ({G}) a) b"
UNGROUPED = [
    # pencere gruplamadan sonra çalışır: girdisi, bölümü ve sırası grubun rastgele bir satırından okunur
    *[_max(f"SELECT {e} AS i FROM {B1} GROUP BY k") for e in (
        "MAX(i) OVER ()", "SUM(i) OVER (PARTITION BY k)", "COALESCE(MAX(i + 0) OVER (), 0)", "MAX(b.i) FILTER (WHERE k = 1) OVER ()",
        "COUNT(*) OVER (PARTITION BY i)", "RANK() OVER (ORDER BY i)")],
    # HAVING ve ORDER BY hangi grubun kalacağını seçer
    f"SELECT COUNT(*) AS n FROM (SELECT k FROM {B7} GROUP BY k HAVING i > 50) c",
    f"SELECT COUNT(*) AS n FROM (SELECT COUNT(*) AS k FROM {B7} HAVING i > 50) c",
    f"SELECT MAX(k) AS n FROM (SELECT k FROM {B7} GROUP BY k ORDER BY i, k LIMIT 1) c",
    f"SELECT MAX(k) AS n FROM (SELECT k FROM {B7} GROUP BY k ORDER BY ABS(i), k LIMIT 1) c",
    # ilişkili alt sorgu dış sorgunun kolonunu taşır
    *[_max(f"SELECT {e} AS i FROM {B1} GROUP BY k") for e in (
        "(SELECT b.i)", "(SELECT i)", "(SELECT MAX(s.siparis_id * 0 + b.i) FROM dwh.siparis s)",
        "(SELECT MAX(siparis_id * 0 + i) FROM dwh.siparis)",
        "CASE WHEN EXISTS (SELECT 1 FROM dwh.siparis s WHERE s.siparis_id = b.i AND s.siparis_id > 50) THEN 1 ELSE 0 END",
        "(SELECT COUNT(*) FROM dwh.siparis s WHERE EXISTS (SELECT 1 FROM dwh.siparis t WHERE t.siparis_id = b.i))")],
    f"SELECT COUNT(*) AS n, (SELECT COUNT(*) FROM dwh.siparis s WHERE s.siparis_id > b.i) AS m FROM {B1}",
    # takma ad gerçek kolonla aynı adı taşıyor: HAVING kolonu seçer
    f"SELECT COUNT(*) AS n FROM (SELECT k, COUNT(*) AS i FROM {B7} GROUP BY k HAVING i > 50) c",
]


@pytest.mark.parametrize("dialect", ["sqlite", "mysql"])
@pytest.mark.parametrize("sql", UNGROUPED)
def test_ungrouped_column_is_rejected_everywhere(dialect, sql):
    with pytest.raises(GuardViolation, match="GROUP BY'da yazılmalı"):
        _check(sql, dialect)


@pytest.mark.parametrize("dialect", ["sqlite", "mysql"])
@pytest.mark.parametrize("sql", [
    # gruplanmış değer ya da toplama üzerinde pencere
    f"SELECT MAX(n) AS n FROM (SELECT k, SUM(COUNT(*)) OVER () AS n FROM {B7} GROUP BY k) c",
    f"SELECT MAX(n) AS n FROM (SELECT k, RANK() OVER (ORDER BY COUNT(*) DESC) AS n FROM {B7} GROUP BY k) c",
    f"SELECT MAX(n) AS n FROM (SELECT k, MAX(k) OVER () AS n FROM {B7} GROUP BY k) c",
    # HAVING / ORDER BY toplama, anahtar ya da (kaynakta olmayan) takma adla
    f"SELECT COUNT(*) AS n FROM (SELECT sehir, COUNT(*) AS n FROM {M} WHERE tckn IS NULL GROUP BY sehir HAVING COUNT(*) > 1) c",
    f"SELECT COUNT(*) AS n FROM (SELECT k, COUNT(*) AS n FROM {B7} GROUP BY k HAVING n > 1 AND k > 0) c",
    f"SELECT MAX(n) AS n FROM (SELECT k, COUNT(*) AS n FROM {B7} GROUP BY k ORDER BY n DESC, 1 LIMIT 3) c",
    # alt sorgu bağımsız, yalnızca anahtara bağlı ya da toplamanın içinde
    f"SELECT COUNT(*) AS n, (SELECT COUNT(*) FROM dwh.siparis s WHERE s.tutar > 0) AS m FROM {M} WHERE tckn IS NULL",
    f"SELECT COUNT(*) AS n, (SELECT COUNT(*) FROM dwh.siparis) AS m FROM {M} WHERE tckn IS NULL",
    f"SELECT MAX(n) AS n FROM (SELECT k, (SELECT COUNT(*) FROM dwh.siparis WHERE tutar > 0) AS n FROM {B7} GROUP BY k) c",
    f"SELECT MAX(n) AS n FROM (SELECT k, (SELECT COUNT(*) FROM dwh.siparis s WHERE s.musteri_id = b.k) AS n FROM {B7} GROUP BY k) c",
    f"SELECT MAX(n) AS n FROM (SELECT k, MAX((SELECT COUNT(*) FROM dwh.siparis s WHERE s.musteri_id = b.i)) AS n FROM {B7} GROUP BY k) c",
    # tekilleştirme: PII grupta sabit
    f"SELECT COUNT(*) AS n FROM (SELECT tckn, sehir FROM {M} GROUP BY tckn HAVING sehir IS NULL) c",
])
def test_grouped_queries_without_ungrouped_columns_are_accepted(dialect, sql):
    _check(sql, dialect)


# ---------- sıradan bağımsız sanılan işlemler (B-3 … B-6) ----------
S = f"({G}) t"
BOOM = "CASE i WHEN 1 THEN 1 WHEN 95 THEN ABS(-9223372036854775807 - 1) END = 1"
BIG = "CASE i WHEN 1 THEN 1e308 WHEN 2 THEN 1e308 WHEN 95 THEN -1e308 ELSE 0.0 END"
TIE = "CASE i WHEN 1 THEN 0 WHEN 95 THEN 0.0 ELSE 5 END"
ORDER_CARRIERS = {
    "sum-tasma": f"SELECT SUM({BIG}) AS s FROM {S}",
    "sum-tamsayi": f"SELECT SUM(CASE i WHEN 1 THEN 9000000000000000000 WHEN 95 THEN -9000000000000000000 ELSE 0 END) AS s FROM {S}",
    "avg-tasma": f"SELECT AVG({BIG}) AS s FROM {S}",
    "sum-pencere": f"SELECT MAX(s) AS s FROM (SELECT SUM({BIG}) OVER () AS s FROM {S}) q",
    "sum-filter": f"SELECT SUM({BIG}) FILTER (WHERE i < 100) AS s FROM {S}",
    "sum-ic-kolon": f"SELECT SUM(v) AS s FROM (SELECT {BIG} AS v FROM {S}) q",
    "sum-cte": f"WITH t AS ({G}), q AS (SELECT {BIG} AS v FROM t) SELECT SUM(v) AS s FROM q",
    "sum-carpim": f"SELECT SUM(CASE i WHEN 95 THEN -1 ELSE 1 END * 900000 * 900000 * 900000 * 900000) AS s FROM {S}",
    "sum-kesir": f"SELECT SUM(CASE i WHEN 1 THEN 0.1 WHEN 2 THEN 0.2 WHEN 95 THEN 0.3 ELSE 0 END) AS s FROM {S}",
    "sum-metin": f"SELECT SUM(CASE i WHEN 1 THEN '1e308' WHEN 95 THEN '-1e308' END) AS s FROM {S}",
    "sum-us": f"SELECT SUM(POWER(i, 200)) AS s FROM {S}",
    "sum-bolme": f"SELECT SUM(i / 1e-300) AS s FROM {S}",
    "min-tip": f"SELECT MIN({TIE}) AS s FROM {S}",
    "max-tip-ic": f"SELECT MAX(v) AS s FROM (SELECT {TIE} AS v FROM {S}) q",
    "min-harf": f"SELECT MIN(CASE i WHEN 1 THEN 'a' WHEN 95 THEN 'A' ELSE 'z' END) AS s FROM {S}",
    "min-iki-arguman": f"SELECT MIN(CASE WHEN i > 0 THEN GREATEST(5, {TIE}) END) AS s FROM {S}",
    "coalesce-nullif": f"SELECT MIN(COALESCE(NULLIF(i, 1), 95.0)) AS s FROM {S} WHERE i IN (1, 95)",
    "coalesce-left-join": f"SELECT MIN(COALESCE(y.k, 95.0)) AS s FROM {S} LEFT JOIN (SELECT musteri_id AS k FROM {M} WHERE musteri_id = 95) y ON y.k = t.i WHERE t.i IN (1, 95)",
    "full-join-using": f"SELECT MIN(k) AS s FROM (SELECT 0 AS k, i AS a FROM {S} WHERE i = 1) x FULL JOIN (SELECT 0.0 AS k, i AS b FROM {S} WHERE i = 95) y USING (k)",
    "group-rollup": f"SELECT MAX(n) AS n FROM (SELECT COUNT(*) AS n FROM (SELECT {TIE} AS v FROM {S}) p GROUP BY ROLLUP (v)) q",
    "sonsuz-sabit": f"SELECT SUM(CASE i WHEN 1 THEN 2e308 ELSE 0 END) AS s FROM {S}",
    "max-ceil": f"SELECT MAX(CEIL((i - 95) / 100.0)) AS s FROM {S} WHERE i IN (1, 95)",
    "max-round": f"SELECT MAX(ROUND((i - 95) / 1000.0, 0)) AS s FROM {S} WHERE i IN (1, 95)",
    "min-basamak": f"SELECT MIN(CASE i WHEN 1 THEN 1.0 WHEN 95 THEN 1.00 ELSE 5.0 END) AS s FROM {S}",
    "max-eksi-sifir": f"SELECT MAX((i - 1) * 1.0 * (i - 95)) AS s FROM {S}",
    "distinct-temsilci": f"SELECT MAX(LENGTH(CAST(v AS VARCHAR(9)))) AS n FROM (SELECT DISTINCT {TIE} AS v FROM {S}) q",
    "group-temsilci": f"SELECT MAX(LENGTH(CAST(v AS VARCHAR(9)))) AS n FROM (SELECT v FROM (SELECT {TIE} AS v FROM {S}) p GROUP BY v) q",
    "exists-hata": f"SELECT COUNT(*) AS n FROM dwh.siparis WHERE EXISTS (SELECT 1 FROM {S} WHERE {BOOM})",
    "exists-bolme": f"SELECT COUNT(*) AS n FROM dwh.siparis WHERE EXISTS (SELECT 1 FROM {S} WHERE i = 1 OR 1 / (i - 95) = 7)",
    "exists-cast": f"SELECT COUNT(*) AS n FROM dwh.siparis WHERE EXISTS (SELECT 1 FROM {S} WHERE i = 1 OR (i = 95 AND CAST('x' AS INTEGER) = 1))",
    "exists-ic": f"SELECT COUNT(*) AS n FROM dwh.siparis WHERE EXISTS (SELECT 1 FROM (SELECT 1 / (i - 95) AS v FROM {S}) q WHERE v = 1)",
    "in-hata": f"SELECT COUNT(*) AS n FROM dwh.siparis WHERE 1 IN (SELECT 1 / (i - 95) FROM {S})",
}


@pytest.mark.parametrize("dialect", ["sqlite", "postgres", "tsql", "oracle", "trino", "mysql"])
@pytest.mark.parametrize("name", ORDER_CARRIERS)
def test_order_carrying_expressions_are_rejected(dialect, name):
    with pytest.raises(GuardViolation, match="geliş sırası"):
        _check(ORDER_CARRIERS[name], dialect)


@pytest.mark.parametrize("sql", [
    f"SELECT COUNT(*) AS n FROM (SELECT 1 AS k FROM {S} WHERE {BOOM} LIMIT 1) q",
    f"SELECT COUNT(*) AS n FROM (SELECT k FROM (SELECT i, 1 AS k FROM {S}) p WHERE {BOOM} ORDER BY k LIMIT 1) q",
])
def test_limit_over_constant_order_must_not_fail(sql):
    with pytest.raises(GuardViolation, match="geliş sırası"):
        _check(sql)


@pytest.mark.parametrize("sql", [
    f"SELECT COUNT(*) AS n FROM dwh.siparis WHERE musteri_id = (SELECT i FROM {S})",
    f"SELECT COUNT(*) AS n FROM dwh.siparis s WHERE s.musteri_id > (SELECT t.i FROM {S} WHERE t.i <> s.siparis_id)",
    f"SELECT SUM(CASE WHEN musteri_id = (SELECT i FROM {S}) THEN 1 ELSE 0 END) AS n FROM dwh.siparis",
])
def test_sqlite_scalar_subquery_takes_the_first_row(sql):
    """SQLite çok satırlı skaler alt sorgunun ilk satırını alır; diğer motorlar hata verir."""
    with pytest.raises(GuardViolation, match="geliş sırası"):
        _check(sql, "sqlite")


D = f"SELECT m.tckn, COUNT(*) AS n, SUM(s.tutar) AS toplam, MAX(s.siparis_tarihi) AS son FROM {M} m JOIN dwh.siparis s ON s.musteri_id = m.musteri_id GROUP BY m.tckn"


@pytest.mark.parametrize("dialect", ["sqlite", "postgres", "tsql", "oracle", "trino", "mysql"])
@pytest.mark.parametrize("sql", [
    f"SELECT MAX(ROUND(toplam / n, 2)) AS en, MAX(ROUND(100.0 * n / NULLIF(n, 0), 1)) AS oran FROM ({D}) x",
    f"SELECT MAX(toplam / n) AS en, MAX(100.0 * n / NULLIF(n, 0)) AS oran, MIN(+n) AS az FROM ({D}) x",
    f"SELECT MAX(100.0 * bos / n) AS oran FROM (SELECT sehir, SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END) AS bos, COUNT(*) AS n FROM {M} GROUP BY sehir) x",
    f"SELECT MAX(n) AS n FROM (SELECT EXTRACT(YEAR FROM kayit_tarihi) AS yil, COUNT(*) AS n FROM {M} WHERE tckn IS NULL GROUP BY EXTRACT(YEAR FROM kayit_tarihi)) x",
    f"SELECT COUNT(*) AS n FROM {M} a WHERE EXISTS (SELECT 1 FROM {M} b WHERE b.tckn = a.tckn AND b.kayit_tarihi < DATE '2024-01-01')",
    f"SELECT COUNT(*) AS n FROM dwh.siparis WHERE musteri_id IN (SELECT musteri_id FROM {M} WHERE tckn IS NULL AND SUBSTR(sehir, 1, 1) = 'k')",
    f"SELECT MAX(n) AS n FROM (SELECT 1, COUNT(*) AS n FROM {M} GROUP BY tckn) x",
    f"SELECT AVG(toplam) AS ort, MAX(toplam) AS en, MIN(son) AS ilk, SUM(n) AS adet FROM ({D}) x",
    f"SELECT SUM(CASE WHEN n > 1 THEN 1 ELSE 0 END) AS tekrar, SUM(CASE WHEN n > 1 THEN n - 1 ELSE 0 END) AS fazla FROM ({D}) x",
    f"SELECT SUM(toplam * 1.18) AS kdvli, SUM(toplam / n) AS sepet, MAX(toplam / NULLIF(n, 0)) AS en FROM ({D}) x",
    f"SELECT SUM(COALESCE(toplam, 0)) AS t, MAX(COALESCE(n, 0)) AS m, AVG(CASE WHEN n > 1 THEN 1.0 ELSE 0.0 END) AS oran FROM ({D}) x",
    f"SELECT MAX(ROUND(toplam, 2)) AS m, SUM(ABS(toplam)) AS a, SUM(-toplam) AS e FROM ({D}) x",
    f"SELECT 100.0 * SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END) / COUNT(*) AS oran FROM {M}",
    f"SELECT SUM(CASE WHEN LENGTH(tckn) <> 11 THEN 1 ELSE 0 END) AS hatali, MAX(LENGTH(tckn)) AS u, MIN(kayit_tarihi) AS ilk FROM {M}",
    f"SELECT MAX(n) AS n FROM (SELECT grup, COUNT(*) AS n FROM (SELECT CASE WHEN n > 1 THEN 'tekrar' ELSE 'tek' END AS grup FROM ({D}) x) y GROUP BY grup) z",
    f"SELECT COUNT(*) AS n FROM {M} a WHERE EXISTS (SELECT 1 FROM {M} b WHERE b.tckn = a.tckn AND b.musteri_id <> a.musteri_id)",
    f"SELECT COUNT(*) AS n FROM dwh.siparis WHERE musteri_id NOT IN (SELECT MIN(musteri_id) FROM {M} GROUP BY tckn)",
    f"SELECT COUNT(*) AS n FROM dwh.siparis WHERE musteri_id IN (SELECT musteri_id FROM {M} WHERE tckn IS NULL OR LENGTH(tckn) <> 11)",
    f"SELECT COUNT(*) AS n FROM dwh.siparis WHERE musteri_id > (SELECT MAX(musteri_id) FROM {M} WHERE tckn IS NULL)",
])
def test_order_free_expressions_are_accepted(dialect, sql):
    _check(sql, dialect)


@pytest.mark.parametrize("dialect,accepted", [("sqlite", True), ("postgres", True), ("trino", True), ("oracle", True),
                                              ("tsql", False), ("mysql", False)])
def test_text_default_needs_a_case_sensitive_collation(dialect, accepted):
    """SQL Server ve MySQL varsayılan olarak 'yok' ile 'YOK'u eşit sayar: grubun adı ilk gelen satırdan seçilir."""
    sql = f"SELECT MAX(n) AS n FROM (SELECT COALESCE(sehir, 'yok') AS s, COUNT(tckn) AS n FROM {M} WHERE tckn IS NULL GROUP BY COALESCE(sehir, 'yok')) x"
    if accepted:
        _check(sql, dialect)
    else:
        with pytest.raises(GuardViolation, match="geliş sırası"):
            _check(sql, dialect)


def test_deeply_chained_expressions_stay_fast():
    chain = "".join(f", c{i} AS (SELECT x + x AS x FROM c{i - 1})" for i in range(1, 40))
    sql = f"WITH c0 AS (SELECT tckn, COUNT(*) AS x FROM {M} GROUP BY tckn){chain} SELECT MAX(x) AS m, SUM(x) AS s FROM c39"
    start = time.perf_counter()
    with pytest.raises(GuardViolation, match="geliş sırası"):
        _check(sql)
    assert time.perf_counter() - start < 5
