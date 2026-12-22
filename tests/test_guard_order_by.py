"""ORDER BY konum numarasıyla PII kolonuna göre sıralama (#56): kolon adı yazılmadan sıra/kimlik sızdırır."""
import pytest

from dwh_guard.guard import GuardViolation, SqlGuard

from conftest import PII_PATTERNS
from test_server import _call

DIALECTS = ["sqlite", "postgres", "tsql", "oracle", "trino"]
INNER = "SELECT musteri_id AS i, dogum_tarihi FROM dwh.musteri"


def _check(sql, dialect="postgres"):
    return SqlGuard(dialect, PII_PATTERNS, [], ["dwh"], "dwh").check(sql)


def _first(inner):
    return f"SELECT MAX(i) AS i FROM ({inner}) x"


def _limited(dialect, order, offset=0):
    """İlk satırı alan iç sorgu, lehçenin kendi sözdizimiyle."""
    if dialect == "tsql" and not offset:
        return _first(INNER.replace("SELECT", "SELECT TOP 1", 1) + f" ORDER BY {order}")
    if dialect in ("tsql", "oracle"):
        return _first(f"{INNER} ORDER BY {order} OFFSET {offset} ROWS FETCH NEXT 1 ROWS ONLY")
    if dialect == "trino":
        return _first(f"{INNER} ORDER BY {order} OFFSET {offset} LIMIT 1")
    return _first(f"{INNER} ORDER BY {order} LIMIT 1 OFFSET {offset}")


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("order", ["2", "2 DESC", "1, 2", "i, 2 DESC", "(2)", "dogum_tarihi"])
@pytest.mark.parametrize("offset", [0, 3])
def test_order_by_pii_is_rejected(dialect, order, offset):
    with pytest.raises(GuardViolation):
        _check(_limited(dialect, order, offset), dialect)


@pytest.mark.parametrize("dialect,sql", [
    # SQLite: konum sayılan diğer yazımlar
    *[("sqlite", _first(f"{INNER} ORDER BY {o} LIMIT 1")) for o in
      ("+2", "((2))", "0x2", "2 COLLATE NOCASE", '2 COLLATE "NOCASE"', "2 NULLS LAST")],
    # takma ad, CTE, türetilmiş tablo, birden çok katman
    ("postgres", _first("SELECT musteri_id AS i, dogum_tarihi AS d FROM dwh.musteri ORDER BY 2 LIMIT 1")),
    ("postgres", f"WITH x AS ({INNER} ORDER BY 2 LIMIT 1) SELECT MAX(i) AS i FROM x"),
    ("postgres", _first("SELECT i, d FROM (SELECT musteri_id AS i, dogum_tarihi AS d FROM dwh.musteri) y ORDER BY 2 LIMIT 1")),
    # ORDER BY parantezli sorgunun dışında
    ("postgres", _first(f"({INNER}) ORDER BY 2 LIMIT 1")),
    ("trino", _first(f"(({INNER})) ORDER BY 2 LIMIT 1")),
    # bütün kolonlara göre sıralama ve eşdeğer yan tümceler
    ("duckdb", _first("SELECT dogum_tarihi, musteri_id AS i FROM dwh.musteri ORDER BY ALL LIMIT 1")),
    ("snowflake", _first("SELECT dogum_tarihi, musteri_id AS i FROM dwh.musteri ORDER BY ALL LIMIT 1")),
    ("databricks", _first(f"{INNER} SORT BY 2 LIMIT 1")),
    ("databricks", _first(f"{INNER} CLUSTER BY 2 LIMIT 1")),
])
def test_other_spellings_are_rejected(dialect, sql):
    with pytest.raises(GuardViolation, match="ORDER BY"):
        _check(sql, dialect)


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("order", ["1", "1 DESC", "i", "musteri_id"])
def test_order_by_non_pii_is_accepted(dialect, order):
    _check(_limited(dialect, order).replace(", dogum_tarihi FROM dwh.musteri", " FROM dwh.musteri WHERE dogum_tarihi IS NOT NULL"), dialect)


@pytest.mark.parametrize("dialect,sql", [
    # PII döndürmeyen iç sorgu: konum serbest
    ("postgres", "SELECT MAX(adet) AS m FROM (SELECT sehir, COUNT(*) AS adet FROM dwh.musteri GROUP BY 1 ORDER BY 2 DESC LIMIT 3) x"),
    # PII'nin yalnızca uzunluğu ya da sayısı döner
    ("postgres", "SELECT MAX(n) AS m FROM (SELECT sehir, COUNT(tckn) AS n FROM dwh.musteri GROUP BY sehir ORDER BY 2 LIMIT 3) x"),
    ("postgres", "SELECT MAX(u) AS m FROM (SELECT musteri_id, LENGTH(tckn) AS u FROM dwh.musteri ORDER BY 2, 1 LIMIT 3) x"),
    # en çok tekrar eden kimliklerin sayıları
    ("postgres", "SELECT MAX(n) AS m FROM (SELECT COUNT(*) AS n FROM dwh.musteri GROUP BY tckn ORDER BY 1 DESC LIMIT 5) x"),
    # pencere içindeki sabit konum değildir
    ("tsql", "SELECT MAX(r) AS m FROM (SELECT tckn, ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY (SELECT NULL)) AS r FROM dwh.musteri) x"),
    ("postgres", "SELECT MAX(r) AS m FROM (SELECT tckn, ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY 1) AS r FROM dwh.musteri) x"),
    ("tsql", "SELECT COUNT(*) AS n FROM (SELECT 1 AS bir FROM dwh.musteri WHERE dogum_tarihi IS NOT NULL ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY) x"),
])
def test_legitimate_order_by_is_accepted(dialect, sql):
    _check(sql, dialect)


@pytest.mark.parametrize("order", ["2", "2 DESC", "(2)", "+2", "0x2"])
def test_run_check_does_not_reveal_oldest_customer(cfg, order):
    r = _call(cfg, "run_check", {"sql": "SELECT MAX(i) AS i FROM (SELECT musteri_id AS i, dogum_tarihi FROM musteri "
                                        f"ORDER BY {order} LIMIT 1)"})
    assert r["durum"] == "REDDEDILDI" and "sonuc" not in r
