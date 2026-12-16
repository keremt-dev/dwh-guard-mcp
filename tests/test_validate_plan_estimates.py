"""validate_sql plan çıktısı (#33): satır tahmini, maliyet ve bölüm budama sayıları ajana dönmez;
PII kolonu ile sabit değer aynı ifadedeyse plan hiç dönmez. Veritabanı gerektirmez: sahte bağlantı,
gerçek motorların EXPLAIN çıktısı biçiminde (tahminler dahil) yanıt verir.

Gerçek PostgreSQL'de aynı iddia tests/test_postgres_integration.py::test_validate_plan_hides_value_frequency.
"""
import re

import pytest

from dwh_guard.server import scrub_plan
from test_validate_compile import TSQL_URL, call, fake_db, make_cfg, showplan_responder

PG_URL = "postgresql+psycopg://ai_readonly@db.example/dwh"
MYSQL_URL = "mysql+pymysql://ai_readonly@db.example/dwh"
MYSQL_COLS = ["id", "select_type", "table", "partitions", "type", "possible_keys", "key", "key_len",
              "ref", "rows", "filtered", "Extra"]


def _literal(sql: str) -> str:
    m = re.search(r"'([^']*)'", sql)
    return m.group(1) if m else ""


def pg_responder(holder, freq: dict[str, int] | None = None):
    """PostgreSQL EXPLAIN biçimi; satır tahmini literal'e göre değişir (istatistik histogramı gibi)."""
    def responder(sql, params):
        n = (freq or {}).get(_literal(sql), 1)
        scan = "Index Scan using ix on musteri" if n < 5 else "Seq Scan on musteri"
        text = (f"Aggregate  (cost=11.25..11.26 rows=1 width=8)\n"
                f"  ->  {scan}  (cost=0.00..11.25 rows={n} width=0)\n"
                f"        Filter: (x = '{_literal(sql)}'::text)")
        return holder[0].result(["QUERY PLAN"], [(line,) for line in text.splitlines()])
    return responder


def mysql_responder(holder, freq: dict[str, int] | None = None):
    def responder(sql, params):
        n = (freq or {}).get(_literal(sql), 0)
        extra = "Using where" if n else "no matching row in const table"
        return holder[0].result(MYSQL_COLS, [(1, "SIMPLE", "musteri", None, "ALL", None, None, None, None,
                                              n, 10.0, extra)])
    return responder


def setup(tmp_path, url, make_responder, freq=None, **db_extra):
    holder: list = []
    db, eng = fake_db(make_responder(holder, freq))
    holder.append(eng)
    return make_cfg(tmp_path, url, **db_extra), db, eng


def _digits(lines):
    return [line for line in lines if re.search(r"\d", line)]


# ---------- tahminler ayıklanır ----------
def test_postgres_uses_costs_off_and_scrubs_estimates(tmp_path):
    cfg, db, eng = setup(tmp_path, PG_URL, pg_responder)
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri WHERE sehir = 'Ankara'"})
    assert eng.sent() == ["EXPLAIN (COSTS OFF) SELECT COUNT(*) FROM dwh.musteri WHERE sehir = 'Ankara'"]
    assert r["derleme"] == "OK" and "plan_notu" not in r
    # Sunucu maliyet döndürse bile (eski sürüm, özel önek) ajana gitmez
    assert r["plan"][0] == "Aggregate" and "Filter: (x = 'Ankara'::text)" in r["plan"][2], r["plan"]
    assert not any(k in line for line in r["plan"] for k in ("cost", "rows", "width")), r["plan"]


def test_mysql_drops_rows_and_filtered_columns(tmp_path):
    cfg, db, eng = setup(tmp_path, MYSQL_URL, mysql_responder, freq={"Ankara": 412})
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri WHERE sehir = 'Ankara'"})
    assert eng.sent()[0].startswith("EXPLAIN SELECT")
    assert r["derleme"] == "OK"
    assert r["plan"] == ["1 | SIMPLE | musteri | None | ALL | None | None | None | None | Using where"]


def test_custom_validate_prefix_is_scrubbed_too(tmp_path):
    """Özel önek (ör. EXPLAIN (ANALYZE false, COSTS true)) yine de tahmin döndürmez."""
    cfg, db, eng = setup(tmp_path, PG_URL, pg_responder, validate_prefix="EXPLAIN (COSTS true) ")
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri WHERE sehir = 'Ankara'"})
    assert eng.sent()[0].startswith("EXPLAIN (COSTS true) ")
    assert not _digits(r["plan"]), r["plan"]


@pytest.mark.parametrize("raw,expected", [
    ("Seq Scan on musteri  (cost=0.00..11.25 rows=412 width=8)", "Seq Scan on musteri"),
    ("Seq Scan on musteri  (cost=0.00..11.25 rows=412 width=8) (actual time=0.01..0.20 rows=400 loops=1)",
     "Seq Scan on musteri"),
    ("-> Filter: (m.sehir = 'Ankara')  (cost=50.75 rows=50)", "-> Filter: (m.sehir = 'Ankara')"),
    ("    Estimates: {rows: 412 (3.62kB), cpu: 3.62k, memory: 0B, network: 0B}", ""),
    ('      "rows_examined_per_scan": 500,', '      "rows_examined_per_scan": ?,'),
    ('        "read_cost": "1.25",', '        "read_cost": "?",'),
    ("partitionsAssigned=3", "partitionsAssigned=?"),
    ("Hash Join", "Hash Join"),
])
def test_scrub_plan_text_formats(raw, expected):
    assert scrub_plan(["QUERY PLAN"], [(raw,)]) == [expected]


def test_scrub_plan_keeps_line_limit_and_snowflake_columns():
    cols = ["step", "id", "parent", "operation", "objects", "alias", "expressions",
            "partitionsTotal", "partitionsAssigned", "bytesAssigned"]
    rows = [(1, 0, None, "TableScan", "DWH.MUSTERI", None, "SEHIR", 12, 3, 40960)]
    assert scrub_plan(cols, rows) == ["1 | 0 | None | TableScan | DWH.MUSTERI | None | SEHIR"]
    assert len(scrub_plan(["p"], [("a\nb",)] * 100, max_lines=7)) == 7


# ---------- sık geçen ve hiç geçmeyen değer aynı çıktıyı verir ----------
@pytest.mark.parametrize("url,make", [(PG_URL, pg_responder), (MYSQL_URL, mysql_responder)])
def test_frequent_and_absent_pii_value_give_identical_output(tmp_path, url, make):
    cfg, db, eng = setup(tmp_path, url, make, freq={"10000000146": 37})
    out = []
    for v in ("10000000146", "99999999990"):
        r = call(cfg, db, "validate_sql", {"sql": f"SELECT COUNT(*) FROM dwh.musteri WHERE tckn = '{v}'"})
        out.append(r)
    assert len(eng.sent()) == 2            # derleme yine yapıldı
    assert out[0] == out[1], out
    assert out[0]["derleme"] == "OK" and out[0]["plan"] == [] and "PII" in out[0]["plan_notu"]


@pytest.mark.parametrize("url,make", [(PG_URL, pg_responder), (MYSQL_URL, mysql_responder)])
def test_frequent_and_absent_non_pii_value_differ_only_in_literal(tmp_path, url, make):
    """PII olmayan kolonda plan döner ama satır tahmini taşımaz. Operatör seçimi (Index/Seq Scan)
    değere göre değişebilir; PII olmayan kolonda bu bilgi run_check'teki COUNT(*) ile zaten alınır."""
    cfg, db, _ = setup(tmp_path, url, make, freq={"Ankara": 412})
    plans = [call(cfg, db, "validate_sql",
                  {"sql": f"SELECT COUNT(*) FROM dwh.musteri WHERE sehir = '{v}'"})["plan"] for v in ("Ankara", "Yok")]
    assert not _digits([line.replace("1 | SIMPLE", "") for p in plans for line in p])
    if url == MYSQL_URL:
        # MySQL Extra sütunu ('no matching row in const table') korunur: aynı bilgiyi run_check'teki
        # COUNT(*) WHERE sehir = '...' zaten verir; PII kolonunda ise plan hiç dönmez (yukarıdaki test).
        assert plans[0] != plans[1]


# ---------- hangi ifadelerde plan dönmez ----------
WITHHELD = [
    "SELECT COUNT(*) FROM dwh.musteri WHERE tckn = '10000000146'",
    "SELECT COUNT(*) FROM dwh.musteri WHERE tckn = 10000000146",
    "SELECT COUNT(*) FROM dwh.musteri WHERE tckn IN ('1', '2')",
    "SELECT COUNT(*) FROM dwh.musteri WHERE ad LIKE 'Ay%'",
    "SELECT COUNT(*) FROM dwh.musteri WHERE dogum_tarihi > DATE '1990-01-01'",
    # literal başka yerde, karşılaştırma kolon = kolon: CTE / alt sorgu / USING ile taşınan değer
    "WITH v AS (SELECT '10000000146' AS x) SELECT COUNT(*) FROM dwh.musteri m JOIN v ON m.tckn = v.x",
    "SELECT COUNT(*) FROM dwh.musteri m JOIN (SELECT '10000000146' AS tckn) v USING (tckn)",
    "SELECT COUNT(*) FROM dwh.musteri m WHERE m.tckn IN (SELECT x FROM (VALUES ('1')) AS t(x))",
    "UPDATE dwh.musteri SET segment = 'X' WHERE tckn = '10000000146'",
    "DELETE FROM dwh.musteri WHERE telefon = '5551112233'",
]
SHOWN = [
    "SELECT COUNT(*) FROM dwh.musteri WHERE sehir = 'Ankara'",
    "SELECT COUNT(DISTINCT tckn) FROM dwh.musteri",
    "SELECT COUNT(*) FROM dwh.musteri a JOIN dwh.musteri b ON a.tckn = b.tckn",
    "INSERT INTO dwh.hedef (tckn, ad) SELECT tckn, ad FROM dwh.musteri",
]


@pytest.mark.parametrize("sql", WITHHELD)
def test_plan_withheld_when_pii_and_value_meet(tmp_path, sql):
    cfg, db, eng = setup(tmp_path, PG_URL, pg_responder)
    r = call(cfg, db, "validate_sql", {"sql": sql})
    assert len(eng.sent()) == 1, r          # derleme yapıldı
    assert r["derleme"] == "OK" and r["plan"] == [] and "plan_notu" in r, r


@pytest.mark.parametrize("sql", SHOWN)
def test_plan_shown_without_pii_value_probe(tmp_path, sql):
    cfg, db, _ = setup(tmp_path, PG_URL, pg_responder)
    r = call(cfg, db, "validate_sql", {"sql": sql})
    assert r["derleme"] == "OK" and r["plan"] and "plan_notu" not in r, r


def test_sql_server_operator_tree_withheld_for_pii_literal(tmp_path):
    """SHOWPLAN yolu tahminleri zaten atıyordu; operatör ağacı (Index Seek / Constant Scan) da
    PII + sabit birlikteyse dönmez."""
    holder: list = []
    db, eng = fake_db(showplan_responder(holder))
    holder.append(eng)
    cfg = make_cfg(tmp_path, TSQL_URL)
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri WHERE tckn = '10000000146'"})
    assert r["derleme"] == "OK" and r["plan"] == [] and "plan_notu" in r, r
    ok = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})
    assert ok["plan"] and "plan_notu" not in ok


def test_compile_error_unchanged_for_pii_literal(tmp_path):
    """Derleme hatası ayrıntısı (tablo yok vb.) PII kuralından etkilenmez."""
    db, _ = fake_db(lambda sql, params: RuntimeError('relation "dwh.olmayan" does not exist'))
    cfg = make_cfg(tmp_path, PG_URL)
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.olmayan WHERE tckn = '1'"})
    assert r["derleme"] == "HATA" and "plan_notu" not in r and "does not exist" in r["hata"], r
