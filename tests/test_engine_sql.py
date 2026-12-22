"""Veritabanına giden SQL motorun kabul ettiği ve doğru hesapladığı biçimde yazılır.

#61: Oracle'da MINUS, 19c belgelerinde olmayan EXCEPT'e çevrilmez.  #62: SQL Server'da AVG(tamsayı) ondalığı atar."""
import pytest
import sqlglot
from sqlalchemy import types as sqltypes
from sqlalchemy.dialects import mssql

from dwh_guard.guard import to_sql

from test_validate_compile import TSQL_URL, call, fake_db, make_cfg, oracle_setup

EKSIK = "SELECT COUNT(*) AS eksik FROM (SELECT musteri_id FROM dwh.siparis MINUS SELECT musteri_id FROM dwh.musteri)"


# ---------- #61: Oracle MINUS ----------
def _sent(eng):
    sql = " ".join(eng.sent())
    assert "EXCEPT" not in sql.upper(), sql
    return sql


def test_run_check_sends_minus(tmp_path):
    cfg, db, eng = oracle_setup(tmp_path)
    r = call(cfg, db, "run_check", {"sql": EKSIK})
    assert r["durum"] == "OK" and r["calistirilan_sql"] == EKSIK, r
    assert _sent(eng) == EKSIK


def test_min_rows_wrapper_sends_minus(tmp_path):
    cfg, db, eng = oracle_setup(tmp_path)
    cfg.run_check_min_rows = 5
    call(cfg, db, "run_check", {"sql": EKSIK.replace("COUNT(*)", "SUM(musteri_id)")})
    assert " MINUS " in _sent(eng) and "dwh_guard_cnt0" in _sent(eng)


@pytest.mark.parametrize("sql", [EKSIK, "INSERT INTO dwh.hedef (id) SELECT id FROM dwh.a MINUS SELECT id FROM dwh.b"])
def test_validate_sql_parses_minus(tmp_path, sql):
    cfg, db, eng = oracle_setup(tmp_path)
    assert call(cfg, db, "validate_sql", {"sql": sql})["derleme"] == "OK"
    params = " ".join(str(e) for e in eng.log)
    assert " MINUS " in params and " EXCEPT " not in params


@pytest.mark.parametrize("sql,want", [
    ("SELECT a FROM t EXCEPT SELECT a FROM u", "SELECT a FROM t MINUS SELECT a FROM u"),
    ("SELECT a FROM t MINUS ALL SELECT a FROM u", "SELECT a FROM t MINUS ALL SELECT a FROM u"),
    ("SELECT a FROM t MINUS SELECT a FROM u MINUS SELECT a FROM v", "SELECT a FROM t MINUS SELECT a FROM u MINUS SELECT a FROM v"),
    ("SELECT a FROM t INTERSECT SELECT a FROM u", "SELECT a FROM t INTERSECT SELECT a FROM u"),
    ("SELECT 'EXCEPT' AS x, \"EXCEPT\" FROM t MINUS SELECT 'EXCEPT', b FROM u",
     "SELECT 'EXCEPT' AS x, \"EXCEPT\" FROM t MINUS SELECT 'EXCEPT', b FROM u"),
])
def test_oracle_set_operators(sql, want):
    assert to_sql(sqlglot.parse_one(sql, read="oracle"), "oracle") == want


@pytest.mark.parametrize("dialect", ["postgres", "tsql", "trino", "sqlite", "snowflake"])
def test_other_dialects_keep_except(dialect):
    sql = "SELECT a FROM t EXCEPT SELECT a FROM u"
    assert to_sql(sqlglot.parse_one(sql, read=dialect), dialect) == sql


# ---------- #62: SQL Server ortalamaları ----------
def _profile(tmp_path, monkeypatch, url, col_type):
    db, eng = fake_db()

    class Insp:
        def get_table_names(self, schema=None):
            return ["siparis"]

        def get_view_names(self, schema=None):
            return []

        def get_columns(self, table, schema=None):
            return [{"name": "adet", "type": col_type}]

    monkeypatch.setattr(db, "inspector", lambda: Insp())
    names = ["satir_sayisi", "dolu_sayisi", "farkli_deger_sayisi", "x", "y", "z"]
    eng.responder = lambda sql, params: eng.result(names, [(4, 4, 2, 0, 1, 0.75)])
    assert "profil" in call(make_cfg(tmp_path, url), db, "profile_column", {"table": "siparis", "column": "adet"})
    return eng.sent()[-1]


@pytest.mark.parametrize("col_type", [mssql.INTEGER(), mssql.BIGINT(), mssql.SMALLINT(), mssql.TINYINT()], ids=str)
def test_tsql_integer_average_is_fractional(tmp_path, monkeypatch, col_type):
    assert "AVG(CAST([adet] AS FLOAT)) AS ortalama" in _profile(tmp_path, monkeypatch, TSQL_URL, col_type)


def test_tsql_length_average_is_fractional(tmp_path, monkeypatch):
    assert "AVG(CAST(LEN([adet]) AS FLOAT)) AS ort_uzunluk" in _profile(tmp_path, monkeypatch, TSQL_URL, mssql.NVARCHAR(50))


@pytest.mark.parametrize("col_type", [mssql.DECIMAL(38, 10), mssql.FLOAT()], ids=str)
def test_tsql_decimal_average_keeps_precision(tmp_path, monkeypatch, col_type):
    """AVG(DECIMAL) en az 6 ondalık basamak döndürür; FLOAT'a çevirmek hassasiyet kaybettirirdi."""
    sql = _profile(tmp_path, monkeypatch, TSQL_URL, col_type)
    assert "AVG([adet]) AS ortalama" in sql and "CAST" not in sql


@pytest.mark.parametrize("col_type", [sqltypes.Integer(), sqltypes.String()], ids=str)
def test_other_engines_need_no_cast(tmp_path, monkeypatch, col_type):
    assert "CAST" not in _profile(tmp_path, monkeypatch, "postgresql+psycopg://u@db.example/dwh", col_type)
