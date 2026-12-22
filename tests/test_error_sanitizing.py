"""DB hata mesajındaki serbest metin ajana dönmez (#57). Bütün değerler sentetiktir."""
import json
import sqlite3

import pytest

from dwh_guard.config import Config
from dwh_guard.db import sanitize_error

from conftest import PII_PATTERNS
from test_server import _call

SQL = "SELECT MAX(CAST(aciklama AS INT)) AS m FROM dwh.talep WHERE sehir = 'Ankara'"

# Hücrede bulunabilecek metinler: tırnak, satır sonu, SQL'de geçen sözcükle başlama, hata metnine benzeme
VALUES = ["Ahmet Yılmaz aradı", "İzmir'de oturan Ahmet Yılmaz aradı", "Ankara'da oturan Ahmet Yılmaz", "Ankara' Ahmet Yılmaz",
          'Firma "Yılmaz Ltd" yetkilisi Ahmet', "'Ahmet' Yılmaz", "Ahmet Yılmaz'", "'Ahmet Yılmaz", "Ahmet\nYılmaz", "Ankara'da\nAhmet Yılmaz",
          "\nAhmet Yılmaz", "Ankara' to data type Ahmet", "Ahmet “Yılmaz” Bey", "x' does not exist Ahmet", "can't Ahmet Yılmaz", "can't 'Ahmet' Yılmaz",
          "Ahmet line 1:8: Yılmaz", ": Ahmet: Yılmaz"]


class Odbc(Exception):
    pass


class Trino(Exception):
    def __init__(self, message, name):
        self.message, self.error_name = message, name
        super().__init__(f'TrinoUserError(type=USER_ERROR, name={name}, message="{message}")')


def mssql(v):
    return Odbc("22018", "[22018] [Microsoft][ODBC Driver 18 for SQL Server][SQL Server]Conversion failed when converting "
                         f"the varchar value '{v}' to data type int. (245) (SQLExecDirectW)")


ENGINES = {
    "mssql": mssql,
    "mssql-kesik": lambda v: Odbc("22018", f"[22018] Conversion failed when converting the varchar value '{v}"),
    "postgres": lambda v: Exception(f'invalid input syntax for type integer: "{v}"\nLINE 1: SELECT 1\n        ^'),
    "mysql": lambda v: Exception(1292, f"Truncated incorrect DOUBLE value: '{v}'"),
    "oracle": lambda v: Exception(f"ORA-01722: unable to convert string value containing '{v}' to a number: "),
    "trino-int": lambda v: Trino(f"Cannot cast '{v}' to INT", "INVALID_CAST_ARGUMENT"),
    # io.trino.type.DateOperators / VarcharToTimestampCast: değer TIRNAKSIZ yazılır
    "trino-date": lambda v: Trino(f"Value cannot be cast to date: {v}", "INVALID_CAST_ARGUMENT"),
    "trino-timestamp": lambda v: Trino(f"line 1:8: Value cannot be cast to time with time zone: {v}", "INVALID_CAST_ARGUMENT"),
    "trino-fonksiyon": lambda v: Trino(f"Not a valid base-64 digit: {v}", "INVALID_FUNCTION_ARGUMENT"),
    "adsiz-surucu": lambda v: Exception(f"Value cannot be cast to date: {v}"),
}


@pytest.mark.parametrize("value", VALUES)
@pytest.mark.parametrize("engine", ENGINES)
def test_cell_value_never_survives(engine, value):
    out = sanitize_error(ENGINES[engine](value), SQL)
    for word in ("Ahmet", "Yılmaz", "oturan", "Firma", "Ltd", "aradı", "Bey"):
        assert word not in out, out
    assert "<gizli>" in out or value.startswith("\n"), out


@pytest.mark.parametrize("err,expected", [
    (mssql("Ahmet Yılmaz"), "[22018] [Microsoft][ODBC Driver 18 for SQL Server][SQL Server]Conversion failed when converting "
                            "the varchar value '<gizli>' to data type int. (245) (SQLExecDirectW)"),
    (Exception('invalid input syntax for type integer: "Ahmet"'), 'invalid input syntax for type integer: "<gizli>"'),
    (Trino("Cannot cast 'Ahmet' to INT", "INVALID_CAST_ARGUMENT"), "INVALID_CAST_ARGUMENT: Cannot cast '<gizli>' to INT"),
    (Trino("Value cannot be cast to date: Ahmet", "INVALID_CAST_ARGUMENT"),
     "INVALID_CAST_ARGUMENT: Value cannot be cast to date: <gizli>"),
])
def test_error_stays_explanatory(err, expected):
    assert sanitize_error(err, SQL) == expected


@pytest.mark.parametrize("message", [
    'column "aciklama" does not exist',
    'relation "dwh.talep" does not exist',
    'column "talep.sehir" must appear in the GROUP BY clause or be used in an aggregate function',
    "[42S22] [SQL Server]Invalid column name 'aciklama'. (207) (SQLExecDirectW)",
    "[42S02] [SQL Server]Invalid object name 'dwh.talep'. (208) (SQLExecDirectW)",
    "[42000] [SQL Server]Column 'dwh.talep.sehir' is invalid in the select list because it is not contained in either an "
    "aggregate function or the GROUP BY clause. (8120)",
    'ORA-00904: "TALEP"."ACIKLAMA": invalid identifier',
    'ORA-00942: table or view "DWH"."TALEP" does not exist',
    "line 1:8: Column 'aciklama' cannot be resolved",
    "Unknown column 'aciklama' in 'talep'",
    "Table 'dwh.talep' doesn't exist",
    "no such column: aciklama",
    "division by zero",
])
def test_identifiers_from_the_query_stay_readable(message):
    assert sanitize_error(Exception(message), SQL) == message


def test_known_names_and_dotted_identifiers():
    msg = 'column "dwh.talep.sehir" must appear in the GROUP BY clause'
    sql = "SELECT sehir FROM talep"                               # şema yazılmamış, varsayılan şema biliniyor
    assert sanitize_error(Exception(msg), sql, {"dwh"}) == msg
    assert "dwh" not in sanitize_error(Exception(msg), sql)
    assert "Ahmet" not in sanitize_error(Exception('value "talep.Ahmet" does not exist'), sql, {"dwh"})


def test_run_check_error_does_not_leak_cell(tmp_path, monkeypatch):
    """Uçtan uca: sürücü hatası run_check yanıtında ve denetim kaydında hücre metni bırakmaz."""
    db = tmp_path / "e.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE talep (id INTEGER, aciklama TEXT)")
    con.commit()
    con.close()
    p = tmp_path / "config.yaml"
    p.write_text(json.dumps({
        "database": {"url": f"sqlite:///{db.as_posix()}", "allowed_schemas": ["main"], "default_schema": "main",
                     "session_init_sql": []},
        "pii": {"column_patterns": PII_PATTERNS}, "audit": {"path": (tmp_path / "a.jsonl").as_posix()}}), encoding="utf-8")

    def boom(*a, **k):
        raise Trino("Value cannot be cast to date: Kanarya'nın notu", "INVALID_CAST_ARGUMENT")
    monkeypatch.setattr("dwh_guard.db.Database.execute", boom)
    r = _call(Config.load(p), "run_check", {"sql": "SELECT MAX(CAST(aciklama AS DATE)) AS m FROM talep"})
    assert r["durum"] == "HATA" and "cannot be cast to date" in r["hata"]
    assert "Kanarya" not in json.dumps(r) + (tmp_path / "a.jsonl").read_text(encoding="utf-8")
