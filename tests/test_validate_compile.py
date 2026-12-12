"""validate_sql'in SQL Server (SHOWPLAN) ve Oracle (DBMS_SQL.PARSE) yolları: veritabanı ve sürücü
gerektirmeyen testler. Sahte bağlantı, sunucuya gönderilen HER ifadeyi sırasıyla kaydeder.

Kanıtlananlar:
  - SQL Server: SET SHOWPLAN_XML ON -> ifade -> SET SHOWPLAN_XML OFF sırası; ifade ya da ON hata verse
    de OFF gönderilir; OFF gönderilemezse bağlantı havuza dönmez. Ayrıca gerçek bir bağlantı havuzunda
    (SQLite, oturum boyunca kalıcı PRAGMA ile) ayarın sonraki sorguya sızmadığı gösterilir.
  - Oracle: yalnızca DBMS_SQL.PARSE bloğu gönderilir (EXPLAIN PLAN / PLAN_TABLE yok).
  - DDL hiçbir yoldan veritabanına ulaşmaz (AST denetimi + db katmanındaki anahtar sözcük kapısı).
  - validate_prefix, desteklenmeyen lehçe ve sürücüsüz kurulum davranışı değişmedi.
"""
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import anyio
import pytest
from mcp import Client
from sqlalchemy import event

from conftest import PII_PATTERNS
from dwh_guard.audit import AuditLog
from dwh_guard.config import Config
from dwh_guard.db import (COMPILE_ONLY_KEYWORDS, ORACLE_PARSE_BLOCK, ORACLE_PARSE_MAX_BYTES,
                          TSQL_SHOWPLAN_OFF, TSQL_SHOWPLAN_ON, Database, first_keyword, sanitize_error)
from dwh_guard.server import build_server, summarize_showplan

ROOT = Path(__file__).resolve().parent.parent

SHOWPLAN_XML = (
    '<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan" Version="1.539">'
    '<BatchSequence><Batch><Statements>'
    '<StmtSimple StatementText="SELECT COUNT(*) FROM dwh.musteri" StatementId="1" StatementType="SELECT" '
    'StatementSubTreeCost="0.0047" StatementEstRows="1"><QueryPlan>'
    '<RelOp NodeId="0" PhysicalOp="Compute Scalar" LogicalOp="Compute Scalar" EstimateRows="1"><ComputeScalar>'
    '<RelOp NodeId="1" PhysicalOp="Stream Aggregate" LogicalOp="Aggregate" EstimateRows="1"><StreamAggregate>'
    '<RelOp NodeId="2" PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan" EstimateRows="487">'
    '<IndexScan/></RelOp></StreamAggregate></RelOp></ComputeScalar></RelOp>'
    '</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>')


# ---------- sahte bağlantı ----------
class FakeResult:
    def __init__(self, log, cols=(), rows=()):
        self._log, self._cols, self._rows = log, list(cols), list(rows)
        self.returns_rows = bool(self._cols)

    def keys(self):
        return self._cols

    def fetchmany(self, n):
        return self._rows[:n]

    def close(self):
        self._log.append(("close_result",))


class FakeConn:
    def __init__(self, eng):
        self.eng = eng

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.eng.log.append(("close",))
        return False

    def exec_driver_sql(self, sql, params=None, execution_options=None):
        self.eng.log.append(("exec", sql, params))
        self.eng.options.append((sql, execution_options))
        r = self.eng.responder(sql, params) if self.eng.responder else None
        if isinstance(r, BaseException):
            raise r
        return r if r is not None else FakeResult(self.eng.log)

    def rollback(self):
        self.eng.log.append(("rollback",))

    def invalidate(self):
        self.eng.log.append(("invalidate",))


class FakeEngine:
    """SQLAlchemy Engine yerine geçer; gönderilen her şeyi `log` içinde tutar."""

    def __init__(self, responder=None):
        self.log: list[tuple] = []
        self.options: list[tuple] = []
        self.responder = responder

    def connect(self):
        self.log.append(("connect",))
        return FakeConn(self)

    def sent(self) -> list[str]:
        return [e[1] for e in self.log if e[0] == "exec"]

    def result(self, cols=(), rows=()):
        return FakeResult(self.log, cols, rows)


def fake_db(responder=None, session_init=()) -> tuple[Database, FakeEngine]:
    db = Database("sqlite://", list(session_init))
    eng = FakeEngine(responder)
    db.engine = eng
    return db, eng


def make_cfg(tmp_path, url: str, **db_extra) -> Config:
    p = tmp_path / "c.yaml"
    p.write_text(json.dumps({
        "database": {"url": url, "allowed_schemas": ["dwh"], "default_schema": "dwh", **db_extra},
        "pii": {"column_patterns": PII_PATTERNS}, "audit": {"path": "a.jsonl"},
    }), encoding="utf-8")
    return Config.load(p)


def call(cfg, db, name, args):
    server = build_server(cfg, db=db, audit=AuditLog(cfg.audit_log))

    async def go():
        async with Client(server) as c:
            r = await c.call_tool(name, args)
            assert not r.is_error, r
            sc = r.structured_content
            if sc is not None:
                return sc.get("result", sc) if set(sc) == {"result"} else sc
            return json.loads(r.content[0].text)

    return anyio.run(go)


TSQL_URL = "mssql+pyodbc://ai_readonly@db.example/dwh?driver=ODBC+Driver+18+for+SQL+Server"
ORACLE_URL = "oracle+oracledb://ai_readonly@db.example:1521/?service_name=DWH"


class OdbcError(Exception):
    """pyodbc hata biçimi: args = (SQLSTATE, mesaj)."""


def showplan_responder(eng_holder, fail=None):
    """ON/OFF için boş, ifade için tek hücrelik XML plan döner. fail: {ifade_öneki: istisna}."""
    def responder(sql, params):
        for prefix, err in (fail or {}).items():
            if sql.startswith(prefix):
                return err
        if sql.startswith("SET "):
            return None
        return eng_holder[0].result(["Microsoft SQL Server 2005 XML Showplan"], [(SHOWPLAN_XML,)])
    return responder


def tsql_setup(tmp_path, fail=None, session_init=()):
    holder: list = []
    db, eng = fake_db(showplan_responder(holder, fail), session_init)
    holder.append(eng)
    return make_cfg(tmp_path, TSQL_URL), db, eng


# ---------- SQL Server: ifade sırası ve ayarın geri alınması ----------
def test_tsql_statement_order_and_plan(tmp_path):
    cfg, db, eng = tsql_setup(tmp_path)
    assert cfg.dialect == "tsql"
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})
    assert eng.sent() == [TSQL_SHOWPLAN_ON, "SELECT COUNT(*) FROM dwh.musteri", TSQL_SHOWPLAN_OFF]
    kinds = [e[0] for e in eng.log]
    # imleç OFF'tan önce kapanır; OFF'tan sonra rollback; bağlantı atılmaz
    assert kinds == ["connect", "exec", "exec", "close_result", "exec", "rollback", "close"]
    assert r["derleme"] == "OK" and r["run_check_uyumlu"] is True
    assert "SHOWPLAN" in r["derleme_yontemi"]
    assert r["plan"] == ["SELECT", "  Compute Scalar", "    Stream Aggregate (Aggregate)",
                         "      Clustered Index Scan"]


def test_tsql_plan_summary_drops_row_estimates():
    lines = summarize_showplan(SHOWPLAN_XML)
    assert not any(ch.isdigit() for line in lines for ch in line), lines
    assert summarize_showplan("") == [] and summarize_showplan("plan değil") == []
    assert len(summarize_showplan(SHOWPLAN_XML * 50, max_lines=10)) == 10


def test_tsql_session_init_runs_before_showplan(tmp_path):
    cfg, db, eng = tsql_setup(tmp_path, session_init=["SET LOCK_TIMEOUT 5000"])
    call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})
    assert eng.sent() == ["SET LOCK_TIMEOUT 5000", TSQL_SHOWPLAN_ON, "SELECT COUNT(*) FROM dwh.musteri",
                          TSQL_SHOWPLAN_OFF]


def test_tsql_setting_reset_when_statement_fails(tmp_path):
    err = OdbcError("42S02", "[42S02] [Microsoft][ODBC Driver 18 for SQL Server][SQL Server]"
                             "Invalid object name 'dwh.olmayan'. (208) (SQLExecDirectW)")
    cfg, db, eng = tsql_setup(tmp_path, fail={"SELECT": err})
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.olmayan"})
    assert eng.sent() == [TSQL_SHOWPLAN_ON, "SELECT COUNT(*) FROM dwh.olmayan", TSQL_SHOWPLAN_OFF]
    assert ("rollback",) in eng.log and ("invalidate",) not in eng.log
    assert r["derleme"] == "HATA" and "Invalid object name 'dwh.olmayan'" in r["hata"], r


def test_tsql_statement_not_sent_when_showplan_cannot_be_enabled(tmp_path):
    """SHOWPLAN açılamadıysa ifade GÖNDERİLMEZ (yoksa gerçekten çalışırdı); OFF yine de denenir."""
    err = OdbcError("42000", "[42000] [Microsoft][SQL Server]SHOWPLAN permission denied in database 'dwh'. (262)")
    cfg, db, eng = tsql_setup(tmp_path, fail={TSQL_SHOWPLAN_ON: err})
    r = call(cfg, db, "validate_sql", {"sql": "DELETE FROM dwh.siparis"})
    assert eng.sent() == [TSQL_SHOWPLAN_ON, TSQL_SHOWPLAN_OFF]
    assert r["derleme"] == "HATA" and "SHOWPLAN permission denied" in r["hata"], r


def test_tsql_connection_discarded_when_setting_cannot_be_reset(tmp_path):
    """OFF gönderilemezse bağlantı invalidate edilir: SHOWPLAN açık bir bağlantı havuza dönmez."""
    cfg, db, eng = tsql_setup(tmp_path, fail={TSQL_SHOWPLAN_OFF: OdbcError("08S01", "Communication link failure")})
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})
    assert eng.sent()[-1] == TSQL_SHOWPLAN_OFF
    assert [e[0] for e in eng.log][-2:] == ["invalidate", "close"]
    assert ("rollback",) not in eng.log
    assert r["derleme"] == "OK"        # derleme sonucu geçerli; yalnızca bağlantı atıldı


def test_tsql_connection_discarded_on_interrupt_during_reset():
    db, eng = fake_db(lambda sql, p: KeyboardInterrupt() if sql == "OFF" else None)
    with pytest.raises(KeyboardInterrupt):
        db.execute_with_session_setting("ON", "OFF", "SELECT 1", 5)
    assert ("invalidate",) in eng.log


def test_tsql_no_reset_needed_when_session_init_fails():
    db, eng = fake_db(lambda sql, p: RuntimeError("init") if sql == "INIT" else None, session_init=["INIT"])
    with pytest.raises(RuntimeError):
        db.execute_with_session_setting("ON", "OFF", "SELECT 1", 5)
    assert eng.sent() == ["INIT"] and ("rollback",) in eng.log


def test_tsql_dml_compiled_between_on_and_off(tmp_path):
    cfg, db, eng = tsql_setup(tmp_path)
    sql = "INSERT INTO dwh.siparis (siparis_id) SELECT siparis_id + 1 FROM dwh.siparis"
    r = call(cfg, db, "validate_sql", {"sql": sql})
    assert eng.sent() == [TSQL_SHOWPLAN_ON, sql, TSQL_SHOWPLAN_OFF]
    assert r["derleme"] == "OK" and r["run_check_uyumlu"] is False and r["ifade_turu"] == "Insert"


# ---------- gerçek bağlantı havuzunda sızıntı testi (SQLite + oturum boyunca kalıcı PRAGMA) ----------
@pytest.fixture()
def pooled(tmp_path):
    """Dosya tabanlı SQLite: SQLAlchemy QueuePool kullanır, art arda çağrılar AYNI bağlantıyı alır.
    `PRAGMA query_only`, SQL Server'ın SET SHOWPLAN_XML'i gibi bağlantı boyunca kalıcıdır."""
    path = tmp_path / "pool.db"
    sqlite3.connect(path).close()
    db = Database(f"sqlite:///{path.as_posix()}", [])
    checkouts: list = []
    event.listen(db.engine, "checkout", lambda dbapi_con, rec, proxy: checkouts.append(dbapi_con))
    yield db, checkouts
    db.engine.dispose()


def test_control_persistent_setting_leaks_without_reset(pooled):
    """Kontrol: ayar geri alınmazsa havuzdaki bağlantıda KALIR (testin sızıntıyı yakalayabildiğini gösterir)."""
    db, checkouts = pooled
    with db.engine.connect() as conn:
        conn.exec_driver_sql("PRAGMA query_only = ON")
    assert db.execute("PRAGMA query_only", 1)[1] == [(1,)]
    assert checkouts[0] is checkouts[1]


def test_session_setting_does_not_leak_into_pool(pooled):
    db, checkouts = pooled
    # ifade çalışırken ayar gerçekten açık
    assert db.execute_with_session_setting(
        "PRAGMA query_only = ON", "PRAGMA query_only = OFF", "PRAGMA query_only", 5)[1] == [(1,)]
    # aynı bağlantı sonraki sorguya verildiğinde ayar kapalı
    assert db.execute("PRAGMA query_only", 1)[1] == [(0,)]
    assert checkouts[0] is checkouts[1]


def test_session_setting_does_not_leak_when_statement_fails(pooled):
    db, checkouts = pooled
    with pytest.raises(Exception, match="olmayan_tablo"):
        db.execute_with_session_setting(
            "PRAGMA query_only = ON", "PRAGMA query_only = OFF", "SELECT * FROM olmayan_tablo", 5)
    assert db.execute("PRAGMA query_only", 1)[1] == [(0,)]
    assert checkouts[0] is checkouts[1]


def test_connection_leaves_pool_when_setting_cannot_be_reset(pooled):
    """Geri alma ifadesi başarısız: ayarı açık kalan bağlantı havuza dönmez, sonraki sorgu YENİ bağlantı alır."""
    db, checkouts = pooled
    cols, rows = db.execute_with_session_setting(
        "PRAGMA query_only = ON", "BU GECERLI BIR IFADE DEGIL", "PRAGMA query_only", 5)
    assert rows == [(1,)]
    assert db.execute("PRAGMA query_only", 1)[1] == [(0,)]
    assert checkouts[0] is not checkouts[1]


# ---------- Oracle: yalnızca DBMS_SQL.PARSE ----------
def oracle_setup(tmp_path, responder=None, session_init=(), **db_extra):
    db, eng = fake_db(responder, session_init)
    return make_cfg(tmp_path, ORACLE_URL, **db_extra), db, eng


def test_oracle_parse_only_statement_order(tmp_path):
    cfg, db, eng = oracle_setup(tmp_path, session_init=["ALTER SESSION SET CURRENT_SCHEMA = DWH"])
    assert cfg.dialect == "oracle"
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})
    execs = [e for e in eng.log if e[0] == "exec"]
    assert execs == [("exec", "ALTER SESSION SET CURRENT_SCHEMA = DWH", None),
                     ("exec", ORACLE_PARSE_BLOCK, {"stmt": "SELECT COUNT(*) FROM dwh.musteri"})]
    assert [e[0] for e in eng.log][-2:] == ["rollback", "close"]
    assert r["derleme"] == "OK" and r["plan"] == [] and "DBMS_SQL.PARSE" in r["derleme_yontemi"]


def test_oracle_block_parses_without_executing_or_writing():
    """Blok yalnızca PARSE çağırır: EXECUTE yok, EXPLAIN PLAN / PLAN_TABLE yok; ifade bağlama değişkeni."""
    up = ORACLE_PARSE_BLOCK.upper()
    assert "DBMS_SQL.PARSE(C, :STMT, DBMS_SQL.NATIVE)" in up
    for forbidden in ("DBMS_SQL.EXECUTE", "EXECUTE IMMEDIATE", "EXPLAIN", "PLAN_TABLE", "||", "COMMIT"):
        assert forbidden not in up
    assert up.count("DBMS_SQL.CLOSE_CURSOR") == 2      # başarıda ve hatada imleç kapanır


def test_oracle_compile_error_reported(tmp_path):
    err = Exception('ORA-00904: "OLMAYAN_KOLON": invalid identifier\n'
                    'ORA-06512: at "SYS.DBMS_SQL", line 1134\nORA-06512: at line 6')
    cfg, db, eng = oracle_setup(tmp_path, lambda sql, p: err if sql == ORACLE_PARSE_BLOCK else None)
    r = call(cfg, db, "validate_sql", {"sql": "SELECT olmayan_kolon FROM dwh.musteri"})
    assert r["derleme"] == "HATA" and "OLMAYAN_KOLON" in r["hata"] and "ORA-06512" not in r["hata"], r
    assert ("rollback",) in eng.log


def test_oracle_dml_is_parsed_not_executed(tmp_path):
    cfg, db, eng = oracle_setup(tmp_path)
    sql = "DELETE FROM dwh.siparis WHERE durum = 'IPTAL'"
    r = call(cfg, db, "validate_sql", {"sql": sql})
    assert eng.sent() == [ORACLE_PARSE_BLOCK]          # DELETE'in kendisi asla doğrudan gönderilmez
    assert [e[2] for e in eng.log if e[0] == "exec"] == [{"stmt": sql}]
    assert r["derleme"] == "OK" and r["ifade_turu"] == "Delete"


# ---------- DDL hiçbir yoldan veritabanına ulaşmaz ----------
PURE_DDL = [
    "CREATE TABLE dwh.x (a INT)",
    "CREATE INDEX i ON dwh.musteri (sehir)",
    "DROP TABLE dwh.musteri",
    "TRUNCATE TABLE dwh.musteri",
    "ALTER TABLE dwh.musteri ADD x INT",
    "GRANT SELECT ON dwh.musteri TO PUBLIC",
    "COMMENT ON TABLE dwh.musteri IS 'x'",
    "CREATE TABLE dwh.x AS (SELECT sehir FROM dwh.musteri)",
    "SELECT COUNT(*) FROM dwh.musteri; DROP TABLE dwh.musteri",
    "COMMIT",
]
ORACLE_ONLY_DDL = [
    "RENAME musteri TO x",
    "CREATE USER x IDENTIFIED BY y",
    "ALTER SESSION SET CURRENT_SCHEMA = SYS",
    "PURGE RECYCLEBIN",
    "ANALYZE TABLE dwh.musteri COMPUTE STATISTICS",
    "CALL p()",
    "EXPLAIN PLAN FOR SELECT 1 FROM dual",
    "BEGIN EXECUTE IMMEDIATE 'DROP TABLE dwh.musteri'; END;",
    "LOCK TABLE dwh.musteri IN EXCLUSIVE MODE",
    "FLASHBACK TABLE dwh.musteri TO BEFORE DROP",
]
TSQL_ONLY_DDL = [
    "SELECT sehir INTO dwh.x FROM dwh.musteri",
    "SET SHOWPLAN_XML OFF",
    "EXEC sp_who",
    "UPDATE STATISTICS dwh.musteri",
    "CREATE PROCEDURE p AS SELECT 1",
    "INSERT INTO dwh.t EXEC sp_who",
]
CREATE_AS_SELECT = [
    "CREATE TABLE dwh.x AS SELECT sehir FROM dwh.musteri",
    "CREATE VIEW dwh.v AS SELECT sehir FROM dwh.musteri",
]


def _assert_nothing_compiled(r, eng):
    assert eng.log == [], eng.log                      # bağlantı bile açılmadı
    assert r.get("durum") == "REDDEDILDI" or r.get("sozdizimi") == "HATA" or "doğrulanmaz" in r.get("derleme", ""), r


@pytest.mark.parametrize("sql", PURE_DDL + ORACLE_ONLY_DDL)
def test_oracle_ddl_never_reaches_database(tmp_path, sql):
    cfg, db, eng = oracle_setup(tmp_path)
    _assert_nothing_compiled(call(cfg, db, "validate_sql", {"sql": sql}), eng)


@pytest.mark.parametrize("sql", PURE_DDL + TSQL_ONLY_DDL)
def test_tsql_ddl_never_reaches_database(tmp_path, sql):
    cfg, db, eng = tsql_setup(tmp_path)
    _assert_nothing_compiled(call(cfg, db, "validate_sql", {"sql": sql}), eng)


@pytest.mark.parametrize("sql", CREATE_AS_SELECT + ["CREATE MATERIALIZED VIEW dwh.mv AS SELECT sehir FROM dwh.musteri"])
def test_oracle_create_as_select_compiles_only_inner_query(tmp_path, sql):
    cfg, db, eng = oracle_setup(tmp_path)
    r = call(cfg, db, "validate_sql", {"sql": sql})
    execs = [e for e in eng.log if e[0] == "exec"]
    assert execs == [("exec", ORACLE_PARSE_BLOCK, {"stmt": "SELECT sehir FROM dwh.musteri"})]
    assert r["derleme"] == "OK" and "CREATE çalıştırılmadı" in r["derleme_notu"] and r["ifade_turu"] == "Create"


@pytest.mark.parametrize("sql", CREATE_AS_SELECT)
def test_tsql_create_as_select_compiles_only_inner_query(tmp_path, sql):
    cfg, db, eng = tsql_setup(tmp_path)
    r = call(cfg, db, "validate_sql", {"sql": sql})
    assert eng.sent() == [TSQL_SHOWPLAN_ON, "SELECT sehir FROM dwh.musteri", TSQL_SHOWPLAN_OFF]
    assert r["derleme"] == "OK" and "CREATE çalıştırılmadı" in r["derleme_notu"]


DB_LAYER_REFUSED = PURE_DDL[:8] + ORACLE_ONLY_DDL + TSQL_ONLY_DDL[1:5] + CREATE_AS_SELECT + [
    "/* yorum */ DROP TABLE dwh.musteri",
    "-- yorum\nTRUNCATE TABLE dwh.musteri",
    "  (  CREATE TABLE dwh.x (a INT))",
    "/* SELECT */ -- SELECT\n ALTER TABLE dwh.musteri ADD x INT",
    "",
    ";",
]


@pytest.mark.parametrize("sql", DB_LAYER_REFUSED)
def test_db_layer_refuses_non_dml_independently_of_ast_checks(sql):
    """İkinci kapı: sunucudaki AST denetimi atlansa bile db katmanı SELECT/DML dışını göndermez."""
    for method in ("parse_only_oracle", "showplan_tsql"):
        db, eng = fake_db()
        with pytest.raises(ValueError, match="DDL gönderilmez"):
            getattr(db, method)(sql)
        assert eng.log == []


@pytest.mark.parametrize("sql,kw", [
    ("SELECT 1 FROM dual", "SELECT"),
    ("  with d AS (SELECT 1 FROM dual) SELECT COUNT(*) FROM d", "WITH"),
    ("/* c */ SELECT /*+ FULL(m) */ COUNT(*) FROM dwh.musteri m /* x */", "SELECT"),
    ("((SELECT 1 FROM dual))", "SELECT"),
    ("-- a\n-- b\nMERGE INTO dwh.t USING dwh.s ON (1 = 1) WHEN MATCHED THEN UPDATE SET a = 1", "MERGE"),
    ("insert into dwh.t (a) select 1 from dual", "INSERT"),
    ("UPDATE dwh.t SET a = 1", "UPDATE"),
    ("DELETE FROM dwh.t", "DELETE"),
])
def test_first_keyword_accepts_select_and_dml(sql, kw):
    assert first_keyword(sql) == kw and kw in COMPILE_ONLY_KEYWORDS
    db, eng = fake_db()
    db.parse_only_oracle(sql)
    assert [e[2] for e in eng.log if e[0] == "exec"] == [{"stmt": sql}]


def test_oracle_statement_longer_than_bind_limit_is_refused():
    db, eng = fake_db()
    sql = "SELECT COUNT(*) FROM dwh.musteri WHERE sehir IN (" + ", ".join(["'x'"] * 8000) + ")"
    assert len(sql) > ORACLE_PARSE_MAX_BYTES
    with pytest.raises(ValueError, match="uzun"):
        db.parse_only_oracle(sql)
    assert eng.log == []


# ---------- mevcut davranış bozulmadı ----------
def test_unsupported_dialect_keeps_previous_message(tmp_path):
    db, eng = fake_db()
    cfg = make_cfg(tmp_path, "bigquery://proje/veri_kumesi")
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})
    assert r["derleme"] == "bigquery için EXPLAIN desteklenmiyor (prototip)." and r["sozdizimi"] == "OK"
    assert eng.log == []


@pytest.mark.parametrize("url,prefix", [(ORACLE_URL, "EXPLAIN PLAN FOR "), (TSQL_URL, "OZEL ONEK ")])
def test_validate_prefix_still_overrides_dialect_default(tmp_path, url, prefix):
    """database.validate_prefix verilmişse eskisi gibi önek + ifade gönderilir (kullanıcının seçimi)."""
    db, eng = fake_db()
    cfg = make_cfg(tmp_path, url, validate_prefix=prefix)
    r = call(cfg, db, "validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})
    assert eng.sent() == [prefix + "SELECT COUNT(*) FROM dwh.musteri"]
    assert r["derleme"] == "OK" and "derleme_yontemi" not in r


def test_explain_dialects_unchanged(cfg):
    """SQLite yolu (EXPLAIN öneki) aynı: yeni alanlar eklenmedi."""
    from test_server import _call
    r = _call(cfg, "validate_sql", {"sql": "SELECT COUNT(*) FROM siparis"})
    assert r["derleme"] == "OK" and r["plan"] and "derleme_yontemi" not in r and "derleme_notu" not in r


def test_importing_server_does_not_need_database_drivers():
    """Sürücü kurulu olmasa da paket yüklenir; pyodbc/oracledb/psycopg yalnızca create_engine ile gelir."""
    code = ("import sys, dwh_guard.server, dwh_guard.db; "
            "bad = {'pyodbc', 'oracledb', 'cx_Oracle', 'psycopg', 'psycopg2', 'pymssql'} & set(sys.modules); "
            "assert not bad, bad")
    subprocess.run([sys.executable, "-c", code], cwd=ROOT, check=True)


def test_tsql_and_oracle_servers_build_without_drivers(tmp_path):
    """Config yüklenir ve araçlar sahte bağlantıyla çalışır; sürücü içe aktarılmaz."""
    for url in (TSQL_URL, ORACLE_URL):
        db, eng = fake_db()
        cfg = make_cfg(tmp_path, url)
        r = call(cfg, db, "validate_sql", {"sql": "SELECT FROM"})
        assert r["sozdizimi"] == "HATA" or r.get("durum") == "REDDEDILDI"
        assert eng.log == []


# ---------- Oracle: tırnaklı adlar gerçek yazımıyla ----------
def test_denormalize_only_changes_names_on_uppercasing_databases():
    """Oracle tırnaksız adları büyük harfle saklar, SQLAlchemy küçük harfle bildirir. Araçlar adı
    tırnak içinde yazdığı için geri çevrilir; yoksa "dwh"."musteri" aranır (ORA-00942; Oracle
    container testinde bulundu). Karma harfli (tırnakla oluşturulmuş) adlar ve diğer lehçeler değişmez."""
    from sqlalchemy.dialects import mssql, oracle, postgresql

    def db_for(dialect):
        db, eng = fake_db()
        eng.dialect = dialect
        return db

    ora = db_for(oracle.dialect())
    assert [ora.denormalize(n) for n in ("musteri", "dwh", "MUSTERI", "Urun", None)] == [
        "MUSTERI", "DWH", "MUSTERI", "Urun", None]
    for other in (db_for(postgresql.dialect()), db_for(mssql.dialect()), fake_db()[0],
                  Database("sqlite://", [])):
        assert [other.denormalize(n) for n in ("musteri", "Urun", "DWH", None)] == ["musteri", "Urun", "DWH", None]


# ---------- '%' içeren SQL (LIKE) ----------
def test_raw_sql_is_sent_without_parameter_list():
    """Parametresiz SQL sürücüye parametre listesi OLMADAN gider: psycopg/MySQL sürücüleri parametre
    listesi görünce LIKE 'a%' içindeki '%' işaretini yer tutucu sayıp hata verir (PostgreSQL
    container testinde bulundu). Bağlama değişkenli Oracle bloğu bu seçenekle gönderilmez."""
    like = "SELECT COUNT(*) AS n FROM dwh.musteri WHERE sehir LIKE 'a%'"
    db, eng = fake_db(session_init=["SET x = '%'"])
    eng.responder = lambda sql, p: eng.result(["n"], [(1,)]) if sql.startswith("SELECT") else None
    assert db.execute(like, 1)[1] == [(1,)]
    db.showplan_tsql(like)
    assert len(eng.options) == 6 and all(o == {"no_parameters": True} for _, o in eng.options), eng.options
    db2, eng2 = fake_db()
    db2.parse_only_oracle(like)
    assert eng2.options == [(ORACLE_PARSE_BLOCK, None)] and eng2.log[1][2] == {"stmt": like}


def test_like_with_percent_runs_end_to_end(cfg):
    from test_server import _call
    r = _call(cfg, "run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri WHERE sehir LIKE 'Ank%'"})
    assert r["durum"] == "OK" and r["sonuc"]["n"] > 0, r


# ---------- hata mesajı temizleme ----------
def test_sanitize_error_reads_pyodbc_message():
    sql = "SELECT olmayan_kolon FROM dwh.musteri"
    e = OdbcError("42S22", "[42S22] [Microsoft][ODBC Driver 18 for SQL Server][SQL Server]"
                           "Invalid column name 'olmayan_kolon'. (207) (SQLExecDirectW)")
    assert "Invalid column name 'olmayan_kolon'" in sanitize_error(e, sql)
    # veri içerebilecek tırnaklı değerler yine gizlenir
    leak = OdbcError("22018", "[22018] Conversion failed when converting the varchar value 'Ahmet' to data type int.")
    out = sanitize_error(leak, sql)
    assert "Ahmet" not in out and "<gizli>" in out
    # iki öğeli ama SQLSTATE olmayan demetler eski yoldan geçer
    assert "<gizli>" in sanitize_error(Exception("bir", "iki 'Ahmet'"), sql)
