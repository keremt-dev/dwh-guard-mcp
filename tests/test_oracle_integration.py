"""Oracle entegrasyon testleri. ORACLE_TEST_HOST tanımlı değilse atlanır.

Tek kullanımlık test Oracle'ı gerekir (oracle-test/docker-compose.yml): tohumlama DWH ve AI_READONLY
kullanıcılarını siler. Paylaşılan / müşteri veritabanında ÇALIŞTIRMAYIN; hedef yerel (localhost)
değilse testler çalışmaz.

  .\\oracle-test\\run_oracle_test.ps1 -AcceptOracleTerms
  # ya da çalışan container'a karşı:
  $env:ORACLE_TEST_HOST="localhost"; $env:ORACLE_TEST_PORT="51521"; pytest -q -rA tests/test_oracle_integration.py
"""
import os
import sys
from pathlib import Path

import pytest

from container_common import GuardContract, Kit, load_env, load_kit_config, require_local_host

HOST = os.environ.get("ORACLE_TEST_HOST")
PORT = int(os.environ.get("ORACLE_TEST_PORT", "51521"))
pytestmark = pytest.mark.skipif(not HOST, reason="ORACLE_TEST_HOST tanımlı değil (Oracle test ortamı yok)")

ROOT = Path(__file__).resolve().parent.parent
KIT = "oracle-test"
sys.path.insert(0, str(ROOT / KIT))


@pytest.fixture(scope="module")
def kit(tmp_path_factory):
    require_local_host(HOST)
    import seed_oracle
    if os.environ.get("ORACLE_TEST_SKIP_SEED") != "1":
        info = seed_oracle.seed(HOST, PORT)
        assert info["satirlar"]["musteri"] == 500
    tmp, env = tmp_path_factory.mktemp("ora"), load_env(KIT)
    tail = f"@{HOST}:{PORT}/?service_name={seed_oracle.SERVICE}"
    ro = load_kit_config(KIT, "config.oracle-test.yaml",
                         "oracle+oracledb://ai_readonly:${AI_READONLY_PASSWORD}" + tail, tmp / "ro.jsonl", env)
    rw = load_kit_config(KIT, "config.oracle-test.yaml",
                         "oracle+oracledb://system:${ORACLE_PWD}" + tail, tmp / "rw.jsonl", env)
    return Kit(ro, rw)


@pytest.fixture()
def single_session_rw(kit):
    """Yazma yetkili (SYSTEM), havuzunda TEK oturum olan Database: PLAN_TABLE oturuma özeldir."""
    from dwh_guard.db import Database
    db = Database(kit.cfg_rw.db_url, kit.cfg_rw.session_init_sql, pool_size=1, max_overflow=0)
    yield db
    db.engine.dispose()


def _table_exists(db, name: str) -> bool:
    _, rows = db.query("SELECT COUNT(*) FROM all_tables WHERE owner = 'DWH' AND table_name = :n",
                       {"n": name.upper()}, 1)
    return rows[0][0] > 0


class TestOracle(GuardContract):
    # ---------- lehçeye özgü guard kararları, gerçek motorda ----------
    def test_rownum_and_fetch_first(self, kit):
        ok = kit.check("SELECT COUNT(*) AS n FROM dwh.musteri WHERE ROWNUM <= 5")
        assert ok["durum"] == "OK" and ok["sonuc"]["n"] == 5, ok
        ff = kit.check("SELECT COUNT(*) AS n FROM dwh.musteri FETCH FIRST 1 ROWS ONLY")
        assert ff["durum"] == "OK" and ff["sonuc"]["n"] == 500, ff
        for sql in ("SELECT musteri_id FROM dwh.musteri WHERE ROWNUM <= 5",
                    "SELECT musteri_id FROM dwh.musteri FETCH FIRST 5 ROWS ONLY"):
            assert kit.check(sql)["durum"] == "REDDEDILDI", sql

    def test_nvl(self, kit):
        ok = kit.check("SELECT MAX(NVL(tutar, 0)) AS m, SUM(NVL(tutar, 0)) AS t FROM dwh.siparis")
        assert ok["durum"] == "OK" and ok["sonuc"]["m"] > 0, ok
        for sql in ("SELECT COUNT(*) FROM dwh.musteri WHERE NVL(tckn, 'x') = 'x'",
                    "SELECT MAX(NVL(tckn, 'yok')) FROM dwh.musteri",
                    "SELECT MAX(INSTR(sehir, 'a')) FROM dwh.musteri"):
            assert kit.check(sql)["durum"] == "REDDEDILDI", sql

    def test_system_schemas_rejected(self, kit):
        for sql in ("SELECT COUNT(*) FROM sys.all_users", "SELECT COUNT(*) FROM system.help"):
            assert kit.check(sql)["durum"] == "REDDEDILDI", sql

    # ---------- validate_sql: DBMS_SQL.PARSE ----------
    def test_validate_reports_method_and_no_plan(self, kit):
        r = kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})
        assert r["derleme"] == "OK" and r["plan"] == [] and "DBMS_SQL.PARSE" in r["derleme_yontemi"], r

    def test_validate_writes_nothing_to_plan_table(self, single_session_rw):
        """DBMS_SQL.PARSE aynı oturumun PLAN_TABLE'ına satır yazmaz; kontrol olarak EXPLAIN PLAN yazar."""
        db = single_session_rw
        for sql in ("SELECT COUNT(*) FROM dwh.musteri", "DELETE FROM dwh.siparis",
                    "UPDATE dwh.siparis SET durum = 'X'"):
            db.parse_only_oracle(sql)
        with db.engine.connect() as c:
            try:
                assert c.exec_driver_sql("SELECT COUNT(*) FROM plan_table").scalar() == 0
                c.exec_driver_sql("EXPLAIN PLAN FOR SELECT COUNT(*) FROM dwh.musteri")     # kontrol
                assert c.exec_driver_sql("SELECT COUNT(*) FROM plan_table").scalar() > 0
            finally:
                c.rollback()

    def test_explain_plan_fails_in_read_only_transaction(self, single_session_rw):
        """EXPLAIN PLAN bir INSERT'tir: salt-okunur işlemde çalışmaz; DBMS_SQL.PARSE çalışır."""
        db = single_session_rw
        with db.engine.connect() as c:
            try:
                c.exec_driver_sql("SET TRANSACTION READ ONLY")
                with pytest.raises(Exception, match="ORA-01456"):
                    c.exec_driver_sql("EXPLAIN PLAN FOR SELECT COUNT(*) FROM dwh.musteri")
            finally:
                c.rollback()
        from dwh_guard.db import Database
        ro_tx = Database(db.engine.url.render_as_string(hide_password=False),
                         ["SET TRANSACTION READ ONLY"], pool_size=1, max_overflow=0)
        try:
            ro_tx.parse_only_oracle("DELETE FROM dwh.siparis")
        finally:
            ro_tx.engine.dispose()

    # ---------- DDL hiçbir yoldan çalışmaz ----------
    def test_db_layer_refuses_ddl_against_real_database(self, single_session_rw, kit):
        db = single_session_rw
        for sql in ("CREATE TABLE dwh.ddl_kanit (a NUMBER)",
                    "CREATE TABLE dwh.ddl_kanit AS SELECT sehir FROM dwh.musteri",
                    "/* x */ DROP TABLE dwh.siparis",
                    "TRUNCATE TABLE dwh.siparis"):
            with pytest.raises(ValueError, match="DDL gönderilmez"):
                db.parse_only_oracle(sql)
        assert not _table_exists(db, "ddl_kanit") and _table_exists(db, "siparis")
        assert kit.count("siparis") > 0

    def test_create_as_select_compiles_inner_query_only(self, single_session_rw, kit):
        r = kit.call("validate_sql", {"sql": "CREATE TABLE dwh.ddl_kanit AS SELECT sehir FROM dwh.musteri"},
                     rw=True)
        assert r["derleme"] == "OK" and "CREATE çalıştırılmadı" in r["derleme_notu"], r
        bad = kit.call("validate_sql", {"sql": "CREATE TABLE dwh.ddl_kanit AS SELECT olmayan FROM dwh.musteri"},
                       rw=True)
        assert bad["derleme"] == "HATA", bad
        assert not _table_exists(single_session_rw, "ddl_kanit")

    def test_control_dbms_sql_parse_would_execute_ddl(self, single_session_rw):
        """Kontrol: korumasız DBMS_SQL.PARSE DDL'i GERÇEKTEN çalıştırır (kapıların neden gerektiği).
        Yalnızca tek kullanımlık test container'ında; oluşan tablo hemen silinir."""
        from dwh_guard.db import ORACLE_PARSE_BLOCK
        db = single_session_rw
        assert not _table_exists(db, "parse_kontrol")
        with db.engine.connect() as c:
            c.exec_driver_sql(ORACLE_PARSE_BLOCK, {"stmt": "CREATE TABLE dwh.parse_kontrol (a NUMBER)"})
        try:
            assert _table_exists(db, "parse_kontrol")
        finally:
            with db.engine.connect() as c:
                c.exec_driver_sql("DROP TABLE dwh.parse_kontrol PURGE")
        assert not _table_exists(db, "parse_kontrol")
