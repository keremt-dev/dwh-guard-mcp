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

from container_common import GuardContract, Kit, assert_value_errors_are_masked, load_env, load_kit_config, permission_items, require_local_host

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


@pytest.fixture()
def raw_ro(kit):
    """Guard'sız, salt-okunur (AI_READONLY) bağlantı: "guard olmasaydı ne olurdu" kontrol sorguları."""
    from dwh_guard.db import Database
    db = Database(kit.cfg.db_url, kit.cfg.session_init_sql, pool_size=1, max_overflow=0)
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

    # ---------- Oracle'a özgü guard kuralları: her biri guard'sız kontrol sorgusuyla birlikte ----------
    def test_package_functions_run_without_guard_but_are_rejected(self, kit, raw_ro):
        """Kontrol: salt-okunur kullanıcı paket fonksiyonlarını çalıştırabiliyor (EXECUTE PUBLIC'te);
        DBMS_XMLGEN.GETXML metin olarak verilen sorguyu çalıştırıp sonucu döndürüyor."""
        assert 1 <= raw_ro.execute("SELECT DBMS_RANDOM.VALUE(1, 2) FROM dual", 1)[1][0][0] <= 2
        xml = raw_ro.execute(
            "SELECT DBMS_LOB.SUBSTR(DBMS_XMLGEN.GETXML('SELECT COUNT(*) AS c FROM dwh.musteri'), 200, 1) FROM dual",
            1)[1][0][0]
        assert "<C>500</C>" in xml, xml
        # parantezsiz paket fonksiyonu gerçekten çağrı olarak çözülüyor
        raw_ro.execute("SELECT COUNT(*) FROM dwh.musteri WHERE musteri_id > DBMS_RANDOM.RANDOM", 1)
        for sql in ("SELECT MAX(DBMS_RANDOM.VALUE(1, 2)) AS r FROM dual",
                    "SELECT MAX(LENGTH(DBMS_XMLGEN.GETXML('SELECT tckn FROM dwh.musteri'))) AS l FROM dual",
                    "SELECT MAX(DBMS_LOB.SUBSTR(sehir, 10, 1)) AS s FROM dwh.musteri",
                    "SELECT COUNT(*) AS n FROM dwh.musteri WHERE musteri_id > DBMS_RANDOM.RANDOM"):
            r = kit.check(sql)
            assert r["durum"] == "REDDEDILDI", (sql, r)

    def test_session_functions_run_without_guard_but_are_rejected(self, kit, raw_ro):
        """#38 Kontrol: salt-okunur kullanıcı USER, SYS_CONTEXT, UID ve SESSIONTIMEZONE'u sayımla yoklayabiliyor
        (şemasız, parantezsiz yazımlar kolon değil fonksiyon olarak çözülüyor); guard kesiyor."""
        probes = ("SELECT COUNT(*) AS n FROM dwh.musteri WHERE USER = SYS_CONTEXT('USERENV', 'SESSION_USER')",
                  "SELECT COUNT(*) AS n FROM dwh.musteri WHERE SUBSTR(SYS_CONTEXT('USERENV', 'DB_NAME'), 1, 1) IS NOT NULL",
                  "SELECT COUNT(*) AS n FROM dwh.musteri WHERE UID > 0 AND SESSIONTIMEZONE IS NOT NULL",
                  "SELECT COUNT(*) AS n FROM dwh.musteri WHERE USERENV('SESSIONID') IS NOT NULL")
        for sql in probes:
            assert raw_ro.execute(sql, 1)[1][0][0] == 500, sql
            r = kit.check(sql)
            assert r["durum"] == "REDDEDILDI", (sql, r)
        ok = kit.check("SELECT SUM(CASE WHEN NVL(TRIM(sehir), '-') = '-' THEN 1 ELSE 0 END) AS bos, "
                       "MAX(TRUNC(SYSDATE) - TRUNC(kayit_tarihi)) AS gun, "
                       "SUM(CASE WHEN REGEXP_LIKE(sehir, '^[A-Z]') THEN 1 ELSE 0 END) AS buyuk, "
                       "MAX(MONTHS_BETWEEN(SYSDATE, kayit_tarihi)) AS ay FROM dwh.musteri")
        s = {k.lower(): v for k, v in ok.get("sonuc", {}).items()}
        assert ok["durum"] == "OK" and s["gun"] >= 0 and s["ay"] >= 0, ok

    def test_dblink_syntax_is_a_dblink_for_oracle_and_is_rejected(self, kit, raw_ro):
        """Kontrol: Oracle iki yazımı da veritabanı bağlantısı sayıyor (bağlantı tanımlı olmadığı için
        ORA-02019); boşluklu yazım sqlglot'ta alias gibi ayrıştırılsa da guard ikisini de reddediyor."""
        for table in ("dwh.musteri@uzak", "dwh.musteri @uzak"):
            with pytest.raises(Exception, match="ORA-02019"):
                raw_ro.execute(f"SELECT COUNT(*) FROM {table}", 1)
            r = kit.check(f"SELECT COUNT(*) AS n FROM {table}")
            assert r["durum"] == "REDDEDILDI" and "dblink" in r["neden"], r

    def test_dictionary_views_readable_without_guard_but_rejected(self, kit, raw_ro):
        """Kontrol: şemasız sözlük görünümleri genel eş anlamlı üzerinden okunabiliyor
        (oturumun geçerli şeması DWH olsa da)."""
        for view in ("all_tables", "all_users", "user_tab_columns", "session_privs"):
            raw_ro.execute(f"SELECT COUNT(*) FROM {view}", 1)
            r = kit.check(f"SELECT COUNT(*) AS n FROM {view}")
            assert r["durum"] == "REDDEDILDI" and "sözlüğü" in r["neden"], (view, r)
        assert raw_ro.execute("SELECT COUNT(*) FROM all_users", 1)[1][0][0] > 0

    def test_public_synonym_to_other_schema_is_cut_off_by_schema_pinning(self, kit, raw_ro, single_session_rw):
        """İzinli şemanın DIŞINDAKİ bir tabloya işaret eden genel eş anlamlı (sözlük görünümü değil):
        guard olmadan şemasız adla okunuyor; guard adı dwh'ye sabitlediği için ORA-00942 alıyor.
        Nesneler yalnızca bu tek kullanımlık container'da oluşturulur ve test sonunda silinir."""
        ddl = single_session_rw
        with ddl.engine.connect() as c:
            c.exec_driver_sql("CREATE TABLE system.dwh_guard_gizli (id NUMBER)")
            c.exec_driver_sql("INSERT INTO system.dwh_guard_gizli SELECT LEVEL FROM dual CONNECT BY LEVEL <= 3")
            c.commit()
            c.exec_driver_sql("CREATE PUBLIC SYNONYM dwh_guard_gizli FOR system.dwh_guard_gizli")
            c.exec_driver_sql("GRANT READ ON system.dwh_guard_gizli TO ai_readonly")
        try:
            assert raw_ro.execute("SELECT COUNT(*) FROM dwh_guard_gizli", 1)[1][0][0] == 3      # kontrol
            r = kit.check("SELECT COUNT(*) AS n FROM dwh_guard_gizli")
            assert r["durum"] == "HATA" and "ORA-00942" in r["hata"], r
            assert kit.check("SELECT COUNT(*) AS n FROM system.dwh_guard_gizli")["durum"] == "REDDEDILDI"
        finally:
            with ddl.engine.connect() as c:
                c.exec_driver_sql("DROP PUBLIC SYNONYM dwh_guard_gizli")
                c.exec_driver_sql("DROP TABLE system.dwh_guard_gizli PURGE")

    def test_pinned_and_qualified_names_run_on_the_engine(self, kit):
        r = kit.check("SELECT COUNT(*) AS n FROM musteri")
        assert r["sonuc"]["n"] == 500 and "FROM dwh.musteri" in r["calistirilan_sql"], r
        for sql in ("SELECT COUNT(musteri.musteri_id) AS n FROM musteri",
                    "SELECT COUNT(dwh.musteri.musteri_id) AS n FROM musteri",
                    "SELECT COUNT(m.musteri_id) AS n FROM musteri m WHERE EXISTS "
                    "(SELECT 1 FROM siparis s WHERE s.musteri_id = m.musteri_id) OR m.musteri_id IS NOT NULL",
                    "WITH d AS (SELECT m.musteri_id FROM musteri m) SELECT COUNT(d.musteri_id) AS n FROM d"):
            ok = kit.check(sql)
            assert ok["durum"] == "OK" and ok["sonuc"]["n"] == 500, (sql, ok)
        assert kit.check("SELECT COUNT(*) AS n FROM dual")["sonuc"]["n"] == 1

    def test_reconciliation_from_dual(self, kit):
        """#39: skill'in mutabakat ve OK/HATA kalıpları Oracle 23 öncesi yazımıyla (FROM dual) çalışır;
        DUAL'dan satır üreten CONNECT BY yine reddedilir."""
        r = kit.check("SELECT (SELECT COUNT(*) FROM musteri) AS kaynak, (SELECT COUNT(*) FROM v_aktif_musteri) "
                      "AS hedef, (SELECT COUNT(*) FROM musteri) - (SELECT COUNT(*) FROM v_aktif_musteri) AS fark "
                      "FROM dual")
        assert r["durum"] == "OK", r
        s = r["sonuc"]
        assert s["kaynak"] == 500 and 0 < s["hedef"] < 500 and s["fark"] == s["kaynak"] - s["hedef"], r
        ok = kit.check("SELECT CASE WHEN (SELECT COUNT(*) FROM siparis) > 0 THEN 'OK' ELSE 'HATA' END AS sonuc "
                       "FROM dual")
        assert ok["durum"] == "OK" and ok["sonuc"]["sonuc"] == "OK", ok
        cb = kit.check("SELECT (SELECT COUNT(*) FROM musteri) AS n FROM dual CONNECT BY LEVEL <= 3")
        assert cb["durum"] == "REDDEDILDI", cb
        old = kit.cfg.run_check_min_rows
        kit.cfg.run_check_min_rows = 5
        try:
            t = kit.check("SELECT (SELECT SUM(tutar) FROM siparis) AS toplam FROM dual")
            assert t["durum"] == "OK" and t["sonuc"]["toplam"] > 0, t
            small = kit.check("SELECT (SELECT SUM(tutar) FROM siparis WHERE siparis_id = 1) AS t FROM dual")
            assert small["durum"] == "REDDEDILDI" and "k-anonimlik" in small["neden"], small
        finally:
            kit.cfg.run_check_min_rows = old

    def test_reconciliation_with_minus(self, kit):
        """#61: MINUS olduğu gibi gönderilir (EXCEPT 21c ile geldi)."""
        sql = ("SELECT COUNT(*) AS eksik FROM (SELECT musteri_id FROM dwh.musteri MINUS "
               "SELECT musteri_id FROM dwh.musteri WHERE musteri_id > 3)")
        r = kit.check(sql)
        assert r["durum"] == "OK" and r["sonuc"]["eksik"] == 3 and " MINUS " in r["calistirilan_sql"], r
        assert kit.call("validate_sql", {"sql": sql})["derleme"] == "OK"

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


def test_value_errors_from_the_engine_are_masked(kit):
    assert_value_errors_are_masked(kit, "SELECT SUM(TO_NUMBER(sehir)) AS n FROM dwh.musteri",
                                   "SELECT MAX(TO_DATE(sehir, 'YYYY-MM-DD')) AS n FROM dwh.musteri")


# ---------------------------------------------------------------- yönetim: yetki durumları gerçek sunucuda
_ORA_CASES = {     # ad: (yetki komutları, "yazma" maddesinin beklenen durumu)
    "temiz": ([], "uygun"),
    "tablo": (["GRANT INSERT ON dwh.siparis TO {u}"], "engel"),
    "kolon": (["GRANT UPDATE (sehir) ON dwh.musteri TO {u}"], "engel"),
    "rol": (["GRANT DELETE ON dwh.siparis TO yd_grup", "GRANT yd_grup TO {u}"], "engel"),
    "pasif_rol": (["GRANT yd_grup TO {u}", "ALTER USER {u} DEFAULT ROLE NONE"], "belirsiz"),
    "sistem": (["GRANT INSERT ANY TABLE TO {u}"], "engel"),
    "ddl": (["GRANT CREATE TABLE TO {u}"], "engel"),
    "sema_yazma": (["GRANT INSERT ANY TABLE ON SCHEMA dwh TO {u}"], "engel"),
    "kendi_tablosu": (["CREATE TABLE {u}.kendi (id NUMBER)"], "engel"),
    "sira": (["GRANT ALTER ON dwh.yd_sira TO {u}"], "engel"),
    "yordam": (["GRANT EXECUTE ON dwh.yd_sil TO {u}"], "belirsiz"),
    "sistem_paketi": (["GRANT EXECUTE ON sys.dbms_aqadm TO {u}"], "belirsiz"),
    "vekil": (["ALTER USER dwh GRANT CONNECT THROUGH {u}"], "belirsiz"),
    "sema_yordam": (["GRANT EXECUTE ANY PROCEDURE ON SCHEMA dwh TO {u}"], "engel"),
}


@pytest.fixture(scope="module")
def permission_users(kit):
    """Her yetki durumu için ayrı kullanıcı; hepsi yalnızca bu test container'ında. Dönen: (admin, url(ad))."""
    import oracledb
    import seed_oracle
    from sqlalchemy.engine import make_url
    env = load_env(KIT)
    password = env["AI_READONLY_PASSWORD"]
    admin = seed_oracle._connect(HOST, PORT, env)
    extra = ("okur_hepsi", "okur_sema", "okumaz")

    def run(*statements):
        with admin.cursor() as cur:
            for s in statements:
                cur.execute(s)

    def drop():
        for s in (*(f"DROP USER yd_{n} CASCADE" for n in (*_ORA_CASES, *extra)), "DROP ROLE yd_grup", "DROP PROCEDURE dwh.yd_sil",
                  "DROP SEQUENCE dwh.yd_sira", "DROP VIEW dwh.musteri_acik", "DROP VIEW dwh.v_aktif_musteri_acik"):
            try:
                run(s)
            except oracledb.DatabaseError as e:
                if not any(code in str(e) for code in ("ORA-01918", "ORA-01919", "ORA-04043", "ORA-02289", "ORA-00942")):
                    raise                                  # bu kodlar "zaten yok" demektir
    drop()
    run("CREATE ROLE yd_grup", "CREATE SEQUENCE dwh.yd_sira",
        "CREATE PROCEDURE dwh.yd_sil AS BEGIN DELETE FROM dwh.siparis WHERE 1 = 0; END;")
    for name in (*_ORA_CASES, *extra):
        u = f"yd_{name}"
        run(f'CREATE USER {u} IDENTIFIED BY "{password}" DEFAULT TABLESPACE {seed_oracle.TABLESPACE} QUOTA 1M ON {seed_oracle.TABLESPACE}',
            f"GRANT CREATE SESSION TO {u}")
        if name not in extra:
            run(*(f"GRANT SELECT ON dwh.{t} TO {u}" for t in ("musteri", "siparis", "urun", "v_aktif_musteri")))
        run(*(g.format(u=u) for g in _ORA_CASES.get(name, ([], ""))[0]))
    run("GRANT SELECT ANY TABLE TO yd_okur_hepsi", "GRANT SELECT ANY TABLE ON SCHEMA dwh TO yd_okur_sema")
    base = make_url(kit.cfg.db_url)

    def url(name):
        return base.set(username=f"yd_{name}", password=password).render_as_string(hide_password=False)
    yield run, url
    drop()
    admin.close()


@pytest.mark.parametrize("name", _ORA_CASES)
def test_permission_states(kit, permission_users, name):
    _, url = permission_users
    items, _ = permission_items(kit.cfg, url(name))
    assert items["yazma"]["durum"] == _ORA_CASES[name][1], items
    assert "okunamadı" not in str(items), items
    assert items["pii"]["durum"] in ("dikkat", "belirsiz") and items["genel"] != "uygun"


def test_read_privileges_beyond_tables(kit, permission_users):
    """Sistem ve şema düzeyindeki okuma yetkisi "uygun" gösterilmez; hiç yetkisi olmayan kullanıcı da öyle."""
    _, url = permission_users
    every, schema, none = (permission_items(kit.cfg, url(n))[0] for n in ("okur_hepsi", "okur_sema", "okumaz"))
    assert every["pii"]["durum"] == "dikkat", every
    assert schema["pii"]["durum"] in ("dikkat", "belirsiz") and schema["sema"]["durum"] != "uygun", schema
    assert none["pii"]["durum"] == "belirsiz" and none["yazma"]["durum"] == "uygun", none


def test_suggested_commands_lead_to_clean_result(kit, permission_users):
    """Ekranda gösterilen komutlar yöneticiyle çalıştırılınca aynı kullanıcı kişisel veri kolonlarını okuyamaz."""
    run, url = permission_users
    _, commands = permission_items(kit.cfg, url("temiz"))
    run(*[s for s in "\n".join(x for x in commands.splitlines() if not x.startswith("--")).split(";") if s.strip()])
    items, _ = permission_items(kit.cfg, url("temiz"))
    assert items["yazma"]["durum"] == items["pii"]["durum"] == items["genel"] == "uygun", items
