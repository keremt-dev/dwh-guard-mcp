"""SQL Server entegrasyon testleri. MSSQL_TEST_HOST tanımlı değilse atlanır.

Tek kullanımlık test SQL Server'ı gerekir (mssql-test/docker-compose.yml): tohumlama tabloları siler.
Paylaşılan / müşteri veritabanında ÇALIŞTIRMAYIN; hedef yerel (localhost) değilse testler çalışmaz.

  .\\mssql-test\\run_mssql_test.ps1 -AcceptEula
  # ya da çalışan container'a karşı:
  $env:MSSQL_TEST_HOST="localhost"; $env:MSSQL_TEST_PORT="51433"; pytest -q -rA tests/test_mssql_integration.py
"""
import os
import sys
from pathlib import Path
from urllib.parse import quote_plus

import pytest

from container_common import GuardContract, Kit, assert_value_errors_are_masked, ipv4_loopback, load_env, load_kit_config, permission_items, require_local_host

HOST = os.environ.get("MSSQL_TEST_HOST")
PORT = int(os.environ.get("MSSQL_TEST_PORT", "51433"))
pytestmark = pytest.mark.skipif(not HOST, reason="MSSQL_TEST_HOST tanımlı değil (SQL Server test ortamı yok)")

ROOT = Path(__file__).resolve().parent.parent
KIT = "mssql-test"
sys.path.insert(0, str(ROOT / KIT))


@pytest.fixture(scope="module")
def kit(tmp_path_factory):
    require_local_host(HOST)
    import seed_mssql
    if os.environ.get("MSSQL_TEST_SKIP_SEED") != "1":
        info = seed_mssql.seed(HOST, PORT)
        assert info["satirlar"]["musteri"] == 500
    tmp, env = tmp_path_factory.mktemp("mssql"), load_env(KIT)
    tail = (f"@{ipv4_loopback(HOST)}:{PORT}/{seed_mssql.DATABASE}?driver={quote_plus(seed_mssql.odbc_driver())}"
            "&Encrypt=yes&TrustServerCertificate=yes")
    ro = load_kit_config(KIT, "config.mssql-test.yaml",
                         "mssql+pyodbc://ai_readonly:${AI_READONLY_PASSWORD}" + tail, tmp / "ro.jsonl", env)
    rw = load_kit_config(KIT, "config.mssql-test.yaml",
                         "mssql+pyodbc://sa:${MSSQL_SA_PASSWORD}" + tail, tmp / "rw.jsonl", env)
    return Kit(ro, rw)


@pytest.fixture()
def single_conn_db(kit):
    """Havuzunda TEK bağlantı olan Database: art arda çağrılar kesinlikle aynı oturumu kullanır."""
    from dwh_guard.db import Database
    db = Database(kit.cfg.db_url, kit.cfg.session_init_sql, pool_size=1, max_overflow=0)
    yield db
    db.engine.dispose()


@pytest.fixture()
def raw_ro(kit):
    """Guard'sız, salt-okunur (ai_readonly) bağlantı: "guard olmasaydı ne olurdu" kontrol sorguları."""
    from dwh_guard.db import Database
    db = Database(kit.cfg.db_url, kit.cfg.session_init_sql, pool_size=1, max_overflow=0)
    yield db
    db.engine.dispose()


class TestMssql(GuardContract):
    # ---------- şemasız adlar (#37): her biri guard'sız kontrol sorgusuyla birlikte ----------
    def test_compat_views_readable_without_guard_but_rejected(self, kit, raw_ro):
        """Kontrol: uyumluluk görünümleri şemasız ve dbo önekiyle okunabiliyor (varsayılan şema dwh olsa da)."""
        for name in ("sysobjects", "sysusers", "dbo.sysobjects"):
            assert raw_ro.execute(f"SELECT COUNT(*) FROM {name}", 1)[1][0][0] > 0, name
            assert kit.check(f"SELECT COUNT(*) AS n FROM {name}")["durum"] == "REDDEDILDI", name
        for name in ("sysobjects", "syscolumns", "dwh.sysobjects"):
            r = kit.check(f"SELECT COUNT(*) AS n FROM {name}")
            assert r["durum"] == "REDDEDILDI" and "Sistem görünümü" in r["neden"], (name, r)
        r = kit.check("SELECT COUNT(*) AS n FROM ##dwh_guard_genel")
        assert r["durum"] == "REDDEDILDI" and "Geçici tablo" in r["neden"], r
        assert kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM sysobjects"})["durum"] == "REDDEDILDI"

    def test_unqualified_name_cannot_fall_back_to_dbo(self, kit, raw_ro):
        """Şemasız ad kullanıcının varsayılan şemasında (dwh) yoksa dbo'ya düşer: guard olmadan okunuyor;
        guard adı dwh'ye sabitlediği için "Invalid object name" alıyor.
        Tablo yalnızca bu tek kullanımlık container'da oluşturulur ve test sonunda silinir."""
        from sqlalchemy import create_engine
        admin = create_engine(kit.cfg_rw.db_url, isolation_level="AUTOCOMMIT")
        try:
            with admin.connect() as c:
                c.exec_driver_sql("DROP TABLE IF EXISTS dbo.dwh_guard_gizli")
                c.exec_driver_sql("SELECT v AS id INTO dbo.dwh_guard_gizli FROM (VALUES (1), (2), (3)) x(v)")
                c.exec_driver_sql("GRANT SELECT ON dbo.dwh_guard_gizli TO ai_readonly")
            assert raw_ro.execute("SELECT COUNT(*) FROM dwh_guard_gizli", 1)[1][0][0] == 3      # kontrol
            r = kit.check("SELECT COUNT(*) AS n FROM dwh_guard_gizli")
            assert r["durum"] == "HATA" and "invalid object name" in r["hata"].lower(), r
            assert kit.check("SELECT COUNT(*) AS n FROM dbo.dwh_guard_gizli")["durum"] == "REDDEDILDI"
        finally:
            with admin.connect() as c:
                c.exec_driver_sql("DROP TABLE IF EXISTS dbo.dwh_guard_gizli")
            admin.dispose()

    def test_pinned_names_run_on_the_engine(self, kit):
        r = kit.check("SELECT COUNT(*) AS n FROM musteri")
        assert r["sonuc"]["n"] == 500 and "FROM dwh.musteri" in r["calistirilan_sql"], r
        for sql in ("SELECT COUNT(musteri.musteri_id) AS n FROM musteri",
                    "SELECT COUNT(m.musteri_id) AS n FROM musteri m WHERE EXISTS "
                    "(SELECT 1 FROM siparis s WHERE s.musteri_id = m.musteri_id) OR m.musteri_id IS NOT NULL",
                    "WITH d AS (SELECT m.musteri_id FROM musteri m) SELECT COUNT(d.musteri_id) AS n FROM d",
                    "SELECT TOP 1 COUNT(*) AS n FROM musteri WITH (NOLOCK)"):
            ok = kit.check(sql)
            assert ok["durum"] == "OK" and ok["sonuc"]["n"] == 500, (sql, ok)
        # UPDATE/DELETE hedefi alias ise nitelenmez; nitelenseydi "dwh.t" bulunamaz, derleme HATA verirdi
        for sql in ("UPDATE t SET sehir = 'x' FROM musteri t WHERE t.musteri_id = 1",
                    "DELETE t FROM siparis t WHERE t.musteri_id = 1",
                    "UPDATE musteri SET sehir = 'x' WHERE musteri_id = 1"):
            assert kit.call("validate_sql", {"sql": sql}, rw=True)["derleme"] == "OK", sql
        assert kit.count("siparis") > 0 and kit.count("musteri") == 500

    # ---------- lehçeye özgü guard kararları, gerçek motorda ----------
    def test_unnamed_counts_are_all_returned(self, kit):
        """#60: SQL Server adsız kolon için boş ad döndürür."""
        r = kit.check("SELECT COUNT(*), COUNT(tckn) FROM dwh.musteri")
        assert r["durum"] == "OK" and r["sonuc"] == {"kolon_1": 500, "kolon_2": 487}, r

    def test_top(self, kit):
        ok = kit.check("SELECT TOP 1 COUNT(*) AS n FROM dwh.musteri")
        assert ok["durum"] == "OK" and ok["sonuc"]["n"] == 500, ok
        assert kit.check("SELECT TOP 5 musteri_id FROM dwh.musteri")["durum"] == "REDDEDILDI"

    def test_profile_average_of_integers_is_fractional(self, kit):
        """#62: guard'sız AVG(int) ondalığı atar; profil atmaz."""
        want = kit.check("SELECT AVG(CAST(urun_id AS FLOAT)) AS o, AVG(urun_id) AS kesik FROM dwh.urun")["sonuc"]
        assert want["o"] != want["kesik"], want                                          # kontrol
        assert kit.call("profile_column", {"table": "urun", "column": "urun_id"})["profil"]["ortalama"] == want["o"]
        boy = kit.check("SELECT AVG(CAST(LEN(sehir) AS FLOAT)) AS o FROM dwh.musteri")["sonuc"]["o"]
        p = kit.call("profile_column", {"table": "musteri", "column": "sehir"})["profil"]
        assert p["ort_uzunluk"] == round(boy, 2) != int(boy), p

    def test_try_cast_and_convert(self, kit):
        r = kit.check("SELECT SUM(TRY_CAST(tutar AS FLOAT)) AS toplam, MAX(CONVERT(VARCHAR(50), durum)) AS d, "
                      "COUNT(*) AS n FROM dwh.siparis")
        s = r["sonuc"]
        assert r["durum"] == "OK" and s["toplam"] > 0 and s["d"] == "[METİN GİZLENDİ]" and s["n"] > 0, r
        for sql in ("SELECT COUNT(*) FROM dwh.musteri WHERE CONVERT(VARCHAR(20), tckn) = '10000000146'",
                    "SELECT COUNT(*) FROM dwh.musteri WHERE TRY_CAST(tckn AS BIGINT) > 5",
                    "SELECT MAX(CHARINDEX('a', sehir)) FROM dwh.musteri",
                    "SELECT MAX(PATINDEX('%a%', sehir)) FROM dwh.musteri"):
            assert kit.check(sql)["durum"] == "REDDEDILDI", sql

    def test_session_functions_run_without_guard_but_are_rejected(self, kit, raw_ro):
        """#38 Kontrol: salt-okunur kullanıcı @@VERSION, SUSER_SNAME, HOST_NAME ve DB_NAME'i sayımla
        yoklayabiliyor; guard kesiyor. Yaygın yerleşik fonksiyonlar çalışmaya devam ediyor."""
        probes = ("SELECT COUNT(*) AS n FROM dwh.musteri WHERE @@VERSION LIKE 'Microsoft SQL Server%'",
                  "SELECT COUNT(*) AS n FROM dwh.musteri WHERE SUSER_SNAME() = SYSTEM_USER",
                  "SELECT COUNT(*) AS n FROM dwh.musteri WHERE LEN(HOST_NAME()) > 0",
                  "SELECT COUNT(*) AS n FROM dwh.musteri WHERE LEFT(DB_NAME(), 1) <> ''")
        for sql in probes:
            assert raw_ro.execute(sql, 1)[1][0][0] == 500, sql
            r = kit.check(sql)
            assert r["durum"] == "REDDEDILDI", (sql, r)
        ok = kit.check("SELECT SUM(IIF(ISNULL(LTRIM(RTRIM(sehir)), '') = '', 1, 0)) AS bos, "
                       "MAX(DATEDIFF(day, kayit_tarihi, GETDATE())) AS gun, COUNT_BIG(*) AS n FROM dwh.musteri")
        assert ok["durum"] == "OK" and ok["sonuc"]["n"] == 500 and ok["sonuc"]["gun"] >= 0, ok

    def test_len_of_pii(self, kit):
        """#34: LEN(pii) uzunluk kontrolüdür; sqlglot'un eklediği CAST engel olmamalı, motora LEN gitmeli."""
        r = kit.check("SELECT MAX(LEN(tckn)) AS l, SUM(CASE WHEN LEN(tckn) = 11 THEN 1 ELSE 0 END) AS gecerli "
                      "FROM dwh.musteri")
        assert r["durum"] == "OK" and r["sonuc"]["l"] == 11 and r["sonuc"]["gecerli"] > 0, r
        assert "CAST" not in r["calistirilan_sql"].upper(), r
        for sql in ("SELECT MAX(CAST(tckn AS VARCHAR(20))) AS t FROM dwh.musteri",
                    "SELECT MAX(DATALENGTH(tckn)) AS l FROM dwh.musteri"):
            assert kit.check(sql)["durum"] == "REDDEDILDI", sql

    def test_system_objects_and_commands_rejected(self, kit):
        for sql in ("SELECT COUNT(*) FROM sys.objects",
                    "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS",
                    "SELECT COUNT(*) FROM OPENROWSET('SQLNCLI', 'x', 'SELECT 1')",
                    "EXEC sp_who",
                    "SELECT sehir INTO dwh.kopya FROM dwh.musteri",
                    "SET SHOWPLAN_XML OFF"):
            assert kit.check(sql)["durum"] == "REDDEDILDI", sql
        assert "kopya" not in kit.tables()

    # ---------- büyük/küçük harfli şema ----------
    def test_mixed_case_schema(self, kit):
        for schema in ("DWH_Karma", "dwh_karma"):
            r = kit.call("list_columns", {"schema": schema})
            assert {(k["tablo"], k["kolon"]) for k in r["kolonlar"]} == {
                ("Urun", "UrunId"), ("Urun", "Kategori"), ("Urun", "Fiyat")}, (schema, r)
        assert kit.call("list_columns", {"schema": "dbo"})["durum"] == "REDDEDILDI"

    # ---------- validate_sql: SHOWPLAN ----------
    def test_validate_plan_is_operator_tree_without_estimates(self, kit):
        r = kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri WHERE sehir = 'Ankara'"})
        assert r["derleme"] == "OK" and "SHOWPLAN" in r["derleme_yontemi"], r
        assert r["plan"] and r["plan"][0] == "SELECT", r
        assert not any(ch.isdigit() for line in r["plan"] for ch in line), r["plan"]

    def test_validate_catches_missing_table_despite_deferred_name_resolution(self, kit):
        """SET NOEXEC olmayan tabloyu yakalamaz (ertelenmiş ad çözümleme); SHOWPLAN yakalar."""
        r = kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.olmayan_tablo"})
        assert r["derleme"] == "HATA" and "olmayan_tablo" in r["hata"].lower(), r

    def test_create_as_select_compiles_inner_query_only(self, kit):
        r = kit.call("validate_sql", {"sql": "CREATE VIEW dwh.v_kanit AS SELECT sehir FROM dwh.musteri"}, rw=True)
        assert r["derleme"] == "OK" and "CREATE çalıştırılmadı" in r["derleme_notu"], r
        assert "v_kanit" not in {v.lower() for v in kit.call("list_tables", {}, rw=True)["viewler"]}

    # ---------- SHOWPLAN ayarı havuza sızmaz ----------
    def test_control_showplan_persists_on_a_session_without_reset(self, single_conn_db):
        """Kontrol: ayar geri alınmazsa aynı oturumdaki sonraki sorgu ÇALIŞMAZ, plan döner."""
        db = single_conn_db
        with db.engine.connect() as c:
            c.exec_driver_sql("SET SHOWPLAN_XML ON")
        try:
            _, rows = db.execute("SELECT COUNT(*) AS n FROM dwh.musteri", 5)
            assert rows != [(500,)] and "ShowPlanXML" in str(rows[0][0]), rows
        finally:
            with db.engine.connect() as c:
                c.exec_driver_sql("SET SHOWPLAN_XML OFF")
        assert db.execute("SELECT COUNT(*) AS n FROM dwh.musteri", 5)[1] == [(500,)]

    def test_showplan_does_not_leak_to_next_query_on_same_connection(self, single_conn_db):
        db = single_conn_db
        cols, rows = db.showplan_tsql("SELECT COUNT(*) FROM dwh.musteri")
        assert "ShowPlanXML" in str(rows[0][0])
        assert db.execute("SELECT COUNT(*) AS n FROM dwh.musteri", 5)[1] == [(500,)]

    def test_showplan_does_not_leak_after_compile_error(self, single_conn_db):
        db = single_conn_db
        for bad in ("SELECT COUNT(*) FROM dwh.olmayan_tablo", "SELECT olmayan_kolon FROM dwh.musteri"):
            with pytest.raises(Exception):
                db.showplan_tsql(bad)
            assert db.execute("SELECT COUNT(*) AS n FROM dwh.musteri", 5)[1] == [(500,)]

    def test_showplan_requires_permission(self, kit):
        """SHOWPLAN izni geri alınınca derleme açıklayıcı hata verir ve ifade çalışmaz; izin geri verilir."""
        from sqlalchemy import create_engine
        admin = create_engine(kit.cfg_rw.db_url, isolation_level="AUTOCOMMIT")
        try:
            with admin.connect() as c:
                c.exec_driver_sql("REVOKE SHOWPLAN FROM ai_readonly")
            try:
                r = kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})
                assert r["derleme"] == "HATA" and "showplan" in r["hata"].lower(), r
                assert kit.check("SELECT COUNT(*) AS n FROM dwh.musteri")["sonuc"]["n"] == 500
            finally:
                with admin.connect() as c:
                    c.exec_driver_sql("GRANT SHOWPLAN TO ai_readonly")
        finally:
            admin.dispose()
        assert kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})["derleme"] == "OK"


def test_value_errors_from_the_engine_are_masked(kit):
    assert_value_errors_are_masked(kit, "SELECT SUM(CAST(sehir AS INT)) AS n FROM dwh.musteri",
                                   "SELECT MAX(CAST(sehir AS DATE)) AS n FROM dwh.musteri")


# ---------------------------------------------------------------- yönetim: yetki durumları gerçek sunucuda
_MS_CASES = {      # ad: (yetki komutları, "yazma" maddesinin beklenen durumu)
    "temiz": ([], "uygun"),
    "tablo": (["GRANT INSERT ON dwh.siparis TO {u}"], "engel"),
    "sema": (["GRANT DELETE ON SCHEMA::dwh TO {u}"], "engel"),
    "sema_degistir": (["GRANT ALTER ON SCHEMA::dwh TO {u}"], "engel"),
    "sabit_rol": (["ALTER ROLE db_datawriter ADD MEMBER {u}"], "engel"),
    "sahip": (["ALTER ROLE db_owner ADD MEMBER {u}"], "engel"),
    "rol_kolon": (["CREATE ROLE yd_grup", "GRANT UPDATE ON dwh.musteri (sehir) TO yd_grup", "ALTER ROLE yd_grup ADD MEMBER {u}"], "engel"),
    "db_onekli_sema": (["GRANT INSERT ON db_stage.yukleme TO {u}"], "engel"),
    "ddl": (["GRANT CREATE TABLE TO {u}"], "engel"),
    "sunucu": (["USE master; GRANT ALTER ANY LOGIN TO {u}"], "engel"),
    "burunme": (["GRANT IMPERSONATE ON USER::yd_yazici TO {u}"], "engel"),
    "oturum_burunme": (["USE master; GRANT IMPERSONATE ON LOGIN::sa TO {u}"], "engel"),
    "rol_yonetimi": (["GRANT ALTER ON ROLE::yd_yazan TO {u}"], "engel"),
    "sira": (["GRANT UPDATE ON dwh.yd_sira TO {u}"], "engel"),
    "yordam": (["GRANT EXECUTE ON dwh.yd_sil TO {u}"], "belirsiz"),
    "sema_yordam": (["GRANT EXECUTE ON SCHEMA::dwh TO {u}"], "belirsiz"),
    "baska_vt": (["USE yd_arsiv; CREATE USER {u} FOR LOGIN {u}; ALTER ROLE db_datawriter ADD MEMBER {u}"], "belirsiz"),
}


@pytest.fixture(scope="module")
def permission_users(kit):
    """Her yetki durumu için ayrı oturum; hepsi yalnızca bu test container'ında. Dönen: (admin, url(ad, veritabanı))."""
    import seed_mssql
    from sqlalchemy.engine import make_url
    env = load_env(KIT)
    password = env["AI_READONLY_PASSWORD"]
    admin = seed_mssql._connect(HOST, PORT, env, seed_mssql.DATABASE)

    def run(*statements):
        for s in statements:
            admin.execute(s)
            admin.execute(f"USE {seed_mssql.DATABASE}")

    def drop():
        # ODBC havuzu kapatılan bağlantıyı açık tutar; açık oturumu olan veritabanı ve oturum adı silinemez
        for (sid,) in admin.execute("SELECT session_id FROM sys.dm_exec_sessions WHERE login_name LIKE 'yd[_]%'").fetchall():
            admin.execute(f"KILL {int(sid)}")
        run("IF DB_ID('yd_arsiv') IS NOT NULL DROP DATABASE yd_arsiv", "IF DB_ID('yd_turkce') IS NOT NULL "
            "BEGIN ALTER DATABASE yd_turkce SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE yd_turkce END",
            "DROP PROCEDURE IF EXISTS dwh.yd_sil", "DROP SEQUENCE IF EXISTS dwh.yd_sira", "DROP TABLE IF EXISTS db_stage.yukleme",
            "DROP SCHEMA IF EXISTS db_stage")
        for name in (*_MS_CASES, "turkce"):
            run(f"DROP USER IF EXISTS yd_{name}", f"IF SUSER_ID('yd_{name}') IS NOT NULL DROP LOGIN yd_{name}")
        run("DROP ROLE IF EXISTS yd_grup", "DROP ROLE IF EXISTS yd_yazan", "DROP USER IF EXISTS yd_yazici")
    drop()
    run("CREATE DATABASE yd_arsiv", "CREATE DATABASE yd_turkce COLLATE Turkish_CI_AS", "CREATE SCHEMA db_stage",
        "CREATE TABLE db_stage.yukleme (id INT)", "CREATE SEQUENCE dwh.yd_sira START WITH 1",
        "CREATE PROCEDURE dwh.yd_sil AS DELETE FROM dwh.siparis WHERE 1 = 0",
        "CREATE ROLE yd_yazan", "GRANT INSERT ON dwh.siparis TO yd_yazan", "CREATE USER yd_yazici WITHOUT LOGIN", "ALTER ROLE db_datawriter ADD MEMBER yd_yazici")
    for name, (grants, _) in _MS_CASES.items():
        u = f"yd_{name}"
        run(f"CREATE LOGIN {u} WITH PASSWORD = '{password}', CHECK_POLICY = OFF", f"CREATE USER {u} FOR LOGIN {u}",
            f"GRANT SELECT ON SCHEMA::dwh TO {u}", *(g.format(u=u) for g in grants))
    base = make_url(kit.cfg.db_url)

    def url(name, database=seed_mssql.DATABASE):
        return base.set(username=f"yd_{name}", password=password, database=database).render_as_string(hide_password=False)
    yield run, url, password
    drop()
    admin.close()


@pytest.mark.parametrize("name", _MS_CASES)
def test_permission_states(kit, permission_users, name):
    _, url, _ = permission_users
    items, _ = permission_items(kit.cfg, url(name))
    assert items["yazma"]["durum"] == _MS_CASES[name][1], items
    assert "okunamadı" not in str(items), items
    assert items["pii"]["durum"] == "dikkat" and items["genel"] != "uygun"


def test_suggested_commands_lead_to_clean_result(kit, permission_users):
    """Ekranda gösterilen komutlar yöneticiyle çalıştırılınca aynı kullanıcı "uygun" olur ve gerçekten okuyamaz."""
    run, url, _ = permission_users
    _, commands = permission_items(kit.cfg, url("temiz"))
    run(*[s for s in "\n".join(x for x in commands.splitlines() if not x.startswith("--")).split(";") if s.strip()])
    items, _ = permission_items(kit.cfg, url("temiz"))
    assert items["genel"] == "uygun", items


def test_turkish_collation_does_not_hide_schema(kit, permission_users):
    """Turkish_CI_AS'ta LOWER('DIM') = 'dım'; şema yine de bulunmalı."""
    run, url, password = permission_users
    run(f"CREATE LOGIN yd_turkce WITH PASSWORD = '{password}', CHECK_POLICY = OFF", "USE yd_turkce; EXEC('CREATE SCHEMA DIM')",
        "USE yd_turkce; CREATE TABLE DIM.MUSTERI (ID INT, TCKN VARCHAR(11)); CREATE USER yd_turkce FOR LOGIN yd_turkce; "
        "GRANT SELECT ON SCHEMA::DIM TO yd_turkce")
    items, _ = permission_items(kit.cfg, url("turkce", "yd_turkce"), ("dim",))
    assert items["pii"]["durum"] == "dikkat" and items["sema"]["durum"] == "uygun", items
