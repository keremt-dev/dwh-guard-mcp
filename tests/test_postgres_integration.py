"""PostgreSQL entegrasyon testleri. POSTGRES_TEST_HOST tanımlı değilse atlanır.

Tek kullanımlık test PostgreSQL'i gerekir (postgres-test/docker-compose.yml): tohumlama şemaları siler.
Paylaşılan / müşteri veritabanında ÇALIŞTIRMAYIN; hedef yerel (localhost) değilse testler çalışmaz.

  .\\postgres-test\\run_postgres_test.ps1
  # ya da çalışan container'a karşı:
  $env:POSTGRES_TEST_HOST="localhost"; $env:POSTGRES_TEST_PORT="55432"; pytest -q -rA tests/test_postgres_integration.py
"""
import os
import sys
from pathlib import Path

import pytest

from container_common import (
    GuardContract,
    Kit,
    assert_value_errors_are_masked,
    load_env,
    load_kit_config,
    permission_items,
    require_local_host,
)

HOST = os.environ.get("POSTGRES_TEST_HOST")
PORT = int(os.environ.get("POSTGRES_TEST_PORT", "55432"))
pytestmark = pytest.mark.skipif(not HOST, reason="POSTGRES_TEST_HOST tanımlı değil (PostgreSQL test ortamı yok)")

ROOT = Path(__file__).resolve().parent.parent
KIT = "postgres-test"
sys.path.insert(0, str(ROOT / KIT))


@pytest.fixture(scope="module")
def kit(tmp_path_factory):
    require_local_host(HOST)
    import seed_postgres
    if os.environ.get("POSTGRES_TEST_SKIP_SEED") != "1":
        info = seed_postgres.seed(HOST, PORT)
        assert info["satirlar"]["musteri"] == 500
    tmp, env = tmp_path_factory.mktemp("pg"), load_env(KIT)
    base = f"@{HOST}:{PORT}/{seed_postgres.DATABASE}"
    ro = load_kit_config(KIT, "config.postgres-test.yaml",
                         "postgresql+psycopg://ai_readonly:${AI_READONLY_PASSWORD}" + base, tmp / "ro.jsonl", env)
    rw = load_kit_config(KIT, "config.postgres-test.yaml",
                         "postgresql+psycopg://postgres:${POSTGRES_PASSWORD}" + base, tmp / "rw.jsonl", env)
    return Kit(ro, rw)


@pytest.fixture()
def raw_ro(kit):
    """Guard'sız, salt-okunur (ai_readonly) bağlantı: "guard olmasaydı ne olurdu" kontrol sorguları."""
    from dwh_guard.db import Database
    db = Database(kit.cfg.db_url, kit.cfg.session_init_sql, pool_size=1, max_overflow=0)
    yield db
    db.engine.dispose()


class TestPostgres(GuardContract):
    # ---------- şemasız adlar (#37): her biri guard'sız kontrol sorgusuyla birlikte ----------
    def test_catalog_readable_without_guard_but_rejected(self, kit, raw_ro):
        """Kontrol: search_path yalnızca dwh olsa da şemasız pg_* adları pg_catalog'da çözülüyor
        (pg_catalog arama yolunda örtük olarak ilk sıradadır)."""
        assert raw_ro.execute("SHOW search_path", 1)[1][0][0] == "dwh"
        for name in ("pg_class", "pg_roles", "pg_settings", "pg_namespace"):
            assert raw_ro.execute(f"SELECT COUNT(*) FROM {name}", 1)[1][0][0] > 0, name
            r = kit.check(f"SELECT COUNT(*) AS n FROM {name}")
            assert r["durum"] == "REDDEDILDI" and "Sistem kataloğu" in r["neden"], (name, r)
        # izinli şemaların dışındaki nesne adları sayımla yoklanabiliyordu
        assert raw_ro.execute("SELECT COUNT(*) FROM pg_namespace WHERE nspname = 'public'", 1)[1][0][0] == 1
        assert kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM pg_class"})["durum"] == "REDDEDILDI"

    def test_session_functions_run_without_guard_but_are_rejected(self, kit, raw_ro):
        """#38 Kontrol: salt-okunur kullanıcı oturum ve sunucu bilgisini sayımla yoklayabiliyor; guard kesiyor.
        Veri kalitesinde yaygın yerleşik fonksiyonlar gerçek motorda çalışmaya devam ediyor."""
        probes = ("SELECT COUNT(*) AS n FROM dwh.musteri WHERE version() LIKE 'PostgreSQL%'",
                  "SELECT COUNT(*) AS n FROM dwh.musteri WHERE current_user = session_user",
                  "SELECT COUNT(*) AS n FROM dwh.musteri WHERE user = current_user",
                  "SELECT COUNT(*) AS n FROM dwh.musteri WHERE SUBSTR(current_database(), 1, 1) <> ''")
        for sql in probes:
            assert raw_ro.execute(sql, 1)[1][0][0] == 500, sql
            r = kit.check(sql)
            assert r["durum"] == "REDDEDILDI", (sql, r)
        ok = kit.check("SELECT MAX(date_part('year', kayit_tarihi)) AS y, "
                       "SUM(CASE WHEN btrim(sehir) <> sehir THEN 1 ELSE 0 END) AS bosluk, "
                       "SUM(CASE WHEN kayit_tarihi > now() THEN 1 ELSE 0 END) AS gelecek, "
                       "SUM(num_nulls(sehir, segment)) AS bos FROM dwh.musteri")
        assert ok["durum"] == "OK" and ok["sonuc"]["y"] > 1900, ok

    def test_unqualified_name_cannot_fall_back_to_another_schema(self, kit):
        """search_path'te izinli olmayan bir şema (public) varsa şemasız ad oraya düşebilir: guard olmadan
        okunuyor; guard adı dwh'ye sabitlediği için (dwh.dwh_guard_gizli) "does not exist" alıyor.
        Tablo yalnızca bu tek kullanımlık container'da oluşturulur ve test sonunda silinir."""
        import dataclasses

        from sqlalchemy import create_engine

        from dwh_guard.db import Database
        admin = create_engine(kit.cfg_rw.db_url, isolation_level="AUTOCOMMIT")
        init = [*kit.cfg.session_init_sql, "SET LOCAL search_path = dwh, public"]
        wide = Kit(dataclasses.replace(kit.cfg, session_init_sql=init), kit.cfg_rw)
        raw = Database(kit.cfg.db_url, init, pool_size=1, max_overflow=0)
        try:
            with admin.connect() as c:
                c.exec_driver_sql("DROP TABLE IF EXISTS public.dwh_guard_gizli")
                c.exec_driver_sql("CREATE TABLE public.dwh_guard_gizli AS SELECT g AS id FROM generate_series(1, 3) g")
                c.exec_driver_sql("GRANT SELECT ON public.dwh_guard_gizli TO ai_readonly")
            assert raw.execute("SELECT COUNT(*) FROM dwh_guard_gizli", 1)[1][0][0] == 3      # kontrol
            r = wide.check("SELECT COUNT(*) AS n FROM dwh_guard_gizli")
            assert r["durum"] == "HATA" and "does not exist" in r["hata"], r     # nesne adı hata metninde gizlenir
            assert wide.check("SELECT COUNT(*) AS n FROM public.dwh_guard_gizli")["durum"] == "REDDEDILDI"
            assert wide.check("SELECT COUNT(*) AS n FROM musteri")["sonuc"]["n"] == 500
        finally:
            raw.engine.dispose()
            with admin.connect() as c:
                c.exec_driver_sql("DROP TABLE IF EXISTS public.dwh_guard_gizli")
            admin.dispose()

    def test_pinned_names_run_on_the_engine(self, kit):
        r = kit.check("SELECT COUNT(*) AS n FROM musteri")
        assert r["sonuc"]["n"] == 500 and "FROM dwh.musteri" in r["calistirilan_sql"], r
        for sql in ("SELECT COUNT(musteri.musteri_id) AS n FROM musteri",
                    "SELECT COUNT(m.musteri_id) AS n FROM musteri m WHERE EXISTS "
                    "(SELECT 1 FROM siparis s WHERE s.musteri_id = m.musteri_id) OR m.musteri_id IS NOT NULL",
                    "WITH d AS (SELECT m.musteri_id FROM musteri m) SELECT COUNT(d.musteri_id) AS n FROM d",
                    "SELECT COUNT(*) AS n FROM ONLY musteri"):
            ok = kit.check(sql)
            assert ok["durum"] == "OK" and ok["sonuc"]["n"] == 500, (sql, ok)
        assert kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM musteri"})["derleme"] == "OK"
        for sql in ("UPDATE siparis SET tutar = 0 WHERE musteri_id = 1",
                    "CREATE TEMP TABLE gecici AS SELECT sehir FROM musteri"):
            assert kit.call("validate_sql", {"sql": sql}, rw=True)["derleme"] == "OK", sql

    # ---------- lehçeye özgü guard kararları, gerçek motorda ----------
    def test_unnamed_counts_are_all_returned(self, kit):
        """#60: PostgreSQL adsız sayımların hepsine `count` adını verir."""
        r = kit.check("SELECT COUNT(*), COUNT(tckn) FROM dwh.musteri")
        assert r["durum"] == "OK" and r["sonuc"] == {"count": 500, "count_2": 487}, r

    def test_ilike(self, kit):
        ok = kit.check("SELECT COUNT(*) AS n FROM dwh.musteri WHERE sehir ILIKE 'ank%'")
        assert ok["durum"] == "OK" and ok["sonuc"]["n"] > 0, ok
        assert kit.check("SELECT COUNT(*) FROM dwh.musteri WHERE ad ILIKE 'a%'")["durum"] == "REDDEDILDI"

    def test_fetch_first_and_limit(self, kit):
        ok = kit.check("SELECT COUNT(*) AS n FROM dwh.musteri FETCH FIRST 1 ROWS ONLY")
        assert ok["durum"] == "OK" and ok["sonuc"]["n"] == 500, ok
        for sql in ("SELECT musteri_id FROM dwh.musteri FETCH FIRST 5 ROWS ONLY",
                    "SELECT musteri_id FROM dwh.musteri LIMIT 5"):
            assert kit.check(sql)["durum"] == "REDDEDILDI", sql

    def test_cast_and_filter(self, kit):
        r = kit.check("SELECT MAX(sehir::text) AS s, COUNT(*) FILTER (WHERE segment = 'KOBİ') AS kobi, "
                      "SUM(tutar::double precision) AS toplam FROM dwh.musteri m "
                      "JOIN dwh.siparis sp ON sp.musteri_id = m.musteri_id")
        s = r["sonuc"]
        assert s["s"] == "[METİN GİZLENDİ]" and s["kobi"] > 0 and s["toplam"] > 0, r

    def test_system_catalogs_and_functions_rejected(self, kit):
        for sql in ("SELECT COUNT(*) FROM pg_catalog.pg_class",
                    "SELECT COUNT(*) FROM information_schema.columns",
                    "SELECT pg_sleep(1)",
                    "SELECT MAX(pg_read_file('/etc/passwd'))",
                    "SELECT MAX(strpos(sehir, 'a')) FROM dwh.musteri"):
            assert kit.check(sql)["durum"] == "REDDEDILDI", sql

    # ---------- veritabanı katmanı (katman 2) ----------
    def test_db_layer_denies_column_without_grant(self, kit):
        """Guard COUNT(email)'e izin verir; kolon düzeyinde GRANT olmadığı için PostgreSQL reddeder."""
        r = kit.check("SELECT COUNT(email) AS n FROM dwh.musteri")
        assert r["durum"] == "HATA" and "permission denied" in r["hata"].lower(), r

    def test_read_only_transaction_blocks_writes_even_for_superuser(self, kit):
        """session_init_sql içindeki SET TRANSACTION READ ONLY, yazma yetkili kullanıcıda da geçerli."""
        from dwh_guard.db import Database
        db = Database(kit.cfg_rw.db_url, kit.cfg_rw.session_init_sql)
        try:
            with pytest.raises(Exception, match="read-only"):
                db.execute("DELETE FROM dwh.siparis", 1)
        finally:
            db.engine.dispose()
        assert kit.count("siparis") > 0

    # ---------- büyük/küçük harfli şema ----------
    def test_mixed_case_schema(self, kit):
        for schema in ("DWH_Karma", "dwh_karma"):
            r = kit.call("list_columns", {"schema": schema})
            assert {(k["tablo"], k["kolon"]) for k in r["kolonlar"]} == {
                ("Urun", "UrunId"), ("Urun", "Kategori"), ("Urun", "Fiyat")}, (schema, r)
        assert kit.call("list_columns", {"schema": "public"})["durum"] == "REDDEDILDI"

    # ---------- validate_sql ----------
    def test_validate_returns_plan(self, kit):
        r = kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})
        assert r["derleme"] == "OK" and any("Aggregate" in line for line in r["plan"]), r

    def test_validate_plan_hides_value_frequency(self, kit):
        """#33: sık geçen ve hiç geçmeyen değer validate_sql'de aynı çıktıyı verir; guard'sız
        EXPLAIN ise satır tahminiyle ikisini ayırır (kontrol)."""
        from collections import Counter

        import demo_db
        import seed_postgres
        musteriler, _ = demo_db.generate()
        sik_ad = Counter(m[2] for m in musteriler).most_common(1)[0][0]
        sik_sehir = Counter(m[6] for m in musteriler).most_common(1)[0][0]
        with seed_postgres._connect(HOST, PORT, load_env(KIT)) as conn, conn.cursor() as cur:
            cur.execute("ANALYZE dwh.musteri")
            tahmin = {}
            for v in (sik_ad, "Zzyzx"):
                cur.execute("EXPLAIN SELECT COUNT(*) FROM dwh.musteri WHERE ad = %s", (v,))
                tahmin[v] = [r[0] for r in cur.fetchall() if "Scan" in r[0]]
        assert tahmin[sik_ad] != tahmin["Zzyzx"], tahmin      # sızıntı gerçek: tahmin değere göre değişir

        pii = [kit.call("validate_sql", {"sql": f"SELECT COUNT(*) FROM dwh.musteri WHERE ad = '{v}'"})
               for v in (sik_ad, "Zzyzx")]
        assert pii[0] == pii[1], pii
        assert pii[0]["derleme"] == "OK" and pii[0]["plan"] == [] and "PII" in pii[0]["plan_notu"], pii[0]

        plans = [kit.call("validate_sql", {"sql": f"SELECT COUNT(*) FROM dwh.musteri WHERE sehir = '{v}'"})["plan"]
                 for v in (sik_sehir, "Yok")]
        assert plans[0] and [line.replace(sik_sehir, "?") for line in plans[0]] == \
            [line.replace("Yok", "?") for line in plans[1]], plans
        assert not any(k in line for p in plans for line in p for k in ("cost=", "rows=", "width=")), plans


def test_value_errors_from_the_engine_are_masked(kit):
    assert_value_errors_are_masked(kit, "SELECT SUM(CAST(sehir AS INTEGER)) AS n FROM dwh.musteri",
                                   "SELECT MAX(CAST(sehir AS DATE)) AS n FROM dwh.musteri")


# ---------------------------------------------------------------- yönetim: yetki durumları gerçek sunucuda
_PG_CASES = {      # ad: (yetki komutları, "yazma" maddesinin beklenen durumu)
    "temiz": ([], "uygun"),
    "tablo": (["GRANT DELETE ON dwh.siparis TO {u}"], "engel"),
    "kolon": (["GRANT UPDATE (sehir) ON dwh.musteri TO {u}"], "engel"),
    "tetik": (["GRANT TRIGGER ON dwh.siparis TO {u}"], "engel"),
    "rol": (["GRANT INSERT ON dwh.siparis TO yd_grup", "GRANT yd_grup TO {u}"], "engel"),
    "mirassiz_rol": (["ALTER ROLE {u} NOINHERIT", "GRANT yd_grup TO {u}"], "engel"),
    "yonetilen_rol": (["GRANT yd_grup TO {u} WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"], "engel"),
    "sahip": (["CREATE TABLE dwh.yd_tablo (id INT)", "ALTER TABLE dwh.yd_tablo OWNER TO {u}"], "engel"),
    "ddl": (["GRANT CREATE ON SCHEMA dwh TO {u}"], "engel"),
    "sira": (["GRANT USAGE ON SEQUENCE dwh.yd_sira TO {u}"], "engel"),
    "hazir_rol": (["GRANT pg_write_all_data TO {u}"], "engel"),
    "super": (["ALTER ROLE {u} SUPERUSER"], "engel"),
    "cogaltma": (["ALTER ROLE {u} REPLICATION"], "engel"),
    "sunucu_ayari": (["GRANT ALTER SYSTEM ON PARAMETER archive_command TO {u}"], "engel"),
    "sistem_fonksiyonu": (["GRANT EXECUTE ON FUNCTION pg_catalog.lo_export(oid, text) TO {u}"], "belirsiz"),
    "yordam": (["GRANT EXECUTE ON FUNCTION dwh.yd_sil() TO {u}"], "belirsiz"),
}


@pytest.fixture(scope="module")
def permission_users(kit):
    """Her yetki durumu için ayrı rol; hepsi yalnızca bu test container'ında. Dönen: (admin, url(ad))."""
    import seed_postgres
    from sqlalchemy.engine import make_url
    env = load_env(KIT)
    password = env["AI_READONLY_PASSWORD"]
    admin = seed_postgres._connect(HOST, PORT, env)

    def run(*statements):
        for s in statements:
            admin.execute(s)

    def drop():
        run("DROP TABLE IF EXISTS dwh.yd_tablo", "DROP FUNCTION IF EXISTS dwh.yd_sil()", "DROP SEQUENCE IF EXISTS dwh.yd_sira")
        for role in (*(f"yd_{n}" for n in _PG_CASES), "yd_dosya", "yd_grup"):
            if admin.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone():
                run(f"DROP OWNED BY {role}", f"DROP ROLE {role}")
    drop()
    run("CREATE ROLE yd_grup", "CREATE SEQUENCE dwh.yd_sira",
        "CREATE FUNCTION dwh.yd_sil() RETURNS void LANGUAGE sql SECURITY DEFINER AS 'DELETE FROM dwh.siparis WHERE false'",
        "REVOKE EXECUTE ON FUNCTION dwh.yd_sil() FROM PUBLIC")
    for name, (grants, _) in {**_PG_CASES, "dosya": (["GRANT pg_read_server_files TO {u}"], "")}.items():
        u = f"yd_{name}"
        run(f"CREATE ROLE {u} LOGIN PASSWORD '{password}'", f"GRANT USAGE ON SCHEMA dwh TO {u}",      # test.env: alfasayısal
            f"GRANT SELECT ON dwh.musteri, dwh.siparis, dwh.urun, dwh.v_aktif_musteri TO {u}", *(g.format(u=u) for g in grants))
    base = make_url(kit.cfg.db_url)

    def url(name):
        return base.set(username=f"yd_{name}", password=password).render_as_string(hide_password=False)
    yield run, url
    drop()
    admin.close()


@pytest.mark.parametrize("name", _PG_CASES)
def test_permission_states(kit, permission_users, name):
    _, url = permission_users
    items, _ = permission_items(kit.cfg, url(name))
    assert items["yazma"]["durum"] == _PG_CASES[name][1], items
    assert "okunamadı" not in str(items), items
    assert items["pii"]["durum"] == "dikkat" and items["genel"] != "uygun"


def test_reading_server_files_bypasses_table_privileges(kit, permission_users):
    """Kişisel veri kolonunda SELECT olmasa da veri dosyasını okuyabilen kullanıcı "okunamıyor" gösterilmez."""
    run, url = permission_users
    run(permission_items(kit.cfg, url("dosya"))[1])
    items, _ = permission_items(kit.cfg, url("dosya"))
    assert items["pii"]["durum"] == items["sema"]["durum"] == "belirsiz" and items["genel"] == "dikkat", items


def test_suggested_commands_lead_to_clean_result(kit, permission_users):
    """Ekranda gösterilen komutlar yöneticiyle çalıştırılınca aynı kullanıcı "uygun" olur."""
    run, url = permission_users
    _, commands = permission_items(kit.cfg, url("temiz"))
    run(commands)
    items, _ = permission_items(kit.cfg, url("temiz"))
    assert items["genel"] == "uygun", items
