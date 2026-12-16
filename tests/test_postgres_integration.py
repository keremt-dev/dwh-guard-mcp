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

from container_common import GuardContract, Kit, load_env, load_kit_config, require_local_host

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


class TestPostgres(GuardContract):
    # ---------- lehçeye özgü guard kararları, gerçek motorda ----------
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
