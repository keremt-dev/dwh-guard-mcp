"""Trino entegrasyon testleri. TRINO_TEST_HOST tanımlı değilse atlanır.

Tek kullanımlık test Trino'su gerekir (trino-test/docker-compose.yml): tohumlama tabloları siler.
Paylaşılan / müşteri Trino'sunda ÇALIŞTIRMAYIN.

  $env:TRINO_TEST_HOST="localhost"; $env:TRINO_TEST_PORT="8080"; pytest -q -rA tests/test_trino_integration.py
"""
import json
import os
import sys
from pathlib import Path

import anyio
import pytest

HOST = os.environ.get("TRINO_TEST_HOST")
PORT = int(os.environ.get("TRINO_TEST_PORT", "8080"))
pytestmark = pytest.mark.skipif(not HOST, reason="TRINO_TEST_HOST tanımlı değil (Trino test ortamı yok)")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "trino-test"))


@pytest.fixture(scope="module")
def seeded():
    if os.environ.get("TRINO_TEST_SKIP_SEED") == "1":
        return {"view": True}
    from container_common import require_local_host
    require_local_host(HOST)   # tohumlama tabloları siler: yalnızca yerel test container'ı (#35)
    import seed_trino
    info = seed_trino.seed(HOST, PORT)
    assert info["satirlar"] == {"musteri": 500, "siparis": info["satirlar"]["siparis"]}
    return info


@pytest.fixture()
def tcfg(tmp_path, seeded):
    import yaml
    from dwh_guard.config import Config
    raw = yaml.safe_load((ROOT / "trino-test" / "config.trino-test.yaml").read_text(encoding="utf-8"))
    raw["database"]["url"] = f"trino://ai_readonly@{HOST}:{PORT}/memory/dwh"
    raw["audit"]["path"] = str(tmp_path / "audit.jsonl")
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    return Config.load(p)


def call(cfg, name, args):
    from mcp import Client
    from dwh_guard.audit import AuditLog
    from dwh_guard.server import build_server
    server = build_server(cfg, audit=AuditLog(cfg.audit_log))

    async def go():
        async with Client(server) as c:
            r = await c.call_tool(name, args)
            assert not r.is_error, r
            sc = r.structured_content
            if sc is not None:
                return sc.get("result", sc) if set(sc) == {"result"} else sc
            return json.loads(r.content[0].text)

    return anyio.run(go)


# ---------- keşif ----------
def test_schemas_filtered(tcfg):
    assert call(tcfg, "list_schemas", {})["semalar"] == ["dwh"]


def test_tables_and_views(tcfg, seeded):
    r = call(tcfg, "list_tables", {})
    assert {"musteri", "siparis"} <= set(r["tablolar"])
    if seeded["view"]:
        assert "v_aktif_musteri" in r["viewler"]


def test_describe_table_pii_flags(tcfg):
    r = call(tcfg, "describe_table", {"table": "musteri"})
    cols = {c["ad"]: c for c in r["kolonlar"]}
    assert cols["tckn"]["pii"] and cols["ad"]["pii"] and not cols["sehir"]["pii"]
    # DB katmanı: allow=false kolonlar ai_readonly'ye hiç görünmemeli (ya da görünüp sorgulanamamalı)
    print("ai_readonly'nin gördüğü kolonlar:", sorted(cols))


# ---------- profil ----------
def test_profile_masked_tckn_is_hash(tcfg):
    """DB katmanı maskesi devrede: tckn yerine 64 karakterlik sha256 hex görülür."""
    p = call(tcfg, "profile_column", {"table": "musteri", "column": "tckn"})["profil"]
    assert p["satir_sayisi"] == 500 and p["dolu_sayisi"] == 487
    assert p["min_uzunluk"] == 64 and p["max_uzunluk"] == 64


def test_profile_decimal_and_date(tcfg):
    p = call(tcfg, "profile_column", {"table": "siparis", "column": "tutar"})["profil"]
    assert isinstance(p["min_deger"], (int, float)) and p["min_deger"] >= 50
    d = call(tcfg, "profile_column", {"table": "siparis", "column": "siparis_tarihi"})["profil"]
    assert d["min_deger"].startswith("2025-") and d["max_deger"].startswith("2025-")


def test_distribution(tcfg):
    r = call(tcfg, "value_distribution", {"table": "musteri", "column": "sehir"})
    assert r["farkli_deger_sayisi"] == 5 and all(x["adet"] >= 5 for x in r["dagilim"])


# ---------- kontroller ----------
def test_duplicates_survive_hash_mask(tcfg):
    """Maskeli (hash) TCKN üzerinde tekrar kontrolü hâlâ doğru sonucu verir."""
    r = call(tcfg, "run_check", {"sql": "WITH d AS (SELECT tckn FROM musteri WHERE tckn IS NOT NULL "
                                        "GROUP BY tckn HAVING COUNT(*) > 1) SELECT COUNT(*) AS tekrar FROM d"})
    assert r["durum"] == "OK" and r["sonuc"]["tekrar"] == 10


def test_same_named_columns_keep_every_value(tcfg):
    r = call(tcfg, "run_check", {"sql": "SELECT COUNT(*) AS n, COUNT(tckn) AS n FROM musteri"})
    assert r["durum"] == "OK" and r["sonuc"] == {"n": 500, "n_2": 487}, r


def test_orphans(tcfg):
    r = call(tcfg, "run_check", {"sql": "SELECT COUNT(*) AS yetim FROM siparis s LEFT JOIN musteri m "
                                        "ON m.musteri_id = s.musteri_id WHERE m.musteri_id IS NULL"})
    assert r["sonuc"]["yetim"] == 7


def test_trino_types_and_functions(tcfg):
    r = call(tcfg, "run_check", {"sql": "SELECT MAX(siparis_tarihi) AS son, SUM(tutar) AS toplam, "
                                        "count_if(durum = 'IPTAL') AS iptal, approx_distinct(musteri_id) AS m "
                                        "FROM siparis"})
    s = r["sonuc"]
    assert s["son"].startswith("2025-") and isinstance(s["toplam"], (int, float)) and s["iptal"] > 0


def test_run_check_min_rows(tcfg):
    """#31: gizli sayaç adı Trino'da da geçerli; eşik altı gizlenir; kullanıcı aynı adı kullanabilir."""
    tcfg.run_check_min_rows = 5
    ok = call(tcfg, "run_check", {"sql": "SELECT AVG(tutar) AS ort, SUM(tutar) AS toplam, COUNT(*) AS n "
                                         "FROM siparis"})
    assert ok["durum"] == "OK" and set(ok["sonuc"]) == {"ort", "toplam", "n"}, ok
    small = call(tcfg, "run_check", {"sql": "SELECT SUM(tutar) AS t FROM siparis WHERE siparis_id = 1"})
    assert small["durum"] == "REDDEDILDI" and "k-anonimlik" in small["neden"], small
    same = call(tcfg, "run_check", {"sql": "SELECT AVG(tutar) AS dwh_guard_cnt0, COUNT(*) AS n FROM siparis"})
    assert same["durum"] == "OK" and set(same["sonuc"]) == {"dwh_guard_cnt0", "n"}, same


def test_array_result_free_text_hidden(tcfg):
    r = call(tcfg, "run_check", {"sql": "SELECT MAX(ARRAY[sehir]) AS a FROM musteri"})
    assert r["sonuc"]["a"] == ["[METİN GİZLENDİ]"], r


def test_db_layer_denies_hidden_column(tcfg):
    """Guard COUNT(email)'e izin verir; Trino erişim kuralı yine de reddeder (katman 2)."""
    r = call(tcfg, "run_check", {"sql": "SELECT COUNT(email) AS n FROM musteri"})
    assert r["durum"] == "HATA" and "access denied" in r["hata"].lower(), r


def test_guard_blocks_system_and_other_catalogs(tcfg):
    for sql in ("SELECT COUNT(*) FROM system.runtime.queries",
                "SELECT COUNT(*) FROM tpch.tiny.customer",
                "SELECT COUNT(*) FROM TABLE(system.query(query => 'select 1'))"):
        assert call(tcfg, "run_check", {"sql": sql})["durum"] == "REDDEDILDI", sql


def test_readonly_user_cannot_write(tcfg):
    from sqlalchemy import create_engine
    eng = create_engine(tcfg.db_url)
    with pytest.raises(Exception) as ei:
        with eng.connect() as c:
            c.exec_driver_sql("INSERT INTO dwh.siparis VALUES (1, 1, 1.00, 'X', DATE '2025-01-01')")
    assert "access denied" in str(ei.value).lower()


# ---------- validate_sql ----------
def test_validate_select_ok_and_bad_column(tcfg):
    ok = call(tcfg, "validate_sql", {"sql": "SELECT sehir, COUNT(*) FROM musteri GROUP BY sehir"})
    assert ok["derleme"] == "OK" and ok["run_check_uyumlu"] is False
    bad = call(tcfg, "validate_sql", {"sql": "SELECT olmayan_kolon FROM musteri"})
    assert bad["derleme"] == "HATA" and "olmayan_kolon" in bad["hata"].lower()


def test_validate_insert_behaviour(tcfg):
    """Salt-okunur kullanıcıyla DML doğrulaması: Trino yetkiyi analizde kontrol ettiği için
    'Access Denied' beklenir. Sonuç bilgi amaçlı yazdırılır."""
    r = call(tcfg, "validate_sql", {"sql": "INSERT INTO siparis SELECT siparis_id + 1000000, musteri_id, tutar, "
                                           "durum, siparis_tarihi FROM siparis"})
    print("INSERT doğrulama sonucu:", r)
    assert r["derleme"] in ("OK", "HATA")


def test_validate_merge_behaviour(tcfg):
    """#32: MERGE guard'dan geçer ve yalnızca EXPLAIN (TYPE VALIDATE) arkasında gönderilir. Trino yetkiyi ve
    konektörün MERGE desteğini analizde denetlediği için HATA da beklenebilir (bilgi amaçlı); satır sayısı
    değişmez."""
    count = "SELECT COUNT(*) AS n FROM siparis"
    before = call(tcfg, "run_check", {"sql": count})["sonuc"]["n"]
    r = call(tcfg, "validate_sql", {"sql": "MERGE INTO siparis t USING siparis s ON t.siparis_id = s.siparis_id "
                                           "WHEN MATCHED THEN UPDATE SET durum = 'X'"})
    print("MERGE doğrulama sonucu:", r)
    assert r.get("ifade_turu") == "Merge" and r["derleme"] in ("OK", "HATA"), r
    assert call(tcfg, "run_check", {"sql": count})["sonuc"]["n"] == before


def test_view_definition(tcfg, seeded):
    if not seeded["view"]:
        pytest.skip("memory konektörü view oluşturamadı")
    r = call(tcfg, "get_view_definition", {"view": "v_aktif_musteri"})
    assert "musteri" in r["tanim"].lower()
    c = call(tcfg, "run_check", {"sql": "SELECT COUNT(*) AS n, MAX(LENGTH(tckn)) AS l FROM v_aktif_musteri"})
    # SECURITY INVOKER: maske view üzerinden de geçerli -> uzunluk 64
    assert c["sonuc"]["l"] == 64, c


def test_web_browse_and_profile_table(tcfg):
    """Çalışma alanının araçları; yetkisiz kişisel veri kolonu kalan kolonların boş oranını engellemez."""
    from dwh_guard.audit import AuditLog
    from dwh_guard.server import build_server
    web = build_server(tcfg, audit=AuditLog(tcfg.audit_log)).toolset.web
    assert "musteri" in {t["ad"] for t in web["browse_tables"](contains="TCKN")["tablolar"]}
    r = web["profile_table"](table="musteri")
    print("profile_table:", r)
    assert r.get("satir_sayisi") == 500 and r["bos_orani"]["sehir"] == 0, r


def test_permission_check_does_not_claim_certainty(tcfg):
    """Yönetim uygulamasının yetki denetimi: Trino'da yetki katalogdan kesin bilinemez, "uygun" denmez."""
    from dwh_guard import db_check
    db = db_check.open_db(tcfg)
    try:
        assert "dwh" in {s["ad"] for s in db_check.schemas(db)}
        cols = db_check.columns(db, ["dwh"])
        assert "dwh.musteri.tckn" in {c.qualified for c in cols}
        items = db_check.check(db, tcfg, cols)
        assert not [i for i in items if "Katalog okunamadı" in i["ayrinti"]], items
        assert items[1]["durum"] in (db_check.UNKNOWN, db_check.BLOCK) and items[4]["durum"] == db_check.UNKNOWN, items
    finally:
        db.engine.dispose()
