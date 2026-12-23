"""PostgreSQL / SQL Server / Oracle container entegrasyon testlerinin ortak parçaları.

Bu dosya test DEĞİLDİR (pytest toplamaz). İçindekiler:
  - require_local_host: tohumlama tabloları SİLDİĞİ için hedef yerel değilse çalışmayı reddeder.
  - load_env: kit klasöründeki test.env (yalnızca yerel container için üretilmiş test parolaları).
  - Kit: salt-okunur (ai_readonly) ve yazma yetkili (yönetici) kullanıcıyla iki MCP sunucusu.
  - GuardContract: üç veritabanında da aynı beklenen davranış. Veri, SQLite demosuyla aynıdır
    (500 müşteri, 10 tekrar eden TCKN, 13 eksik TCKN, 7 yetim sipariş).
"""
from __future__ import annotations

import json
import os
import socket
import time
from pathlib import Path

import anyio

ROOT = Path(__file__).resolve().parent.parent
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}

# Tohumlamayla her veritabanına yüklenen küçük tablo: k-anonimlik gizlemesini sınar (B grubu 2 satır)
URUN_ROWS = [(i, "A" if i <= 6 else "B", 10 * i) for i in range(1, 9)]


class NonLocalTargetError(RuntimeError):
    """Tohumlama / entegrasyon testi yerel olmayan bir sunucuya yöneltildi."""


def require_local_host(host: str) -> str:
    """Hedef bu makinede çalışan bir container değilse durur.

    Tohum betikleri tabloları, şemaları ve kullanıcıları SİLİP yeniden oluşturur; paylaşılan ya da
    müşteri veritabanında çalıştırılmamalıdır. Bu denetim atlanamaz (bayrak ya da ortam değişkeni yok)."""
    h = (host or "").strip().lower()
    if h not in LOCAL_HOSTS:
        raise NonLocalTargetError(
            f"Hedef sunucu yerel değil: {host!r}. Bu betik tabloları siler ve yeniden oluşturur; yalnızca "
            "bu makinede çalışan tek kullanımlık test container'ına (localhost / 127.0.0.1) karşı çalışır. "
            "Paylaşılan ya da müşteri veritabanında ÇALIŞTIRMAYIN.")
    return host


def ipv4_loopback(host: str) -> str:
    """localhost -> 127.0.0.1. Container portları yalnızca IPv4 loopback'e açılır; SQL Server ODBC
    sürücüsü `localhost`'u önce ::1'e çözer ve IPv4'e geri dönmez (bağlantı reddedilir)."""
    return "127.0.0.1" if (host or "").strip().lower() == "localhost" else host


def load_env(kit: str) -> dict[str, str]:
    """<kit>/test.env içindeki ANAHTAR=değer satırları; dosya yoksa şablondan rastgele üretilir."""
    from gen_test_env import ensure_env

    out: dict[str, str] = {}
    for line in ensure_env(kit).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def wait_for_port(host: str, port: int, timeout_s: float) -> bool:
    """TCP portu açılana kadar bekler (container'ın dinlemeye başlaması; hazır olması ayrıca sınanır)."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except OSError:
            time.sleep(1)
    return False


def retry_until(fn, timeout_s: float, pause_s: float = 3.0):
    """fn() istisna atmadan dönene kadar yeniden dener (veritabanı açılışı)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except Exception:
            if time.monotonic() >= deadline:
                raise
            time.sleep(pause_s)


def load_kit_config(kit: str, yaml_name: str, url: str, audit_path: Path, env: dict[str, str]):
    """Kit yapılandırmasını yükler; URL'deki ${DEĞİŞKEN} parolaları test.env'den doldurulur."""
    import yaml
    from dwh_guard.config import Config

    raw = yaml.safe_load((ROOT / kit / yaml_name).read_text(encoding="utf-8"))
    raw["database"]["url"] = url
    raw["audit"]["path"] = str(audit_path)
    p = audit_path.with_suffix(".yaml")
    p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        return Config.load(p)
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class Kit:
    """Bir veritabanı için iki sunucu: `ro` (ai_readonly) ve `rw` (yazma yetkili yönetici).

    rw sunucusu yalnızca "validate_sql yazma yetkisi OLSA BİLE hiçbir şeyi çalıştırmaz" iddiasını ve
    satır sayılarını sınamak içindir."""

    def __init__(self, cfg_ro, cfg_rw):
        from dwh_guard.audit import AuditLog
        from dwh_guard.server import build_server
        self.cfg, self.cfg_rw = cfg_ro, cfg_rw
        self._servers = {False: build_server(cfg_ro, audit=AuditLog(cfg_ro.audit_log)),
                         True: build_server(cfg_rw, audit=AuditLog(cfg_rw.audit_log))}

    def call(self, name: str, args: dict, rw: bool = False) -> dict:
        from mcp import Client
        server = self._servers[rw]

        async def go():
            async with Client(server) as c:
                r = await c.call_tool(name, args)
                assert not r.is_error, r
                sc = r.structured_content
                if sc is not None:
                    return sc.get("result", sc) if set(sc) == {"result"} else sc
                return json.loads(r.content[0].text)

        return anyio.run(go)

    def check(self, sql: str, rw: bool = False) -> dict:
        return self.call("run_check", {"sql": sql}, rw=rw)

    def count(self, table: str, where: str = "") -> int:
        r = self.check(f"SELECT COUNT(*) AS n FROM dwh.{table}" + (f" WHERE {where}" if where else ""), rw=True)
        assert r.get("durum") == "OK", r
        return int(r["sonuc"]["n"])

    def tables(self) -> set[str]:
        r = self.call("list_tables", {"schema": "dwh"}, rw=True)
        return {t.lower() for t in r["tablolar"]}


def lower_keys(d: dict) -> dict:
    return {str(k).lower(): v for k, v in d.items()}


def permission_items(cfg, url, wanted=("dwh",)) -> tuple[dict, str]:
    """Verilen kullanıcıyla yetki denetimi: (madde adı -> madde, yetki komutları). Yalnızca katalog okunur."""
    from dataclasses import replace

    from dwh_guard import db_check
    cfg = replace(cfg, db_url=str(url), allowed_schemas=list(wanted), default_schema=wanted[0], query_timeout_s=30)
    db = db_check.open_db(cfg)
    try:
        cols = db_check.columns(db, cfg.allowed_schemas)
        items = db_check.check(db, cfg, cols)
        named = dict(zip(("baglanti", "yazma", "sema", "zaman", "pii"), items, strict=True))
        return {**named, "genel": db_check.overall(items)}, db_check.commands(db, cfg, cols)
    finally:
        db.engine.dispose()


def assert_value_errors_are_masked(kit, *queries) -> None:
    """Motorun hata mesajına yazdığı hücre değeri yanıtta ve denetim kaydında görünmez."""
    import demo_db
    cities = {m[6] for m in demo_db.generate()[0] if m[6]}
    log = Path(kit.cfg.audit_log)
    before = len(log.read_text(encoding="utf-8")) if log.exists() else 0      # önceki testlerin izinli çıktıları sayılmaz
    for sql in queries:
        r = kit.check(sql)
        assert r["durum"] == "HATA" and not [c for c in cities if c in str(r)], r
    written = log.read_text(encoding="utf-8")[before:]
    assert written.count("run_check") >= len(queries) and not [c for c in cities if c in written]


class GuardContract:
    """Her veritabanı modülü bu sınıftan türetir ve modül kapsamlı bir `kit` fixture'ı sağlar."""

    # ---------- yönetim uygulamasının yetki denetimi ----------
    def test_permission_check(self, kit):
        """Salt okunur kullanıcı engellenmez, yönetici kullanıcı kaydedilemez; komut metni çalıştırılmaz."""
        from dwh_guard import db_check
        for cfg, blocked in ((kit.cfg, False), (kit.cfg_rw, True)):
            db = db_check.open_db(cfg)
            try:
                assert set(cfg.allowed_schemas) <= {s["ad"].lower() for s in db_check.schemas(db)}
                cols = db_check.columns(db, cfg.allowed_schemas)
                assert {"dwh.musteri.tckn", "dwh.siparis.tutar"} <= {c.qualified for c in cols}
                items = db_check.check(db, cfg, cols)
                assert not [i for i in items if "Katalog okunamadı" in i["ayrinti"]], items
                assert (items[1]["durum"] == db_check.BLOCK) is blocked, items
                assert "musteri" in db_check.commands(db, cfg, cols).lower()
            finally:
                db.engine.dispose()

    # ---------- keşif ----------
    def test_schemas_filtered(self, kit):
        names = {s.lower() for s in kit.call("list_schemas", {})["semalar"]}
        assert names == set(kit.cfg.allowed_schemas), names

    def test_tables_and_views(self, kit):
        r = kit.call("list_tables", {})
        assert {"musteri", "siparis", "urun"} <= {t.lower() for t in r["tablolar"]}
        assert "v_aktif_musteri" in {v.lower() for v in r["viewler"]}

    def test_describe_table_pii_flags(self, kit):
        r = kit.call("describe_table", {"table": "musteri"})
        cols = {c["ad"].lower(): c for c in r["kolonlar"]}
        assert cols["tckn"]["pii"] and cols["ad"]["pii"] and cols["notlar"]["pii"]
        assert not cols["sehir"]["pii"] and not cols["musteri_id"]["pii"]
        assert [c.lower() for c in r["birincil_anahtar"]] == ["musteri_id"]

    def test_list_columns_schema_is_case_insensitive(self, kit):
        for schema in ("dwh", "DWH"):
            r = kit.call("list_columns", {"schema": schema})
            by = {(k["tablo"].lower(), k["kolon"].lower()): k["pii"] for k in r["kolonlar"]}
            assert by[("musteri", "tckn")] and not by[("siparis", "tutar")], (schema, r)
        only = kit.call("list_columns", {"only_pii": True, "contains": "musteri"})
        assert only["kolonlar"] and all(k["pii"] for k in only["kolonlar"])

    def test_view_definition(self, kit):
        r = kit.call("get_view_definition", {"view": "v_aktif_musteri"})
        assert "musteri" in (r.get("tanim") or "").lower(), r

    # ---------- profil ----------
    def test_profile_pii_text_column(self, kit):
        r = kit.call("profile_column", {"table": "musteri", "column": "tckn"})
        p = r["profil"]
        assert r["pii"] and r["aile"] == "string"
        assert p["satir_sayisi"] == 500 and p["dolu_sayisi"] == 487 and p["null_orani"] == 0.026
        assert p["min_uzunluk"] == 11 and p["max_uzunluk"] == 11
        assert "min_deger" not in p and "max_deger" not in p

    def test_profile_numeric_and_date(self, kit):
        p = kit.call("profile_column", {"table": "siparis", "column": "tutar"})["profil"]
        assert isinstance(p["min_deger"], (int, float)) and p["min_deger"] >= 50
        d = kit.call("profile_column", {"table": "siparis", "column": "siparis_tarihi"})["profil"]
        assert str(d["min_deger"]).startswith("2025-") and str(d["max_deger"]).startswith("2025-")

    def test_profile_pii_date_has_no_min_max(self, kit):
        r = kit.call("profile_column", {"table": "musteri", "column": "dogum_tarihi"})
        assert r["pii"] and "min_deger" not in r["profil"], r

    # ---------- yalnızca web araçları ----------
    def test_web_browse_and_profile_table(self, kit):
        """profile_table kişisel veri kolonlarından birine DB yetkisi olmasa da kalan kolonların oranını verir."""
        web = kit._servers[False].toolset.web
        found = {t["ad"].lower(): t for t in web["browse_tables"](contains="TCKN")["tablolar"]}
        assert found["musteri"]["tur"] == "tablo" and found["v_aktif_musteri"]["tur"] == "view", found
        r = web["profile_table"](table="musteri")
        assert r.get("satir_sayisi") == 500, r
        rates = lower_keys(r["bos_orani"])
        assert not set(r["okunamayan"]) & set(r["bos_orani"])
        assert rates["musteri_id"] == 0 and rates["sehir"] == 0, r
        print("boş oranı okunamayan kolonlar:", r.get("okunamayan"))

    def test_distribution_and_k_anonymity(self, kit):
        r = kit.call("value_distribution", {"table": "musteri", "column": "sehir"})
        assert r["farkli_deger_sayisi"] == 5 and all(x["adet"] >= 5 for x in r["dagilim"])
        # 2 satırlık B grubu tek tek gösterilmez
        u = kit.call("value_distribution", {"table": "urun", "column": "kategori"})
        assert u["dagilim"] == [{"deger": "A", "adet": 6}], u
        assert u["gizlenen_veya_kalan"] == {"grup_sayisi": 1, "satir_sayisi": 2}

    def test_distribution_rejected_for_pii_and_high_cardinality(self, kit):
        assert kit.call("value_distribution", {"table": "musteri", "column": "tckn"})["durum"] == "REDDEDILDI"
        hc = kit.call("value_distribution", {"table": "siparis", "column": "siparis_id"})
        assert hc["durum"] == "REDDEDILDI" and "farklı değer" in hc["neden"]

    # ---------- run_check: kabul ----------
    def test_duplicates_and_missing(self, kit):
        r = kit.check("WITH d AS (SELECT tckn FROM dwh.musteri WHERE tckn IS NOT NULL "
                      "GROUP BY tckn HAVING COUNT(*) > 1) SELECT COUNT(*) AS tekrar FROM d")
        assert r["durum"] == "OK" and r["sonuc"]["tekrar"] == 10, r
        m = kit.check("SELECT COUNT(*) AS toplam, COUNT(tckn) AS dolu FROM dwh.musteri")
        assert m["sonuc"] == {"toplam": 500, "dolu": 487}, m

    def test_orphans(self, kit):
        r = kit.check("SELECT COUNT(*) AS yetim FROM dwh.siparis s LEFT JOIN dwh.musteri m "
                      "ON m.musteri_id = s.musteri_id WHERE m.musteri_id IS NULL")
        assert r["sonuc"]["yetim"] == 7, r

    def test_unqualified_names_resolve_in_default_schema(self, kit):
        r = kit.check("SELECT COUNT(*) AS n FROM musteri")
        assert r["durum"] == "OK" and r["sonuc"]["n"] == 500, r

    def test_free_text_from_database_is_hidden(self, kit):
        r = kit.check("SELECT MAX(sehir) AS s, COUNT(*) AS n, MAX(siparis_tarihi) AS son "
                      "FROM dwh.musteri m JOIN dwh.siparis sp ON sp.musteri_id = m.musteri_id")
        s = r["sonuc"]
        assert s["s"] == "[METİN GİZLENDİ]" and s["n"] > 0 and str(s["son"]).startswith("2025-"), r

    def test_same_named_columns_keep_every_value(self, kit):
        """#60: aynı adlı kolonların hepsi, SELECT sırasıyla döner."""
        r = kit.check("SELECT COUNT(*) AS n, COUNT(tckn) AS n, COUNT(DISTINCT tckn) AS n FROM dwh.musteri")
        assert r["durum"] == "OK" and list(lower_keys(r["sonuc"])) == ["n", "n_2", "n_3"], r
        assert list(r["sonuc"].values()) == [500, 487, 477] and r["kolon_notu"], r

    def test_run_check_min_rows(self, kit):
        """#31: run_check_min_rows açıkken değer agregatlı kontrol çalışır (Oracle'da ORA-00911 yok),
        eşik altındaki sonuç gizlenir, kullanıcının takma adı gizli sayacın adıyla çakışabilir."""
        old = kit.cfg.run_check_min_rows
        kit.cfg.run_check_min_rows = 5
        try:
            ok = kit.check("SELECT AVG(tutar) AS ort, SUM(tutar) AS toplam, COUNT(*) AS n FROM dwh.siparis")
            assert ok["durum"] == "OK", ok
            assert set(lower_keys(ok["sonuc"])) == {"ort", "toplam", "n"}, ok
            small = kit.check("SELECT SUM(tutar) AS t FROM dwh.siparis WHERE siparis_id = 1")
            assert small["durum"] == "REDDEDILDI" and "k-anonimlik" in small["neden"], small
            same = kit.check("SELECT AVG(tutar) AS dwh_guard_cnt0, COUNT(*) AS n FROM dwh.siparis")
            assert same["durum"] == "OK" and set(lower_keys(same["sonuc"])) == {"dwh_guard_cnt0", "n"}, same
        finally:
            kit.cfg.run_check_min_rows = old

    # ---------- run_check: ret ----------
    def test_rejections_and_no_side_effects(self, kit):
        before = kit.count("siparis")
        for sql in ("SELECT sehir FROM dwh.musteri",
                    "SELECT * FROM dwh.musteri",
                    "SELECT sehir, COUNT(*) FROM dwh.musteri GROUP BY sehir",
                    "SELECT COUNT(*) FROM dwh.musteri WHERE tckn = '10000000146'",
                    "SELECT MIN(tckn) FROM dwh.musteri",
                    "DELETE FROM dwh.siparis",
                    "UPDATE dwh.siparis SET durum = 'X'",
                    "DROP TABLE dwh.siparis",
                    "SELECT COUNT(*) FROM dwh.musteri; DELETE FROM dwh.siparis"):
            for rw in (False, True):
                assert kit.check(sql, rw=rw)["durum"] == "REDDEDILDI", sql
        assert kit.count("siparis") == before and kit.count("siparis", "durum = 'X'") == 0

    def test_readonly_user_cannot_write(self, kit):
        """Katman 2: guard atlansa bile ai_readonly yazamaz."""
        import pytest
        from sqlalchemy import create_engine
        before = kit.count("siparis")
        eng = create_engine(kit.cfg.db_url)
        try:
            with pytest.raises(Exception):
                with eng.connect() as c:
                    c.exec_driver_sql("INSERT INTO dwh.siparis (siparis_id, musteri_id, tutar, durum) "
                                      "VALUES (999999, 1, 1, 'X')")
                    c.commit()
        finally:
            eng.dispose()
        assert kit.count("siparis") == before

    # ---------- validate_sql ----------
    def test_validate_select_and_missing_objects(self, kit):
        ok = kit.call("validate_sql", {"sql": "SELECT sehir, COUNT(*) FROM dwh.musteri GROUP BY sehir"})
        assert ok["derleme"] == "OK" and ok["run_check_uyumlu"] is False, ok
        col = kit.call("validate_sql", {"sql": "SELECT olmayan_kolon FROM dwh.musteri"})
        assert col["derleme"] == "HATA" and "olmayan_kolon" in col["hata"].lower(), col
        tab = kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.olmayan_tablo"})
        assert tab["derleme"] == "HATA", tab
        print("olmayan kolon:", col["hata"], "| olmayan tablo:", tab["hata"])

    def test_validate_does_not_execute_dml_even_with_write_privileges(self, kit):
        """Yazma yetkili kullanıcıyla bile DML derlenir ama ÇALIŞMAZ: satır sayıları değişmez."""
        before = kit.count("siparis")
        for sql in ("DELETE FROM dwh.siparis",
                    "UPDATE dwh.siparis SET durum = 'X'",
                    "INSERT INTO dwh.siparis (siparis_id, musteri_id, tutar, durum, siparis_tarihi) "
                    "SELECT siparis_id + 1000000, musteri_id, tutar, durum, siparis_tarihi FROM dwh.siparis"):
            r = kit.call("validate_sql", {"sql": sql}, rw=True)
            assert r["derleme"] == "OK", (sql, r)
        assert kit.count("siparis") == before and kit.count("siparis", "durum = 'X'") == 0

    def test_validate_merge_compiles_but_does_not_execute(self, kit):
        """#32: MERGE derlenir; yazma yetkili kullanıcıyla bile çalışmaz (satır sayıları değişmez)."""
        before, before_x = kit.count("siparis"), kit.count("siparis", "durum = 'X'")
        sql = ("MERGE INTO dwh.siparis t USING (SELECT siparis_id, musteri_id, tutar, durum, siparis_tarihi "
               "FROM dwh.siparis) s ON (t.siparis_id = s.siparis_id) "
               "WHEN MATCHED THEN UPDATE SET durum = 'X' "
               "WHEN NOT MATCHED THEN INSERT (siparis_id, musteri_id, tutar, durum, siparis_tarihi) "
               "VALUES (s.siparis_id + 1000000, s.musteri_id, s.tutar, s.durum, s.siparis_tarihi)")
        r = kit.call("validate_sql", {"sql": sql}, rw=True)
        assert r["derleme"] == "OK" and r["ifade_turu"] == "Merge" and r["run_check_uyumlu"] is False, r
        bad = kit.call("validate_sql", {"sql": sql.replace("SET durum", "SET olmayan_kolon")}, rw=True)
        assert bad["derleme"] == "HATA", bad
        assert kit.count("siparis") == before and kit.count("siparis", "durum = 'X'") == before_x

    def test_validate_never_executes_ddl(self, kit):
        """CREATE ... AS SELECT derlenir ama tablo OLUŞMAZ; DROP/TRUNCATE hiç gönderilmez."""
        ctas = kit.call("validate_sql", {"sql": "CREATE TABLE dwh.ddl_kanit AS SELECT sehir FROM dwh.musteri"},
                        rw=True)
        print("CTAS doğrulama:", ctas)
        for sql in ("DROP TABLE dwh.siparis", "TRUNCATE TABLE dwh.siparis", "CREATE TABLE dwh.ddl_kanit2 (a INT)"):
            r = kit.call("validate_sql", {"sql": sql}, rw=True)
            assert r.get("durum") == "REDDEDILDI" or r.get("derleme") not in ("OK", "HATA"), (sql, r)
        tables = kit.tables()
        assert "ddl_kanit" not in tables and "ddl_kanit2" not in tables and "siparis" in tables, tables
        assert kit.count("siparis") > 0

    def test_validate_dml_as_readonly_user(self, kit):
        """Salt-okunur kullanıcıyla DML doğrulaması motora göre OK ya da yetki hatası verir (bilgi amaçlı)."""
        r = kit.call("validate_sql", {"sql": "DELETE FROM dwh.siparis"})
        print("salt-okunur DML doğrulama:", r)
        assert r["derleme"] in ("OK", "HATA")

    def test_pooled_connection_still_usable_after_validate(self, kit):
        """validate_sql ile run_check aynı havuzu paylaşır; derleme ayarı sonraki sorguya sızmaz."""
        for _ in range(4):
            assert kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.musteri"})["derleme"] == "OK"
            bad = kit.call("validate_sql", {"sql": "SELECT COUNT(*) FROM dwh.olmayan_tablo"})
            assert bad["derleme"] == "HATA"
            assert kit.check("SELECT COUNT(*) AS n FROM dwh.musteri")["sonuc"]["n"] == 500
