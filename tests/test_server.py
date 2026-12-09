"""MCP sunucusunu gerçek MCP istemcisiyle (bellek içi) uçtan uca test eder."""
import json

import anyio
import pytest
from mcp import Client

from dwh_guard.audit import AuditLog
from dwh_guard.server import build_server


def _call(cfg, name, args):
    server = build_server(cfg, audit=AuditLog(cfg.audit_log))

    async def go():
        async with Client(server) as c:
            r = await c.call_tool(name, args)
            assert not r.is_error, r
            if r.structured_content is not None:
                sc = r.structured_content
                return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
            return json.loads(r.content[0].text)

    return anyio.run(go)


def _dump(x):
    return json.dumps(x, ensure_ascii=False)


def test_tools_listed(cfg):
    server = build_server(cfg, audit=AuditLog(cfg.audit_log))

    async def go():
        async with Client(server) as c:
            return {t.name for t in (await c.list_tools()).tools}

    names = anyio.run(go)
    assert {"list_schemas", "list_tables", "describe_table", "list_columns", "get_view_definition", "profile_column",
            "value_distribution", "run_check", "validate_sql"} <= names


def test_describe_flags_pii(cfg):
    r = _call(cfg, "describe_table", {"table": "musteri"})
    pii = {c["ad"]: c["pii"] for c in r["kolonlar"]}
    assert pii["tckn"] and pii["ad"] and pii["email"] and pii["telefon"] and pii["notlar"]
    assert not pii["sehir"] and not pii["musteri_id"]
    assert r["birincil_anahtar"] == ["musteri_id"]


def test_list_columns_flags_pii_filters_and_truncates(cfg):
    r = _call(cfg, "list_columns", {})
    by = {(k["tablo"], k["kolon"]): k["pii"] for k in r["kolonlar"]}
    assert by[("musteri", "tckn")] and by[("musteri", "email")]
    assert not by[("musteri", "sehir")] and not by[("siparis", "tutar")]
    assert r["toplam"] == len(r["kolonlar"]) and not r["kesildi"]

    only = _call(cfg, "list_columns", {"only_pii": True})
    assert only["kolonlar"] and all(k["pii"] for k in only["kolonlar"])

    sip = _call(cfg, "list_columns", {"contains": "SIPARIS"})
    assert sip["kolonlar"] and all("siparis" in (k["tablo"] + k["kolon"]).lower() for k in sip["kolonlar"])

    cut = _call(cfg, "list_columns", {"limit": 2})
    assert len(cut["kolonlar"]) == 2 and cut["kesildi"] and cut["toplam"] > 2


def test_profile_pii_column_has_no_values(cfg):
    r = _call(cfg, "profile_column", {"table": "musteri", "column": "tckn"})
    p = r["profil"]
    assert p["satir_sayisi"] == 500 and p["dolu_sayisi"] < 500 and p["min_uzunluk"] == 11
    assert "min_deger" not in p and "max_deger" not in p


def test_profile_numeric(cfg):
    r = _call(cfg, "profile_column", {"table": "siparis", "column": "tutar"})
    assert r["profil"]["min_deger"] >= 50 and "ortalama" in r["profil"]


def test_distribution_k_anonymity(cfg):
    r = _call(cfg, "value_distribution", {"table": "musteri", "column": "sehir"})
    assert all(d["adet"] >= 5 for d in r["dagilim"])
    assert r["farkli_deger_sayisi"] == 5


def test_distribution_refuses_pii_and_high_cardinality(cfg):
    assert _call(cfg, "value_distribution", {"table": "musteri", "column": "tckn"})["durum"] == "REDDEDILDI"
    r = _call(cfg, "value_distribution", {"table": "musteri", "column": "musteri_id"})
    assert r["durum"] == "REDDEDILDI" and "kardinal" in r["neden"]


def test_run_check_duplicates_and_orphans(cfg):
    r = _call(cfg, "run_check", {"sql": "WITH d AS (SELECT tckn FROM musteri WHERE tckn IS NOT NULL "
                                        "GROUP BY tckn HAVING COUNT(*) > 1) SELECT COUNT(*) AS tekrar FROM d",
                                 "purpose": "TCKN tekrar kontrolü"})
    assert r["durum"] == "OK" and r["sonuc"]["tekrar"] > 0
    r = _call(cfg, "run_check", {"sql": "SELECT COUNT(*) AS yetim FROM siparis s LEFT JOIN musteri m "
                                        "ON m.musteri_id = s.musteri_id WHERE m.musteri_id IS NULL"})
    assert r["sonuc"]["yetim"] == 7


def test_run_check_hides_free_text_keeps_literals_and_dates(cfg):
    r = _call(cfg, "run_check", {"sql": "SELECT MAX(sehir) AS s, MAX(siparis_tarihi) AS t, "
                                        "CASE WHEN COUNT(*) > 0 THEN 'OK' END AS d FROM musteri, siparis "
                                        "WHERE siparis.musteri_id = musteri.musteri_id"})
    assert r["sonuc"]["s"] == "[METİN GİZLENDİ]"
    assert r["sonuc"]["t"].startswith("2025-") and r["sonuc"]["d"] == "OK"


def test_run_check_rejects_and_audits(cfg):
    r = _call(cfg, "run_check", {"sql": "SELECT tckn, ad FROM musteri"})
    assert r["durum"] == "REDDEDILDI"
    lines = [json.loads(x) for x in open(cfg.audit_log, encoding="utf-8")]
    assert lines[-1]["tool"] == "run_check" and lines[-1]["status"] == "rejected"


def test_view_definition_and_no_pii_leak_anywhere(cfg):
    r = _call(cfg, "get_view_definition", {"view": "v_aktif_musteri"})
    assert "JOIN siparis" in r["tanim"]
    # Hiçbir araç çıktısında geçerli TCKN / e-posta olmamalı
    import re
    from dwh_guard.masking import _tckn_valid
    outs = [r,
            _call(cfg, "profile_column", {"table": "musteri", "column": "notlar"}),
            _call(cfg, "value_distribution", {"table": "musteri", "column": "segment"}),
            _call(cfg, "describe_table", {"table": "musteri"})]
    text = _dump(outs)
    assert not any(_tckn_valid(m) for m in re.findall(r"\d{11}", text))
    assert "@ornek.com.tr" not in text


def test_validate_sql(cfg):
    ok = _call(cfg, "validate_sql", {"sql": "INSERT INTO siparis (siparis_id, tutar) SELECT 1, 2"})
    assert ok["derleme"] == "OK" and ok["run_check_uyumlu"] is False
    bad = _call(cfg, "validate_sql", {"sql": "SELECT olmayan_kolon FROM siparis"})
    assert bad["derleme"] == "HATA" and "olmayan_kolon" in bad["hata"]
    # EXPLAIN çalıştırmaz: tablo hâlâ aynı boyutta
    r = _call(cfg, "run_check", {"sql": "SELECT COUNT(*) AS n FROM siparis WHERE siparis_id = 1"})
    assert r["sonuc"]["n"] == 1
    # İç DML ve Iceberg metadata tablosu validate_sql tarafından reddedilmeli
    inner_dml = _call(cfg, "validate_sql",
                      {"sql": "WITH d AS (DELETE FROM siparis) SELECT COUNT(*) FROM d"})
    assert inner_dml["durum"] == "REDDEDILDI"


def test_run_check_min_rows_k_anonymity(cfg):
    cfg.run_check_min_rows = 5
    # Tekil satırı hedefleyen değer agregatı reddedilmeli
    r_small = _call(cfg, "run_check", {"sql": "SELECT AVG(tutar) AS ort FROM siparis WHERE siparis_id = 1"})
    assert r_small["durum"] == "REDDEDILDI" and "k-anonimlik" in r_small["neden"]
    # Yeterli satırlı değer agregatı geçmeli ve gizli sayaç kolonu sızmamalı
    r_ok = _call(cfg, "run_check", {"sql": "SELECT AVG(tutar) AS ort FROM siparis"})
    assert r_ok["durum"] == "OK" and "ort" in r_ok["sonuc"] and "__dwh_guard_cnt" not in r_ok["sonuc"]
    # Yalnızca COUNT(*) içeren DQ kontrolü etkilenmemeli
    r_cnt = _call(cfg, "run_check", {"sql": "SELECT COUNT(*) AS n FROM siparis WHERE siparis_id = 1"})
    assert r_cnt["durum"] == "OK" and r_cnt["sonuc"]["n"] == 1


@pytest.mark.parametrize("sql", [
    # Issue #11.2: tüm tablo üzerinde koşullu agregasyon -> değer tek satırdan hesaplanır
    "SELECT SUM(CASE WHEN siparis_id = 1 THEN tutar ELSE 0 END) AS t FROM siparis",
    "SELECT SUM(CASE WHEN siparis_id = 1 THEN tutar ELSE 1 END) AS t FROM siparis",
    "SELECT AVG(tutar) FILTER (WHERE siparis_id = 1) AS t FROM siparis",
    "SELECT MAX(CASE WHEN siparis_id = 1 THEN tutar END) AS t FROM siparis",
    "SELECT SUM(tutar * (siparis_id = 1)) AS t FROM siparis",
    "SELECT SUM(CASE WHEN siparis_id = 1 THEN 1 ELSE 0 END * tutar) AS t FROM siparis",
    "SELECT MAX(IIF(siparis_id = 1, tutar, NULL)) AS t FROM siparis",
    # Dış SELECT'te FROM yok; değer agregatı skaler alt sorguda
    "SELECT (SELECT AVG(tutar) FROM siparis WHERE siparis_id = 1) AS t",
    "SELECT (SELECT MAX(tutar) FROM siparis WHERE siparis_id = 1) - 0 AS t, COUNT(*) AS n FROM musteri",
])
def test_run_check_min_rows_conditional_aggregates_blocked(cfg, sql):
    cfg.run_check_min_rows = 5
    r = _call(cfg, "run_check", {"sql": sql})
    assert r["durum"] == "REDDEDILDI", r
    assert "sonuc" not in r


def test_run_check_min_rows_keeps_legit_dq_checks(cfg):
    cfg.run_check_min_rows = 5
    ok = [
        "SELECT SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END) AS eksik FROM musteri",
        "SELECT AVG(tutar) FILTER (WHERE durum = 'IADE') AS ort_iade FROM siparis",
        "SELECT MAX(LENGTH(tckn)) AS m FROM musteri",
        "SELECT (SELECT SUM(tutar) FROM siparis) - (SELECT SUM(tutar) FROM siparis WHERE durum = 'IPTAL') AS f",
        "SELECT AVG(tutar) AS ort, COUNT(*) AS n FROM siparis WHERE durum = 'TESLIM'",
    ]
    for sql in ok:
        r = _call(cfg, "run_check", {"sql": sql})
        assert r["durum"] == "OK", (sql, r)
        assert not any(k.startswith("__dwh_guard_cnt") for k in r["sonuc"]), r


def test_audit_log_rotation(tmp_path):
    from pathlib import Path
    log_path = tmp_path / "rot.jsonl"
    al = AuditLog(str(log_path), max_bytes=200, backup_count=2)
    for i in range(15):
        al.write("tool_call", tool="run_check", seq=i, payload="x" * 60)
    assert log_path.exists()
    assert Path(f"{log_path}.1").exists()
    assert not Path(f"{log_path}.3").exists()


def test_main_passes_audit_rotation_settings(cfg, tmp_path, monkeypatch):
    """main() config'teki audit.max_bytes / audit.backup_count değerlerini AuditLog'a geçirmeli
    (önceden varsayılan 10 MB / 5 kullanılıyordu)."""
    from dwh_guard import server as srv
    p = tmp_path / "rot_config.yaml"
    p.write_text(json.dumps({
        "database": {"url": cfg.db_url, "allowed_schemas": ["main"], "default_schema": "main"},
        "audit": {"path": str(tmp_path / "rot_audit.jsonl"), "max_bytes": 1234, "backup_count": 2},
    }), encoding="utf-8")
    seen = {}

    class _Dummy:
        def run(self, transport):
            seen["transport"] = transport

    def fake_build_server(c, db=None, audit=None):
        seen["audit"] = audit
        return _Dummy()

    monkeypatch.setattr(srv, "build_server", fake_build_server)
    srv.main(["--config", str(p)])
    assert seen["transport"] == "stdio"
    assert (seen["audit"].max_bytes, seen["audit"].backup_count) == (1234, 2)


def test_db_query_runs_session_init_sql(demo_path):
    from dwh_guard.db import Database
    # SQLite'da query_only pragması session_init_sql ile db.query'de de çalışmalı
    db = Database(f"sqlite:///{demo_path.as_posix()}", ["PRAGMA query_only = ON"])
    _, rows = db.query("PRAGMA query_only", {}, 1)
    assert rows == [(1,)]
