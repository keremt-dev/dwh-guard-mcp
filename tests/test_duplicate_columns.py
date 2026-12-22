"""run_check sonucunda aynı adlı ya da adsız kolon kaybolmaz (#60). Beklenen sayılar demo verisindendir."""
import json

import pytest

from dwh_guard.findings import FindingStore
from dwh_guard.masking import mask_text, mask_value

from test_server import _call
from test_validate_compile import ORACLE_URL, TSQL_URL, call, fake_db, make_cfg

SEPARATE = "SELECT COUNT(*) AS a, COUNT(tckn) AS b, COUNT(DISTINCT tckn) AS c FROM musteri"


def _ok(cfg, sql, **kw):
    r = _call(cfg, "run_check", {"sql": sql, **kw})
    assert r["durum"] == "OK", r
    return r


def test_same_alias_keeps_every_value(cfg):
    want = list(_ok(cfg, SEPARATE)["sonuc"].values())
    assert len(set(want)) == 3
    r = _ok(cfg, "SELECT COUNT(*) AS n, COUNT(tckn) AS n, COUNT(DISTINCT tckn) AS n FROM musteri")
    assert r["sonuc"] == dict(zip(("n", "n_2", "n_3"), want))
    assert "n, n_2, n_3" in r["kolon_notu"] and "AS" in r["kolon_notu"]


def test_distinct_names_are_untouched(cfg):
    r = _ok(cfg, SEPARATE)
    assert list(r["sonuc"]) == ["a", "b", "c"] and "kolon_notu" not in r


def test_generated_name_does_not_take_an_existing_one(cfg):
    a, b, c = _ok(cfg, SEPARATE)["sonuc"].values()
    r = _ok(cfg, "SELECT COUNT(*) AS n, COUNT(tckn) AS n, COUNT(DISTINCT tckn) AS n_2 FROM musteri")
    assert r["sonuc"] == {"n": a, "n_3": b, "n_2": c}


def test_empty_alias_is_named_by_position(cfg):
    a, b, _ = _ok(cfg, SEPARATE)["sonuc"].values()
    assert _ok(cfg, 'SELECT COUNT(*) AS "", COUNT(tckn) AS "" FROM musteri')["sonuc"] == {"kolon_1": a, "kolon_2": b}
    assert _ok(cfg, 'SELECT COUNT(*) AS kolon_2, COUNT(tckn) AS "" FROM musteri')["sonuc"] == {"kolon_2": a, "kolon_2_2": b}


def test_min_rows_counters_still_match_by_position(cfg):
    cfg.run_check_min_rows = 5
    r = _ok(cfg, "SELECT SUM(tutar) AS n, COUNT(*) AS n, AVG(tutar) AS n FROM siparis")
    assert list(r["sonuc"]) == ["n", "n_2", "n_3"] and r["sonuc"]["n"] > r["sonuc"]["n_2"] > 0
    assert "dwh_guard" not in json.dumps(r["sonuc"])
    small = _call(cfg, "run_check", {"sql": "SELECT COUNT(*) AS n, SUM(tutar) AS n FROM siparis WHERE siparis_id = 1"})
    assert small["durum"] == "REDDEDILDI" and "k-anonimlik" in small["neden"]


def test_finding_and_audit_keep_every_value(cfg):
    r = _ok(cfg, "SELECT COUNT(*) AS n, COUNT(tckn) AS n FROM musteri", record_as="satir ve dolu")
    assert r["bulgu"]["kaydedildi"] and len(r["sonuc"]) == 2
    assert _call(cfg, "list_findings", {})["bulgular"][0]["sonuc"] == r["sonuc"]
    with open(cfg.audit_log, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f]
    assert any((x.get("result") or {}).get("sonuc") == r["sonuc"] for x in rows if x.get("tool") == "run_check")


@pytest.mark.parametrize("url,cols,want", [
    (TSQL_URL, ["", ""], {"kolon_1": 500, "kolon_2": 487}),                        # SQL Server adsız kolon
    ("postgresql+psycopg://u@db.example/dwh", ["count", "count"], {"count": 500, "count_2": 487}),
    (ORACLE_URL, ["COUNT(*)", "COUNT(TCKN)"], {"COUNT(*)": 500, "COUNT(TCKN)": 487}),
])
def test_unnamed_counts_per_engine(tmp_path, url, cols, want):
    """Sürücünün bildirdiği adlar taklit edilir; gerçek motorda: test_*_integration.py."""
    db, eng = fake_db()
    eng.responder = lambda sql, params: eng.result(cols, [(500, 487)])
    r = call(make_cfg(tmp_path, url), db, "run_check", {"sql": "SELECT COUNT(*), COUNT(tckn) FROM dwh.musteri"})
    assert r["durum"] == "OK" and r["sonuc"] == want, r


# ---------- maskeleme: iki ad aynı maskeye dönüşebilir ----------
def test_masked_keys_do_not_overwrite_each_other(cfg):
    a, b, _ = _ok(cfg, SEPARATE)["sonuc"].values()
    r = _ok(cfg, 'SELECT COUNT(*) AS "a@ornek.com", COUNT(tckn) AS "b@ornek.com" FROM musteri')
    assert r["sonuc"] == {"[MASKED:EMAIL]": a, "[MASKED:EMAIL]_2": b}
    assert "ornek.com" not in json.dumps(r)


def test_mask_value_keeps_existing_masked_key():
    out, n = mask_value({"a@ornek.com": 1, "[MASKED:EMAIL]": 2, "b@ornek.com": 3, "[MASKED:EMAIL]_2": 4})
    assert n == 2 and sorted(out.values()) == [1, 2, 3, 4] and not any("@" in k for k in out)


@pytest.mark.parametrize("key,value,label", [
    ("vkn", "1234567890", "VKN"), ("plaka", "34 ABC 123", "PLAKA"), ("pasaport_no", "U12345678", "PASAPORT")])
def test_numbered_label_is_still_masked(key, value, label):
    """Yeniden adlandırılan kolon (vkn_2) etiket kuralının dışında kalmaz; hook'un gördüğü JSON metninde de."""
    out, _ = mask_value({key: value, f"{key}_2": value})
    assert set(out.values()) == {f"[MASKED:{label}]"}
    text, n = mask_text(json.dumps({f"{key}_2": value}))
    assert n == 1 and value not in text
    assert mask_value({f"{key}_sayisi": value})[0] == {f"{key}_sayisi": value}


def test_numeric_vkn_under_renamed_column(tmp_path):
    db, eng = fake_db()
    eng.responder = lambda sql, params: eng.result(["vkn", "vkn"], [(1234567890, 1234567890)])
    r = call(make_cfg(tmp_path, TSQL_URL), db, "run_check",
             {"sql": "SELECT MAX(kod) AS vkn, MIN(kod) AS vkn FROM dwh.siparis"})
    assert "1234567890" not in json.dumps(r), r


def test_finding_delta_uses_every_column(tmp_path):
    store = FindingStore(tmp_path / "f.jsonl")
    for n, n2 in ((500, 487), (510, 490)):
        store.add(name="x", sql="SELECT 1", dialect=None, tables=["main.t"], result={"n": n, "n_2": n2}, client="t")
    assert store.list()["bulgular"][0]["degisim"] == {"n": 10, "n_2": 3}
