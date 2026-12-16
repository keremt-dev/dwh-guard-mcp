"""DQ bulgu defteri (hafıza): run_check(record_as=…) + list_findings.

Değişmez: hafızaya yalnızca sunucunun doğruladığı toplu sonuç ve literal'leri gizlenmiş SQL girer;
kişisel veri (TCKN, e-posta, ad) ne dosyaya ne de list_findings çıktısına düşer."""
import json
from pathlib import Path

import pytest

from dwh_guard.findings import FindingStore, clean_name
from test_server import _call

DUP_SQL = ("WITH d AS (SELECT tckn FROM musteri WHERE tckn IS NOT NULL GROUP BY tckn HAVING COUNT(*) > 1) "
           "SELECT COUNT(*) AS tekrar_eden FROM d")


def _findings_file(cfg) -> Path:
    return Path(cfg.findings_path)


def test_findings_path_defaults_next_to_audit(cfg):
    assert Path(cfg.findings_path).name == "findings.jsonl"
    assert Path(cfg.findings_path).parent == Path(cfg.audit_log).parent


def test_record_and_list_with_trend(cfg):
    r1 = _call(cfg, "run_check", {"sql": DUP_SQL, "purpose": "TCKN tekrar", "record_as": "musteri tckn tekrar"})
    assert r1["durum"] == "OK" and r1["bulgu"]["kaydedildi"], r1
    assert r1["sonuc"]["tekrar_eden"] == 10

    r2 = _call(cfg, "run_check", {"sql": DUP_SQL, "record_as": "musteri tckn tekrar"})
    assert r2["bulgu"]["kaydedildi"]

    lst = _call(cfg, "list_findings", {"name": "tckn"})
    assert lst["toplam"] == 2
    newest = lst["bulgular"][0]
    assert newest["ad"] == "musteri tckn tekrar"
    assert newest["tablolar"] == ["main.musteri"]
    assert newest["onceki"]["sonuc"] == {"tekrar_eden": 10}
    assert newest["degisim"] == {"tekrar_eden": 0}

    by_table = _call(cfg, "list_findings", {"table": "musteri"})
    assert by_table["toplam"] == 2
    assert _call(cfg, "list_findings", {"table": "siparis"})["toplam"] == 0


def test_rejected_check_is_not_recorded(cfg):
    r = _call(cfg, "run_check", {"sql": "SELECT tckn FROM musteri", "record_as": "ham satir"})
    assert r["durum"] == "REDDEDILDI"
    assert "bulgu" not in r
    assert not _findings_file(cfg).exists() or "ham satir" not in _findings_file(cfg).read_text(encoding="utf-8")


def test_memory_never_stores_pii_literals(cfg, demo_path):
    """Ajan SQL'e gerçek bir TCKN ve e-posta yazsa bile (PII olmayan kolonla karşılaştırma) hafızada
    yalnızca `?` kalır; bulgu adı ve amaçtaki kişisel veri maskelenir."""
    import sqlite3
    con = sqlite3.connect(demo_path)
    tckn, email = con.execute("SELECT tckn, email FROM musteri WHERE tckn IS NOT NULL LIMIT 1").fetchone()
    con.close()
    sql = (f"SELECT COUNT(*) AS n, MAX(CASE WHEN sehir = '{email}' THEN 'VAR' ELSE 'YOK' END) AS etiket "
           f"FROM musteri WHERE segment <> '{tckn}'")
    r = _call(cfg, "run_check", {"sql": sql, "purpose": f"kontrol {tckn}", "record_as": f"not {email} {tckn}"})
    assert r["durum"] == "OK", r
    raw = _findings_file(cfg).read_text(encoding="utf-8")
    assert tckn not in raw and email not in raw
    listed = json.dumps(_call(cfg, "list_findings", {}), ensure_ascii=False)
    assert tckn not in listed and email not in listed


def test_findings_respect_token_schemas(tmp_path):
    store = FindingStore(tmp_path / "f.jsonl")
    store.add(name="a", sql="SELECT COUNT(*) FROM main.t", dialect="sqlite", tables=["main.t"],
              result={"n": 1}, client="x")
    store.add(name="b", sql="SELECT COUNT(*) FROM gizli.t", dialect="sqlite", tables=["gizli.t"],
              result={"n": 2}, client="x")
    assert store.list()["toplam"] == 2
    only_main = store.list(allowed_schemas=["main"])
    assert [r["ad"] for r in only_main["bulgular"]] == ["a"]
    assert store.list(allowed_schemas=[])["toplam"] == 0


@pytest.mark.parametrize("bad", ["", "   ", "<<<>>>"])
def test_clean_name_rejects_empty(bad):
    with pytest.raises(ValueError):
        clean_name(bad)


def test_clean_name_masks_and_limits():
    assert "12345678901" not in clean_name("x 10000000146 y")
    assert len(clean_name("a" * 500)) <= 80


def test_corrupt_lines_are_skipped(tmp_path):
    p = tmp_path / "f.jsonl"
    p.write_text('bozuk\n{"ad": "ok", "ts": "t", "sonuc": {"n": 1}, "tablolar": []}\n[1,2]\n', encoding="utf-8")
    assert FindingStore(p).list()["toplam"] == 1


def test_audit_logs_finding_without_result_values(cfg):
    _call(cfg, "run_check", {"sql": DUP_SQL, "record_as": "denetim"})
    lines = [json.loads(x) for x in Path(cfg.audit_log).read_text(encoding="utf-8").splitlines()]
    ev = [x for x in lines if x["event"] == "finding_recorded"]
    assert ev and ev[0]["name"] == "denetim" and "result" not in ev[0]
