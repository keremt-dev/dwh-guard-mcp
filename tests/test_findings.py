"""DQ bulgu defteri (hafıza): run_check(record_as=…) + list_findings.

Değişmez: hafızaya yalnızca sunucunun doğruladığı toplu sonuç ve literal'leri gizlenmiş SQL girer;
kişisel veri (TCKN, e-posta, ad) ne dosyaya ne de list_findings çıktısına düşer."""
import json
from pathlib import Path

import pytest

from dwh_guard.audit import CLIENT_SCHEMAS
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


def _add(store, name, tables, result, client="x"):
    store.add(name=name, sql="SELECT COUNT(*) AS n FROM t", dialect="sqlite", tables=tables, result=result, client=client)


def test_trend_does_not_cross_token_schemas(tmp_path):
    """#58: aynı adlı önceki kayıt yetki dışı şemadaysa sonucu `onceki` / `degisim` içinde dönmez."""
    store = FindingStore(tmp_path / "f.jsonl")
    _add(store, "satir sayisi", ["gizli.t"], {"n": 17, "ciro": 987654})
    _add(store, "satir sayisi", ["acik.siparis"], {"n": 100, "ciro": 5})
    _add(store, "satir sayisi", ["acik.siparis", "gizli.t"], {"n": 3, "ciro": 987654})
    out = store.list(allowed_schemas=["acik"])
    assert out["toplam"] == 1 and out["bulgular"][0]["sonuc"] == {"n": 100, "ciro": 5}
    assert "onceki" not in out["bulgular"][0] and "degisim" not in out["bulgular"][0]
    assert "987654" not in json.dumps(out) and "gizli" not in json.dumps(out)


def test_trend_compares_same_name_and_same_tables(tmp_path):
    store = FindingStore(tmp_path / "f.jsonl")
    _add(store, "satir sayisi", ["acik.siparis"], {"n": 100})
    _add(store, "satir sayisi", ["gizli.t"], {"n": 17})
    _add(store, "satir sayisi", ["acik.iade"], {"n": 4})
    _add(store, "satir sayisi", ["ACIK.siparis"], {"n": 110})
    for allowed in (["acik"], None):                     # yetkisi sınırsız olan da farklı tabloları karşılaştırmaz
        by_table = {}
        for r in store.list(allowed_schemas=allowed)["bulgular"]:
            by_table.setdefault(tuple(r["tablolar"]), []).append(r)
        newest = by_table[("acik.siparis",)][0]
        assert newest["onceki"]["sonuc"] == {"n": 100} and newest["degisim"] == {"n": 10}
        assert "onceki" not in by_table[("acik.iade",)][0]


def test_record_without_readable_schema_is_hidden_from_scoped_token(tmp_path):
    """Şeması bilinmeyen kayıt (elle düzenlenmiş ya da bozuk) sınırlı token'a gösterilmez."""
    path = tmp_path / "f.jsonl"
    store = FindingStore(path)
    rows = [{"ad": "a", "ts": "t", "sonuc": {"n": 1}, **x} for x in ({"tablolar": ["t"]}, {}, {"tablolar": None}, {"tablolar": "gizli.t"})]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    assert store.list(allowed_schemas=["acik"])["toplam"] == 0
    assert store.list()["toplam"] == 4


def test_list_findings_tool_respects_token_scope(cfg):
    """Uçtan uca: token şemasıyla sınırlı çağrıda başka şemanın sonucu dönmez."""
    store = FindingStore(_findings_file(cfg))
    _add(store, "satir sayisi", ["gizli.t"], {"n": 987654})
    _add(store, "satir sayisi", ["main.musteri"], {"n": 5})
    token = CLIENT_SCHEMAS.set(["main"])
    try:
        out = _call(cfg, "list_findings", {"name": "satir"})
    finally:
        CLIENT_SCHEMAS.reset(token)
    assert out["toplam"] == 1 and "987654" not in json.dumps(out)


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


def test_finding_id_is_never_masked():
    """Hex kimlik ara sıra telefon numarasına benziyor ve list_findings onu [MASKED:TELEFON] olarak döndürüyordu."""
    from dwh_guard.findings import _new_id
    from dwh_guard.masking import mask_text
    ids = {_new_id() for _ in range(2000)}
    assert len(ids) == 2000 and all(i.isalpha() and len(i) == 12 and mask_text(i)[0] == i for i in ids)
