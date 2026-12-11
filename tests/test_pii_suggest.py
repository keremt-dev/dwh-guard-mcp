"""Issue #15 (1): metadata tabanlı PII kolon önerisi — ham satır okumadan."""
from __future__ import annotations

import io
import json
import sqlite3
import urllib.error
from argparse import Namespace
from pathlib import Path

import anyio
import yaml

from dwh_guard.pii_suggest import ColumnMeta, LLMScorer, score_column, suggest, to_yaml

ROOT = Path(__file__).resolve().parent.parent


def _m(table, column, type_="VARCHAR(100)", regex_pii=False, profile=None, schema="main"):
    return ColumnMeta(schema, table, column, type_, regex_pii, profile)


def test_ambiguous_names_scored_with_reasons():
    cases = {
        ("mst_kayit", "k_nm"): ("ad_soyad", {"orta", "yuksek"}),
        ("mst_kayit", "kimlik"): ("kimlik", {"yuksek"}),
        ("mst_kayit", "m_irtibat"): ("iletisim", {"yuksek"}),
        ("mst_kayit", "usr_desc"): ("serbest_metin", {"orta"}),
        ("mst_kayit", "aciklama_1"): ("serbest_metin", {"orta"}),
        ("hasta", "kan_grubu"): ("ozel_nitelikli", {"yuksek"}),
        ("personel", "dgm_trh"): ("dogum", {"yuksek"}),
        ("personel", "MaasTutari"): ("finans", {"yuksek"}),
    }
    for (t, c), (cat, risks) in cases.items():
        s = score_column(_m(t, c))
        assert s is not None, (t, c)
        assert s.category == cat and s.risk in risks, (t, c, s)
        assert s.reasons and all(isinstance(r, str) and r for r in s.reasons)


def test_non_pii_and_already_flagged_columns_not_suggested():
    for t, c, ty in [("siparis", "siparis_id", "INTEGER"), ("siparis", "tutar", "NUMERIC(12,2)"),
                     ("siparis", "durum", "VARCHAR(20)"), ("urun", "urun_ad", "VARCHAR(80)"),
                     ("siparis", "siparis_tarihi", "DATE"), ("musteri", "musteri_id", "INTEGER")]:
        s = score_column(_m(t, c, ty))
        assert s is None or s.risk == "dusuk", (t, c, s)
    assert score_column(_m("musteri", "tckn", regex_pii=True)) is None


def test_length_profile_raises_identifier_risk():
    plain = score_column(_m("kayit", "kod_a"))
    prof = {"satir_sayisi": 1000, "dolu_sayisi": 990, "farkli_deger_sayisi": 988,
            "min_uzunluk": 11, "max_uzunluk": 11, "ort_uzunluk": 11.0}
    boosted = score_column(_m("kayit", "kod_a", profile=prof))
    assert boosted is not None and boosted.risk in ("orta", "yuksek")
    assert plain is None or plain.score < boosted.score
    assert any("11" in r for r in boosted.reasons)
    long_text = {"min_uzunluk": 5, "max_uzunluk": 900, "ort_uzunluk": 140.0, "dolu_sayisi": 50,
                 "farkli_deger_sayisi": 50}
    s = score_column(_m("islem", "ek_bilgi", profile=long_text))
    assert s is not None and s.category == "serbest_metin"


def test_yaml_output_is_pasteable():
    sug = suggest([_m("mst_kayit", "kimlik"), _m("mst_kayit", "usr_desc"), _m("siparis", "tutar", "NUMERIC")])
    text = to_yaml(sug)
    data = yaml.safe_load(text)
    assert data["pii"]["columns"] == ["main.mst_kayit.kimlik", "main.mst_kayit.usr_desc"]
    assert "# yuksek" in text and "# orta" in text            # gerekçe yorum olarak
    assert suggest([_m("mst_kayit", "usr_desc")], min_risk="yuksek") == []


def test_llm_scorer_sends_only_metadata_and_merges():
    sent = []
    reply = {"choices": [{"message": {"content": json.dumps(
        [{"kolon": "main.kayit.fld_x", "risk": "yuksek", "kategori": "ad_soyad", "gerekce": "kişi adı olabilir"}])}}]}

    class _R(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def opener(req, timeout=None):
        sent.append(json.loads(req.data))
        return _R(json.dumps(reply).encode())

    cols = [_m("kayit", "fld_x", profile={"ort_uzunluk": 14.2, "min_uzunluk": 6, "max_uzunluk": 30}),
            _m("kayit", "tutar", "NUMERIC")]
    scorer = LLMScorer(base_url="http://127.0.0.1:9/v1", model="yerel", opener=opener)
    out = suggest(cols, llm=scorer)
    assert [s.qualified for s in out] == ["main.kayit.fld_x"] and out[0].risk == "yuksek"
    assert any(r.startswith("LLM:") for r in out[0].reasons)
    body = json.dumps(sent[0], ensure_ascii=False)
    assert "fld_x" in body and "VARCHAR" in body
    assert "satir" not in body.lower() or "satır okunmadı" in body.lower()

    def broken(req, timeout=None):
        raise urllib.error.URLError("kapalı")
    # LLM erişilemezse sezgisel sonuçlar yine döner; hata sessiz kalmaz (last_error)
    down = LLMScorer(base_url="http://127.0.0.1:9/v1", model="m", opener=broken)
    out = suggest([_m("mst_kayit", "kimlik")], llm=down)
    assert [s.qualified for s in out] == ["main.mst_kayit.kimlik"]
    assert down.last_error and "URLError" in down.last_error

    # Uydurulmuş kolon adı ve geçersiz risk yok sayılır
    reply["choices"][0]["message"]["content"] = json.dumps(
        [{"kolon": "main.baska.uydurma", "risk": "yuksek"}, {"kolon": "main.kayit.fld_x", "risk": "kritik"}])
    assert suggest([_m("kayit", "fld_x")], llm=LLMScorer(base_url="http://x/v1", model="m", opener=opener)) == []


def _ambiguous_db(path: Path) -> Path:
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE mst_kayit (kayit_id INTEGER PRIMARY KEY, k_nm VARCHAR(60), kimlik VARCHAR(11),
                                m_irtibat VARCHAR(20), usr_desc TEXT, tutar NUMERIC(12,2), tckn VARCHAR(11));
    """)
    con.executemany("INSERT INTO mst_kayit VALUES (?,?,?,?,?,?,?)",
                    [(i, f"Kişi {i}", f"{10000000000 + i * 7919}", f"0532 000 {i:04d}", None, i * 1.5, None)
                     for i in range(1, 60)])
    con.commit()
    con.close()
    return path


def test_dwh_kesif_pii_oner_metadata_only(tmp_path, capsys):
    import dwh_kesif
    db = _ambiguous_db(tmp_path / "amb.db")
    audit = tmp_path / "audit.jsonl"
    cfg = yaml.safe_load((ROOT / "config.demo.yaml").read_text(encoding="utf-8"))
    cfg["database"]["url"] = f"sqlite:///{db.as_posix()}"
    cfg["audit"] = {"path": audit.as_posix()}
    cfg.pop("http", None)
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    args = Namespace(config=str(p), tablo=None, profil=None, kolon=None, max_tablo=40, max_kolon=8,
                     pii_oner=True, pii_oner_profil=True, pii_oner_esik="dusuk", pii_oner_llm=False)
    assert anyio.run(dwh_kesif.main, args) == 0
    out = capsys.readouterr().out
    block = out[out.index("pii:"):]
    cols = yaml.safe_load(block)["pii"]["columns"]
    assert {"main.mst_kayit.kimlik", "main.mst_kayit.m_irtibat", "main.mst_kayit.k_nm"} <= set(cols)
    assert "main.mst_kayit.tckn" not in cols                 # regex zaten işaretliyor
    assert "main.mst_kayit.tutar" not in cols
    # sıfır ham satır: yalnızca metadata ve toplu profil araçları çağrıldı, çıktıda değer yok
    recs = [json.loads(x) for x in audit.read_text(encoding="utf-8").splitlines()]
    tools = {r.get("tool") for r in recs if r.get("tool")}
    assert "profile_column" in tools
    assert tools <= {"list_columns", "profile_column", "list_schemas", "list_tables"}
    assert "Kişi" not in out and "0532" not in out and "10000007919" not in out
