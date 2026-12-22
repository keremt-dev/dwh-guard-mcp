"""PII ad eşleşmesi Türkçe harf, aksan ve ayraç farkından etkilenmez (#55)."""
import json
import sqlite3
import unicodedata
from pathlib import Path

import pytest
import yaml

from dwh_guard.config import Config
from dwh_guard.guard import GuardViolation, SqlGuard

from test_server import _call

ROOT = Path(__file__).resolve().parent.parent
PATTERNS = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))["pii"]["column_patterns"]

ISSUE_NAMES = ["TC Kimlik No", "TCKİMLİKNO", "KİMLİK_NO", "TC_KİMLİK_NO", "MÜŞTERİ_ADI", "Müşteri Adı", "Doğum Tarihi",
               "DOĞUM_TARİHİ", "E-Posta", "Vergi No", "VERGİ_NO", "Brüt Ücret", "MAAŞ", "maaş", "İSİM", "Kan Grubu", "Hesap No"]
ASCII_NAMES = ["TC_KIMLIK_NO", "MUSTERI_ADI", "DOGUM_TARIHI", "MAAS", "ISIM", "kan_grubu", "hesap_no"]
NOT_PII = ["ay_adi", "malzeme_adi", "vagon_adi", "Ay Adı", "MALZEME_ADI", "Malzeme Adı", "VAGON ADI", "Şehir", "Bölge Adı",
           "SİPARİŞ_NO", "Sipariş Tarihi", "Ürün Adı", "İşlem Türü", "Açıklama", "Müşteri Sayısı", "Güncelleme Zamanı"]


def _guard(dialect="tsql", patterns=PATTERNS, columns=()):
    return SqlGuard(dialect, list(patterns), [c.lower() for c in columns], ["dwh"], "dwh")


@pytest.mark.parametrize("name", ISSUE_NAMES + ASCII_NAMES + ["  Maaş ", "TC  Kimlik - No", "Müşteri.Adı"])
def test_name_is_pii(name):
    g = _guard()
    assert g.is_pii_name(name)
    assert g.is_pii_name(unicodedata.normalize("NFD", name))   # aynı ad, ayrışık Unicode biçimi
    assert g.is_pii_column("dwh", "t", name)


@pytest.mark.parametrize("name", NOT_PII)
def test_name_is_not_pii(name):
    assert not _guard().is_pii_name(name)


@pytest.mark.parametrize("turkish,ascii_", [("ÜCRET", "UCRET"), ("Yıllık Ücret", "yillik_ucret"), ("Bilet Ücreti", "bilet_ucreti"),
                                            ("Şoför Adı", "sofor_adi"), ("Çocuk Sayısı", "cocuk_sayisi"), ("Irk", "irk")])
def test_turkish_spelling_behaves_like_ascii(turkish, ascii_):
    """Örnek config yalın `ucret`i bilerek kapsamaz (bilet ücreti olabilir); Türkçe yazım da aynı sonucu verir."""
    g = _guard()
    assert g.is_pii_name(turkish) == g.is_pii_name(ascii_)


@pytest.mark.parametrize("pattern,name", [("(?i)ücret", "UCRET"), ("(?i)^(İSİM)$", "İSİM"), ("(?i)^(İSİM)$", "isim"),
                                          ("(?i)maaş", "MAAS"), ("maaş", "MAAŞ")])
def test_turkish_pattern_matches_both_spellings(pattern, name):
    assert _guard(patterns=[pattern]).is_pii_name(name)


def test_pattern_that_cannot_be_folded_still_works():
    g = _guard(patterns=["(?i)^kod[z-ş]$"])                    # sadeleşince geçersiz aralık olur
    assert g.is_pii_name("kodş") and not g.is_pii_name("koda")


@pytest.mark.parametrize("name", ["Özel Not", "ÖZEL NOT", "OZEL_NOT", "özel_not"])
def test_explicit_column_list_is_folded(name):
    g = _guard(patterns=[], columns=["dwh.t.Özel Not"])
    assert g.is_pii_name(name) and g.is_pii_column("dwh", "t", name)
    assert not g.is_pii_name("ozel")


QUOTED = {"tsql": "[{}]", "postgres": '"{}"', "oracle": '"{}"', "trino": '"{}"', "sqlite": '"{}"'}


@pytest.mark.parametrize("dialect", QUOTED)
@pytest.mark.parametrize("name", ["maaş", "MAAŞ", "Doğum Tarihi", "TC Kimlik No"])
def test_run_check_rules_apply_to_turkish_names(dialect, name):
    g, c = _guard(dialect), QUOTED[dialect].format(name)
    for sql in (f"SELECT MAX({c}) AS v FROM dwh.personel WHERE id = 5",
                f"SELECT COUNT(*) AS v FROM dwh.personel WHERE {c} LIKE '1%'",
                f"WITH d AS (SELECT {c} AS x FROM dwh.personel) SELECT MIN(x) AS v FROM d"):
        with pytest.raises(GuardViolation):
            g.check(sql)
    g.check(f"SELECT COUNT(DISTINCT {c}) AS v, COUNT(*) AS n FROM dwh.personel WHERE {c} IS NOT NULL")
    g.check(f"SELECT COUNT(*) AS v FROM dwh.personel a JOIN dwh.aday b ON a.{c} = b.{c}")


# DB'nin (Türkçe / aksan duyarsız harmanlama) aynı saydığı, guard'ın farklı gördüğü iki yazım PII izini koparır.
@pytest.mark.parametrize("dialect", QUOTED)
@pytest.mark.parametrize("inner,outer", [("İx", "ix"), ("ıx", "IX"), ("ş", "s"), ("x ", "x"), ("é", "e"), ("x\u200b", "x"),
                                         ("ｘ", "x")])
def test_alias_spelling_twins_are_rejected(dialect, inner, outer):
    q = QUOTED[dialect]
    with pytest.raises(GuardViolation, match="yazım"):
        _guard(dialect).check(f"WITH d AS (SELECT tckn AS {q.format(inner)} FROM dwh.m) "
                              f"SELECT COUNT(CASE WHEN {q.format(outer)} = '1' THEN 1 END) AS c FROM d")


@pytest.mark.parametrize("sql", [
    # büyük/küçük harf farkı ikiz sayılmaz
    "WITH d AS (SELECT TCKN AS X FROM dwh.m) SELECT COUNT(x) AS c FROM d",
    "SELECT COUNT([MAAŞ]) AS c FROM dwh.m WHERE [maaş] IS NOT NULL",
    # PII yoksa ikiz adlar serbest
    "WITH d AS (SELECT tutar AS [ş] FROM dwh.m) SELECT MAX([s]) AS c FROM d",
    "SELECT COUNT(m.tckn) AS dolu, MAX(m.[Sipariş Tarihi]) AS son FROM dwh.m m WHERE m.[Şehir] = 'X'",
])
def test_legitimate_queries_are_accepted(sql):
    _guard().check(sql)


def test_tools_do_not_leak_turkish_named_pii(tmp_path):
    """Uçtan uca: Türkçe adlı PII kolonundaki kanarya değerler hiçbir araçtan dönmez."""
    db = tmp_path / "tr.db"
    con = sqlite3.connect(db)
    con.execute('CREATE TABLE personel (id INTEGER, "MAAŞ" INTEGER, "Doğum Tarihi" TEXT, "Şehir" TEXT)')
    con.executemany("INSERT INTO personel VALUES (?, ?, ?, ?)", [(i, 918273, "1971-03-07", "Ankara") for i in range(30)])
    con.commit()
    con.close()
    p = tmp_path / "config.yaml"
    p.write_text(json.dumps({
        "database": {"url": f"sqlite:///{db.as_posix()}", "allowed_schemas": ["main"], "default_schema": "main",
                     "session_init_sql": []},
        "pii": {"column_patterns": PATTERNS}, "audit": {"path": (tmp_path / "a.jsonl").as_posix()}}), encoding="utf-8")
    cfg = Config.load(p)
    cols = {c["ad"]: c["pii"] for c in _call(cfg, "describe_table", {"table": "personel"})["kolonlar"]}
    assert cols == {"id": False, "MAAŞ": True, "Doğum Tarihi": True, "Şehir": False}
    out = []
    for c in ("MAAŞ", "Doğum Tarihi"):
        out.append(_call(cfg, "profile_column", {"table": "personel", "column": c}))
        out.append(_call(cfg, "value_distribution", {"table": "personel", "column": c}))
        out.append(_call(cfg, "run_check", {"sql": f'SELECT MAX("{c}") AS v FROM personel WHERE id = 5'}))
    text = json.dumps(out, ensure_ascii=False)
    assert "918273" not in text and "1971-03-07" not in text
