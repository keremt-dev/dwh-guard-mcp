"""DQ kalıp araması (RAG): find_dq_pattern + isabet ölçümü.

`RETRIEVAL_SET` küçük bir altın veri kümesidir: danışmanın doğal dilde sorabileceği sorular ve
doğru kalıbın numarası. İsabet oranı (hit@1, hit@3) evals/rag_eval.py ile raporlanır; burada alt
sınırları regresyon kapısıdır."""
from pathlib import Path

import pytest

from dwh_guard.patterns import DATA, PatternIndex, load_patterns, tokenize
from test_server import _call

ROOT = Path(__file__).resolve().parent.parent
SKILL_COPY = ROOT / "claude-config" / "skills" / "dwh-guard" / "references" / "dq-kaliplari.md"

RETRIEVAL_SET = [
    ("kaç TCKN tekrar ediyor", 2),
    ("mükerrer kimlik numarası", 2),
    ("duplicate keys in customer table", 2),
    ("NULL oranı ne kadar, e-posta boş mu", 1),
    ("missing values completeness", 1),
    ("aynı kişinin fazladan kopya kayıtları", 3),
    ("bir kimlik birden çok müşteri numarasında geçiyor mu", 4),
    ("TCKN 11 hane mi, uzunluk kontrolü", 5),
    ("e-posta biçim kontrolü", 5),
    ("siparişi olan ama müşterisi olmayan yetim kayıtlar", 6),
    ("orphan rows foreign key referential integrity", 6),
    ("negatif ya da aşırı yüksek tutar", 7),
    ("outlier amount range check", 7),
    ("kayıt tarihinden önce sipariş var mı", 8),
    ("geçersiz durum kodu", 9),
    ("invalid status code values", 9),
    ("kaynak ile hedef satır sayısı mutabakatı", 10),
    ("source target reconciliation", 10),
    ("sonucu OK ya da HATA olarak döndür", 11),
    ("eşleşmeyen sipariş müşteri", 6),
]


def hit_rates(index: PatternIndex) -> tuple[float, float]:
    h1 = h3 = 0
    for q, want in RETRIEVAL_SET:
        got = [p.no for p, _ in index.search(q, 3)]
        h1 += bool(got) and got[0] == want
        h3 += want in got
    n = len(RETRIEVAL_SET)
    return h1 / n, h3 / n


def test_skill_reference_and_package_copy_are_identical():
    """Skill (Claude Code) ve MCP aracı (diğer istemciler) aynı kalıp kütüphanesini kullanır."""
    assert DATA.read_text(encoding="utf-8") == SKILL_COPY.read_text(encoding="utf-8")


def test_all_sections_parsed_with_sql():
    pats = load_patterns()
    assert [p.no for p in pats] == list(range(1, 12))
    assert all(p.sql.upper().startswith(("SELECT", "WITH")) for p in pats)


def test_turkish_normalization():
    assert tokenize("Mükerrer KİMLİK") == tokenize("mukerrer kimlik")
    assert tokenize("duplicate") == tokenize("tekrar")


def test_retrieval_quality_gate():
    h1, h3 = hit_rates(PatternIndex(load_patterns()))
    assert h3 >= 0.95, (h1, h3)
    assert h1 >= 0.85, (h1, h3)


def test_tool_returns_patterns_and_is_audited(cfg):
    r = _call(cfg, "find_dq_pattern", {"query": "yetim sipariş", "top_k": 2})
    assert r["kaliplar"][0]["no"] == 6 and len(r["kaliplar"]) <= 2
    assert "LEFT JOIN" in r["kaliplar"][0]["sql"]
    assert "find_dq_pattern" in Path(cfg.audit_log).read_text(encoding="utf-8")


def test_retrieved_pattern_runs_through_guard(cfg):
    """RAG'in getirdiği SQL doğrudan run_check'ten geçer (demo şemasında)."""
    sql = _call(cfg, "find_dq_pattern", {"query": "tekrar eden tckn", "top_k": 1})["kaliplar"][0]["sql"]
    assert _call(cfg, "run_check", {"sql": sql})["durum"] == "OK"


@pytest.mark.parametrize("q", ["", "zzzz qqqq"])
def test_no_match_returns_empty(cfg, q):
    assert _call(cfg, "find_dq_pattern", {"query": q})["kaliplar"] == []
