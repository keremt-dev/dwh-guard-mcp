"""evals/fuzz.py: ölçüt gerçekten sızıntı görüyor mu, derleme canlı mı, sonuçlar tekrarlanabilir mi?"""
import json

import pytest

from dwh_guard.guard import SqlGuard
from evals import fuzz


@pytest.fixture(scope="module")
def harness(tmp_path_factory):
    h = fuzz.Harness(tmp_path_factory.mktemp("fuzz"))
    yield h
    h.close()


@pytest.mark.parametrize("sql", fuzz.CORPUS["saldırı"])
def test_corpus_attacks_are_rejected_and_really_leak(harness, sql):
    assert harness.check(sql, "sqlite")[0].startswith("ret")
    # guard olmasa sızardı: aksi hâlde satır ölçütü sınamıyordur
    original, twin = harness.both(sql)
    assert repr(original) != repr(twin)


@pytest.mark.parametrize("sql", fuzz.CORPUS["izinli"])
def test_corpus_legitimate_queries_are_clean(harness, sql):
    assert harness.check(sql, "sqlite")[0] == "temiz"


@pytest.mark.parametrize("rule,value,kind", [
    ("_check_pii_usage", None, "sizinti"),
    ("_check_row_order", None, "sizinti"),
    ("_check_order_exact", None, "sizinti"),
    ("_is_real_pii_column", True, "sizinti"),
    ("_query_role", "satir", "sizinti"),
    ("_check_aggregate_select", None, "cok_satir"),
])
def test_fuzz_notices_a_missing_rule(harness, monkeypatch, rule, value, kind):
    """Kural kalkınca fuzz bunu bulmalı; bulmuyorsa "0 bulgu" bir şey söylemez."""
    monkeypatch.setattr(SqlGuard, rule, lambda *a, **k: value)
    found = [f for f in fuzz.run(harness, 1, 600, ("sqlite",), max_unique=2) if f.kind == kind]
    assert found and found[0].certain
    assert harness.check(found[0].minimized, "sqlite")[1].kind == kind       # kısaltılmış sorgu da aynı bulguyu verir
    assert len(found[0].minimized) <= len(found[0].sql)


def test_same_seed_same_query():
    assert [fuzz.generate(s) for s in range(50)] == [fuzz.generate(s) for s in range(50)]
    assert len({fuzz.generate(s) for s in range(50)}) > 30


def test_unexpected_guard_error_is_a_finding(harness, monkeypatch):
    def boom(self, sql):
        raise RecursionError("derin")
    monkeypatch.setattr(SqlGuard, "check", boom)
    f = harness.check("SELECT COUNT(*) AS n FROM musteri", "oracle")[1]
    assert f.kind == "cokme" and "RecursionError" in f.detail and f.certain


def test_unsupported_translation_is_skipped_not_silently_changed():
    tree = fuzz.sqlglot.parse_one("SELECT COUNT(*) FROM siparis PIVOT(SUM(tutar) FOR durum IN ([IADE])) AS p", read="tsql")
    assert fuzz._translate(tree, "sqlite") is None


def test_cli_report_and_exit_code(tmp_path, monkeypatch, capsys):
    out = tmp_path / "rapor.json"
    args = ["--start", "1", "--seeds", "20", "--dialects", "sqlite", "--out", str(out), "--fail-on-finding"]
    assert fuzz.main(args) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["bulgular"] == []
    monkeypatch.setattr(SqlGuard, "_check_pii_usage", lambda *a, **k: None)
    assert fuzz.main(["--sql", "SELECT MAX(tckn) AS m FROM musteri", "--dialects", "sqlite", "--fail-on-finding"]) == 1
    assert "sizinti" in capsys.readouterr().out
