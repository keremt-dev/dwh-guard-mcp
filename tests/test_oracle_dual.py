"""Oracle: yalnızca DUAL'dan okuyan SELECT, FROM'suz SELECT gibi tek satırlık kaynaktır (#39).

Oracle 23 öncesinde FROM zorunlu olduğu için skill'in mutabakat ve OK/HATA kalıpları ancak `FROM dual`
ile yazılabilir. Guard bunları "FROM var ama toplama fonksiyonu yok" diye reddediyordu. Veritabanı
gerektirmez; gerçek motorda aynı iddia test_oracle_integration.py::test_reconciliation_from_dual.
"""
import re
from pathlib import Path

import pytest
import sqlglot

from dwh_guard.guard import GuardViolation
from test_oracle_guard import guard, rejected

DOC = Path(__file__).resolve().parent.parent / "claude-config" / "skills" / "dwh-guard" / "references" / "dq-kaliplari.md"
BLOCKS = re.findall(r"^## (.+?)$.*?```sql\n(.*?)```", DOC.read_text(encoding="utf-8"), re.S | re.M)

ACCEPTED = [
    # issue #39'daki iki ret
    "SELECT (SELECT COUNT(*) FROM dwh.musteri) - (SELECT COUNT(*) FROM dwh.siparis) AS fark FROM dual",
    "SELECT CASE WHEN (SELECT COUNT(*) FROM dwh.siparis) > 0 THEN 'OK' ELSE 'HATA' END AS sonuc FROM dual",
    # alias, WHERE, WITH, büyük harf
    "SELECT (SELECT COUNT(*) FROM dwh.musteri) AS n FROM dual d",
    "SELECT 'OK' AS sonuc FROM DUAL WHERE (SELECT COUNT(*) FROM dwh.siparis) > 0",
    "WITH s AS (SELECT tutar FROM dwh.siparis) SELECT (SELECT SUM(tutar) FROM s) AS toplam FROM dual",
    # skaler alt sorgu da DUAL'dan okuyabilir
    "SELECT (SELECT (SELECT COUNT(*) FROM dwh.musteri) FROM dual) AS n FROM dual",
]


@pytest.mark.parametrize("sql", ACCEPTED)
def test_single_row_dual_selects_accepted(sql):
    r = guard().check(sql)
    assert r.has_from is False
    assert "FROM dual" in r.sql or "FROM DUAL" in r.sql


@pytest.mark.parametrize("sql,why", [
    # issue kabul kriteri: tablo kaynakları değişmedi
    ("SELECT musteri_id FROM dwh.musteri", "toplama fonksiyonu içinde değil"),
    ("SELECT 1 FROM dwh.musteri", "FROM içeriyor ama projeksiyonda toplama fonksiyonu yok"),
    ("SELECT (SELECT COUNT(*) FROM dwh.siparis) AS n FROM dwh.musteri", "toplama fonksiyonu yok"),
    # DUAL'dan satır üretme yolları
    ("SELECT (SELECT COUNT(*) FROM dwh.musteri) AS n FROM dual CONNECT BY LEVEL <= 3", "toplama fonksiyonu yok"),
    ("SELECT 1 AS n FROM dual, dwh.musteri", "toplama fonksiyonu yok"),
    ("SELECT 1 AS n FROM dual CROSS JOIN dwh.musteri", "toplama fonksiyonu yok"),
    ("SELECT 1 AS n FROM dual SAMPLE (50)", "toplama fonksiyonu yok"),
    ("SELECT 1 AS n FROM dual ORDER BY 1", "toplama fonksiyonu yok"),
    # DUAL adlı CTE gerçek DUAL'ı gölgeler: tablo kadar satır döner
    ("WITH dual AS (SELECT musteri_id FROM dwh.musteri) SELECT 1 AS n FROM dual", "toplama fonksiyonu yok"),
    # DUAL'ın kolonu yine toplama dışında kullanılamaz; şemayla yazılan sys.dual şema kuralına takılır
    ("SELECT dummy FROM dual", "toplama fonksiyonu içinde değil"),
    ("SELECT 1 AS n FROM sys.dual", "Şema izinli değil"),
])
def test_row_producing_sources_still_rejected(sql, why):
    rejected(sql, why)


@pytest.mark.parametrize("dialect", ["postgres", "tsql", "mysql", "sqlite", "trino"])
def test_other_dialects_treat_dual_as_a_table(dialect):
    """DUAL tek satır yalnızca Oracle'da; başka lehçede aynı adlı tablo satır sayısı kadar döner."""
    g = guard(dialect=dialect)
    with pytest.raises(GuardViolation, match="toplama fonksiyonu yok"):
        g.check("SELECT (SELECT COUNT(*) FROM dwh.musteri) AS n FROM dwh.dual")


def test_min_rows_counts_skip_dual_select_but_count_inner_subqueries():
    """run_check_min_rows: DUAL üzerindeki dış MAX tek satırdan hesaplanır (sayılmaz, FROM'suz gibi);
    içteki alt sorgunun kendi satır sayısı ölçülür."""
    g = guard()
    t = sqlglot.parse_one("SELECT MAX((SELECT AVG(tutar) FROM dwh.siparis WHERE durum = 'X')) AS x FROM dual",
                          read="oracle")
    counts = g.value_agg_row_counts(t)
    assert len(counts) == 1
    assert counts[0].sql(dialect="oracle") == "(SELECT COUNT(tutar) FROM dwh.siparis WHERE durum = 'X')"


def _from_dual(sql: str) -> str:
    """Kalıbın en dış SELECT'i FROM'suzsa sonuna FROM dual ekler (Oracle 23 öncesi yazımı)."""
    tree = sqlglot.parse_one(sql, read="oracle")
    return sql.rstrip() + "\nFROM dual" if tree.args.get("from_") is None else sql


@pytest.mark.parametrize("title,sql", BLOCKS, ids=[t for t, _ in BLOCKS])
def test_skill_patterns_pass_oracle_guard_with_from_dual(title, sql):
    """dq-kaliplari.md'deki her kalıp Oracle guard'ından da geçer; FROM'suz olanlar FROM dual ile."""
    g = guard()
    g.check(_from_dual(sql))


def test_some_skill_patterns_actually_need_from_dual():
    assert sum(_from_dual(sql) != sql for _, sql in BLOCKS) >= 1
