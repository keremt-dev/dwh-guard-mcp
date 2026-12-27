"""Motorun kendi verdiği kolon adları ve guard'ın çözemediği niteleyiciler.

SQLite alt sorgudaki ikinci `a`ya `a:1`, `AS "true"` kolonuna `column2` der. PII izi yazılan adla sürüldüğü için bu adlar izden
çıkıyordu. `"*".u.v` ise SQLite'ta `u.v` demektir; guard kaynağı bulamayınca kolonu gerçek tablo kolonu sayıyordu."""
from __future__ import annotations

import pytest

from dwh_guard.guard import GuardViolation, SqlGuard

PII = ["(?i)tckn", "(?i)dogum"]
DIALECTS = ["sqlite", "postgres", "trino", "tsql", "oracle", "mysql"]
GROUPED = "(SELECT MIN(musteri_id) AS i FROM dwh.musteri GROUP BY dogum_tarihi) t"


def _check(sql, dialect):
    if dialect == "mysql":
        sql = sql.replace('"', "`")
    return SqlGuard(dialect, PII, [], ["dwh"], "dwh").check(sql)


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("sql", [
    'SELECT MAX("a:1") AS m FROM (SELECT 1 AS a, tckn AS a FROM dwh.musteri) t',
    'SELECT MAX("a:1") AS m FROM (SELECT tckn AS a, tckn AS A FROM dwh.musteri) t',
    'SELECT COUNT(*) AS n FROM (SELECT 1 AS a, tckn AS a FROM dwh.musteri) t WHERE t."a:1" LIKE \'1%\'',
    'SELECT COUNT(*) AS n FROM (SELECT 1 AS a, tckn AS a FROM dwh.musteri) t JOIN dwh.siparis s ON "a:1" = \'1\'',
    'WITH t AS (SELECT 1 AS a, tckn AS a FROM dwh.musteri) SELECT MAX("a:1") AS m FROM t',
    'WITH t(a, a) AS (SELECT 1, tckn FROM dwh.musteri) SELECT MAX("a:1") AS m FROM t',
    'WITH t(x, "true") AS (SELECT 1, tckn FROM dwh.musteri) SELECT MAX(column2) AS m FROM t',
    'SELECT MAX(column2) AS m FROM (SELECT 1 AS x, tckn AS "true" FROM dwh.musteri) t',
    'SELECT MAX(column1) AS m FROM (SELECT tckn AS "FALSE" FROM dwh.musteri) t',
    'SELECT COUNT(*) AS n FROM (SELECT 1, tckn AS "1" FROM dwh.musteri) t WHERE "1:1" LIKE \'1%\'',
    'SELECT COUNT(*) AS n FROM (SELECT 1, 1, tckn AS "1:1" FROM dwh.musteri) t WHERE "1:2" LIKE \'1%\'',
    'SELECT COUNT(*) AS n FROM (SELECT NULL, tckn AS "null" FROM dwh.musteri) t WHERE "NULL:1" LIKE \'1%\'',
    'SELECT COUNT(*) AS n FROM (SELECT 1 = 1, tckn AS column1 FROM dwh.musteri) t WHERE "column1:1" LIKE \'1%\'',
    'SELECT COUNT(*) AS n FROM ((SELECT 1 AS a, tckn AS b FROM dwh.musteri) x JOIN (SELECT tckn AS a FROM dwh.musteri) y '
    'ON x.b = y.a) t WHERE t."a:1" LIKE \'1%\'',
    'SELECT COUNT(*) AS n FROM (dwh.siparis s JOIN (SELECT musteri_id AS k, tckn AS durum FROM dwh.musteri) y '
    'ON s.musteri_id = y.k) t WHERE t."durum:1" LIKE \'1%\'',
    f'SELECT MIN("v:1") AS m FROM (SELECT 5 AS v, CASE i WHEN 1 THEN 0 WHEN 95 THEN 0.0 END AS v FROM {GROUPED}) u',
])
def test_engine_made_names_are_rejected(dialect, sql):
    with pytest.raises(GuardViolation):
        _check(sql, dialect)


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("sql", [
    f'SELECT MIN("*".u.v) AS m FROM (SELECT CASE i WHEN 1 THEN 0 WHEN 95 THEN 0.0 ELSE 5 END AS v FROM {GROUPED}) u',
    f'SELECT SUM("*".u.v) AS m FROM (SELECT CASE i WHEN 1 THEN 1e308 WHEN 95 THEN -1e308 ELSE 0.0 END AS v FROM {GROUPED}) u',
    f'SELECT MIN(u.yok) AS m FROM (SELECT CASE i WHEN 1 THEN 0 WHEN 95 THEN 0.0 ELSE 5 END AS v FROM {GROUPED}) u',
])
def test_unresolved_column_is_not_trusted(dialect, sql):
    with pytest.raises(GuardViolation):
        _check(sql, dialect)


@pytest.mark.parametrize("dialect", ["sqlite", "mysql"])
def test_unresolved_qualifier_in_correlated_subquery(dialect):
    with pytest.raises(GuardViolation):
        _check(f'SELECT MAX(i) AS i FROM (SELECT (SELECT "*".b.i) AS i FROM (SELECT i, 1 AS k FROM {GROUPED}) b GROUP BY k) c', dialect)


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("sql", [
    "SELECT COUNT(*) AS n FROM (SELECT tckn, COUNT(*) FROM dwh.musteri GROUP BY tckn HAVING COUNT(*) > 1) t",
    "SELECT COUNT(*) AS n FROM (SELECT tckn AS a, tckn AS b FROM dwh.musteri) t",
    'SELECT COUNT(*) AS n FROM (SELECT tckn AS "Kimlik No", LENGTH(tckn) FROM dwh.musteri) t',
    "WITH t(a, n) AS (SELECT tckn, COUNT(*) FROM dwh.musteri GROUP BY tckn) SELECT COUNT(a) AS m FROM t",
    "SELECT MAX(musteri.musteri_id) AS m FROM dwh.musteri WHERE musteri.tckn IS NULL",
    "SELECT MAX(dwh.musteri.musteri_id) AS m FROM dwh.musteri WHERE dwh.musteri.tckn IS NULL",
    "SELECT MAX(tutar) AS m, SUM(s.tutar) AS t FROM dwh.siparis s JOIN (SELECT musteri_id, tckn FROM dwh.musteri) k ON k.musteri_id = s.musteri_id "
    "WHERE k.tckn IS NULL",
    "SELECT COUNT(t.a) AS n FROM ((SELECT tckn AS a FROM dwh.musteri)) t",
    # PII'ye dokunmayan sorguda kural uygulanmaz
    "SELECT COUNT(*) AS n FROM (SELECT 1 AS a, 2 AS a FROM dwh.siparis) t",
])
def test_legitimate_queries_are_accepted(dialect, sql):
    _check(sql, dialect)


@pytest.mark.parametrize("dialect", [d for d in DIALECTS if d != "oracle"])       # Oracle kuralı bu niteleyiciyi ayrıca reddeder
def test_unaliased_join_group_is_accepted(dialect):
    _check("SELECT COUNT(*) AS n FROM dwh.siparis s JOIN (dwh.musteri a JOIN dwh.musteri b ON a.tckn = b.tckn) "
           "ON a.musteri_id = s.musteri_id", dialect)
