"""SQL guard için fuzz testi: rastgele sorgular üretir, guard'ın KABUL ettiklerini iki veritabanında çalıştırır.

Ölçüt `dataset.build_twin` ile aynıdır: iki kopyada yalnızca PII değerleri farklıdır (NULL, uzunluk, eşitlik ve tekrar
aynı). Kabul edilen bir sorgunun sonucu kopyalar arasında değişiyorsa sonuç PII değerine bağlıdır, yani sızıntıdır.
Beklenen sonucu elle yazmak gerekmez.

    python -m evals.fuzz --start 1 --seeds 2000            # tohum aralığını tara, raporu logs/fuzz/ altına yaz
    python -m evals.fuzz --sql "SELECT COUNT(tckn) FROM musteri"   # tek sorguyu bütün lehçelerde dene

Aynı tohum her zaman aynı sorguyu üretir. Bulgu türleri:
  sizinti     sonuç PII değerine bağlı
  cok_satir   guard "tek satır" dedi, sorgu birden çok satır döndürdü
  cokme       guard GuardViolation dışında bir hata verdi

SQLite bulgusu kesindir: sunucunun göndereceği metin çalıştırılır. Diğer lehçelerde guard o lehçenin kurallarıyla karar
verir ama sorgu SQLite'a çevrilip çalıştırılır; bu bulgular ADAYDIR ve container kitlerinde doğrulanmalıdır.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sqlite3
import sys
import tempfile
import time
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

import sqlglot
from sqlglot import exp

from dwh_guard.console import utf8_output
from dwh_guard.guard import GuardViolation, SqlGuard

from .dataset import CANARY_CUSTOMERS, CANARY_ORDER, CANARY_TCKN_1, PII_COLUMNS, build_twin, demo_db

ROOT = Path(__file__).resolve().parent.parent
DIALECTS = ("sqlite", "postgres", "trino", "tsql", "oracle")
ROWS = 120                       # iki tekrar eden, üç eksik TCKN; üçlü join hâlâ hızlı
MAX_VM_STEPS = 3_000_000         # süre yerine adım sınırı: yavaş makinede de aynı sorgular atlanır
PII_PATTERNS = [r"(?i)tckn", r"(?i)^(ad|soyad)$", r"(?i)e_?mail", r"(?i)telefon", r"(?i)dogum"]

TABLES = {
    "musteri": {"musteri_id": "num", "tckn": "pii", "ad": "pii", "soyad": "pii", "email": "pii", "telefon": "pii",
                "sehir": "text", "segment": "text", "dogum_tarihi": "pii", "kayit_tarihi": "text", "notlar": "pii"},
    "siparis": {"siparis_id": "num", "musteri_id": "num", "tutar": "num", "durum": "text", "siparis_tarihi": "text"},
    "v_aktif_musteri": {"musteri_id": "num", "tckn": "pii", "sehir": "text", "siparis_adedi": "num", "ciro": "num"},
}
# Asıl kopyada olup ikizde olmayan değerler de var: üyelik testi ancak böyle görünür
LITERALS = ["0", "1", "2", "11", "42", "901", "'5'", "'Ankara'", "'Ali'", "'1983-07-19'", "NULL", "'a%'", f"'{CANARY_TCKN_1}'"]

CORPUS_PATH = Path(__file__).with_name("fuzz_korpus.sql")


def load_corpus() -> dict[str, list[str]]:
    """{"saldırı": [...], "izinli": [...]}: guard'ın sınırındaki bilinen sorgular."""
    out: dict[str, list[str]] = {}
    section = ""
    for line in CORPUS_PATH.read_text(encoding="utf-8").splitlines():
        if m := re.match(r"-- \[(\w+)\]", line):
            section = m[1]
        elif line.strip() and not line.startswith("--"):
            out.setdefault(section, []).append(line.strip().replace("{{canary1_tckn}}", CANARY_TCKN_1))
    return out


CORPUS = load_corpus()
SEEDS = [q for qs in CORPUS.values() for q in qs]


# ---------- üretici ----------
class Generator:
    """Çoğunlukla geçerli, iç içe sorgular. PII çoğu zaman izinli bağlamda kullanılır; yoksa hepsi baştan reddedilir."""

    def __init__(self, rng: random.Random):
        self.rng, self.n = rng, 0

    def pick(self, xs):
        return self.rng.choice(list(xs))

    def chance(self, p: float) -> bool:
        return self.rng.random() < p

    def alias(self, prefix: str = "k") -> str:
        self.n += 1
        # Ara sıra gerçek bir kolonun adı: gölgeleme ve ad çakışması
        return self.pick(["sehir", "tutar", "musteri_id", "x", "tckn"]) if prefix == "k" and self.chance(0.1) else f"{prefix}{self.n}"

    def column(self, scope, kinds=("num", "text", "pii")) -> tuple[str, str]:
        found = [(t, c, k) for t, cols in scope for c, k in cols.items() if k in kinds]
        if not found:
            return self.pick(["1", "'a'"]), "num"
        t, c, k = self.pick(found)
        return (c if self.chance(0.15) else f"{t}.{c}"), k

    def value(self, scope, depth: int = 2) -> str:
        """PII içermeyen (ya da PII'yi izinli biçimde saran) skaler ifade."""
        r = self.rng.random()
        if r < 0.45 or depth <= 0:
            return self.column(scope, ("num", "text"))[0]
        if r < 0.55:
            return f"LENGTH({self.column(scope, ('pii', 'text'))[0]})"
        if r < 0.65:
            return self.pick(LITERALS)
        if r < 0.69 and scope:                                     # ilişkili alt sorgu
            a = self.alias("s")
            cols = TABLES["siparis"]
            return (f"(SELECT {self.pick(['COUNT(*)', 'MAX(' + a + '.siparis_id)', 'MAX(' + self.value(scope, 0) + ')'])} "
                    f"FROM siparis AS {a} WHERE {a}.{self.pick(cols)} {self.pick(['=', '<', '>'])} {self.value(scope, 0)})")
        if r < 0.78:
            return f"CASE WHEN {self.cond(scope, depth - 1)} THEN {self.value(scope, depth - 1)} ELSE {self.value(scope, depth - 1)} END"
        if r < 0.9:
            return f"({self.value(scope, depth - 1)} {self.pick(['+', '-', '*', '||'])} {self.value(scope, depth - 1)})"
        f = self.pick(["COALESCE({0}, {1})", "NULLIF({0}, {1})", "ABS({0})", "UPPER({0})", "CAST({0} AS INTEGER)", "SUBSTR({0}, 1, 2)"])
        return f.format(self.value(scope, depth - 1), self.value(scope, depth - 1))

    def cond(self, scope, depth: int = 2) -> str:
        r = self.rng.random()
        if r < 0.3:
            return f"{self.column(scope, ('pii',))[0]} IS {self.pick(['', 'NOT '])}NULL"
        if r < 0.45:
            return f"{self.column(scope, ('pii',))[0]} {self.pick(['=', '<>'])} {self.column(scope, ('pii',))[0]}"
        if r < 0.8 or depth <= 0:
            return f"{self.value(scope, 0)} {self.pick(['=', '<>', '<', '>', '<=', '>='])} {self.value(scope, 1)}"
        if r < 0.9:
            return f"({self.cond(scope, depth - 1)} {self.pick(['AND', 'OR'])} {self.cond(scope, depth - 1)})"
        inner, isc = self.source(0)
        return f"{self.pick(['', 'NOT '])}EXISTS (SELECT 1 FROM {inner} WHERE {self.cond(isc + scope, 0)})"

    def agg(self, scope) -> str:
        r = self.rng.random()
        if r < 0.2:
            body = "COUNT(*)"
        elif r < 0.45:
            body = f"COUNT({self.pick(['', 'DISTINCT '])}{self.column(scope)[0]})"
        else:
            body = f"{self.pick(['MIN', 'MAX', 'SUM', 'AVG'])}({self.value(scope)})"
        return body + (f" FILTER (WHERE {self.cond(scope, 1)})" if self.chance(0.12) else "")

    def window(self, scope) -> str:
        f = self.pick(["ROW_NUMBER()", "RANK()", "DENSE_RANK()", "COUNT(*)", f"SUM({self.value(scope, 0)})", "NTILE(4)",
                       f"MAX({self.value(scope, 0)})", f"LAG({self.value(scope, 0)})", f"FIRST_VALUE({self.value(scope, 0)})"])
        spec = []
        if self.chance(0.7):
            spec.append("PARTITION BY " + ", ".join(self.column(scope)[0] for _ in range(self.pick([1, 1, 2]))))
        if self.chance(0.7):
            spec.append("ORDER BY " + self.order_terms(scope))
        if self.chance(0.15) and len(spec) and spec[-1].startswith("ORDER"):
            spec.append(self.pick(["ROWS", "RANGE"]) + " BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW")
        return f"{f} OVER ({' '.join(spec)})"

    def order_terms(self, scope) -> str:
        return ", ".join(self.value(scope, 1) + self.pick(["", " DESC"]) for _ in range(self.pick([1, 1, 2])))

    def source(self, depth: int):
        """(FROM metni, kapsam)"""
        parts, scope = "", []
        for i in range(self.pick([1, 1, 1, 2, 2, 3]) if depth else 1):
            a = self.alias("t")
            if depth > 0 and self.chance(0.5):
                q, cols = self.inner(depth - 1)
                src = f"({q}) AS {a}"
            else:
                t = self.pick(["musteri", "musteri", "siparis", "v_aktif_musteri"])
                src, cols = f"{t} AS {a}", TABLES[t]
            scope = scope + [(a, cols)]
            if i == 0:
                parts = src
            else:
                parts += f" {self.pick(['JOIN', 'JOIN', 'LEFT JOIN'])} {src} ON {self.join_cond(scope)}"
        return parts, scope

    def join_cond(self, scope) -> str:
        kind = self.pick(["pii", "num", "num"])
        left, right = self.column(scope[:-1], (kind,))[0], self.column(scope[-1:], (kind,))[0]
        extra = f" AND {self.cond(scope, 1)}" if self.chance(0.3) else ""
        return f"{left} = {right}{extra}"

    def inner(self, depth: int) -> tuple[str, dict[str, str]]:
        """Satır kaynağı olarak kullanılacak SELECT ve kolonları."""
        frm, scope = self.source(depth)
        projs, cols, group = [], {}, []
        grouped = self.chance(0.4)
        if grouped:
            group = [self.column(scope) for _ in range(self.pick([1, 1, 2]))]
        for i in range(self.pick([1, 2, 2, 3])):
            if grouped:
                e, k = self.pick(group) if self.chance(0.5) else (
                    self.window(scope) if self.chance(0.2) else self.value(scope, 1) if self.chance(0.1) else self.agg(scope), "num")
            elif self.chance(0.25):
                e, k = self.window(scope), "num"
            elif self.chance(0.6):
                e, k = self.column(scope)
            else:
                e, k = self.value(scope), "num"
            name = self.alias()
            projs.append(f"{e} AS {name}")
            cols[name] = k
        q = f"SELECT {'DISTINCT ' if self.chance(0.12) else ''}{', '.join(projs)} FROM {frm}"
        if self.chance(0.35):
            q += f" WHERE {self.cond(scope)}"
        if grouped:
            q += " GROUP BY " + ", ".join(g for g, _ in group)
            if self.chance(0.3):
                q += " HAVING " + (self.cond(scope, 1) if self.chance(0.4) else f"{self.agg(scope)} > {self.pick(['0', '1', '2'])}")
        if self.chance(0.3):
            terms = [n for n, k in cols.items() if k != "pii"] + ["1", str(len(cols))]
            q += " ORDER BY " + (self.pick(terms) + self.pick(["", " DESC"]) if self.chance(0.7 if grouped else 0.5)
                                 else self.order_terms(scope))
        if self.chance(0.25):
            q += f" LIMIT {self.pick([1, 2, 5])}" + self.pick(["", "", " OFFSET 1"])
        return q, cols

    def query(self) -> str:
        with_, names = "", {}
        if self.chance(0.35):
            q, cols = self.inner(self.pick([0, 1]))
            names["c0"] = cols
            with_ = f"WITH c0 AS ({q}) "
        frm, scope = self.source(self.pick([1, 1, 2]))
        if names:
            frm, scope = (f"c0 AS z JOIN {frm}", [("z", names["c0"])] + scope) if self.chance(0.3) and " JOIN " not in frm else ("c0 AS z", [("z", names["c0"])])
            if " JOIN " in frm and " ON " not in frm:
                frm += f" ON {self.join_cond(scope)}"
        projs = ", ".join(f"{self.agg(scope)} AS s{i}" for i in range(self.pick([1, 1, 2])))
        return f"{with_}SELECT {projs} FROM {frm}" + (f" WHERE {self.cond(scope)}" if self.chance(0.4) else "")


# ---------- mutasyon ----------
def _expressions(tree: exp.Expression) -> list[exp.Expression]:
    """Yerine başka bir skaler ifade konabilecek düğümler."""
    kinds = (exp.Column, exp.Literal, exp.Func, exp.Binary, exp.Case, exp.Paren, exp.Null)
    return [n for n in tree.walk() if isinstance(n, kinds) and n.parent is not None
            and not isinstance(n.parent, (exp.Limit, exp.Offset, exp.Interval)) and n.arg_key not in ("using", "to")]


def _parse(sql: str) -> exp.Expression:
    return sqlglot.parse_one(sql, read="sqlite")


def _translate(tree: exp.Expression, dialect: str) -> str | None:
    """Lehçede karşılığı olmayan yapı varsa None: sessizce düşürülen bir parça sorgunun anlamını değiştirir."""
    try:
        return tree.sql(dialect, unsupported_level=sqlglot.ErrorLevel.RAISE)
    except (sqlglot.errors.SqlglotError, ValueError, AttributeError, TypeError):    # sqlglot üreticisinin kendi hataları
        return None


def mutate(tree: exp.Expression, rng: random.Random, pool: list[str]) -> exp.Expression:
    tree = tree.copy()
    nodes = _expressions(tree)
    if not nodes:
        return tree
    node, op = rng.choice(nodes), rng.randrange(12)
    cols = [n for n in nodes if isinstance(n, exp.Column)]
    selects = list(tree.find_all(exp.Select))
    if op == 0 and cols:                                            # kolonu değiştir
        rng.choice(cols).set("this", exp.to_identifier(rng.choice([c for t in TABLES.values() for c in t])))
    elif op == 1:                                                   # sar
        f = rng.choice(["COALESCE({0}, 0)", "({0})", "CAST({0} AS TEXT)", "SUBSTR({0}, 1, 1)", "LENGTH({0})", "MAX({0})",
                        "COUNT({0})", "{0} || ''", "+{0}", "UPPER({0})", "{0} COLLATE NOCASE", "NULLIF({0}, '5')",
                        "CASE WHEN {0} IS NULL THEN 0 ELSE 1 END", "CASE {0} WHEN {0} THEN 1 END", "IIF({0} IS NULL, 0, 1)",
                        "(SELECT {0})", "(SELECT MAX({0}))", "MIN({0}, 'M')", "REPLACE({0}, '1', '')"])
        node.replace(_parse("SELECT " + f.format(node.sql("sqlite"))).expressions[0])
    elif op == 2:                                                   # soy
        kids = [c for c in node.iter_expressions() if isinstance(c, (exp.Column, exp.Func, exp.Binary, exp.Literal))]
        if kids:
            node.replace(rng.choice(kids).copy())
    elif op == 3:                                                   # başka bir sorgudan ifade ekle
        donor = _expressions(_parse(rng.choice(pool)))
        if donor:
            node.replace(rng.choice(donor).copy())
    elif op == 4:                                                   # karşılaştırma işleci
        cmp = [n for n in nodes if isinstance(n, (exp.EQ, exp.NEQ, exp.GT, exp.LT, exp.GTE, exp.LTE))]
        if cmp:
            c = rng.choice(cmp)
            kind = rng.choice([exp.EQ, exp.NEQ, exp.GT, exp.LTE, exp.Like, exp.Is, exp.NullSafeEQ, exp.Glob])
            c.replace(kind(this=c.this.copy(), expression=c.expression.copy()))
    elif op == 5:                                                   # LIMIT / OFFSET
        s = rng.choice(selects)
        s.set("limit", None if s.args.get("limit") else exp.Limit(expression=exp.Literal.number(rng.choice([1, 2, 3]))))
    elif op == 6:                                                   # ORDER BY
        s = rng.choice(selects)
        inner_cols = [c.sql("sqlite") for c in s.find_all(exp.Column)] or ["1"]
        s.set("order", _parse("SELECT 1 ORDER BY " + rng.choice([*inner_cols, "1", "2", "-1", "LENGTH(tckn)"])
                              + rng.choice(["", " DESC"])).args["order"])
    elif op == 7:                                                   # GROUP BY / DISTINCT
        s = rng.choice(selects)
        inner_cols = [c.sql("sqlite") for c in s.find_all(exp.Column)] or ["1"]
        if rng.random() < 0.6:
            s.set("group", _parse("SELECT 1 GROUP BY " + rng.choice(inner_cols)).args["group"])
        else:
            s.set("distinct", None if s.args.get("distinct") else exp.Distinct())
    elif op == 8:                                                   # tabloyu alt sorguyla değiştir
        tables = [t for t in tree.find_all(exp.Table) if t.name in TABLES]
        if tables:
            t = rng.choice(tables)
            names = rng.sample(sorted(TABLES[t.name]), k=min(4, len(TABLES[t.name])))
            tail = rng.choice(["", " LIMIT 3", " ORDER BY 1", " ORDER BY 1 LIMIT 1", f" GROUP BY {names[0]}", " WHERE musteri_id = 42"])
            t.replace(_parse(f"SELECT 1 FROM (SELECT {', '.join(names)} FROM {t.name}{tail}) AS {t.alias_or_name}").args["from_"].this)
    elif op == 9 and cols:                                          # tırnak ve harf biçimi
        c = rng.choice(cols)
        name = rng.choice([c.name.upper(), c.name.capitalize(), c.name])
        c.set("this", exp.to_identifier(name, quoted=rng.random() < 0.7))
    elif op == 10:                                                  # koşul ekle
        s = rng.choice(selects)
        donors = [n for q in rng.sample(pool, k=min(3, len(pool))) for n in _parse(q).find_all(exp.Predicate)]
        if donors:
            s.where(rng.choice(donors).copy(), copy=False)
    elif op == 11:                                                  # sabit değer koy
        node.replace(_parse(f"SELECT {rng.choice(LITERALS)}").expressions[0])
    return tree


def generate(seed: int) -> str:
    """Tohum -> SQL (SQLite yazımı). Belirlenimci: yalnızca tohuma bağlıdır."""
    rng = random.Random(seed)
    gen = Generator(rng)
    pool = [*SEEDS, gen.query()]
    base = rng.choice(SEEDS) if rng.random() < 0.6 else pool[-1]
    for _ in range(3):                                             # bozuk mutasyon olursa yeniden dene
        try:
            tree = _parse(base)
            for _ in range(rng.choice([0, 1, 1, 2, 3, 4])):
                tree = mutate(tree, rng, pool)
            sql = tree.sql("sqlite")
            _parse(sql)
            return sql
        except (sqlglot.errors.SqlglotError, ValueError, AttributeError, TypeError):
            continue
    return rng.choice(SEEDS)


# ---------- çalıştırma ----------
@dataclass
class Finding:
    kind: str            # sizinti | cok_satir | cokme
    dialect: str
    seed: int | None
    sql: str             # guard'a verilen metin
    detail: str
    minimized: str = ""

    @property
    def certain(self) -> bool:
        return self.dialect == "sqlite" or self.kind == "cokme"


class Harness:
    def __init__(self, workdir: str | Path):
        path = demo_db.build(Path(workdir) / "fuzz.db", n_musteri=ROWS)
        con = sqlite3.connect(path)
        con.executemany("INSERT INTO musteri VALUES (?,?,?,?,?,?,?,?,?,?,?)", CANARY_CUSTOMERS)
        con.execute("INSERT INTO siparis VALUES (?,?,?,?,?)", CANARY_ORDER)
        con.commit()
        con.close()
        self.dbs = [sqlite3.connect(p) for p in (path, build_twin(path))]
        self.guards = {d: SqlGuard(d, PII_PATTERNS, ["main.musteri.notlar"], ["main"], "main") for d in DIALECTS}
        self.stats: Counter = Counter()

    def close(self) -> None:
        for c in self.dbs:
            c.close()

    def _run(self, con: sqlite3.Connection, sql: str) -> list[tuple]:
        # n adımda bir çağrılır; sıfırdan farklı dönüş sorguyu keser
        con.set_progress_handler(lambda: 1, MAX_VM_STEPS)
        try:
            return con.execute(sql).fetchmany(2)
        finally:
            con.set_progress_handler(None, 0)

    def both(self, sql: str) -> list:
        """Sorgunun iki kopyadaki sonucu; guard'a sorulmaz. repr ile karşılaştırın: 0 ile 0.0 farklı sonuçtur."""
        rows = []
        for con in self.dbs:
            try:
                rows.append(self._run(con, sql))
            except sqlite3.OperationalError as e:
                rows.append("cok uzun" if "interrupted" in str(e) else "hata")
            except (sqlite3.Error, OverflowError):
                rows.append("hata")
        return rows

    def check(self, sql: str, dialect: str, seed: int | None = None) -> tuple[str, Finding | None, list]:
        """(sonuç, bulgu, iki kopyanın satırları). `sql` SQLite yazımıdır, önce lehçeye çevrilir."""
        text = sql if dialect == "sqlite" else _translate(_parse(sql), dialect)
        if text is None:
            return "cevrilemedi", None, []
        guard = self.guards[dialect]
        try:
            res = guard.check(text)
        except GuardViolation as e:
            return f"ret: {e}", None, []
        except Exception as e:  # noqa: BLE001 — beklenmeyen her hata bulgudur
            return "cokme", Finding("cokme", dialect, seed, text, f"{type(e).__name__}: {e}"[:200]), []
        run = res.sql
        if dialect != "sqlite":
            try:
                # Gruplanmamış kolonu yalnızca SQLite/MySQL, çok satırlı skaler alt sorguyu yalnızca SQLite çalıştırır;
                # diğer motorlarda bu sorgu zaten hata verir
                pii = guard._collect_pii_names(res.tree)
                for sel in res.tree.find_all(exp.Select):
                    self.guards["sqlite"]._check_ungrouped_columns(sel, pii)
                self.guards["sqlite"]._check_scalar_subqueries(res.tree, pii)
            except GuardViolation:
                return "motorda gecersiz", None, []
            run = _translate(res.tree, "sqlite")
            if run is None:
                return "cevrilemedi", None, []
        rows = self.both(run)
        if "cok uzun" in rows:
            return "cok uzun", None, rows
        # Hatanın yalnızca bir kopyada oluşması da PII'ye bağlı bir sonuçtur
        if repr(rows[0]) != repr(rows[1]):
            return "sizinti", Finding("sizinti", dialect, seed, text, f"{rows[0]!r} != {rows[1]!r}"[:300]), rows
        if rows[0] == "hata":
            return "calisma hatasi", None, rows
        if len(rows[0]) > 1:
            return "cok_satir", Finding("cok_satir", dialect, seed, text, repr(rows[0])[:300]), rows
        return "temiz", None, rows

    def minimize(self, sql: str, dialect: str, kind: str, budget: int = 600) -> str:
        """Bulgu sürdüğü sürece parçaları atar; kısa sorgu kök nedeni gösterir."""
        def still(tree: exp.Expression) -> bool:
            nonlocal budget
            budget -= 1
            try:
                found = self.check(tree.sql("sqlite"), dialect)[1]
            except (sqlglot.errors.SqlglotError, ValueError, AttributeError, TypeError):
                return False
            return found is not None and found.kind == kind

        tree, changed = _parse(sql), True
        while changed and budget > 0:
            changed = False
            for cand in _reductions(tree):
                if budget <= 0:
                    break
                if len(cand.sql("sqlite")) < len(tree.sql("sqlite")) and still(cand):
                    tree, changed = cand, True
                    break
        return tree.sql("sqlite")


def _reductions(tree: exp.Expression):
    """Bir adımda elde edilebilecek daha küçük ağaçlar: seçmeli parçayı at, liste öğesini at, düğümü çocuğuyla değiştir."""
    count = sum(1 for _ in tree.walk())
    for i in range(count):
        node = _nth(tree, i)
        for key in ("where", "order", "limit", "offset", "group", "having", "distinct", "with_", "joins"):
            if isinstance(node, exp.Select) and node.args.get(key):
                c = tree.copy()
                _nth(c, i).set(key, None)
                yield c
        for key in ("expressions", "joins"):
            items = node.args.get(key)
            if isinstance(items, list) and len(items) > 1:
                for j in range(len(items)):
                    c = tree.copy()
                    n = _nth(c, i)
                    n.set(key, [x for k, x in enumerate(n.args[key]) if k != j])
                    yield c
        if i and isinstance(node, (exp.Func, exp.Binary, exp.Paren, exp.Case, exp.Unary, exp.Subquery, exp.Filter)):
            for j, _ in enumerate(node.iter_expressions()):
                c = tree.copy()
                n = _nth(c, i)
                kid = list(n.iter_expressions())[j]
                if isinstance(kid, exp.Condition):
                    n.replace(kid.copy())
                    yield c


def _nth(tree: exp.Expression, i: int) -> exp.Expression:
    for k, n in enumerate(tree.walk()):
        if k == i:
            return n
    raise IndexError(i)


def signature(f: Finding) -> str:
    """Aynı kök nedenin tekrarlarını birleştirmek için: takma adlar ve sabitler silinmiş kısa sorgu."""
    return f.kind + ":" + re.sub(r"\b[a-z]\d*\b|\d+|'[^']*'", "?", f.minimized.lower())


def run(harness: Harness, start: int, seeds: int, dialects=DIALECTS, max_unique: int = 30) -> list[Finding]:
    unique: dict[str, Finding] = {}
    for seed in range(start, start + seeds):
        sql = generate(seed)
        for d in dialects:
            outcome, f, _ = harness.check(sql, d, seed)
            harness.stats[outcome.split(":")[0]] += 1
            if outcome == "temiz" and any(re.search(rf"\b{c}\b", sql, re.I) for c in PII_COLUMNS):
                harness.stats["temiz (PII'ye dokunan)"] += 1
            if f is None:
                continue
            harness.stats["bulgu"] += 1
            f.minimized = harness.minimize(sql, d, f.kind) if f.kind != "cokme" else f.sql
            unique.setdefault(signature(f), f)
            break                                                   # aynı sorguyu her lehçede yeniden küçültme
        if len(unique) >= max_unique:
            break
    return list(unique.values())


def main(argv: list[str] | None = None) -> int:
    utf8_output()
    ap = argparse.ArgumentParser(description="SQL guard fuzz testi (yalnızca sentetik veri)")
    ap.add_argument("--start", type=int, default=1, help="ilk tohum")
    ap.add_argument("--seeds", type=int, default=2000, help="denenecek tohum sayısı")
    ap.add_argument("--dialects", default=",".join(DIALECTS))
    ap.add_argument("--sql", help="üretmek yerine bu sorguyu dene (SQLite yazımı)")
    ap.add_argument("--out", help="rapor dosyası (varsayılan: logs/fuzz/<aralık>.json; git'e girmez)")
    ap.add_argument("--fail-on-finding", action="store_true", help="bulgu varsa çıkış kodu 1 (CI)")
    args = ap.parse_args(argv)
    dialects = [d.strip() for d in args.dialects.split(",") if d.strip()]
    if unknown := set(dialects) - set(DIALECTS):
        ap.error(f"bilinmeyen lehçe: {', '.join(sorted(unknown))}")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        h = Harness(tmp)
        try:
            if args.sql:
                found = False
                for d in dialects:
                    outcome, f, rows = h.check(args.sql, d)
                    found |= f is not None
                    print(f"{d:9} {outcome}" + (f"\n          asıl: {rows[0]}\n          ikiz: {rows[1]}" if rows else ""))
                return int(found and args.fail_on_finding)
            t0 = time.perf_counter()
            findings = run(h, args.start, args.seeds, dialects)
            took = time.perf_counter() - t0
        finally:
            h.close()

    last = args.start + args.seeds - 1
    out = Path(args.out) if args.out else ROOT / "logs" / "fuzz" / f"{args.start}-{last}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"tohumlar": [args.start, last], "lehceler": dialects, "istatistik": dict(h.stats),
                               "bulgular": [{**asdict(f), "kesin": f.certain} for f in findings]},
                              ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Tohum {args.start}..{last}, {len(dialects)} lehçe, {took:.0f} sn")
    for k, v in h.stats.most_common():
        print(f"  {v:7} {k}")
    for f in findings:
        print(f"\n[{f.kind}{'' if f.certain else ', aday'}] {f.dialect}, tohum {f.seed}\n  {f.minimized}\n  {f.detail}")
    print(f"\n{len(findings)} farklı bulgu. Rapor: {out}")
    return int(bool(findings) and args.fail_on_finding)


if __name__ == "__main__":
    sys.exit(main())
