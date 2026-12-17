"""#32: validate_sql MERGE'ü derler. Kökteki MERGE'ün WHEN ... THEN UPDATE/INSERT/DELETE dalları iç içe DML
sayılmaz; USING alt sorgusundaki, CTE'deki ve iç içe MERGE'deki DML reddedilmeye devam eder.
Veritabanı gerektirmez: guard kararları + sahte bağlantıyla her derleme yoluna giden ifade."""
import pytest
import sqlglot

from conftest import PII_PATTERNS
from dwh_guard.db import ORACLE_PARSE_BLOCK, TSQL_SHOWPLAN_OFF, TSQL_SHOWPLAN_ON
from dwh_guard.guard import GuardViolation, SqlGuard
from test_validate_compile import ORACLE_URL, TSQL_URL, call, fake_db, make_cfg, showplan_responder

DIALECTS = ["oracle", "tsql", "postgres", "trino"]

MERGE_UPDATE = ("MERGE INTO dwh.siparis t USING dwh.siparis s ON (t.siparis_id = s.siparis_id) "
                "WHEN MATCHED THEN UPDATE SET t.durum = s.durum")
MERGE_INSERT = ("MERGE INTO dwh.siparis t USING dwh.siparis s ON (t.siparis_id = s.siparis_id) "
                "WHEN NOT MATCHED THEN INSERT (siparis_id, durum) VALUES (s.siparis_id, s.durum)")
MERGE_BOTH = ("MERGE INTO dwh.siparis t USING (SELECT siparis_id, durum FROM dwh.siparis WHERE durum = 'X') s "
              "ON (t.siparis_id = s.siparis_id) WHEN MATCHED THEN UPDATE SET durum = s.durum "
              "WHEN NOT MATCHED THEN INSERT (siparis_id, durum) VALUES (s.siparis_id, s.durum)")
MERGE_DELETE = ("MERGE INTO dwh.siparis AS t USING dwh.siparis AS s ON t.siparis_id = s.siparis_id "
                "WHEN MATCHED AND s.durum = 'IPTAL' THEN DELETE")


def guard(dialect: str) -> SqlGuard:
    return SqlGuard(dialect, PII_PATTERNS, ["dwh.musteri.notlar"], ["dwh"], "dwh")


def explain_safety(dialect: str, sql: str) -> None:
    guard(dialect).check_explain_safety(sqlglot.parse_one(sql, read=dialect))


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("sql", [MERGE_UPDATE, MERGE_INSERT, MERGE_BOTH])
def test_merge_passes_explain_safety(dialect, sql):
    explain_safety(dialect, sql)


@pytest.mark.parametrize("dialect", ["tsql", "postgres", "trino"])
def test_merge_with_delete_action_passes(dialect):
    explain_safety(dialect, MERGE_DELETE)


REJECTED = [
    # USING alt sorgusunda / CTE'de veri değiştiren ifade
    ("postgres", "WITH d AS (DELETE FROM dwh.siparis RETURNING siparis_id) "
                 "MERGE INTO dwh.siparis t USING d ON t.siparis_id = d.siparis_id WHEN MATCHED THEN DELETE"),
    ("postgres", "MERGE INTO dwh.siparis t USING (WITH d AS (DELETE FROM dwh.siparis RETURNING siparis_id) "
                 "SELECT siparis_id FROM d) s ON t.siparis_id = s.siparis_id WHEN MATCHED THEN DELETE"),
    # MERGE'ün kendisi bir CTE'de (kök değil)
    ("postgres", "WITH m AS (MERGE INTO dwh.siparis t USING dwh.siparis s ON t.siparis_id = s.siparis_id "
                 "WHEN MATCHED THEN DELETE RETURNING t.siparis_id) SELECT COUNT(*) FROM m"),
    # İzinli şemanın dışındaki hedef / kaynak
    ("tsql", MERGE_UPDATE.replace("INTO dwh.siparis", "INTO sys.siparis")),
    ("oracle", MERGE_UPDATE.replace("USING dwh.siparis", "USING baska.siparis")),
    # Dalın içindeki yasak fonksiyon
    ("postgres", "MERGE INTO dwh.siparis t USING dwh.siparis s ON t.siparis_id = s.siparis_id "
                 "WHEN MATCHED THEN UPDATE SET durum = pg_read_file('/etc/passwd')"),
    ("tsql", "MERGE INTO dwh.siparis t USING dwh.siparis s ON t.siparis_id = s.siparis_id "
             "WHEN MATCHED THEN UPDATE SET durum = (SELECT MAX(x) FROM OPENROWSET('SQLNCLI', 'a', 'b'))"),
]


@pytest.mark.parametrize("dialect,sql", REJECTED)
def test_merge_with_inner_dml_or_forbidden_parts_rejected(dialect, sql):
    try:
        tree = sqlglot.parse_one(sql, read=dialect)
    except sqlglot.errors.ParseError:
        pytest.skip("sqlglot bu biçimi ayrıştıramıyor (validate_sql sözdizimi HATA döner)")
    with pytest.raises(GuardViolation):
        guard(dialect).check_explain_safety(tree)


def test_merge_is_not_run_check_compatible():
    with pytest.raises(GuardViolation):
        guard("postgres").check(MERGE_UPDATE)


def test_is_merge_action_only_for_root_merge_branches():
    g = guard("postgres")
    tree = sqlglot.parse_one(MERGE_BOTH, read="postgres")
    actions = [n for n in tree.walk() if type(n).__name__ in ("Update", "Insert")]
    assert actions and all(g._is_merge_action(n, tree) for n in actions)
    # Aynı düğümler başka bir kökle değerlendirildiğinde eylem sayılmaz
    other = sqlglot.parse_one("SELECT 1", read="postgres")
    assert not any(g._is_merge_action(n, other) for n in actions)


# ---------- derleme yolları: MERGE hiçbir yolda doğrudan çalıştırılmaz ----------
def test_tsql_merge_compiled_under_showplan_with_terminator(tmp_path):
    holder: list = []
    db, eng = fake_db(showplan_responder(holder))
    holder.append(eng)
    cfg = make_cfg(tmp_path, TSQL_URL)
    r = call(cfg, db, "validate_sql", {"sql": MERGE_BOTH})
    sent = eng.sent()
    assert sent[0] == TSQL_SHOWPLAN_ON and sent[-1] == TSQL_SHOWPLAN_OFF and len(sent) == 3, sent
    assert sent[1].startswith("MERGE INTO dwh.siparis") and sent[1].endswith(";"), sent
    assert r["derleme"] == "OK" and r["ifade_turu"] == "Merge" and r["run_check_uyumlu"] is False, r


def test_oracle_merge_is_parsed_not_executed(tmp_path):
    db, eng = fake_db()
    cfg = make_cfg(tmp_path, ORACLE_URL)
    r = call(cfg, db, "validate_sql", {"sql": MERGE_BOTH})
    assert eng.sent() == [ORACLE_PARSE_BLOCK]
    stmt = [e[2] for e in eng.log if e[0] == "exec"][0]["stmt"]
    assert stmt.startswith("MERGE INTO dwh.siparis") and not stmt.endswith(";"), stmt
    assert r["derleme"] == "OK" and r["ifade_turu"] == "Merge", r


@pytest.mark.parametrize("url,prefix", [
    ("postgresql+psycopg://ai_readonly@db.example/dwh", "EXPLAIN (COSTS OFF) MERGE "),
    ("trino://ai_readonly@db.example:8080/memory", "EXPLAIN (TYPE VALIDATE) MERGE "),
])
def test_explain_dialects_send_merge_only_behind_explain(tmp_path, url, prefix):
    db, eng = fake_db(lambda sql, params: None)
    cfg = make_cfg(tmp_path, url)
    r = call(cfg, db, "validate_sql", {"sql": MERGE_UPDATE})
    assert len(eng.sent()) == 1 and eng.sent()[0].startswith(prefix), eng.sent()
    assert r["ifade_turu"] == "Merge", r
