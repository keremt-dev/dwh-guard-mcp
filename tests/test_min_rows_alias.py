"""run_check_min_rows gizli sayaç kolonları (#31): ad bütün lehçelerde geçerli (Oracle'da tırnaksız ad
harfle başlamalı), sonuçta ada göre değil konuma göre ayrılır (Oracle tırnaksız adı BÜYÜK harfle
döndürür) ve kullanıcının kendi takma adlarıyla çakışmaz.

Oracle bölümü veritabanı gerektirmez: sahte bağlantı, gönderilen SELECT'in takma adlarını Oracle gibi
büyük harfe çevirerek döndürür. Gerçek motorlarda aynı iddia container_common.GuardContract
.test_run_check_min_rows (PostgreSQL, SQL Server, Oracle) ve test_trino_integration'da.
"""
import re

import pytest
import sqlglot
from sqlglot import exp

from dwh_guard.server import hidden_count_alias
from test_server import _call
from test_validate_compile import ORACLE_URL, call, fake_db, make_cfg

ORACLE_UNQUOTED = re.compile(r"^[A-Za-z][A-Za-z0-9_$#]{0,29}$")


def oracle_responder(holder, counts: int):
    """Projeksiyondaki her takma adı BÜYÜK harfle döndürür; gizli sayaçlara `counts`, diğerlerine 42."""
    def responder(sql, params):
        sel = sqlglot.parse_one(sql, read="oracle")
        names = [e.alias_or_name for e in sel.expressions]
        holder[1].append(sql)
        vals = tuple(counts if n.lower().startswith("dwh_guard") else 42 for n in names)
        return holder[0].result([n.upper() for n in names], [vals])
    return responder


def oracle_setup(tmp_path, counts):
    holder: list = []
    db, eng = fake_db(oracle_responder(holder, counts))
    holder.extend([eng, []])
    cfg = make_cfg(tmp_path, ORACLE_URL)
    cfg.run_check_min_rows = 5
    return cfg, db, holder[1]


def test_oracle_hidden_alias_is_valid_unquoted_identifier(tmp_path):
    cfg, db, sent = oracle_setup(tmp_path, counts=400)
    r = call(cfg, db, "run_check", {"sql": "SELECT AVG(tutar) AS ort, SUM(tutar) AS toplam FROM dwh.siparis"})
    assert r["durum"] == "OK", r
    assert {k.lower() for k in r["sonuc"]} == {"ort", "toplam"}, r
    aliases = [e.alias for e in sqlglot.parse_one(sent[0], read="oracle").expressions]
    assert aliases[2:] == ["dwh_guard_cnt0", "dwh_guard_cnt1"], sent
    assert all(ORACLE_UNQUOTED.match(a) for a in aliases), aliases
    assert "__" not in sent[0]


def test_oracle_below_threshold_is_hidden(tmp_path):
    cfg, db, _ = oracle_setup(tmp_path, counts=1)
    r = call(cfg, db, "run_check", {"sql": "SELECT SUM(tutar) AS t FROM dwh.siparis WHERE siparis_id = 1"})
    assert r["durum"] == "REDDEDILDI" and "k-anonimlik" in r["neden"] and "sonuc" not in r, r


def test_oracle_user_alias_equal_to_hidden_name(tmp_path):
    """Kullanıcı `dwh_guard_cnt0` adını kullanırsa gizli sayaç başka ad alır; kullanıcının kolonu döner."""
    cfg, db, sent = oracle_setup(tmp_path, counts=400)
    r = call(cfg, db, "run_check", {"sql": "SELECT AVG(tutar) AS dwh_guard_cnt0 FROM dwh.siparis"})
    assert r["durum"] == "OK" and {k.lower() for k in r["sonuc"]} == {"dwh_guard_cnt0"}, r
    assert [e.alias for e in sqlglot.parse_one(sent[0], read="oracle").expressions] == \
        ["dwh_guard_cnt0", "dwh_guard1_cnt0"], sent


def test_unexpected_result_shape_fails_closed(tmp_path):
    """Veritabanı beklenenden az kolon döndürürse (ör. sayaç düştü) sonuç gösterilmez."""
    holder: list = []
    db, eng = fake_db(lambda sql, params: holder[0].result(["ORT"], [(42,)]))
    holder.append(eng)
    cfg = make_cfg(tmp_path, ORACLE_URL)
    cfg.run_check_min_rows = 5
    r = call(cfg, db, "run_check", {"sql": "SELECT AVG(tutar) AS ort FROM dwh.siparis"})
    assert r["durum"] == "REDDEDILDI" and "sonuc" not in r, r


# ---------- SQLite (gerçek motor): kullanıcının takma adı ile çakışma ----------
@pytest.mark.parametrize("alias", ["dwh_guard_cnt0", "DWH_GUARD_CNT0", "__dwh_guard_cnt0"])
def test_user_alias_collision_on_real_engine(cfg, alias):
    cfg.run_check_min_rows = 5
    r = _call(cfg, "run_check", {"sql": f"SELECT AVG(tutar) AS {alias}, COUNT(*) AS n FROM siparis"})
    assert r["durum"] == "OK" and set(r["sonuc"]) == {alias, "n"}, r
    assert isinstance(r["sonuc"][alias], (int, float))
    small = _call(cfg, "run_check", {"sql": f"SELECT AVG(tutar) AS {alias} FROM siparis WHERE siparis_id = 1"})
    assert small["durum"] == "REDDEDILDI", small


def test_hidden_count_alias_avoids_every_name_in_query():
    t = sqlglot.parse_one("WITH dwh_guard_cnt AS (SELECT 1 AS x) "
                          "SELECT COUNT(*) AS dwh_guard1_cnt9 FROM dwh_guard_cnt", read="postgres")
    tag = hidden_count_alias(t)
    assert tag == "dwh_guard2_cnt"
    assert not any(i.name.lower().startswith(tag) for i in t.find_all(exp.Identifier))
    assert hidden_count_alias(sqlglot.parse_one("SELECT COUNT(*) FROM t")) == "dwh_guard_cnt"
