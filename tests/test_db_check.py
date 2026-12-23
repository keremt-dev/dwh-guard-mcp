"""Yetki denetimi: motor sorgularının yorumu, belirsizliğin "uygun" sayılmaması ve hiçbir yazma ifadesi gönderilmemesi.

Gerçek sunucu gerekmez: sorguların yanıtı sahtedir, SQL'in kendisi sqlglot ile o lehçede ayrıştırılır. Gerçek sunuculardaki sınama
`tests/test_*_integration.py` içindedir (`test_permission_check`).
"""
from types import SimpleNamespace

import pytest
import sqlglot
from sqlalchemy.dialects import mssql, oracle, postgresql
from sqlalchemy.engine import make_url
from sqlglot import exp

from dwh_guard import db_check as dc
from dwh_guard.config import Config
from dwh_guard.db import CLIENT_TIMEOUT, Database

DIALECT = {"postgresql": "postgres", "mssql": "tsql", "oracle": "oracle", "trino": "trino"}
URL = {"postgresql": "postgresql://ai_readonly@db.ornek.local/dwh", "mssql": "mssql://ai_readonly@db.ornek.local/dwh?driver=ODBC+Driver+18+for+SQL+Server",
       "oracle": "oracle://ai_readonly@db.ornek.local/?service_name=dwh", "trino": "trino://ai_readonly@db.ornek.local/dwh"}
CLEAN = {
    "postgresql": {"tls": [(True, "TLSv1.3")], "readable_schemas": [("dwh",)]},
    "mssql": {"readable_schemas": [("dwh",)], "database": [("CONNECT",), ("SELECT",), ("VIEW ANY COLUMN MASTER KEY DEFINITION",)],
              "server": [("CONNECT SQL",), ("VIEW ANY DATABASE",)]},
    "oracle": {"readable_schemas": [("DWH",)], "system": [("CREATE SESSION",)]},
    "trino": {"schemas": [("dwh", 3)]},
}


class Fake:
    """Database yerine: her sorguya hazır yanıt verir, gönderilen SQL'i saklar."""

    def __init__(self, engine, **answers):
        d = {"postgresql": postgresql, "mssql": mssql, "oracle": oracle}.get(engine, postgresql).dialect()
        d.name = engine
        self.engine = SimpleNamespace(dialect=d, url=make_url(URL[engine]), connect=self._connect)
        self.answers, self.timeout, self.sent = {**CLEAN[engine], **answers}, 30, []

    def _connect(self):
        from contextlib import nullcontext
        return nullcontext()

    def client_timeout_s(self):
        return self.timeout

    def query(self, sql, params, limit):
        self.sent.append(sql)
        key = next((k for k, v in dc._SQL[self.engine.dialect.name].items() if v == sql), None)
        if key is None:
            key = "timeout" if "imeout" in sql or "execution_time" in sql else "protocol"
            default = {"timeout": [("30s", "30s", "100d")], "protocol": [("tcps",)]}[key]
            if sql.startswith("SHOW SESSION"):
                default = [("query_max_execution_time", "30s", "100d")]
            answer = self.answers.get(key, default)
        else:
            answer = self.answers.get(key, [])
        if isinstance(answer, Exception):
            raise answer
        return [], list(answer)


def config(engine, **kw):
    return Config(**{"db_url": URL[engine], "dialect": DIALECT[engine], "allowed_schemas": ["dwh"], "default_schema": "dwh", "session_init_sql": [],
                     "query_timeout_note": "", "pii_patterns": ["(?i)tckn"], "pii_columns": [], "connect_args": {"http_scheme": "https"}, **kw})


def cols(readable=False):
    return [dc.Column("dwh", "musteri", n, "text", readable) for n in ("musteri_id", "tckn", "sehir")]


def run(engine, readable=False, cfg=None, **answers):
    items = dc.check(Fake(engine, **answers), cfg or config(engine), cols(readable))
    return dict(zip(("baglanti", "yazma", "sema", "zaman", "kisisel"), items)), dc.overall(items)


@pytest.mark.parametrize("engine", ["postgresql", "mssql", "oracle"])
def test_clean_user_is_ok(engine):
    items, state = run(engine)
    assert state == dc.OK, items


@pytest.mark.parametrize("engine, answers", [
    ("postgresql", {"roles": [("SUPERUSER",)]}), ("postgresql", {"tables": [("dwh.siparis",)]}), ("postgresql", {"sequences": [("dwh.s",)]}),
    ("postgresql", {"create": [("şema dwh",)]}),
    ("postgresql", {"roles": [("REPLICATION",)]}),
    ("mssql", {"database": [("CONNECT",), ("INSERT",)]}), ("mssql", {"database": [("CONTROL",)]}), ("mssql", {"server": [("ALTER ANY LOGIN",)]}),
    ("mssql", {"database": [("CREATE TABLE",)]}), ("mssql", {"tables": [("dwh.siparis",)]}), ("mssql", {"create": [("şema dwh",)]}),
    ("mssql", {"users": [("kullanıcı yazici",)]}), ("mssql", {"logins": [("oturum sa",)]}),
    ("oracle", {"system": [("CREATE SESSION",), ("CREATE TABLE",)]}), ("oracle", {"system": [("DELETE ANY TABLE",)]}),
    ("oracle", {"system": [("SYSDBA",)]}), ("oracle", {"tables": [("DWH.SIPARIS",)]}), ("trino", {"tables": [("dwh.siparis",)]}),
])
def test_any_write_access_blocks(engine, answers):
    items, state = run(engine, **answers)
    assert items["yazma"]["durum"] == state == dc.BLOCK


@pytest.mark.parametrize("engine, answers", [
    ("trino", {}), ("trino", {"tables": RuntimeError("yok")}), ("postgresql", {"tables": RuntimeError("yetki yok")}), ("postgresql", {"definer": [("dwh.f",)]}),
    ("postgresql", {"system_functions": [("lo_export",)]}),
    ("mssql", {"server": []}), ("mssql", {"database": []}), ("mssql", {"database": [("CONNECT",), ("EXECUTE",)]}), ("mssql", {"definer": [("dwh.p",)]}),
    ("mssql", {"server": [("CONNECT SQL",), ("YENI YETKI",)]}), ("oracle", {"disabled_roles": [("YAZAR",)]}), ("oracle", {"system": [("YENI YETKI",)]}),
    ("oracle", {"definer": [("DWH.P",)]}), ("oracle", {"proxies": [("DWH",)]}),
])
def test_uncertain_write_access_is_never_ok(engine, answers):
    items, state = run(engine, **answers)
    assert items["yazma"]["durum"] == dc.UNKNOWN and state == dc.WARN, items["yazma"]


@pytest.mark.parametrize("engine, answers", [
    ("mssql", {"database": [("CONNECT",), ("INSERT",)]}), ("oracle", {"system": [("DROP ANY TABLE",)]}), ("postgresql", {"roles": [("SUPERUSER",)]})])
def test_later_catalog_error_does_not_hide_proven_write_access(engine, answers):
    broken = {k: RuntimeError("zaman aşımı") for k in ("tables", "create", "sequences", "definer", "databases", "disabled_roles")}
    items, state = run(engine, **broken, **answers)
    assert items["yazma"]["durum"] == state == dc.BLOCK


def test_other_databases_on_same_server_are_uncertain():
    items, state = run("mssql", databases=[("arsiv",)])
    assert items["yazma"]["durum"] == dc.UNKNOWN and "arsiv" in items["yazma"]["ayrinti"] and state == dc.WARN


@pytest.mark.parametrize("engine", ["postgresql", "mssql", "oracle", "trino"])
@pytest.mark.parametrize("seen, wanted", [([], ["dwh"]), ([], []), (["dwh"], ["dwh", "finans"])])
def test_invisible_columns_are_not_no_personal_data(engine, seen, wanted):
    """Yetkisiz kullanıcı ya da eşleşmeyen şema adı (ör. Türkçe harf sırası) "kişisel veri yok" diye gösterilmez."""
    items = dc.check(Fake(engine), config(engine, allowed_schemas=wanted), cols() if seen else [])
    assert items[4]["durum"] == dc.UNKNOWN and dc.overall(items) != dc.OK


def test_schema_names_are_compared_without_locale():
    assert "COLLATE" in dc._MS["columns"] and 'COLLATE "C"' in dc._PG["columns"]


def test_user_schema_named_like_a_role_is_checked():
    for key in ("tables", "create", "definer", "readable_schemas"):
        assert "LIKE" not in dc._MS[key] and "'guest'" not in dc._MS[key] and "'db_datareader'" in dc._MS[key], key


def test_oracle_any_table_and_schema_privileges():
    assert "SELECT ANY TABLE" in dc._ORA["readable_schemas"]

    def oracle23(**answers):
        fake = Fake("oracle", columns=[("MUSTERI", "TCKN", "VARCHAR2", 0)], **answers)
        fake.engine.dialect.server_version_info = (23, 4)
        found = dc.columns(fake, ["dwh"])
        return found, dc.check(fake, config("oracle"), found)
    found, items = oracle23()
    assert found[0].readable is False and dc.overall(items) == dc.OK
    assert oracle23(schema_privileges=[("INSERT ANY TABLE",)])[1][1]["durum"] == dc.BLOCK
    for answer in ([("SELECT ANY TABLE",)], RuntimeError("yok")):
        found, items = oracle23(schema_privileges=answer)
        assert found[0].readable is None and items[2]["durum"] == items[4]["durum"] == dc.UNKNOWN


@pytest.mark.parametrize("answer", [[("pg_read_server_files",)], RuntimeError("yok")])
def test_postgres_file_role_makes_reading_uncertain(answer):
    fake = Fake("postgresql", columns=[("musteri", "tckn", "text", False)], file_roles=answer)
    found = dc.columns(fake, ["dwh"])
    items = dc.check(fake, config("postgresql"), found)
    assert found[0].readable is None and items[2]["durum"] == items[4]["durum"] == dc.UNKNOWN


@pytest.mark.parametrize("version, state", [((14, 9), dc.OK), ((17, 2), dc.BLOCK)])
def test_postgres_parameter_privilege_is_read_where_it_exists(version, state):
    """pg_parameter_acl 15'te geldi; eski sürümde sorulmaz, yoksa her denetim "belirlenemedi" olurdu."""
    fake = Fake("postgresql", parameters=[("archive_command",)])
    fake.engine.dialect.server_version_info = version
    assert dc.check(fake, config("postgresql"), cols())[1]["durum"] == state


@pytest.mark.parametrize("query, state", [
    ("driver=ODBC+Driver+18+for+SQL+Server", dc.OK), ("driver=ODBC+Driver+17+for+SQL+Server", dc.UNKNOWN), ("", dc.UNKNOWN),
    ("driver=ODBC+Driver+18+for+SQL+Server&encrypt=no", dc.WARN), ("driver=ODBC+Driver+17+for+SQL+Server&Encrypt=yes", dc.OK)])
def test_sql_server_encryption_is_not_assumed(query, state):
    fake = Fake("mssql")
    fake.engine.url = make_url("mssql://a@db.ornek.local/dwh?" + query)
    assert dc._connected(fake, config("mssql"))["durum"] == state


def test_pii_schema_and_timeout_warnings():
    items, state = run("postgresql", readable=True, readable_schemas=[("dwh",), ("hr",)], timeout=[("0",)])
    assert [items[k]["durum"] for k in ("sema", "zaman", "kisisel")] == [dc.WARN] * 3 and state == dc.WARN
    assert items["kisisel"]["ad"] == "1 kişisel veri kolonunun 1 tanesi okunabiliyor" and "hr" in items["sema"]["ayrinti"]
    items, _ = run("trino", readable=None, schemas=[("dwh", 3), ("hr", 1)])
    assert items["kisisel"]["durum"] == items["sema"]["durum"] == dc.UNKNOWN
    assert run("postgresql", readable_schemas=RuntimeError("x"))[0]["sema"]["durum"] == dc.UNKNOWN


def test_unencrypted_connection():
    assert run("postgresql", tls=[(False, None)])[0]["baglanti"]["durum"] == dc.WARN
    assert run("postgresql", tls=RuntimeError("x"))[0]["baglanti"]["durum"] == dc.UNKNOWN
    assert run("trino", cfg=config("trino", connect_args={}))[0]["baglanti"]["durum"] == dc.WARN
    assert run("oracle", protocol=[("tcp",)])[0]["baglanti"]["durum"] == dc.WARN


def test_connection_failure_is_raised():
    fake = Fake("postgresql")
    fake.engine.connect = lambda: (_ for _ in ()).throw(ConnectionError("x"))
    with pytest.raises(ConnectionError):
        dc.check(fake, config("postgresql"), [])


@pytest.mark.parametrize("engine, key", [(e, k) for e, q in dc._SQL.items() for k in q])
def test_every_query_is_a_single_read_only_select(engine, key):
    trees = sqlglot.parse(dc._SQL[engine][key], read=DIALECT[engine])
    assert len(trees) == 1 and isinstance(trees[0], (exp.Select, exp.SetOperation))
    assert not list(trees[0].find_all(exp.Insert, exp.Update, exp.Delete, exp.Create, exp.Command, exp.Into))


@pytest.mark.parametrize("engine", list(DIALECT))
def test_commands_are_text_only_and_quote_names(engine):
    fake = Fake(engine)
    evil = [*cols(), dc.Column("dwh", 'x"]; DROP TABLE y; --', "tckn", "text", True)]
    text = dc.commands(fake, config(engine), evil)
    assert fake.sent == [] and "ÇALIŞTIRMAZ" in text.upper() and "musteri" in text
    if engine != "trino":
        assert 'x"]; DROP' not in text                      # ad, motorun tırnak kaçışıyla yazılır


@pytest.mark.parametrize("engine, attr, value", [("mssql", "timeout", 45), ("oracle", "call_timeout", 45000)])
def test_client_timeout_is_set_on_every_connection(monkeypatch, engine, attr, value):
    """Sürücü kurulu olmadan: SQLite bağlantısı, adı değiştirilmiş lehçeyle açılır."""
    import dwh_guard.db as db_module
    real = db_module.create_engine

    class Conn:
        def __init__(self, raw):
            self.raw = raw

        def __getattr__(self, name):
            return getattr(self.raw, name)

    def fake_engine(url, **kw):
        import sqlite3
        kw = {k: v for k, v in kw.items() if k not in ("connect_args",)}
        e = real("sqlite://", creator=lambda: Conn(sqlite3.connect(":memory:")), **kw)
        e.dialect.name = engine
        return e
    monkeypatch.setattr(db_module, "create_engine", fake_engine)
    db = Database("sqlite://", [], query_timeout_s=45)
    assert db.client_timeout_s() == 45
    with db.engine.connect() as c:
        assert getattr(c.connection.dbapi_connection, attr) == value
    assert Database("sqlite://", []).client_timeout_s() is None and set(CLIENT_TIMEOUT) == {"mssql", "oracle"}
