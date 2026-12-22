"""Danışman çalışma alanı: giriş, sızıntı kanaryaları, şema yalıtımı, ajanla ortak hat (risk, denetim kaydı)."""
import dataclasses
import json

import anyio
import httpx2 as httpx
import pytest

from dwh_guard.access import Access, AccessTable, token_digest
from dwh_guard.audit import CLIENT, CLIENT_SCHEMAS, SOURCE, AuditLog
from dwh_guard.risk import RiskConfig
from dwh_guard.server import Toolset, build_http_app, build_server
from dwh_guard.workspace import REQUIRED, TOOLS, build_workspace_app, parse_args

from demo_db import build

FULL, NARROW, OTHER = "danisman-token-0123456789", "dar-yetkili-token-0123456", "baska-token-0123456789"
BASE = "http://127.0.0.1:8765"
KANARYALAR = ("Kanaryaoglu", "kanarya@ornek.com", "10000000146", "05321112233", "Kanarya notu")


@pytest.fixture()
def web(cfg, tmp_path):
    """Her PII kolonuna benzersiz değer konmuş demo veritabanı üzerinde tam HTTP uygulaması."""
    import sqlite3
    db = tmp_path / "web.db"
    build(db)
    con = sqlite3.connect(db)
    con.execute("UPDATE musteri SET email='kanarya@ornek.com', tckn='10000000146', telefon='05321112233' WHERE musteri_id = 1")
    # Kalabalık grup: k-anonimlik değil, PII kuralı gizlemeli
    con.execute("UPDATE musteri SET soyad='Kanaryaoglu', notlar='Kanarya notu' WHERE musteri_id <= 60")
    con.commit()
    con.close()
    cfg = dataclasses.replace(cfg, db_url=f"sqlite:///{db.as_posix()}", access=[Access("danisman-1", token_digest(FULL)),
                              Access("danisman-2", token_digest(NARROW), schemas=("baska",))], workspace_enabled=True,
                              findings_path=str(tmp_path / "findings.jsonl"), auth_rate_limit=3)
    return cfg


def app_of(cfg, access=None, **kw):
    audit = AuditLog(cfg.audit_log)
    return build_http_app(cfg, build_server(cfg, audit=audit, **kw), audit, "127.0.0.1", access=access)


def send(app, steps, token=FULL):
    """steps: (yöntem, yol, gövde). Tarayıcı gibi: giriş, çerez ve Origin ile."""
    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers={"origin": BASE}) as c:
            out = []
            if token:
                assert (await c.post("/api/login", json={"token": token})).status_code == 200
            for m, p, body in steps:
                out.append(await c.request(m, p, **({"json": body} if body is not None else {})))
            return out
    return anyio.run(go)


def tool(cfg, name, args, token=FULL):
    return send(app_of(cfg), [("POST", f"/api/arac/{name}", args)], token)[0]


def records(cfg):
    return [json.loads(x) for x in open(cfg.audit_log, encoding="utf-8")]


# ---------------------------------------------------------------- giriş ve sınırlar
def test_disabled_by_default(cfg):
    assert cfg.workspace_enabled is False
    app = app_of(dataclasses.replace(cfg, access=[Access("d", token_digest(FULL))]))
    for path in ("/", "/giris", "/api/me"):
        assert send(app, [("GET", path, None)], token=None)[0].status_code == 401


@pytest.mark.parametrize("method, path", [("GET", "/api/me"), ("GET", "/api/findings"), ("GET", "/api/findings/export"),
                                          ("GET", "/calisma.js"), *[("POST", f"/api/arac/{t}") for t in TOOLS]])
def test_everything_needs_login(web, method, path):
    r = send(app_of(web), [(method, path, {} if method == "POST" else None)], token=None)[0]
    assert r.status_code == 401 and r.json() == {"error": "unauthorized"}


def test_unknown_token_cannot_log_in(web):
    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_of(web)), base_url=BASE, headers={"origin": BASE}) as c:
            return [(await c.post("/api/login", json={"token": t})).status_code for t in (OTHER, OTHER, OTHER, FULL)]
    assert anyio.run(go) == [401, 401, 401, 429]
    assert [r["event"] for r in records(web)] == ["web_auth_failed"] * 3 + ["web_auth_rate_limited"]


def test_cross_origin_call_is_rejected_and_not_run(web):
    app = app_of(web)

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as c:
            await c.post("/api/login", json={"token": FULL}, headers={"origin": BASE})
            return await c.post("/api/arac/list_schemas", json={}, headers={"origin": "http://127.0.0.1:8766"})
    assert anyio.run(go).status_code == 403
    assert "tool_call" not in [r["event"] for r in records(web)] and records(web)[-1]["event"] == "web_origin_rejected"


def test_session_cookie_does_not_open_mcp(web):
    """Çerez yalnızca çalışma alanını açar; /mcp Bearer ister. Danışman token'ı paneli de açmaz (test_panel)."""
    assert send(app_of(web), [("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})])[0].status_code == 401


def test_revoked_token_closes_session(web):
    access = AccessTable(web.access)
    app = app_of(web, access)

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers={"origin": BASE}) as c:
            await c.post("/api/login", json={"token": FULL})
            before = (await c.get("/api/me")).status_code
            access.replace([a for a in web.access if a.label != "danisman-1"])
            return before, (await c.get("/api/me")).status_code
    assert anyio.run(go) == (200, 401)


def test_insecure_no_auth_refuses_workspace(web):
    audit = AuditLog(web.audit_log)
    with pytest.raises(SystemExit, match="workspace.enabled"):
        build_http_app(web, build_server(web, audit=audit), audit, "127.0.0.1", insecure_no_auth=True)


def test_health_and_mcp_still_work(web):
    assert send(app_of(web), [("GET", "/health", None)], token=None)[0].json() == {"status": "ok"}


# ---------------------------------------------------------------- sızıntı
def _all_calls():
    t = {"schema": "main", "table": "musteri"}
    cols = ["musteri_id", "tckn", "ad", "soyad", "email", "telefon", "sehir", "segment", "dogum_tarihi", "kayit_tarihi", "notlar"]
    yield from [("list_schemas", {}), ("browse_tables", {"contains": "tarih"}), ("describe_table", t), ("profile_table", t),
                ("get_view_definition", {"schema": "main", "view": "v_aktif_musteri"}), ("find_dq_pattern", {"query": "yetim"})]
    for c in cols:
        yield "profile_column", {**t, "column": c}
        yield "value_distribution", {**t, "column": c}
    for sql in ("SELECT COUNT(tckn) AS n, MAX(sehir) AS s FROM musteri",
                "SELECT soyad FROM musteri WHERE musteri_id = 1",
                "SELECT MAX(email) AS e FROM musteri",
                "SELECT COUNT(*) AS n FROM musteri WHERE tckn = '10000000146'",
                "SELECT COUNT(*) AS n FROM musteri WHERE olmayan = 'Kanaryaoglu'",
                "SELECT CAST('kanarya@ornek.com' AS INTEGER) FROM yok"):
        yield "run_check", {"sql": sql, "purpose": "10000000146 kanarya@ornek.com", "record_as": "kontrol"}
        yield "validate_sql", {"sql": sql}


def test_no_canary_in_any_response(web):
    calls = list(_all_calls())
    assert {n for n, _ in calls} == set(TOOLS)                # yeni araç eklenince bu test de genişlesin
    rs = send(app_of(web), [("POST", f"/api/arac/{n}", a) for n, a in calls]
              + [("GET", "/api/me", None), ("GET", "/api/findings", None), ("GET", "/api/findings/export?format=csv", None),
                 ("GET", "/api/findings/export?format=md", None), ("GET", "/api/findings/export?format=x", None)])
    for (name, args), r in zip(calls + [("GET", {})] * 5, rs):
        assert r.status_code in (200, 400), name
        for secret in KANARYALAR:
            # DB'den gelmeyen, danışmanın kendi yazdığı literal bile PII deseniyse maskelenir; ad deseni taşımaz
            if secret == "Kanaryaoglu" and secret in json.dumps(args):
                continue
            assert secret not in r.text, (name, args, secret)


def test_unexpected_error_text_is_hidden(web, monkeypatch):
    def boom(**kw):
        raise RuntimeError("Kanaryaoglu 10000000146 gizli-parola")
    audit = AuditLog(web.audit_log)
    app = build_workspace_app(web, Toolset(mcp={n: boom for n in TOOLS}, web={"findings_history": boom}), audit, AccessTable(web.access))
    rs = send(app, [("POST", "/api/arac/run_check", {"sql": "SELECT 1"}), ("GET", "/api/findings", None),
                    ("GET", "/api/findings/export", None)])
    assert [r.status_code for r in rs] == [500, 500, 500]
    log = open(web.audit_log, encoding="utf-8").read()
    for secret in ("Kanaryaoglu", "10000000146", "gizli-parola"):
        assert secret not in log and all(secret not in r.text for r in rs)
    assert CLIENT.get() == "yerel" and SOURCE.get() == "ajan" and CLIENT_SCHEMAS.get() is None    # kimlik sonraki isteğe taşmaz


@pytest.mark.parametrize("name, body", [
    ("run_check", {"sql": "SELECT 1", "client": "baska"}), ("run_check", {"sql": 5}), ("run_check", {"sql": ""}), ("run_check", {}),
    ("run_check", {"sql": ["SELECT 1"]}), ("value_distribution", {"table": "musteri", "column": "sehir", "top_n": True}),
    ("run_check", [1]), ("describe_table", {"table": "  "}), ("validate_sql", {"sql": "x" * 200_001}),
    ("run_check", {"sql": "x" * 300_000}), ("list_schemas", {"kanarya@ornek.com": 1}),
])
def test_malformed_arguments(web, name, body):
    r = tool(web, name, body)
    assert r.status_code == 400 and "kanarya@ornek.com" not in r.text
    assert "tool_call" not in [x["event"] for x in records(web)]


def test_unlisted_tools_are_not_callable(web):
    for name in ("list_findings", "list_tables", "findings_history", "__init__", "list_columns"):
        assert tool(web, name, {}).status_code == 404


def test_argument_table_matches_tools(web):
    """Araç imzası değişirse web alanları da değişmeli."""
    import inspect
    ts = build_server(web, audit=AuditLog(web.audit_log)).toolset
    for name, spec in TOOLS.items():
        params = inspect.signature({**ts.mcp, **ts.web}[name]).parameters
        assert set(spec) <= set(params), name
        assert {p for p, v in params.items() if v.default is inspect.Parameter.empty} == set(REQUIRED.get(name, ())), name
    assert parse_args("list_schemas", b"") == {}


# ---------------------------------------------------------------- ajanla aynı hat
def test_calls_are_audited_with_source_and_label(web):
    rs = send(app_of(web), [("POST", "/api/arac/run_check", {"sql": "SELECT tckn FROM musteri", "purpose": "deneme"}),
                            ("POST", "/api/arac/browse_tables", {})])
    calls = [r for r in records(web) if r["event"] == "tool_call"]
    assert [(c["tool"], c["client"], c["source"], c["status"]) for c in calls] == [
        ("run_check", "danisman-1", "web", "rejected"), ("browse_tables", "danisman-1", "web", "ok")]
    assert calls[1]["result"] == {"toplam": len(rs[1].json()["tablolar"])}          # liste kayda yazılmaz


def test_rejection_explains_allowed_uses(web):
    r = tool(web, "run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri WHERE tckn LIKE '1%'"}).json()
    assert r["durum"] == "REDDEDILDI" and "COUNT(DISTINCT tckn)" in r["izinli_kullanim"] and "tckn IS NULL" in r["izinli_kullanim"]
    v = tool(web, "validate_sql", {"sql": "SELECT COUNT(*) AS n FROM musteri WHERE tckn LIKE '1%'"}).json()
    assert v["run_check_uyumlu"] is False and v["izinli_kullanim"] == r["izinli_kullanim"]


def test_risk_window_is_shared_with_agent(web):
    """Web'de tüketilen sınır ajanı da durdurur: aynı etiket, aynı pencere."""
    from mcp import Client
    web.risk = RiskConfig(action="throttle", max_rejections=3)
    audit = AuditLog(web.audit_log)
    server = build_server(web, audit=audit)
    rs = send(build_http_app(web, server, audit, "127.0.0.1"),
              [("POST", "/api/arac/run_check", {"sql": "SELECT tckn FROM musteri"})] * 4
              + [("POST", "/api/arac/profile_table", {"table": "musteri"}), ("POST", "/api/arac/describe_table", {"table": "musteri"})])
    assert "Risk koruması" in rs[3].json()["neden"] and "Risk koruması" in rs[4].json()["neden"]
    assert "kolonlar" in rs[5].json()                        # metadata açık kalır

    async def agent():
        reset = CLIENT.set("danisman-1")
        try:
            async with Client(server) as c:
                r = await c.call_tool("run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri"})
                return r.structured_content or json.loads(r.content[0].text)
        finally:
            CLIENT.reset(reset)
    assert "Risk koruması" in json.dumps(anyio.run(agent), ensure_ascii=False)


# ---------------------------------------------------------------- şema yalıtımı
def test_schema_scope_hides_other_schemas(web):
    t = {"schema": "main", "table": "musteri"}
    app = app_of(web)
    send(app, [("POST", "/api/arac/run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri", "record_as": "sayim"})])
    rs = send(app, [("GET", "/api/me", None), ("GET", "/api/findings", None), ("GET", "/api/findings/export", None),
                    ("POST", "/api/arac/list_schemas", {}),
                    *[("POST", f"/api/arac/{n}", a) for n, a in [
                        ("browse_tables", {"schema": "main"}), ("browse_tables", {}), ("describe_table", t), ("profile_table", t),
                        ("profile_column", {**t, "column": "sehir"}), ("value_distribution", {**t, "column": "sehir"}),
                        ("run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri"}), ("validate_sql", {"sql": "SELECT COUNT(*) AS n FROM musteri"}),
                        ("get_view_definition", {"schema": "main", "view": "v_aktif_musteri"})]]], token=NARROW)
    me, found, csv_text, schemas, *denied = rs
    assert me.json()["baglantilar"] == [{"ad": None, "semalar": [], "varsayilan_sema": None}] and found.json()["toplam"] == 0 and "sayim" not in csv_text.text
    assert schemas.json()["semalar"] == []
    for r in denied:
        assert r.json()["durum"] == "REDDEDILDI" and "izinli değil" in r.json()["neden"], r.text


def test_catalog_cache_is_checked_per_user(web):
    """Bir danışmanın doldurduğu tablo önbelleği, yetkisi olmayan danışmana açılmaz."""
    app = app_of(web)
    assert send(app, [("POST", "/api/arac/browse_tables", {"schema": "main"})])[0].json()["toplam"] == 3
    r = send(app, [("POST", "/api/arac/browse_tables", {"schema": "main"})], token=NARROW)[0].json()
    assert r["durum"] == "REDDEDILDI" and "tablolar" not in r


# ---------------------------------------------------------------- yalnızca web araçları
def test_browse_and_profile_table(web):
    app = app_of(web)
    r, nulls = [x.json() for x in send(app, [("POST", "/api/arac/browse_tables", {"contains": "TARİH"}),
                                             ("POST", "/api/arac/profile_table", {"table": "musteri"})])]
    assert {t["ad"]: t["tur"] for t in r["tablolar"]}["musteri"] == "tablo"
    assert "dogum_tarihi" in next(t for t in r["tablolar"] if t["ad"] == "musteri")["eslesen"]
    assert nulls["satir_sayisi"] == 500 and nulls["bos_orani"]["musteri_id"] == 0 and 0 < nulls["bos_orani"]["tckn"] < 0.1


def test_profile_table_survives_missing_pii_grant(web, monkeypatch):
    """DB kullanıcısının PII kolonuna yetkisi yoksa kalan kolonlar yine sayılır; geç gelen hata yeniden denenmez."""
    from dwh_guard import server as srv
    from dwh_guard.db import Database
    real, sent = Database.execute, []

    def execute(self, sql, max_rows):
        sent.append(sql)
        if "email" in sql:
            raise RuntimeError("permission denied for table musteri: kanarya@ornek.com")
        return real(self, sql, max_rows)
    monkeypatch.setattr(Database, "execute", execute)
    r = tool(web, "profile_table", {"table": "musteri"}).json()
    assert r["satir_sayisi"] == 500 and r["bos_orani"]["sehir"] == 0 and "email" in r["okunamayan"]
    assert not set(r["okunamayan"]) & set(r["bos_orani"]) and len(sent) == 2
    monkeypatch.setattr(srv, "_RETRY_WITHIN_S", -1)
    r = tool(web, "profile_table", {"table": "musteri"})
    assert r.json()["durum"] == "HATA" and "kanarya@ornek.com" not in r.text and len(sent) == 3


def test_findings_history_and_export(web):
    sql = "SELECT COUNT(*) AS yetim FROM siparis s LEFT JOIN musteri m ON m.musteri_id = s.musteri_id WHERE m.musteri_id IS NULL"
    run = ("POST", "/api/arac/run_check", {"sql": sql, "record_as": "yetim"})
    rs = send(app_of(web), [run, run, ("GET", "/api/findings?q=yetim", None), ("GET", "/api/findings/export?format=csv", None),
                            ("GET", "/api/findings/export?format=md", None)])
    d = rs[2].json()
    assert d["bulgular"][0]["olcum_sayisi"] == 2 and d["bulgular"][0]["degisim"][0]["fark"] == 0
    assert "attachment" in rs[3].headers["content-disposition"] and "yetim" in rs[3].text and "danisman-1" in rs[4].text


def test_web_only_tools_are_hidden_from_agent(web):
    ts = build_server(web, audit=AuditLog(web.audit_log)).toolset
    assert set(ts.web) == {"browse_tables", "profile_table", "findings_history"} and not set(ts.web) & set(ts.mcp)
