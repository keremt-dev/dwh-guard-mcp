"""Çoklu bağlantı: yalıtım (veri, şema, PII, bulgu, bağlantı adı), ortak risk penceresi, token özeti ve süresi."""
import json
import sqlite3
from datetime import date, timedelta

import anyio
import httpx2 as httpx
import pytest
import yaml
from mcp import Client

from demo_db import build
from dwh_guard.access import Access, AccessTable, new_token, token_digest
from dwh_guard.audit import AuditLog, acting_as
from dwh_guard.config import Config
from dwh_guard.panel import PanelConfig, build_panel_app
from dwh_guard.server import build_http_app, build_server

SATIS, IKISI, SURESI_DOLMUS = "satis-token-0123456789", "ikili-token-0123456789", "eski-token-0123456789"
BASE = "http://127.0.0.1:8765"
GIZLI = "gizlibaglanti"
PANEL = "panel-token-0123456789"


@pytest.fixture()
def raw(tmp_path):
    for name, extra in (("satis", 0), (GIZLI, 7)):
        build(tmp_path / f"{name}.db")
        con = sqlite3.connect(tmp_path / f"{name}.db")
        con.executemany("INSERT INTO musteri (musteri_id, ad, soyad, sehir) VALUES (?, 'Kanarya', 'Kanaryaoglu', 'Kanaryakent')",
                        [(9000 + i,) for i in range(extra)])
        con.commit()
        con.close()
    db = lambda n: {"url": f"sqlite:///{n}.db", "allowed_schemas": ["main"], "default_schema": "main"}  # noqa: E731
    return {
        "connections": [{"name": "satis", "database": db("satis")},
                        {"name": GIZLI, "database": db(GIZLI), "pii": {"columns": ["main.musteri.sehir"]}}],
        "pii": {"column_patterns": ["(?i)tckn|soyad|^ad$|email|telefon|dogum|notlar"]},
        "http": {"tokens": [
            {"label": "danisman-1", "token": SATIS, "connections": {"satis": ["main"]}},
            {"label": "danisman-2", "token_sha256": token_digest(IKISI), "expires": (date.today() + timedelta(days=1)).isoformat(),
             "connections": {"satis": "hepsi", GIZLI: ["main"]}},
            {"label": "danisman-3", "token": SURESI_DOLMUS, "expires": (date.today() - timedelta(days=1)).isoformat(),
             "connections": {"satis": "hepsi"}}], "allowed_hosts": []},
        "workspace": {"enabled": True}, "panel": {"tokens": [{"label": "bt", "token": PANEL}]},
        "audit": {"path": "audit.jsonl"}}


def write(tmp_path, raw):
    p = tmp_path / "coklu.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return p


@pytest.fixture()
def cfg(tmp_path, raw):
    return Config.load(write(tmp_path, raw))


def access(cfg, label) -> Access:
    return next(a for a in cfg.access if a.label == label)


def call(server, who, name, args=None):
    async def go():
        with acting_as(who):
            async with Client(server) as c:
                r = await c.call_tool(name, args or {})
                assert not r.is_error, r
                return r.structured_content or json.loads(r.content[0].text)
    r = anyio.run(go)
    return r["result"] if set(r) == {"result"} else r


def records(cfg):
    return [json.loads(x) for x in open(cfg.audit_log, encoding="utf-8")]


COUNT = {"sql": "SELECT COUNT(*) AS n FROM musteri"}


# ---------------------------------------------------------------- config
@pytest.mark.parametrize("change, message", [
    (lambda r: r.update(database={"url": "sqlite:///a.db"}), "hem database hem connections"),
    (lambda r: r["connections"].append(dict(r["connections"][0])), "iki kez"),
    (lambda r: r["connections"][0].update(name="Satış DWH"), "küçük harfle"),
    (lambda r: r["connections"][0]["database"].pop("allowed_schemas"), "allowed_schemas boş"),
    (lambda r: r["connections"][0]["database"].update(allowed_shemas=["x"]), "bilinmeyen anahtar"),
    (lambda r: r.pop("pii") and r["connections"][1].pop("pii"), "hiçbir kolon PII"),
    (lambda r: r["http"]["tokens"][0].pop("connections"), "connections: gerekli"),
    (lambda r: r["http"]["tokens"][0].update(connections={"satiss": ["main"]}), "tanımlı olmayan bağlantı"),
    (lambda r: r["http"]["tokens"][0].update(connections={"satis": None}), "boş bırakılmış"),
    (lambda r: r["http"]["tokens"][0].update(connections={"satis": "main"}), "liste olmalı"),
    (lambda r: r["http"]["tokens"][0].update(allowed_schemas=["main"]), "bağlantıya göre yazın"),
    (lambda r: r["http"]["tokens"][0].update(expires="31.03.2027"), "YYYY-AA-GG"),
    (lambda r: r["http"]["tokens"][0].update(token_sha256=token_digest("x")), "birlikte yazılmış"),
    (lambda r: r["http"]["tokens"][1].update(token_sha256="abc"), "64 haneli"),
])
def test_invalid_multi_config_is_rejected(tmp_path, raw, change, message):
    change(raw)
    with pytest.raises(ValueError, match=message) as e:
        Config.load(write(tmp_path, raw))
    assert SATIS not in str(e.value) and token_digest(IKISI) not in str(e.value)


def test_config_keeps_only_digests(cfg):
    assert SATIS not in repr(cfg) and token_digest(SATIS) not in repr(cfg)
    assert all(SATIS not in str(vars(a)) for a in cfg.access)


def test_common_pii_rules_cannot_be_removed_by_a_connection(cfg):
    one, two = cfg.connections["satis"], cfg.connections[GIZLI]
    assert one.pii_patterns == two.pii_patterns == cfg.pii_patterns and two.pii_columns == ["main.musteri.sehir"]


def test_single_config_surface_is_unchanged(tmp_path, raw):
    raw["database"] = raw.pop("connections")[0]["database"]
    raw["http"]["tokens"] = [{"label": "d", "token": SATIS}]
    cfg = Config.load(write(tmp_path, raw))
    server = build_server(cfg)

    async def tools():
        async with Client(server) as c:
            return {t.name: t.input_schema for t in (await c.list_tools()).tools}
    found = anyio.run(tools)
    assert len(found) == 11 and "list_connections" not in found
    assert not any("connection" in s.get("properties", {}) for s in found.values())
    assert call(server, cfg.access[0], "run_check", COUNT) .get("baglanti") is None
    assert all("connection" not in r for r in records(cfg))
    with pytest.raises(ValueError, match="yalnızca çoklu kurulumda"):
        raw["http"]["tokens"][0]["connections"] = {"satis": ["main"]}
        Config.load(write(tmp_path, raw))


# ---------------------------------------------------------------- token
def test_expiry_is_inclusive_and_checked_on_every_request():
    today = [date(2027, 3, 31)]
    a = Access("d", token_digest("t"), expires=date(2027, 3, 31))
    table = AccessTable([a], today=lambda: today[0])
    assert table.lookup("t") == a and table.current(a) and table.expired("t") is None
    today[0] = date(2027, 4, 1)
    assert table.lookup("t") is None and not table.current(a) and table.expired("t") == a
    assert table.lookup(token_digest("t")) is None                   # özetin kendisi token yerine geçmez


def test_changed_grant_closes_session():
    a = Access("d", token_digest("t"), connections={"x": None})
    table = AccessTable([a])
    table.replace([Access("d", token_digest("t"), connections={"y": None})])
    assert not table.current(a) and table.lookup("t").connections == {"y": None}


def test_new_tokens_are_long_and_unique():
    assert len({new_token() for _ in range(50)}) == 50 and len(new_token()) > 40


# ---------------------------------------------------------------- MCP
def test_agent_sees_only_own_connections(cfg):
    server = build_server(cfg)
    one, both = access(cfg, "danisman-1"), access(cfg, "danisman-2")
    assert call(server, one, "list_connections") == {"baglantilar": [
        {"ad": "satis", "veritabani": "sqlite", "semalar": ["main"], "varsayilan_sema": "main"}]}
    assert [b["ad"] for b in call(server, both, "list_connections")["baglantilar"]] == ["satis", GIZLI]
    # tek bağlantı: ad verilmeden çalışır; iki bağlantı: ad istenir
    assert call(server, one, "run_check", COUNT)["sonuc"]["n"] == 500
    r = call(server, both, "run_check", COUNT)
    assert r["durum"] == "REDDEDILDI" and "Bağlantı adı gerekli" in r["neden"]
    assert call(server, both, "run_check", {**COUNT, "connection": GIZLI.upper()})["sonuc"]["n"] == 507


def test_hidden_connection_is_indistinguishable_from_missing(cfg):
    server, one = build_server(cfg), access(cfg, "danisman-1")
    hidden, missing = (call(server, one, "run_check", {**COUNT, "connection": n}) for n in (GIZLI, "olmayanbaglanti"))
    assert hidden["neden"].replace(GIZLI, "?") == missing["neden"].replace("olmayanbaglanti", "?")
    assert "satis" in hidden["neden"] and "sonuc" not in hidden


def test_no_tool_leaks_hidden_connection(cfg):
    """Her araç: gizli bağlantının adı ve verisi, tanımlarda da yanıtlarda da yok."""
    server, one = build_server(cfg), access(cfg, "danisman-1")
    args = {"describe_table": {"table": "musteri"}, "get_view_definition": {"view": "v_aktif_musteri"},
            "profile_column": {"table": "musteri", "column": "sehir"}, "value_distribution": {"table": "musteri", "column": "sehir"},
            "run_check": COUNT, "validate_sql": COUNT, "find_dq_pattern": {"query": "yetim"}}

    async def surface():
        async with Client(server) as c:
            return [t.model_dump_json() for t in (await c.list_tools()).tools], c.instructions
    tools, instructions = anyio.run(surface)
    assert len(tools) == 12 and GIZLI not in "".join(tools) + str(instructions) and "satis" not in "".join(tools)
    for name in server.toolset.mcp:
        out = json.dumps(call(server, one, name, args.get(name)), ensure_ascii=False)
        assert GIZLI not in out and "Kanarya" not in out and '"HATA"' not in out, (name, out)


def test_no_grant_means_no_connection(cfg):
    server = build_server(cfg)
    who = Access("d", token_digest("x"))                              # yetki yazılmamış: hepsi değil, hiçbiri
    assert call(server, who, "list_connections") == {"baglantilar": []}
    assert "Tanımlı bağlantınız yok" in call(server, who, "run_check", COUNT)["neden"]


def test_connection_pii_and_schema_rules(cfg):
    server = build_server(cfg)
    both = access(cfg, "danisman-2")
    q = {"table": "musteri", "column": "sehir"}
    assert "dagilim" in call(server, both, "value_distribution", {**q, "connection": "satis"})
    assert call(server, both, "value_distribution", {**q, "connection": GIZLI})["durum"] == "REDDEDILDI"
    narrow = Access("d", token_digest("y"), connections={"satis": ("baska",), GIZLI: None})
    r = call(server, narrow, "run_check", {**COUNT, "connection": "satis"})
    assert r["durum"] == "REDDEDILDI" and "izinli değil" in r["neden"]
    assert call(server, narrow, "run_check", {**COUNT, "connection": GIZLI})["durum"] == "OK"
    assert call(server, narrow, "list_connections")["baglantilar"][0]["varsayilan_sema"] is None


def test_findings_are_per_connection(cfg):
    server, both, one = build_server(cfg), access(cfg, "danisman-2"), access(cfg, "danisman-1")
    for name in ("satis", GIZLI):
        call(server, both, "run_check", {**COUNT, "record_as": "sayim", "connection": name})
    r = call(server, one, "list_findings")
    assert r["toplam"] == 1 and r["bulgular"][0]["sonuc"] == {"n": 500} and "onceki" not in r["bulgular"][0]
    assert call(server, both, "list_findings", {"connection": GIZLI})["bulgular"][0]["sonuc"] == {"n": 507}


def test_risk_window_is_shared_between_connections(tmp_path, raw):
    """Sınır bağlantı değiştirerek katlanamaz; tablo sayacı ise bağlantıya göre ayrıdır."""
    raw["risk"] = {"action": "throttle", "max_rejections": 4, "max_filtered_checks_per_table": 3}
    cfg = Config.load(write(tmp_path, raw))
    server, both = build_server(cfg), access(cfg, "danisman-2")
    where = {"sql": "SELECT COUNT(*) AS n FROM musteri WHERE musteri_id IS NULL"}
    for name in ("satis", GIZLI, "satis", GIZLI):
        assert call(server, both, "run_check", {**where, "connection": name})["durum"] == "OK"
    for name in ("satis", GIZLI, "satis", GIZLI):
        call(server, both, "run_check", {"sql": "SELECT soyad FROM musteri", "connection": name})
    for name in ("satis", GIZLI):
        assert "Risk koruması" in call(server, both, "run_check", {**COUNT, "connection": name})["neden"]
    alerts = [r for r in records(cfg) if r["event"] == "risk_alert"]
    assert [(a["signal"], a["connection"]) for a in alerts] == [("rejections", GIZLI)]


def test_guessing_names_counts_as_risk(tmp_path, raw):
    raw["risk"] = {"max_rejections": 3}
    cfg = Config.load(write(tmp_path, raw))
    server = build_server(cfg)
    for n in ("a", "b", "c"):
        call(server, access(cfg, "danisman-1"), "list_tables", {"connection": n})
    assert [r["signal"] for r in records(cfg) if r["event"] == "risk_alert"] == ["rejections"]


def test_broken_connection_does_not_stop_others(tmp_path, raw, monkeypatch):
    import keyring
    monkeypatch.setattr(keyring, "get_credential", lambda service, user: None)
    raw["connections"][1]["database"].update(url="postgresql+psycopg://db.ornek.local/dwh",
                                             credentials={"keyring_service": "gizli-kayit", "username": "ai_readonly"})
    cfg = Config.load(write(tmp_path, raw))
    server, both = build_server(cfg), access(cfg, "danisman-2")
    assert call(server, both, "run_check", {**COUNT, "connection": "satis"})["durum"] == "OK"
    r = call(server, both, "run_check", {**COUNT, "connection": GIZLI})
    assert r["durum"] == "HATA" and "kullanılamıyor" in r["hata"]
    assert not any(x in json.dumps(r) for x in ("gizli-kayit", "ai_readonly", "ornek.local"))
    assert {"connection_error", "tool_call"} <= {x["event"] for x in records(cfg) if x.get("connection") == GIZLI}


def test_update_keeps_unchanged_and_drops_removed(cfg):
    from dwh_guard.connections import ConnectionHub
    hub = ConnectionHub(cfg, AuditLog(cfg.audit_log))
    both = access(cfg, "danisman-2")
    with acting_as(both):
        hub.toolset.mcp["run_check"](**COUNT, connection="satis")
        kept = hub._runtimes["satis"]
        hub.update({"satis": cfg.connections["satis"]})
        assert hub._runtimes["satis"] is kept
        assert "bulunamadı" in hub.toolset.mcp["run_check"](**COUNT, connection=GIZLI)["neden"]
        assert [c["ad"] for c in hub.describe()] == ["satis"]


def test_parallel_calls_do_not_mix_identities(cfg):
    """Aynı anda iki danışman: her yanıt kendi bağlantısından, her kayıt kendi adıyla."""
    server = build_server(cfg)
    only_hidden = Access("danisman-9", token_digest("z"), connections={GIZLI: None})
    out = {}

    async def one(i, who, want):
        with acting_as(who):
            async with Client(server) as c:
                r = await c.call_tool("run_check", COUNT)
                out[i] = ((r.structured_content or json.loads(r.content[0].text)), want)

    async def go():
        async with anyio.create_task_group() as tg:
            for i in range(20):
                tg.start_soon(one, i, *((access(cfg, "danisman-1"), 500) if i % 2 else (only_hidden, 507)))
    anyio.run(go)
    assert all((r.get("result") or r)["sonuc"]["n"] == want for r, want in out.values()) and len(out) == 20
    assert {(r["client"], r["connection"]) for r in records(cfg)} == {("danisman-1", "satis"), ("danisman-9", GIZLI)}


# ---------------------------------------------------------------- HTTP: MCP ve çalışma alanı
def web(cfg, token, steps):
    audit = AuditLog(cfg.audit_log)
    app = build_http_app(cfg, build_server(cfg, audit=audit), audit, "127.0.0.1")

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers={"origin": BASE}) as c:
            login = await c.post("/api/login", json={"token": token})
            return login, [await c.request(m, p, **({"json": b} if b is not None else {})) for m, p, b in steps]
    return anyio.run(go)


def test_workspace_shows_only_own_connections(cfg):
    run = {**COUNT, "record_as": "sayim"}
    _, both = web(cfg, IKISI, [("GET", "/api/me", None), ("POST", "/api/arac/run_check", {**run, "connection": GIZLI}),
                               ("GET", f"/api/findings?connection={GIZLI}", None), ("GET", "/api/findings", None)])
    assert [b["ad"] for b in both[0].json()["baglantilar"]] == ["satis", GIZLI] and both[0].json()["bitis"]
    assert both[1].json()["sonuc"]["n"] == 507 and both[2].json()["toplam"] == 1
    assert both[3].json()["durum"] == "REDDEDILDI"

    steps = [("GET", "/api/me", None), ("GET", "/api/findings", None), ("GET", "/api/findings/export", None),
             ("POST", "/api/arac/browse_tables", {}), ("POST", "/api/arac/profile_table", {"table": "musteri"}),
             ("POST", "/api/arac/run_check", COUNT), ("POST", "/api/arac/find_dq_pattern", {"query": "yetim"})]
    _, one = web(cfg, SATIS, steps)
    assert one[1].json()["toplam"] == 0 and one[4].json()["satir_sayisi"] == 500
    assert all(r.status_code == 200 and GIZLI not in r.text and "Kanarya" not in r.text for r in one)
    _, denied = web(cfg, SATIS, [("GET", f"/api/findings?connection={GIZLI}", None), ("GET", f"/api/findings/export?connection={GIZLI}", None),
                                 *[("POST", f"/api/arac/{t}", {"table": "musteri", "connection": GIZLI}) for t in ("profile_table", "describe_table")]])
    assert all(r.json()["durum"] == "REDDEDILDI" and "bulgular" not in r.json() for r in denied) and denied[1].status_code == 409


def test_expired_token_is_refused_and_named_in_audit(cfg):
    login, _ = web(cfg, SURESI_DOLMUS, [])
    assert login.status_code == 401 and login.json() == {"error": "expired"}
    assert web(cfg, "yanlis", [])[0].json() == {"error": "unauthorized"}
    audit = AuditLog(cfg.audit_log)
    app = build_http_app(cfg, build_server(cfg, audit=audit), audit, "127.0.0.1")

    async def mcp():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as c:
            return await c.post("/mcp", json={}, headers={"authorization": f"Bearer {SURESI_DOLMUS}"})
    assert anyio.run(mcp).status_code == 401
    r = [(x["event"], x["client"], x.get("expired")) for x in records(cfg)]
    assert r == [("web_auth_failed", "danisman-3", True), ("web_auth_failed", "yerel", None), ("auth_failed", "danisman-3", True)]
    assert SURESI_DOLMUS not in open(cfg.audit_log, encoding="utf-8").read()


# ---------------------------------------------------------------- izleme paneli
def test_panel_shows_and_filters_connections(tmp_path, raw, cfg):
    server, both = build_server(cfg), access(cfg, "danisman-2")
    for name in ("satis", GIZLI):
        call(server, both, "run_check", {**COUNT, "record_as": "sayim", "connection": name})
    web(cfg, SURESI_DOLMUS, [])
    app = build_panel_app(PanelConfig.load(tmp_path / "coklu.yaml"))

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                     headers={"authorization": f"Bearer {PANEL}"}) as c:
            return [await c.get(p) for p in (f"/api/events?connection={GIZLI}", "/api/events", "/api/export?format=csv",
                                             "/api/findings", "/api/findings?q=" + GIZLI, "/api/protection")]
    one, everything, csv_text, found, searched, prot = anyio.run(go)
    assert one.json()["toplam"] == 1 and one.json()["olaylar"][0]["connection"] == GIZLI
    assert everything.json()["secenekler"]["baglantilar"] == [GIZLI, "satis"]
    assert any(e.get("expired") and e["client"] == "danisman-3" for e in everything.json()["olaylar"])
    assert "baglanti" in csv_text.text.splitlines()[0] and GIZLI in csv_text.text
    assert {(b["baglanti"], b["olcum_sayisi"]) for b in found.json()["bulgular"]} == {("satis", 1), (GIZLI, 1)}
    assert len(searched.json()["bulgular"]) == 1
    p = prot.json()
    assert {f"İzinli şemalar ({n})" for n in ("satis", GIZLI)} <= {r["ad"] for r in p["ayarlar"]}
    grants = {r["danisman"]: r for r in p["erisimler"]}
    assert grants["danisman-3"]["doldu"] and grants["danisman-2"]["baglantilar"][0] == {"ad": "satis", "semalar": None}
    assert token_digest(IKISI) not in prot.text and SATIS not in prot.text


def test_panel_and_consultant_tokens_must_differ_even_as_digest(tmp_path, raw):
    raw["http"]["tokens"][1]["token_sha256"] = token_digest(PANEL)
    with pytest.raises(SystemExit, match="aynı token"):
        PanelConfig.load(write(tmp_path, raw))
