"""Gerçek taşıma katmanları: stdio alt süreç ve HTTP + Bearer token."""
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import anyio
import pytest
from mcp import Client, StdioServerParameters

ROOT = Path(__file__).resolve().parent.parent


def _cfg_path(cfg, tmp_path):
    # conftest'in yazdığı config dosyası
    return next(Path(cfg.audit_log).parent.glob("config.yaml"))


def _text(r):
    if r.structured_content is not None:
        sc = r.structured_content
        return sc.get("result", sc) if set(sc) == {"result"} else sc
    return json.loads(r.content[0].text)


def test_stdio_subprocess(cfg, tmp_path):
    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "dwh_guard.server", "--config", str(_cfg_path(cfg, tmp_path))],
                                   cwd=str(ROOT))

    async def go():
        async with Client(params) as c:
            r = await c.call_tool("run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri"})
            return _text(r)

    assert anyio.run(go)["sonuc"]["n"] == 500


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture()
def http_server(cfg, tmp_path):
    port = _free_port()
    proc = subprocess.Popen([sys.executable, "-m", "dwh_guard.server", "--config", str(_cfg_path(cfg, tmp_path)),
                             "--transport", "http", "--port", str(port)], cwd=str(ROOT),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        proc.kill()
        raise RuntimeError(proc.stderr.read().decode())
    yield f"http://127.0.0.1:{port}/mcp"
    proc.terminate()
    proc.wait(5)


def test_http_requires_token(http_server, cfg):
    import httpx2 as httpx
    r = httpx.post(http_server, json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                   headers={"Accept": "application/json, text/event-stream"})
    assert r.status_code == 401
    r = httpx.post(http_server, json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                   headers={"Accept": "application/json, text/event-stream", "Authorization": "Bearer yanlis"})
    assert r.status_code == 401
    events = [json.loads(x)["event"] for x in open(cfg.audit_log, encoding="utf-8")]
    assert events.count("auth_failed") == 2


def test_http_with_token_and_client_label(http_server, cfg):
    import httpx2 as httpx
    from mcp.client.streamable_http import streamable_http_client

    async def go():
        async with httpx.AsyncClient(headers={"Authorization": "Bearer test-token-123"}) as hc:
            async with Client(streamable_http_client(http_server, http_client=hc)) as c:
                r = await c.call_tool("run_check", {"sql": "SELECT COUNT(*) AS n FROM siparis",
                                                    "purpose": "http testi"})
                return _text(r)

    assert anyio.run(go)["durum"] == "OK"
    recs = [json.loads(x) for x in open(cfg.audit_log, encoding="utf-8")]
    call = [r for r in recs if r["event"] == "tool_call"][-1]
    assert call["client"] == "test-danisman", call


def test_http_health_endpoint_no_auth(http_server):
    import httpx2 as httpx
    health_url = http_server.rsplit("/mcp", 1)[0] + "/health"
    r = httpx.get(health_url)
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_http_rate_limit_and_token_schema_rbac(demo_path, tmp_path):
    import httpx2 as httpx
    from mcp.client.streamable_http import streamable_http_client

    audit_path = (tmp_path / "audit.jsonl").as_posix()
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(json.dumps({
        "database": {"url": f"sqlite:///{demo_path.as_posix()}", "allowed_schemas": ["main", "diger"],
                     "default_schema": "main", "session_init_sql": []},
        "pii": {"column_patterns": ["tckn"]},
        "audit": {"path": audit_path, "include_results": True},
        "http": {
            "tokens": [
                {"label": "kisitli", "token": "tok-diger", "allowed_schemas": ["diger"]},
                # Config'teki izinli şemalarla kesişimi BOŞ: hiçbir şemaya erişememeli (sınırsız değil)
                {"label": "kesisimsiz", "token": "tok-hr", "allowed_schemas": ["hr"]},
            ],
            "auth_rate_limit": 2,
            "auth_rate_window_s": 60,
            "allowed_hosts": [],
        },
    }), encoding="utf-8")

    port = _free_port()
    proc = subprocess.Popen([sys.executable, "-m", "dwh_guard.server", "--config", str(cfg_file),
                             "--transport", "http", "--port", str(port)], cwd=str(ROOT),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    else:
        proc.kill()
        raise RuntimeError(proc.stderr.read().decode())

    url = f"http://127.0.0.1:{port}/mcp"
    try:
        # 1) Token bazlı RBAC: 'tok-diger' yalnızca 'diger' şemasına yetkili, 'main' reddedilmeli
        async def go_rbac():
            async with httpx.AsyncClient(headers={"Authorization": "Bearer tok-diger"}) as hc:
                async with Client(streamable_http_client(url, http_client=hc)) as c:
                    r1 = await c.call_tool("list_tables", {"schema": "main"})
                    r2 = await c.call_tool("run_check", {"sql": "SELECT COUNT(*) FROM main.musteri"})
                    return _text(r1), _text(r2)

        r1, r2 = anyio.run(go_rbac)
        assert r1["durum"] == "REDDEDILDI" and "izinli değil" in r1["neden"]
        assert r2["durum"] == "REDDEDILDI" and "Şema" in r2["neden"]

        async def go_empty():
            async with httpx.AsyncClient(headers={"Authorization": "Bearer tok-hr"}) as hc:
                async with Client(streamable_http_client(url, http_client=hc)) as c:
                    s = await c.call_tool("list_schemas", {})
                    t = await c.call_tool("list_tables", {})
                    q = await c.call_tool("run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri"})
                    return _text(s), _text(t), _text(q)

        s, t, q = anyio.run(go_empty)
        assert s["semalar"] == [], s
        assert t["durum"] == "REDDEDILDI", t
        assert q["durum"] == "REDDEDILDI" and "Şema" in q["neden"], q

        # 2) Hız sınırlama: 2 başarısız 401 sonrası 3. deneme 429 dönmeli
        hdrs = {"Accept": "application/json, text/event-stream", "Authorization": "Bearer yanlis"}
        assert httpx.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=hdrs).status_code == 401
        assert httpx.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=hdrs).status_code == 401
        assert httpx.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=hdrs).status_code == 429
        events = [json.loads(x)["event"] for x in open(audit_path, encoding="utf-8")]
        assert "auth_rate_limited" in events
    finally:
        proc.terminate()
        proc.wait(5)


def test_ssh_tunnel_address_must_be_allowed(demo_path, tmp_path):
    """docs/kurulum.md "Jump server: SSH tüneli": tünelden gelen istek Host olarak laptoptaki yerel adresi taşır."""
    from starlette.testclient import TestClient
    from dwh_guard.audit import AuditLog
    from dwh_guard.config import Config
    from dwh_guard.server import build_http_app, build_server

    def status(allowed, host):
        cfg_file = tmp_path / "config.yaml"
        cfg_file.write_text(json.dumps({
            "database": {"url": f"sqlite:///{demo_path.as_posix()}", "allowed_schemas": ["main"], "default_schema": "main"},
            "pii": {"column_patterns": ["tckn"]}, "audit": {"path": (tmp_path / "audit.jsonl").as_posix()},
            "http": {"tokens": [{"label": "d1", "token": "tok-tunel"}], "allowed_hosts": allowed},
            "workspace": {"enabled": True}}), encoding="utf-8")
        cfg = Config.load(str(cfg_file))
        audit = AuditLog(cfg.audit_log)
        app = build_http_app(cfg, build_server(cfg, audit=audit), audit, "127.0.0.1")
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
        with TestClient(app, base_url=f"http://{host}") as c:
            mcp = c.post("/mcp", json=init, headers={"Authorization": "Bearer tok-tunel",
                                                     "Accept": "application/json, text/event-stream"})
            return int(mcp.status_code), int(c.get("/giris").status_code)

    kurum, tunel = "dwh-guard.musteri.local:8765", "127.0.0.1:8765"
    assert status([kurum], tunel) == (421, 421)
    assert status([kurum, tunel], tunel) == (200, 200)
    assert status([kurum, tunel], "127.0.0.1:9999") == (421, 421)      # tünelde başka yerel port
