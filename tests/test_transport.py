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
