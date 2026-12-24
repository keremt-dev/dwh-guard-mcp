"""Web arayüzlerinin ortak katmanı: giriş, oturum çerezi, Origin denetimi, hız sınırı, statik dosya kuralları."""
import json
import re
from pathlib import Path

import anyio
import httpx2 as httpx
import pytest

from dwh_guard.audit import AuditLog
from dwh_guard.web import PUBLIC_ASSETS, SecurityHeaders, SessionStore, WebAuth, same_origin

TOKEN = "gecerli-token-0123456789"
ORIGIN = "http://127.0.0.1:9000"
ROOT = Path(__file__).resolve().parent.parent
STATIC = sorted(p for d in ROOT.glob("dwh_guard/*_static") for p in d.iterdir())
TEXT = [p for p in STATIC if p.suffix not in (".woff2", ".txt")]              # yazı tipi ikilidir, lisans metni adres içerir


async def inner(scope, receive, send):
    body = json.dumps({"user": scope["state"]["user"], "path": scope["path"]}).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})


@pytest.fixture()
def env(tmp_path):
    active = {TOKEN: "denetci"}
    audit = tmp_path / "web_audit.jsonl"
    auth = WebAuth(inner, active.get, AuditLog(str(audit)), cookie="deneme", event="panel", pages=("/", "/olaylar"),
                   rate_limit=3, rate_window_s=60, still_valid=lambda u: u in active.values())
    return SecurityHeaders(auth), auth, active, audit


def run(app, steps, base=ORIGIN):
    """Aynı tarayıcı (çerez kavanozu) ile sırayla istekler."""
    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=base) as c:
            return [await c.request(m, p, **kw) for m, p, kw in steps]
    return anyio.run(go)


def login(token=TOKEN, origin=ORIGIN):
    return "POST", "/api/login", {"json": {"token": token}, "headers": {"origin": origin}}


def events(audit):
    return [json.loads(x)["event"] for x in audit.read_text(encoding="utf-8").splitlines()] if audit.exists() else []


def test_login_sets_strict_httponly_cookie_and_opens_session(env):
    app, _, _, audit = env
    r_in, r_api, r_page = run(app, [login(), ("GET", "/api/x", {}), ("GET", "/olaylar", {})])
    cookie = r_in.headers["set-cookie"]
    assert r_in.status_code == 200 and "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Path=/" in cookie
    assert "Secure" not in cookie                       # http://127.0.0.1 üzerinde Secure çerez saklanmazdı
    assert TOKEN not in cookie and TOKEN not in r_in.text
    assert r_api.json()["user"] == "denetci" and r_page.status_code == 200
    assert events(audit) == ["panel_login"] and TOKEN not in audit.read_text(encoding="utf-8")


def test_https_cookie_is_secure_and_host_bound(env):
    r_in, r_api = run(env[0], [login(origin="https://panel.local"), ("GET", "/api/x", {})], base="https://panel.local")
    assert r_in.headers["set-cookie"].startswith("__Host-deneme=") and "Secure" in r_in.headers["set-cookie"]
    assert r_api.status_code == 200


def test_logout_and_revocation_close_session(env):
    app, _, active, _ = env
    rs = run(app, [login(), ("POST", "/api/logout", {"headers": {"origin": ORIGIN}}), ("GET", "/api/x", {})])
    assert [r.status_code for r in rs] == [200, 200, 401]

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as c:
            m, p, kw = login()
            await c.request(m, p, **kw)
            before = (await c.get("/api/x")).status_code
            active.clear()                              # token iptal edildi: açık oturum da düşer
            return before, (await c.get("/api/x")).status_code
    assert anyio.run(go) == (200, 401)


def test_logout_only_clears_with_server_side_invalidation(env):
    """Çerez kopyalanmış olsa bile çıkıştan sonra çalışmaz."""
    app, auth, _, _ = env
    sid = auth.sessions.create("denetci")
    head = {"cookie": f"deneme={sid}"}
    rs = run(app, [("GET", "/api/x", {"headers": head}), ("POST", "/api/logout", {"headers": {**head, "origin": ORIGIN}}),
                   ("GET", "/api/x", {"headers": head})])
    assert [r.status_code for r in rs] == [200, 200, 401]


@pytest.mark.parametrize("origin", [None, "null", "http://kotu.example", "http://127.0.0.1:8765", "http://127.0.0.1",
                                    "file://", "http://127.0.0.1:9000.kotu.example", "http://kullanici@127.0.0.1:9000"])
def test_state_change_needs_same_origin(env, origin):
    """Aynı makinedeki başka port da başka arayüzdür: SameSite çerezi porta bakmadığı için Origin denetlenir."""
    app, auth, _, audit = env
    head = {"cookie": f"deneme={auth.sessions.create('denetci')}", **({"origin": origin} if origin else {})}
    r_post, r_login, r_get = run(app, [("POST", "/api/x", {"headers": head}),
                                       ("POST", "/api/login", {"json": {"token": TOKEN}, "headers": {"origin": origin} if origin else {}}),
                                       ("GET", "/api/x", {"headers": head})])
    assert r_post.status_code == 403 and r_login.status_code == 403 and "set-cookie" not in r_login.headers
    assert r_get.status_code == 200
    assert "panel_origin_rejected" in events(audit)


def test_scripts_with_authorization_header_need_no_origin(env):
    ok = {"authorization": f"Bearer {TOKEN}"}
    r1, r2, r3 = run(env[0], [
        ("POST", "/api/x", {"headers": ok}), ("POST", "/api/x", {"auth": ("herhangi", TOKEN)}),
        # Tarayıcı kimliği kendisi eklemiş olsa bile başka siteden gelen istek geçmez
        ("POST", "/api/x", {"headers": {**ok, "sec-fetch-site": "cross-site"}})])
    assert [r1.status_code, r2.status_code, r3.status_code] == [200, 200, 403]


def test_https_page_rejects_http_origin():
    scope = {"scheme": "https", "headers": [(b"host", b"panel.local"), (b"origin", b"http://panel.local")]}
    assert not same_origin(scope)


def test_rate_limit_blocks_login_but_not_open_session(env):
    app, auth, _, audit = env
    head = {"cookie": f"deneme={auth.sessions.create('denetci')}"}
    rs = run(app, [login("yanlis"), ("GET", "/api/x", {"headers": {"authorization": "Bearer yanlis"}}), login("yanlis"),
                   login(), ("GET", "/api/x", {"headers": {"authorization": f"Bearer {TOKEN}"}}),
                   ("GET", "/giris", {}), ("GET", "/api/x", {"headers": head})])
    assert [r.status_code for r in rs] == [401, 401, 401, 429, 429, 200, 200]
    assert rs[3].headers["retry-after"] == "60"
    assert events(audit) == ["panel_auth_failed"] * 3 + ["panel_auth_rate_limited"] * 2


@pytest.mark.parametrize("body", [b"", b"[]", b'{"token": 5}', b'{"token": " "}', b"bozuk", b'{"token": null}', b"x" * 5000])
def test_malformed_login_is_a_failed_attempt(env, body):
    r = run(env[0], [("POST", "/api/login", {"content": body, "headers": {"origin": ORIGIN, "content-type": "application/json"}})])[0]
    assert r.status_code == 401


def test_login_requires_json_content_type(env):
    r = run(env[0], [("POST", "/api/login", {"content": json.dumps({"token": TOKEN}),
                                             "headers": {"origin": ORIGIN, "content-type": "text/plain"}})])[0]
    assert r.status_code == 415


def test_new_login_replaces_old_session(env):
    app, auth, _, _ = env
    old = auth.sessions.create("denetci")
    m, p, kw = login()
    kw["headers"]["cookie"] = f"deneme={old}"
    run(app, [(m, p, kw)])
    assert auth.sessions.get(old) is None and len(auth.sessions._items) == 1


def test_session_store_expiry_and_limit():
    now = [0.0]
    store = SessionStore(idle_s=10, max_age_s=25, max_sessions=2, clock=lambda: now[0])
    a = store.create("a")
    assert a not in str(store._items)                    # bellekte yalnızca özet
    for t in (8, 16, 24):
        now[0] = t
        assert store.get(a) == "a"
    now[0] = 26
    assert store.get(a) is None                          # kullanılsa da en uzun süre dolar
    b, c, d = store.create("b"), store.create("c"), store.create("d")
    assert store.get(b) is None and store.get(c) == "c" and store.get(d) == "d"
    now[0] = 40
    assert store.get(c) is None and store.get("") is None and store.get("uydurma") is None


def test_every_response_has_security_headers(env):
    for r in run(env[0], [("GET", "/", {}), ("GET", "/giris", {}), ("GET", "/api/x", {}), ("GET", "/health", {}), login()]):
        csp = r.headers["content-security-policy"]
        assert "default-src 'none'" in csp and "script-src 'self'" in csp and "unsafe" not in csp
        assert "font-src 'self';" in csp and "http" not in csp and "data:" not in csp and "*" not in csp
        assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"


# ---------------------------------------------------------------- statik dosyalar
@pytest.mark.parametrize("path", TEXT, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_static_files_have_no_inline_code_or_external_resource(path):
    """CSP bunları zaten engeller; burada yakalanırsa sayfa üretimde sessizce bozulmaz."""
    text = path.read_text(encoding="utf-8")
    urls = set(re.findall(r"https?://[^\s\"'`)]+", text)) - {"http://www.w3.org/2000/svg"}
    assert not urls
    if path.suffix == ".js":
        assert not re.search(r"innerHTML\s*[+=(]|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|localStorage|sessionStorage", text)
    if path.suffix == ".html":
        assert not re.search(r"<style|\sstyle=|\son[a-z]+=|<script(?![^>]*\ssrc=)", text)


def test_shared_look_is_served_before_login_with_right_type(env):
    """Yazı tipi ve işaret giriş sayfasında da gerekir; paketin içinden, doğru türle gelir (nosniff açık)."""
    kinds = {"/atkinson-next.woff2": "font/woff2", "/atkinson-mono.woff2": "font/woff2", "/isaret.svg": "image/svg+xml"}
    for (path, kind), r in zip(kinds.items(), run(env[0], [("GET", p, {}) for p in kinds])):
        assert r.status_code == 200 and r.headers["content-type"] == kind, path
        assert r.content[:4] == (b"wOF2" if kind == "font/woff2" else b"<svg"), path


def test_every_referenced_asset_is_served():
    """CSS ve HTML'de adı geçen dosya sunulmuyorsa sayfa sistem yazı tipiyle ya da biçimsiz açılırdı."""
    css = (ROOT / "dwh_guard/web_static/ortak.css").read_text(encoding="utf-8")
    fonts = set(re.findall(r'url\("([^"]+)"\)', css))
    assert fonts == {"/atkinson-next.woff2", "/atkinson-mono.woff2"} and fonts <= set(PUBLIC_ASSETS)
    for page in (p for p in TEXT if p.suffix == ".html"):
        refs = set(re.findall(r'<(?:link|script)[^>]*?(?:href|src)="([^"]+)"', page.read_text(encoding="utf-8")))
        assert {"/isaret.svg", "/ortak.css"} <= refs, page
        assert all(r in PUBLIC_ASSETS or (page.parent / r.lstrip("/")).is_file() for r in refs), page


def test_font_license_ships_with_the_fonts():
    text = (ROOT / "dwh_guard/web_static/atkinson-OFL.txt").read_text(encoding="utf-8")
    assert "SIL OPEN FONT LICENSE Version 1.1" in text
    assert "Hyperlegible Next Project Authors" in text and "Hyperlegible Mono Project Authors" in text
