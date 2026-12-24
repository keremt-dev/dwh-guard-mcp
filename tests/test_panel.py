"""İzleme paneli: ayrı yetki, maskeleme/literal gizleme, döndürülmüş kayıtların okunması."""
import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import anyio
import pytest
from mcp import Client

from dwh_guard.access import token_digest
from dwh_guard.audit import AuditLog
from dwh_guard.panel import PanelConfig, build_panel_app, redact_sql, redact_text
from dwh_guard.server import build_server

ADMIN = "panel-admin-token-0123456789"
CONSULTANT = "test-token-123"          # conftest'teki MCP danışman token'ı
TCKN = "10000000146"                   # algoritmaya uygun (masking.py yakalar)
TCKN_BAD = "12345678901"               # checksum'ı geçersiz (masking.py yakalamaz; literal gizleme yakalar)
EMAIL = "ali.veli@ornek.com"


def _write_panel_cfg(tmp_path, audit_path, database=None, **panel_extra):
    p = tmp_path / "panel.yaml"
    p.write_text(json.dumps({
        # Panel DB'ye bağlanmaz: tanımsız ortam değişkeni yüklemeyi bozmamalı
        "database": database or {"url": "${PANEL_TEST_TANIMSIZ_DB_URL}"},
        "audit": {"path": str(audit_path)},
        "http": {"tokens": [{"label": "test-danisman", "token": CONSULTANT}]},
        "panel": {"tokens": [{"label": "denetci", "token": ADMIN}], **panel_extra},
    }), encoding="utf-8")
    return p


def _basic(token, user="admin"):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()}


def _request(app, method, path, headers=None, host="127.0.0.1:8766"):
    import httpx2 as httpx

    async def go():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://{host}") as c:
            return await c.request(method, path, headers=headers or {})

    return anyio.run(go)


def _run_tools(cfg, calls):
    server = build_server(cfg, audit=AuditLog(cfg.audit_log))

    async def go():
        async with Client(server) as c:
            for name, args in calls:
                await c.call_tool(name, args)

    anyio.run(go)


@pytest.fixture()
def panel(cfg, tmp_path):
    _run_tools(cfg, [
        ("run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri"}),
        ("run_check", {"sql": f"SELECT COUNT(*) AS n FROM musteri WHERE tckn = '{TCKN}'",
                       "purpose": f"{TCKN} numaralı kişiyi ara"}),
        ("run_check", {"sql": f"SELECT COUNT(*) AS n FROM musteri WHERE tckn = '{TCKN_BAD}' -- {EMAIL}"}),
        ("run_check", {"sql": f"SELECT COUNT(*) AS n FROM musteri WHERE email = '{EMAIL}'"}),
        ("list_tables", {}),
    ])
    pcfg = PanelConfig.load(_write_panel_cfg(tmp_path, cfg.audit_log))
    return pcfg, build_panel_app(pcfg)


# ---------------------------------------------------------------- yetki
@pytest.mark.parametrize("path", ["/api/summary", "/api/events", "/api/findings", "/api/findings/export", "/api/export",
                                  "/api/protection", "/api/me", "/app.js", "/olmayan"])
def test_unauthenticated_rejected(panel, path):
    _, app = panel
    r = _request(app, "GET", path)
    assert r.status_code == 401 and r.json() == {"error": "unauthorized"}
    assert not r.headers["www-authenticate"].startswith("Basic")     # tarayıcı kendi parola penceresini açmasın


@pytest.mark.parametrize("path", ["/", "/olaylar", "/bulgular", "/koruma"])
def test_pages_redirect_to_login(panel, path):
    _, app = panel
    r = _request(app, "GET", path)
    assert r.status_code == 303 and r.headers["location"].startswith("/giris") and r.text == ""
    ok = _request(app, "GET", path, _basic(ADMIN))
    assert ok.status_code == 200 and "Koruma durumu" in ok.text


def test_health_needs_no_auth(panel):
    _, app = panel
    r = _request(app, "GET", "/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


@pytest.mark.parametrize("headers", [
    {"Authorization": f"Bearer {CONSULTANT}"}, _basic(CONSULTANT), _basic("yanlis-token-yanlis"),
    {"Authorization": "Basic !!!bozuk"},
])
def test_consultant_or_wrong_token_rejected(panel, headers):
    pcfg, app = panel
    r = _request(app, "GET", "/api/summary", headers)
    assert r.status_code == 401
    events = [json.loads(x)["event"] for x in open(pcfg.panel_audit_path, encoding="utf-8")]
    assert events == ["panel_auth_failed"]


def test_admin_token_basic_and_bearer(panel):
    _, app = panel
    r = _request(app, "GET", "/", _basic(ADMIN))
    assert r.status_code == 200 and "dwh-guard izleme paneli" in r.text
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"
    r = _request(app, "GET", "/api/summary?range=all", {"Authorization": f"Bearer {ADMIN}"})
    assert r.status_code == 200
    d = r.json()
    assert d["izleyen"] == "denetci"
    assert d["ozet"]["cagri"] == 5 and d["ozet"]["reddedilen"] == 3 and d["ozet"]["ok"] == 2


def test_token_can_be_stored_as_digest(cfg, tmp_path):
    p = _write_panel_cfg(tmp_path, cfg.audit_log, tokens=[{"label": "denetci", "token_sha256": token_digest(ADMIN)}])
    assert ADMIN not in p.read_text(encoding="utf-8")
    app = build_panel_app(PanelConfig.load(p))
    assert _request(app, "GET", "/api/me", {"Authorization": f"Bearer {ADMIN}"}).json() == {"kullanici": "denetci"}
    assert _request(app, "GET", "/api/me", _basic(token_digest(ADMIN))).status_code == 401       # özet, token yerine geçmez
    r = _request(app, "GET", "/api/protection", _basic(ADMIN))
    assert r.status_code == 200 and token_digest(ADMIN) not in r.text
    assert token_digest(ADMIN) not in (tmp_path / "panel_audit.jsonl").read_text(encoding="utf-8")


def test_rate_limit_after_failures(cfg, tmp_path):
    pcfg = PanelConfig.load(_write_panel_cfg(tmp_path, cfg.audit_log, auth_rate_limit=2))
    app = build_panel_app(pcfg)
    assert _request(app, "GET", "/", _basic("yanlis-token-yanlis")).status_code == 401
    assert _request(app, "GET", "/", _basic("yanlis-token-yanlis")).status_code == 401
    # sınır aşıldı: doğru token bile pencere boyunca 429 alır
    assert _request(app, "GET", "/", _basic(ADMIN)).status_code == 429
    events = [json.loads(x)["event"] for x in open(pcfg.panel_audit_path, encoding="utf-8")]
    assert events.count("panel_auth_failed") == 2 and events[-1] == "panel_auth_rate_limited"


def test_allowed_hosts_enforced(cfg, tmp_path):
    pcfg = PanelConfig.load(_write_panel_cfg(tmp_path, cfg.audit_log, allowed_hosts=["panel.local:8766"]))
    app = build_panel_app(pcfg)
    assert _request(app, "GET", "/", _basic(ADMIN), host="kotu.example:8766").status_code == 421
    assert _request(app, "GET", "/", _basic(ADMIN), host="panel.local:8766").status_code == 200


def test_panel_token_must_differ_from_mcp_tokens(cfg, tmp_path):
    p = tmp_path / "cakisma.yaml"
    p.write_text(json.dumps({
        "audit": {"path": cfg.audit_log},
        "http": {"tokens": [{"label": "d", "token": ADMIN}]},
        "panel": {"tokens": [{"label": "denetci", "token": ADMIN}]},
    }), encoding="utf-8")
    with pytest.raises(SystemExit, match="ayrı token"):
        PanelConfig.load(p)


def test_panel_requires_token(cfg, tmp_path):
    p = tmp_path / "tokensiz.yaml"
    p.write_text(json.dumps({"audit": {"path": cfg.audit_log}}), encoding="utf-8")
    with pytest.raises(SystemExit):
        PanelConfig.load(p)


# ---------------------------------------------------------------- maskeleme
def test_pii_literals_masked_in_panel(panel, cfg):
    _, app = panel
    raw = open(cfg.audit_log, encoding="utf-8").read()
    assert TCKN in raw and EMAIL in raw            # ham kayıtta var (önkoşul)
    r = _request(app, "GET", "/api/summary?range=all", _basic(ADMIN))
    body = r.text
    for secret in (TCKN, TCKN_BAD, EMAIL, "ornek.com"):
        assert secret not in body, secret
    d = r.json()
    sqls = [e["args"]["sql"] for e in d["son_olaylar"] if e.get("args", {}).get("sql")]
    assert any("tckn = ?" in s for s in sqls)
    assert any("email = ?" in s for s in sqls)
    assert any("/*…*/" in s for s in sqls)          # yorum içindeki e-posta da gitti
    assert all("result" not in e for e in d["son_olaylar"])
    purposes = [e["args"].get("purpose", "") for e in d["son_olaylar"] if e.get("args")]
    assert any("[MASKED:TCKN]" in p for p in purposes)
    assert d["red_nedenleri"] and all(TCKN not in x["neden"] for x in d["red_nedenleri"])


def test_redact_sql_and_text_units():
    s, _ = redact_sql("SELECT COUNT(*) FROM t WHERE ad = 'Ahmet' AND yas > 40 /* not: 5321234567 */")
    assert "Ahmet" not in s and "40" not in s and "5321234567" not in s
    assert s.startswith("SELECT COUNT(*) FROM t WHERE ad = ? AND yas > ?")
    # Kapanmamış tırnak: tokenizer hata verir, düzenli ifade yedeği devreye girer
    s, _ = redact_sql(f"SELECT COUNT(*) FROM t WHERE x = '{TCKN_BAD} -- {EMAIL}")
    assert TCKN_BAD not in s and EMAIL not in s
    t, _ = redact_text(f"invalid input syntax for integer: \"{TCKN_BAD}\" kolon 'tckn' e-posta {EMAIL}")
    assert TCKN_BAD not in t and EMAIL not in t and "'tckn'" in t


def test_malicious_records_are_whitelisted(cfg, tmp_path):
    audit = tmp_path / "kotu" / "audit.jsonl"
    audit.parent.mkdir()
    now = datetime.now(timezone.utc).isoformat()
    audit.write_text("\n".join([
        json.dumps({"ts": now, "event": "tool_call", "client": "<script>x</script>", "tool": "run_check<img>",
                    "status": "ok", "args": {"sql": "SELECT 1"}, "result": {"sonuc": {"tckn": TCKN}},
                    "gizli_alan": "x"}),
        "bozuk satır {",
        json.dumps({"ts": now, "event": "auth_failed", "remote": "not-an-ip; drop", "path": "/mcp"}),
    ]) + "\n", encoding="utf-8")
    app = build_panel_app(PanelConfig.load(_write_panel_cfg(tmp_path, audit)))
    d = _request(app, "GET", "/api/summary?range=all", _basic(ADMIN)).json()
    assert d["kaynak"]["okunamayan_satir"] == 1
    call = next(e for e in d["son_olaylar"] if e["event"] == "tool_call")
    assert call["tool"] == "run_checkimg" and "gizli_alan" not in call and "result" not in call
    assert TCKN not in json.dumps(d)
    auth = next(e for e in d["son_olaylar"] if e["event"] == "auth_failed")
    assert auth["remote"] == "?"


# ---------------------------------------------------------------- döndürülmüş dosyalar ve filtreler
def _rec(ts, **kw):
    return json.dumps({"ts": ts.isoformat(timespec="milliseconds"), **kw}, ensure_ascii=False)


def test_rotated_files_and_filters(tmp_path):
    audit = tmp_path / "logs" / "audit.jsonl"
    audit.parent.mkdir()
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=3)
    (audit.parent / "audit.jsonl.2").write_text(
        _rec(old, event="tool_call", client="d1", tool="run_check", status="rejected",
             reason="Fonksiyon izinli değil: x", masked_items=0, duration_ms=1.0) + "\n", encoding="utf-8")
    (audit.parent / "audit.jsonl.1").write_text("\n".join([
        _rec(now - timedelta(hours=5), event="tool_call", client="d2", tool="profile_column", status="ok",
             masked_items=2, duration_ms=3.0),
        _rec(now - timedelta(hours=4), event="auth_failed", client="yerel", remote="10.0.0.9", path="/mcp"),
    ]) + "\n", encoding="utf-8")
    audit.write_text("\n".join([
        _rec(now - timedelta(minutes=10), event="tool_call", client="d1", tool="run_check", status="error",
             reason="HATA", masked_items=0, duration_ms=8.0),
        _rec(now - timedelta(minutes=5), event="auth_rate_limited", client="yerel", remote="10.0.0.9", path="/mcp"),
    ]) + "\n", encoding="utf-8")
    (audit.parent / "audit.jsonl.bak").write_text("yok sayılmalı\n", encoding="utf-8")

    app = build_panel_app(PanelConfig.load(_write_panel_cfg(tmp_path, audit)))
    get = lambda q: _request(app, "GET", "/api/summary?" + q, _basic(ADMIN)).json()  # noqa: E731

    d = get("range=all")
    assert [f["dosya"] for f in d["kaynak"]["dosyalar"]][:3] == ["audit.jsonl.2", "audit.jsonl.1", "audit.jsonl"]
    assert d["kaynak"]["okunamayan_satir"] == 0
    o = d["ozet"]
    assert (o["cagri"], o["ok"], o["reddedilen"], o["hata"]) == (3, 1, 1, 1)
    assert o["maskelenen_oge"] == 2 and o["giris_hatasi"] == 1 and o["hiz_siniri"] == 1
    assert [e["event"] for e in d["son_olaylar"]][0] == "auth_rate_limited"   # en yeni önce
    assert {r["ad"]: r["toplam"] for r in d["clientlar"]} == {"d1": 2, "d2": 1}
    assert d["red_nedenleri"] == [{"arac": "run_check", "neden": "Fonksiyon izinli değil: x", "adet": 1}]
    assert sum(p["ok"] + p["rejected"] + p["error"] + p["auth"] for p in d["zaman_serisi"]) == 5

    assert get("range=24h")["ozet"]["cagri"] == 2                         # 3 günlük kayıt dışarıda
    assert get("range=all&client=d1")["ozet"]["cagri"] == 2
    assert get("range=all&tool=profile_column")["ozet"]["cagri"] == 1
    d = get("range=all&status=rejected")
    assert d["ozet"]["cagri"] == 1 and d["ozet"]["giris_hatasi"] == 0
    d = get("range=all&status=auth")
    assert d["ozet"]["cagri"] == 0 and d["ozet"]["giris_hatasi"] == 1
    since = (now - timedelta(hours=6)).isoformat()
    until = (now - timedelta(hours=1)).isoformat()
    d = _request(app, "GET", "/api/summary", _basic(ADMIN))  # varsayılan 24h
    assert d.status_code == 200
    import urllib.parse
    d = get("range=all&" + urllib.parse.urlencode({"since": since, "until": until}))
    assert d["ozet"]["cagri"] == 1 and d["ozet"]["giris_hatasi"] == 1


# ---------------------------------------------------------------- inceleme bulguları
def _summary_body(tmp_path, records, database=None):
    audit = tmp_path / "olay" / "audit.jsonl"
    audit.parent.mkdir(exist_ok=True)
    audit.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n", encoding="utf-8")
    app = build_panel_app(PanelConfig.load(_write_panel_cfg(tmp_path, audit, database=database)))
    r = _request(app, "GET", "/api/summary?range=all", _basic(ADMIN))
    assert r.status_code == 200
    return r.text, r.json()


def test_reasons_do_not_echo_sql_literals(tmp_path):
    """SQL'de `?` olan değer, red/hata nedeninde ya da purpose'ta geri görünmemeli."""
    now = datetime.now(timezone.utc).isoformat()
    sql1 = "SELECT SUM(CASE WHEN ad = 'Ahmet Yilmaz' THEN tutar ELSE 0 END) AS t FROM s.siparis"
    sql2 = "SELECT COUNT(*) AS n FROM s.musteri WHERE CAST(ad AS INTEGER) = 5 OR soyad = 'Ayse'"
    body, d = _summary_body(tmp_path, [
        {"ts": now, "event": "tool_call", "client": "d", "tool": "run_check", "status": "rejected",
         "args": {"sql": sql1},
         "reason": "run_check_min_rows etkin: değer agregatı 'SUM(CASE WHEN ad = 'Ahmet Yilmaz' THEN tutar "
                   "ELSE 0 END)' içinde koşullu seçim kullanılamaz."},
        {"ts": now, "event": "tool_call", "client": "d", "tool": "run_check", "status": "error",
         "args": {"sql": sql2, "purpose": "Ayse kaydını kontrol et"},
         "reason": "INVALID_CAST_ARGUMENT: Cannot cast 'Ayse' to integer"},
    ])
    for secret in ("Ahmet", "Yilmaz", "Ayse"):
        assert secret not in body, secret
    assert any("Cannot cast" in x["neden"] for x in d["hata_nedenleri"])   # neden okunur kalır


def test_double_quoted_values_hidden(tmp_path):
    now = datetime.now(timezone.utc).isoformat()
    rec = lambda sql: {"ts": now, "event": "tool_call", "client": "d", "tool": "run_check",  # noqa: E731
                       "status": "error", "args": {"sql": sql}}
    # Lehçe bilinmiyor/trino: boşluklu çift tırnak içeriği tanımlayıcı olamaz -> gizlenir
    body, d = _summary_body(tmp_path, [
        rec('SELECT COUNT(*) AS n FROM s.musteri WHERE ad = "Ahmet Yilmaz" AND "musteri_adi" IS NULL')])
    assert "Ahmet" not in body
    assert '"musteri_adi"' in d["son_olaylar"][0]["args"]["sql"]          # gerçek tanımlayıcı okunur
    # MySQL/BigQuery: çift tırnak metin değeridir -> her zaman gizlenir
    body, _ = _summary_body(tmp_path, [rec('SELECT COUNT(*) AS n FROM musteri WHERE ad = "Mehmet"')],
                            database={"url": "${PANEL_TEST_TANIMSIZ_DB_URL}", "sqlglot_dialect": "mysql"})
    assert "Mehmet" not in body


def test_panel_audit_write_failure_does_not_break_panel(panel, monkeypatch):
    """Denetim klasörü panele salt-okunur bağlanırsa panel kaydı yazılamaz; panel yine çalışmalı."""
    _, app = panel

    def ro(self, *a, **k):
        raise PermissionError(13, "Read-only file system")

    monkeypatch.setattr(AuditLog, "write", ro)
    assert _request(app, "GET", "/", _basic(ADMIN)).status_code == 200
    assert _request(app, "GET", "/api/summary", _basic("yanlis-token-yanlis")).status_code == 401


@pytest.mark.parametrize("q", ["since=1960-01-01", "since=0001-01-01&until=9999-12-31",
                               "range=all&until=9999-12-31T00:00:00Z"])
def test_extreme_time_range(panel, q):
    _, app = panel
    r = _request(app, "GET", "/api/summary?" + q, _basic(ADMIN))
    assert r.status_code == 200
    assert len(r.json()["zaman_serisi"]) <= 500


# ---------------------------------------------------------------- Issue #16: risk görünümü ve dışa aktarım
def _risk_panel(cfg, tmp_path):
    """Sunucu gerçek bir risk_alert üretir (ikili arama kalıbı); yanına kötü niyetli kayıtlar eklenir."""
    from dwh_guard.risk import RiskConfig
    cfg.risk = RiskConfig(max_literal_variants=3)
    _run_tools(cfg, [("run_check", {"sql": f"SELECT COUNT(*) AS n FROM musteri WHERE musteri_id = 7 "
                                           f"AND kayit_tarihi > '2020-0{m}-01'",
                                    "purpose": "=HYPERLINK(\"http://kotu.example\")"}) for m in (1, 2, 3, 4)])
    now = datetime.now(timezone.utc)
    with open(cfg.audit_log, "a", encoding="utf-8") as f:
        f.write(_rec(now, event="risk_alert", client="danisman-x", signal="<script>", count="9e9",
                     threshold=3, window_s=600, action="sil", key=f"{TCKN}' OR 1=1",
                     tables=[EMAIL, "main.musteri", 5], sql=f"WHERE tckn = '{TCKN}'") + "\n")
        f.write(_rec(now, event="tool_call", client="danisman-x", tool="run_check", status="rejected",
                     reason="Risk koruması: veri araçları 120 sn sonra yeniden açılacak.", throttled=True,
                     args={"sql": "SELECT COUNT(*) FROM musteri"}, masked_items=0, duration_ms=0.0) + "\n")
    pcfg = PanelConfig.load(_write_panel_cfg(tmp_path, cfg.audit_log))
    return pcfg, build_panel_app(pcfg)


def test_risk_alerts_listed_and_sanitized(cfg, tmp_path):
    _, app = _risk_panel(cfg, tmp_path)
    r = _request(app, "GET", "/api/summary?range=all", _basic(ADMIN))
    d = r.json()
    assert TCKN not in r.text and EMAIL not in r.text and "<script>" not in r.text
    alerts = d["risk_uyarilari"]
    assert d["ozet"]["risk_uyarisi"] == len(alerts) == 2
    real = next(a for a in alerts if a["client"] == "yerel")
    assert real["signal"] == "literal_variants" and real["action"] == "warn" and real["count"] == 3
    assert real["tables"] == ["main.musteri"] and len(real["key"]) == 12
    bad = next(a for a in alerts if a["client"] == "danisman-x")
    assert bad["signal"] == "?" and bad["action"] == "?" and bad["key"] == "" and bad["count"] is None
    assert bad["tables"] == ["main.musteri"] and "sql" not in bad
    by = {x["client"]: x for x in d["risk_ozet"]}
    assert by["yerel"]["literal_variants"] == 1 and by["danisman-x"]["durdurulan"] == 1
    # risk filtresi: yalnızca risk olayları
    only = _request(app, "GET", "/api/summary?range=all&status=risk", _basic(ADMIN)).json()
    assert only["son_olaylar"] and all(e["event"] == "risk_alert" for e in only["son_olaylar"])


def test_export_csv_and_markdown(cfg, tmp_path):
    pcfg, app = _risk_panel(cfg, tmp_path)
    assert _request(app, "GET", "/api/export?format=csv").status_code == 401
    assert _request(app, "GET", "/api/export?format=xls", headers=_basic(ADMIN)).status_code == 400

    r = _request(app, "GET", "/api/export?format=csv&range=all", _basic(ADMIN))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"] and ".csv" in r.headers["content-disposition"]
    import csv
    import io
    assert r.text.startswith("\ufeff")                  # Excel Türkçe karakterleri doğru açsın
    rows = list(csv.DictReader(io.StringIO(r.text.lstrip("\ufeff"))))
    assert {"zaman", "olay", "danisman", "arac", "durum", "sinyal", "neden", "sql"} <= set(rows[0])
    assert any(x["olay"] == "risk_alert" and x["sinyal"] == "literal_variants" for x in rows)
    assert TCKN not in r.text and EMAIL not in r.text and "2020-01-01" not in r.text
    purposes = [x["amac"] for x in rows if x["amac"]]
    assert purposes and all(p.startswith("'=") for p in purposes)    # CSV formül enjeksiyonu engellenir

    md = _request(app, "GET", "/api/export?format=md&range=all", _basic(ADMIN))
    assert md.status_code == 200 and md.headers["content-type"].startswith("text/markdown")
    text = md.text
    assert text.startswith("# dwh-guard denetim raporu") and "## Risk uyarıları" in text
    assert "literal_variants" in text and TCKN not in text and EMAIL not in text
    assert "<script>" not in text
    panel_log = [json.loads(x) for x in open(pcfg.panel_audit_path, encoding="utf-8")]
    assert [x["format"] for x in panel_log if x["event"] == "panel_export"] == ["csv", "md"]


# ---------------------------------------------------------------- DQ bulgu defteri (hafıza)
def test_findings_section_shows_only_aggregates(cfg, tmp_path):
    dup = ("WITH d AS (SELECT tckn FROM musteri WHERE tckn IS NOT NULL GROUP BY tckn HAVING COUNT(*) > 1) "
           "SELECT COUNT(*) AS tekrar FROM d")
    _run_tools(cfg, [
        ("run_check", {"sql": dup, "record_as": "tckn tekrar"}),
        ("run_check", {"sql": f"SELECT COUNT(*) AS n, MAX(CASE WHEN sehir = '{EMAIL}' THEN 'VAR' ELSE 'YOK' END) "
                              f"AS e FROM musteri WHERE segment <> '{TCKN}'", "record_as": f"not {TCKN}"}),
        ("run_check", {"sql": dup, "record_as": "tckn tekrar"}),
    ])
    pcfg = PanelConfig.load(_write_panel_cfg(tmp_path, cfg.audit_log))
    r = _request(build_panel_app(pcfg), "GET", "/api/findings", _basic(ADMIN))
    assert r.status_code == 200
    for secret in (TCKN, EMAIL, "ornek.com"):
        assert secret not in r.text, secret
    d = r.json()
    assert d["toplam"] == 2                                   # aynı bulgunun iki ölçümü tek satır
    newest = d["bulgular"][0]
    assert newest["ad"] == "tckn tekrar" and newest["sonuc"] == {"tekrar": 10} and newest["olcum_sayisi"] == 2
    assert newest["degisim"] == [{"alan": "tekrar", "fark": 0, "yon": ""}] and len(newest["gecmis"]) == 2
    assert d["bulgular"][1]["sonuc"]["e"] == "YOK"           # ajanın literal'i
    assert "?" in d["bulgular"][1]["sql"]
    for fmt in ("csv", "md"):
        out = _request(build_panel_app(pcfg), "GET", f"/api/findings/export?format={fmt}", _basic(ADMIN))
        assert out.status_code == 200 and "attachment" in out.headers["content-disposition"] and "tckn tekrar" in out.text
        for secret in (TCKN, EMAIL, "ornek.com"):
            assert secret not in out.text, secret


def test_findings_requires_admin_and_handles_missing_file(cfg, tmp_path):
    app = build_panel_app(PanelConfig.load(_write_panel_cfg(tmp_path, cfg.audit_log)))
    assert _request(app, "GET", "/api/findings").status_code == 401
    assert _request(app, "GET", "/api/findings", _basic(CONSULTANT)).status_code == 401
    r = _request(app, "GET", "/api/findings", _basic(ADMIN))
    assert r.json() == {"bulgular": [], "toplam": 0}


# ---------------------------------------------------------------- olaylar: arama, sayfalama
def test_events_search_filter_and_paging(panel):
    _, app = panel
    get = lambda q: _request(app, "GET", "/api/events?range=all&" + q, _basic(ADMIN)).json()  # noqa: E731
    d = get("limit=2")
    assert (d["toplam"], d["sayfa"], d["sayfa_sayisi"], len(d["olaylar"])) == (5, 1, 3, 2)
    seen = [e["ts"] + e["tool"] for p in (1, 2, 3) for e in get(f"limit=2&page={p}")["olaylar"]]
    assert len(seen) == 5 and seen[0].endswith("list_tables")                 # en yeni önce, her olay bir kez
    assert get("limit=2&page=99")["sayfa"] == 3 and get("page=abc&limit=-4")["sayfa"] == 1
    assert get("status=rejected")["toplam"] == 3
    assert get("q=EMAIL")["toplam"] == 1 and get("q=musteri%20tckn")["toplam"] == 2
    assert get("q=olmayan_tablo")["olaylar"] == [] and get("q=REDDEDİLDİ")["toplam"] == 3    # ekrandaki Türkçe metin de aranır


@pytest.mark.parametrize("secret", [TCKN, TCKN_BAD, EMAIL, "ali.veli", TCKN[:6]])
def test_search_cannot_probe_hidden_values(panel, secret):
    """Arama ham kayıtta yapılsaydı `q=<TCKN>` sonucu "bu kişi sorgulandı mı" sorusunu yanıtlardı."""
    import urllib.parse
    _, app = panel
    q = urllib.parse.urlencode({"range": "all", "q": secret})
    assert _request(app, "GET", "/api/events?" + q, _basic(ADMIN)).json()["toplam"] == 0
    assert _request(app, "GET", "/api/export?format=csv&" + q, _basic(ADMIN)).text.count("\n") == 1    # yalnızca başlık


def test_search_text_is_not_logged(panel):
    pcfg, app = panel
    r = _request(app, "GET", f"/api/export?format=md&range=all&q={EMAIL}", _basic(ADMIN))
    assert r.status_code == 200 and EMAIL not in r.text
    assert EMAIL not in open(pcfg.panel_audit_path, encoding="utf-8").read()


def test_events_output_masks_canaries(panel):
    _, app = panel
    body = _request(app, "GET", "/api/events?range=all&limit=200", _basic(ADMIN)).text
    for secret in (TCKN, TCKN_BAD, EMAIL, "ornek.com", '"result"'):
        assert secret not in body, secret


# ---------------------------------------------------------------- ilgilenmeniz gerekenler / koruma durumu
def test_attention_lists_risk_logins_and_settings(cfg, tmp_path):
    pcfg, _ = _risk_panel(cfg, tmp_path)
    now = datetime.now(timezone.utc)
    with open(cfg.audit_log, "a", encoding="utf-8") as f:
        for _ in range(4):
            f.write(_rec(now, event="auth_failed", client="yerel", remote="10.0.0.24", path="/mcp") + "\n")
        f.write(_rec(now, event="auth_rate_limited", client="yerel", remote="10.0.0.24", path="/mcp") + "\n")
        f.write(_rec(now, event="auth_failed", client="yerel", remote="10.0.0.7", path="/mcp") + "\n")
        f.write("bozuk satır\n")
    r = _request(build_panel_app(pcfg), "GET", "/api/summary?range=all", _basic(ADMIN))
    items = r.json()["ilgi"]
    text = " | ".join(i["baslik"] + " " + i["aciklama"] for i in items)
    assert "yerel aynı sorguyu değerleri değiştirerek 3 kez denedi" in text and "Eşik 3." in text
    assert "10.0.0.24 adresinden 4 başarısız giriş" in text and "10.0.0.7" not in text   # tek yanlış deneme öne çıkmaz
    assert "Küçük grup koruması kapalı" in text and "1 satır okunamadı" in text
    assert next(i for i in items if i["tur"] == "risk")["baglanti"]["durum"] == "risk"
    for secret in (TCKN, EMAIL, "<script>"):
        assert secret not in r.text


def test_protection_shows_settings_but_never_tokens(tmp_path, monkeypatch):
    monkeypatch.setenv("PANEL_TEST_DANISMAN", "danisman-ortam-token-0001")
    p = tmp_path / "koruma.yaml"
    p.write_text(json.dumps({
        "database": {"url": "postgresql://kullanici:cok-gizli-parola@db.ornek.local/dwh", "allowed_schemas": ["dwh", "stg"]},
        "pii": {"column_patterns": ["a", "b"], "columns": ["dwh.musteri.notlar"]},
        "limits": {"run_check_min_rows": 5, "k_anonymity": 3},
        "risk": {"action": "throttle", "cooldown_s": 120},
        "audit": {"path": str(tmp_path / "audit.jsonl"), "backup_count": 0},
        "http": {"tokens": [{"label": "danisman-1", "token": CONSULTANT, "allowed_schemas": ["dwh"]},
                            {"label": f"kisi {EMAIL}", "token": "${PANEL_TEST_DANISMAN}"},
                            {"label": "eksik", "token": "${PANEL_TEST_TANIMSIZ}", "allowed_schemas": []}]},
        "panel": {"tokens": [{"label": "denetci", "token": ADMIN}]},
    }), encoding="utf-8")
    now = datetime.now(timezone.utc)
    (tmp_path / "audit.jsonl").write_text(_rec(now, event="tool_call", client="danisman-1", tool="list_tables",
                                              status="ok", args={}, masked_items=0, duration_ms=1) + "\n", encoding="utf-8")
    r = _request(build_panel_app(PanelConfig.load(p)), "GET", "/api/protection", _basic(ADMIN))
    for secret in (CONSULTANT, "danisman-ortam-token-0001", ADMIN, "cok-gizli-parola", "db.ornek.local", EMAIL, "PANEL_TEST"):
        assert secret not in r.text, secret
    d = r.json()
    rows = {x["ad"]: x for x in d["ayarlar"]}
    assert rows["Küçük grup koruması"]["durum"] == "uygun" and rows["Risk davranışı"]["durum"] == "uygun"
    assert rows["Dağılımda gizleme"]["durum"] == "dikkat" and rows["Denetim kaydı"]["durum"] == "dikkat"
    assert rows["İzinli şemalar"]["deger"] == "dwh, stg" and rows["Kişisel veri kuralları"]["deger"] == "2 desen, 1 kolon"
    access = {x["danisman"]: x for x in d["erisimler"]}
    assert access["danisman-1"]["semalar"] == ["dwh"] and access["danisman-1"]["son"]
    assert access["eksik"]["semalar"] == [] and access["eksik"]["son"] is None


@pytest.mark.parametrize("text", ["database: [bozuk", "- liste", "metin", ""])
def test_protection_survives_unreadable_config(cfg, tmp_path, text):
    path = _write_panel_cfg(tmp_path, cfg.audit_log)
    app = build_panel_app(PanelConfig.load(path))
    path.write_text(text, encoding="utf-8")
    d = _request(app, "GET", "/api/protection", _basic(ADMIN)).json()
    assert d["erisimler"] == [] and (d["ayarlar"] == [] and "okunamadı" in d["hata"] or
                                     any(x["durum"] == "dikkat" for x in d["ayarlar"]))
    assert _request(app, "GET", "/api/summary", _basic(ADMIN)).status_code == 200


# ---------------------------------------------------------------- bulgu geçmişi
@pytest.mark.parametrize("field, delta, expected", [
    ("yetim_siparis", -3, "iyi"), ("tckn_bos", 2, "kotu"), ("toplam_hata", 1, "kotu"), ("satir", 10, ""),
    ("farkli_deger_sayisi", 5, ""), ("dolu_oran", -0.1, "kotu"), ("fark", 4, "kotu"), ("hatasiz_satir", 3, ""), ("bos", 0, ""),
])
def test_direction_of_change(field, delta, expected):
    from dwh_guard.dq_report import direction
    assert direction(field, delta) == expected


def test_findings_trend_filter_and_history(tmp_path):
    rows = [("yetim", {"yetim": 7}), ("bosluk", {"bos": 1, "satir": 10}), ("yetim", {"yetim": 4}),
            ("bosluk", {"bos": 5, "satir": 12, "not": f"Ali {EMAIL}"})]
    audit = tmp_path / "audit.jsonl"
    (tmp_path / "findings.jsonl").write_text("\n".join(json.dumps(
        {"ts": f"2026-01-0{i + 1}T10:00:00+00:00", "ad": ad, "tablolar": ["dwh.t"], "sonuc": sonuc, "client": "d1",
         "sql": "SELECT 1", "amac": f"{TCKN} için"}) for i, (ad, sonuc) in enumerate(rows)), encoding="utf-8")
    app = build_panel_app(PanelConfig.load(_write_panel_cfg(tmp_path, audit)))
    get = lambda q: _request(app, "GET", "/api/findings?" + q, _basic(ADMIN))  # noqa: E731
    r = get("")
    assert TCKN not in r.text and EMAIL not in r.text and "Ali" not in r.text
    assert [g["ad"] for g in r.json()["bulgular"]] == ["bosluk", "yetim"]
    assert [m["sonuc"]["yetim"] for m in r.json()["bulgular"][1]["gecmis"]] == [7, 4]
    assert [g["ad"] for g in get("trend=kotulesen").json()["bulgular"]] == ["bosluk"]
    assert [g["ad"] for g in get("trend=iyilesen").json()["bulgular"]] == ["yetim"]
    assert [g["ad"] for g in get("q=BOŞLUK").json()["bulgular"]] == ["bosluk"]
    csv_text = _request(app, "GET", "/api/findings/export?format=csv", _basic(ADMIN)).text
    assert "-3" in csv_text and TCKN not in csv_text
    assert _request(app, "GET", "/api/findings/export?format=xls", _basic(ADMIN)).status_code == 400


def test_source_filter_and_legacy_records(cfg, tmp_path):
    now = datetime.now(timezone.utc)
    base = {"event": "tool_call", "client": "danisman-1", "tool": "run_check", "status": "ok", "args": {}, "masked_items": 0,
            "duration_ms": 1}
    with open(cfg.audit_log, "w", encoding="utf-8") as f:
        for extra in ({}, {"source": "ajan"}, {"source": "web"}, {"source": f"<b>{EMAIL}</b>"}):
            f.write(_rec(now, **base, **extra) + "\n")
        f.write(_rec(now, event="web_auth_failed", client="yerel", remote="10.0.0.9", path="/api/login") + "\n")
    app = build_panel_app(PanelConfig.load(_write_panel_cfg(tmp_path, cfg.audit_log)))
    get = lambda q: _request(app, "GET", "/api/events?range=all&" + q, _basic(ADMIN))  # noqa: E731
    assert EMAIL not in get("").text and get("").json()["toplam"] == 5
    assert get("source=web").json()["toplam"] == 1 and get("source=ajan").json()["toplam"] == 3
    assert get("status=auth").json()["olaylar"][0]["event"] == "web_auth_failed"
    _request(app, "GET", "/", _basic(ADMIN))
    logged = (Path(cfg.audit_log).parent / "panel_audit.jsonl").read_text(encoding="utf-8")
    assert "panel_view" in logged and '"source"' not in logged           # panel olayı bir araç çağrısı değildir
