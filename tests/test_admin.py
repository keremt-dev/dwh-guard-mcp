"""Yönetim uygulaması: kimlik ve yalnızca bu makine, bağlantı ekleme, erişim verme/iptal, değişiklik kaydı, sızıntı.

Kanarya: eklenebilir veritabanının satırlarında, parola kasasında ve token özetlerinde bilinen değerler vardır; bunlar yönetimin
hiçbir yanıtında, dosyasında (özet hariç) ve kaydında görünmemelidir.
"""
import json
import sqlite3
from datetime import date, timedelta
from pathlib import Path

import anyio
import httpx2 as httpx
import pytest
import yaml

from demo_db import build
from dwh_guard import admin, db_check, managed
from dwh_guard.access import token_digest
from dwh_guard.admin import AdminConfig, build_admin_app
from dwh_guard.audit import AuditLog
from dwh_guard.config import Config
from dwh_guard.managed import FieldError, ManagedFile, clean_connection, to_config
from dwh_guard.panel import PanelConfig, build_panel_app
from dwh_guard.server import build_http_app, build_server

YONETIM, DANISMAN, PANEL = "yonetim-token-0123456789", "danisman-token-0123456789", "panel-token-0123456789"
BASE = "http://127.0.0.1:8767"
AUTH = {"authorization": f"Bearer {YONETIM}"}
KANARYA, PAROLA = "Kanaryaoglu", "kanarya-parola-778899"
YARIN = (date.today() + timedelta(days=1)).isoformat()
CRM = {"name": "crm", "type": "sqlite", "database": "crm.db", "schemas": ["main"], "default_schema": "main", "timeout_s": 30, "pii_columns": []}
PG = {"name": "crm", "type": "postgres", "host": "crm-db.ornek.local", "port": 5432, "database": "crm", "username": "ai_readonly",
      "password": {"source": "keyring", "name": "dwh-guard-crm"}, "schemas": ["dwh"], "default_schema": "dwh", "timeout_s": 30, "pii_columns": []}


@pytest.fixture()
def raw(tmp_path):
    (tmp_path / "ek").mkdir()
    for p in (tmp_path / "satis.db", tmp_path / "ek" / "crm.db"):
        build(p)
        con = sqlite3.connect(p)
        con.execute("INSERT INTO musteri (musteri_id, ad, soyad, sehir) VALUES (9001, 'Kanarya', ?, 'Kanaryakent')", (KANARYA,))
        con.execute("CREATE TABLE kisi (kisi_id INTEGER, mstr_ad_1 TEXT, aciklama_metni TEXT, pasaport_no TEXT, tutar REAL)")
        con.commit()
        con.close()
    return {
        "connections": [{"name": "satis", "database": {"url": "sqlite:///satis.db", "allowed_schemas": ["main"], "default_schema": "main"}}],
        "pii": {"column_patterns": ["(?i)tckn|soyad|^ad$|email|telefon|dogum|notlar"]},
        "http": {"tokens": [{"label": "danisman-1", "token": DANISMAN, "connections": {"satis": "hepsi"}}], "allowed_hosts": []},
        "workspace": {"enabled": True}, "panel": {"tokens": [{"label": "bt", "token": PANEL}]}, "audit": {"path": "audit.jsonl"},
        "admin": {"enabled": True, "sqlite_dir": "ek", "tokens": [{"label": "yonetici-1", "token": YONETIM}]}}


def write(tmp_path, raw) -> Path:
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump(raw, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return p


@pytest.fixture()
def path(tmp_path, raw):
    return write(tmp_path, raw)


def ask(app, *steps, headers=AUTH, base=BASE, client=("127.0.0.1", 5000)):
    """Adımları sırayla gönderir: (yol) GET, (yol, gövde) POST."""
    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=client), base_url=base, headers=headers) as c:
            return [await (c.get(s) if isinstance(s, str) else c.post(s[0], json=s[1])) for s in steps]
    return anyio.run(go)


def one(app, *step, **kw):
    return ask(app, step if len(step) > 1 else step[0], **kw)[0]


@pytest.fixture()
def app(path):
    return build_admin_app(AdminConfig.load(path))


def save(app, item=CRM, **kw):
    return one(app, "/api/baglantilar", {"baglanti": item, "uyariyla": True, **kw})


def grant(app, name="danisman-7", connections=None, until=YARIN):
    return one(app, "/api/erisimler", {"danisman": name, "bitis": until, "baglantilar": connections or {"crm": ["main"]}})


def stored(tmp_path):
    return json.loads((tmp_path / "connections.json").read_text(encoding="utf-8"))


def changes(tmp_path):
    return [json.loads(x) for x in (tmp_path / "admin_audit.jsonl").read_text(encoding="utf-8").splitlines()]


# ---------------------------------------------------------------- açılış ve kimlik
@pytest.mark.parametrize("change, message", [
    (lambda r: r.pop("admin"), "kapalı"),
    (lambda r: r["admin"].update(enabled=False), "kapalı"),
    (lambda r: r["admin"].pop("tokens"), "en az bir token"),
    (lambda r: r["admin"]["tokens"][0].update(token="kisa"), "16 karakter"),
    (lambda r: r["admin"]["tokens"][0].update(token=DANISMAN), "aynı token"),
    (lambda r: r["admin"]["tokens"][0].update(token=PANEL), "aynı token"),
    (lambda r: r["admin"].update(tokens=[{"label": "a", "token_sha256": token_digest(PANEL)}]), "aynı token"),
    (lambda r: r["admin"].update(host="0.0.0.0"), "bilinmeyen anahtar"),
    (lambda r: r.update(database=r.pop("connections")[0]["database"]), "çoklu kurulum"),
    (lambda r: r.pop("pii"), "PII|kişisel veri"),
])
def test_does_not_start_with_unsafe_config(tmp_path, raw, change, message):
    change(raw)
    with pytest.raises(SystemExit, match=message):
        AdminConfig.load(write(tmp_path, raw))


def test_panel_refuses_admin_token(tmp_path, raw):
    raw["panel"]["tokens"][0]["token"] = YONETIM
    with pytest.raises(SystemExit, match="admin.tokens"):
        PanelConfig.load(write(tmp_path, raw))


def test_admin_warns_when_panel_token_cannot_be_compared(tmp_path, raw, monkeypatch, capsys):
    raw["panel"]["tokens"][0]["token"] = "${PANEL_TOKENI_TANIMSIZ}"
    AdminConfig.load(write(tmp_path, raw))
    assert "PANEL_TOKENI_TANIMSIZ" in capsys.readouterr().err
    raw["panel"]["tokens"] = [{"label": "bt", "token_sha256": token_digest(PANEL)}]
    AdminConfig.load(write(tmp_path, raw))
    assert capsys.readouterr().err == ""
    raw["panel"]["tokens"][0]["token_sha256"] = token_digest(YONETIM)
    with pytest.raises(SystemExit, match="aynı token"):
        AdminConfig.load(write(tmp_path, raw))


def test_mcp_process_does_not_need_admin_token(tmp_path, raw, monkeypatch):
    raw["admin"]["tokens"][0]["token"] = "${YONETIM_TOKENI_TANIMSIZ}"
    assert Config.load(write(tmp_path, raw)).managed_file.endswith("connections.json")
    with pytest.raises(SystemExit, match="YONETIM_TOKENI_TANIMSIZ"):
        AdminConfig.load(tmp_path / "config.yaml")


def test_no_host_option():
    with pytest.raises(SystemExit):
        admin.main(["--config", "x.yaml", "--host", "0.0.0.0"])


def test_listens_only_on_loopback(path, monkeypatch):
    import uvicorn
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(kw))
    admin.main(["--config", str(path)])
    assert seen["host"] == "127.0.0.1" and seen["proxy_headers"] is False


ENDPOINTS = ["/api/me", "/api/baglantilar", "/api/baglantilar/crm", "/api/erisimler", *[(p, {}) for p in (
    "/api/baglantilar", "/api/baglantilar/crm/denetle", "/api/baglantilar/crm/kaldir", "/api/taslak/semalar", "/api/taslak/kisisel",
    "/api/taslak/denetim", "/api/erisimler", "/api/erisimler/iptal")]]


def test_other_tokens_and_guessing_are_refused(app, tmp_path):
    for token in (DANISMAN, PANEL):
        assert [r.status_code for r in ask(app, *ENDPOINTS[:2], headers={"authorization": f"Bearer {token}"})] == [401, 401]
    assert {r.status_code for r in ask(app, *ENDPOINTS, headers={"authorization": "Bearer yanlis"})} == {401, 429}      # hız sınırı
    assert not (tmp_path / "connections.json").exists()


@pytest.mark.parametrize("step", ENDPOINTS)
def test_every_endpoint_rejects_missing_token(path, step):
    assert ask(build_admin_app(AdminConfig.load(path)), step, headers={})[0].status_code == 401


@pytest.mark.parametrize("client", ["10.0.0.5", "192.168.1.9", "::ffff:10.0.0.5", "?"])
def test_other_machines_are_refused_before_login(app, client):
    r = one(app, "/api/baglantilar", client=(client, 5000), headers={**AUTH, "x-forwarded-for": "127.0.0.1"})
    assert r.status_code == 403 and "baglantilar" not in r.text


def test_foreign_host_and_origin_are_refused(app, tmp_path):
    assert one(app, "/api/baglantilar", base="http://yonetim.ornek:8767").status_code in (400, 403, 421)

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as c:
            assert (await c.post("/api/login", json={"token": YONETIM}, headers={"origin": BASE})).status_code == 200
            cookie = c.cookies.jar
            assert all("httponly" in str(x._rest).lower() for x in cookie)
            bad = await c.post("/api/baglantilar", json={"baglanti": CRM, "uyariyla": True}, headers={"origin": "http://kotu.ornek"})
            no_origin = await c.post("/api/baglantilar", json={"baglanti": CRM, "uyariyla": True})
            form = await c.post("/api/baglantilar", content=json.dumps({"baglanti": CRM}), headers={"origin": BASE, "content-type": "text/plain"})
            return bad, no_origin, form
    bad, no_origin, form = anyio.run(go)
    assert bad.status_code == 403 and no_origin.status_code == 403 and form.status_code == 415
    assert not (tmp_path / "connections.json").exists()


# ---------------------------------------------------------------- bağlantı ekleme
def test_four_steps_and_live_reload(path, app, tmp_path):
    """Taslak → kaydet → erişim ver → çalışan MCP sunucusu yeniden başlatmadan görür → iptal bir sonraki istekte geçerli."""
    cfg = Config.load(path)
    audit = AuditLog(cfg.audit_log)
    mcp = build_http_app(cfg, build_server(cfg, audit=audit), audit, "127.0.0.1")
    schemas = one(app, "/api/taslak/semalar", {"baglanti": {**CRM, "schemas": []}}).json()
    assert [s["ad"] for s in schemas["semalar"]] == ["main"] and schemas["semalar"][0]["tablo"] >= 3
    pii = one(app, "/api/taslak/kisisel", {"baglanti": CRM}).json()
    listed = {s["kolon"]: s for s in pii["supheli"]}
    assert "main.musteri.tckn" not in listed and pii["isaretli"] >= 5
    assert listed["main.kisi.pasaport_no"]["sec"] and not listed["main.kisi.aciklama_metni"]["sec"]
    again = one(app, "/api/taslak/kisisel", {"baglanti": {**CRM, "pii_columns": ["main.kisi.aciklama_metni", "main.musteri.sehir"]}, "karar": ["main"]}).json()
    assert {s["kolon"] for s in again["supheli"] if s["sec"]} == {"main.kisi.aciklama_metni"} and again["ek"] == ["main.musteri.sehir"]
    check = one(app, "/api/taslak/denetim", {"baglanti": CRM}).json()
    assert check["durum"] == "dikkat" and {m["durum"] for m in check["maddeler"]} <= {"uygun", "dikkat", "belirsiz"}

    refused = one(app, "/api/baglantilar", {"baglanti": CRM})
    assert refused.status_code == 409 and refused.json()["maddeler"] and not (tmp_path / "connections.json").exists()
    assert save(app, {**CRM, "pii_columns": ["main.kisi.pasaport_no", "main.musteri.sehir"]}).json() == {"ad": "crm"}
    r = grant(app).json()
    token = r["token"]
    assert len(token) >= 32

    def tool(name, body, status=200):
        x = one(mcp, f"/api/arac/{name}", body, headers={"authorization": f"Bearer {token}"}, base="http://127.0.0.1:8765")
        assert x.status_code == status, x.text
        return x.json()
    assert tool("run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri"})["sonuc"]["n"] == 501
    columns = {c["ad"]: c["pii"] for c in tool("describe_table", {"table": "musteri"})["kolonlar"]}
    assert columns["sehir"] and columns["tckn"]                      # seçilen kolon ve ortak kural birlikte
    assert one(app, "/api/erisimler").json()["erisimler"][-1]["son"]
    assert one(app, "/api/erisimler/iptal", {"danisman": "danisman-7"}).status_code == 200
    tool("run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri"}, status=401)


def test_deleting_connection_drops_grants_in_running_server(path, app, tmp_path):
    save(app)
    both = grant(app, "danisman-8", {"crm": ["main"], "satis": ["main"]}).json()["token"]
    only = grant(app, "danisman-9").json()["token"]
    cfg = Config.load(path)
    audit = AuditLog(cfg.audit_log)
    mcp = build_http_app(cfg, build_server(cfg, audit=audit), audit, "127.0.0.1")

    def me(token):
        return one(mcp, "/api/me", headers={"authorization": f"Bearer {token}"}, base="http://127.0.0.1:8765")
    assert [b["ad"] for b in me(both).json()["baglantilar"]] in (["crm", "satis"], ["satis", "crm"]) and me(only).status_code == 200
    assert one(app, "/api/baglantilar/crm/kaldir", {}).status_code == 200
    assert [b["ad"] for b in me(both).json()["baglantilar"]] == ["satis"] and me(only).status_code == 401
    assert "crm" not in me(both).text and [a["label"] for a in stored(tmp_path)["access"]] == ["danisman-8"]


def test_write_access_is_never_saved(app, tmp_path, monkeypatch):
    items = [{"durum": "engel", "ad": "Kullanıcı yazabiliyor", "ayrinti": "x"}]
    monkeypatch.setattr(db_check, "check", lambda *a: items)
    r = save(app)
    assert r.status_code == 409 and r.json()["durum"] == "engel" and not (tmp_path / "connections.json").exists()


def test_client_supplied_verdict_is_ignored(app, tmp_path, monkeypatch):
    monkeypatch.setattr(db_check, "check", lambda *a: [{"durum": "engel", "ad": "Kullanıcı yazabiliyor", "ayrinti": "x"}])
    assert one(app, "/api/baglantilar", {"baglanti": CRM, "uyariyla": True, "durum": "uygun", "maddeler": []}).status_code == 409


def test_clean_check_saves_without_confirmation(app, monkeypatch):
    monkeypatch.setattr(db_check, "check", lambda *a: [{"durum": "uygun", "ad": "x", "ayrinti": ""}])
    assert one(app, "/api/baglantilar", {"baglanti": CRM}).status_code == 200


def test_protection_settings_and_auto_pii_cannot_be_changed(path, app, tmp_path):
    for extra in ({"limits": {"k_anonymity": 1}}, {"risk": {"enabled": False}}, {"pii": {"column_patterns": []}}, {"session_init_sql": ["x"]},
                  {"url": "sqlite:///x"}, {"allow_all_schemas": True}, {"connect_args": {}}, {"password_value": PAROLA}):
        assert save(app, {**CRM, **extra}).status_code == 400, extra
    save(app)
    cfg = Config.load(path)
    new = to_config(cfg, stored(tmp_path)["connections"][0])
    assert new.pii_patterns == cfg.pii_patterns and new.run_check_min_rows == cfg.run_check_min_rows and new.risk == cfg.risk
    pii = one(app, "/api/taslak/kisisel", {"baglanti": CRM}).json()       # aynı ad: düzenleme değilse çakışır
    assert pii["alan"] == "name"
    pii = one(app, "/api/taslak/kisisel", {"baglanti": CRM, "duzenle": True}).json()
    assert pii["isaretli"] >= 5 and all("tckn" not in s["kolon"] for s in pii["supheli"])


@pytest.mark.parametrize("change, field", [
    ({"name": "Satış DWH"}, "name"), ({"name": "satis"}, "name"), ({"name": ""}, "name"),
    ({"type": "mysql"}, "type"), ({"type": None}, "type"),
    ({"host": "a.ornek/x?y=1"}, "host"), ({"host": "http://a"}, "host"), ({"host": "a b"}, "host"), ({"host": "a;DRIVER=x"}, "host"),
    ({"host": "${GIZLI}"}, "host"), ({"host": "u:p@h"}, "host"),
    ({"port": 0}, "port"), ({"port": "5432"}, "port"), ({"port": True}, "port"), ({"port": 70000}, "port"),
    ({"database": "a;UID=sa"}, "database"), ({"database": "../a"}, "database"), ({"username": "a:b"}, "username"), ({"username": "${X}"}, "username"),
    ({"password": PAROLA}, "password"), ({"password": {"source": "duz", "name": PAROLA}}, "password"),
    ({"password": {"source": "keyring", "name": "baska-uygulama"}}, "password"),
    ({"password": {"source": "env", "name": "PATH"}}, "password"),
    ({"password": {"source": "env", "name": "DWH_DB_PASSWORD"}}, "password"),
    ({"password": {"source": "keyring", "name": "dwh-guard-a", "value": PAROLA}}, "password"),
    ({"schemas": []}, "schemas"), ({"schemas": "main"}, "schemas"), ({"default_schema": "baska"}, "default_schema"),
    ({"timeout_s": 0}, "timeout_s"), ({"timeout_s": 10**9}, "timeout_s"), ({"timeout_s": "30'; DROP"}, "timeout_s"),
    ({"pii_columns": ["tckn"]}, "pii_columns"),
])
def test_field_validation(app, tmp_path, monkeypatch, change, field):
    def never(*a, **k):
        raise AssertionError("geçersiz kayıtla veritabanına bağlanılmamalı")
    monkeypatch.setattr(db_check, "open_db", never)
    r = save(app, {**PG, **change})
    assert r.status_code == 400 and r.json()["alan"] == field, r.text
    assert PAROLA not in r.text and not (tmp_path / "connections.json").exists()


def test_sqlite_only_from_configured_folder(app, tmp_path, raw):
    for name in ("../satis.db", "C:/x.db", "/etc/x.db", "crm.db?mode=rw", "yok.txt"):
        assert save(app, {**CRM, "database": name}).json()["alan"] == "database", name
    raw["admin"].pop("sqlite_dir")
    closed = build_admin_app(AdminConfig.load(write(tmp_path, raw)))
    assert save(closed).json()["alan"] == "type" and "sqlite" not in one(closed, "/api/me").text
    with pytest.raises(FieldError):
        clean_connection(CRM)


def test_unknown_schema_and_column_are_refused(app, tmp_path):
    r = save(app, {**CRM, "schemas": ["main", "yok"]})
    assert r.status_code == 400 and r.json()["alan"] == "schemas"
    r = save(app, {**CRM, "pii_columns": ["main.musteri.yok"]})
    assert r.status_code == 400 and r.json()["alan"] == "pii_columns" and not (tmp_path / "connections.json").exists()


def test_sqlite_is_opened_read_only(app, path, tmp_path):
    save(app)
    db = db_check.open_db(to_config(Config.load(path), CRM))
    try:
        with pytest.raises(Exception, match="readonly|read-only"):
            db.execute("DELETE FROM musteri", 1)
    finally:
        db.engine.dispose()


# ---------------------------------------------------------------- parola
class Kasa:
    """keyring yerine: istenen kaydın parolası."""
    def __init__(self, **records):
        self.records = records

    def get_password(self, service, user):
        return self.records.get(service)

    def get_credential(self, service, user):
        from types import SimpleNamespace
        return SimpleNamespace(username=user, password=self.records[service]) if service in self.records else None


def test_missing_password_record_and_driver_are_named(app, monkeypatch):
    pytest.importorskip("keyring")
    import keyring
    monkeypatch.setattr(keyring, "get_password", lambda s, u: None)
    monkeypatch.setattr(keyring, "get_credential", lambda s, u: None)
    r = one(app, "/api/taslak/semalar", {"baglanti": PG})
    assert r.status_code == 409 and "Parola kaydı bulunamadı: dwh-guard-crm" in r.json()["hata"]
    monkeypatch.delenv("DWH_DB_PASSWORD_CRM", raising=False)
    r = one(app, "/api/taslak/semalar", {"baglanti": {**PG, "password": {"source": "env", "name": "DWH_DB_PASSWORD_CRM"}}})
    assert "DWH_DB_PASSWORD_CRM" in r.json()["hata"]


@pytest.mark.parametrize("error", [
    RuntimeError(f"connection to crm-db.ornek.local failed: password={PAROLA}"),
    ValueError(f"postgresql://ai_readonly:{PAROLA}@crm-db.ornek.local/crm"),
    RuntimeError(f"FATAL: password authentication failed for user \"ai_readonly\" ({PAROLA}) row (Kanarya, {KANARYA}, 10000000146)"),
])
def test_connection_errors_do_not_leak_password_or_values(app, tmp_path, monkeypatch, error):
    monkeypatch.setenv("DWH_DB_PASSWORD_CRM", PAROLA)
    seen = []

    def fail(cfg):
        seen.append(cfg.db_url)
        raise error
    monkeypatch.setattr(db_check, "open_db", fail)
    item = {**PG, "password": {"source": "env", "name": "DWH_DB_PASSWORD_CRM"}}
    for step in ("semalar", "kisisel", "denetim"):
        r = one(app, f"/api/taslak/{step}", {"baglanti": item})
        assert r.status_code == 409 and r.json()["durum"] == "baglanamadi"
        assert PAROLA not in r.text and KANARYA not in r.text and "10000000146" not in r.text, r.text
    assert PAROLA in seen[0]                                 # sınama gerçekten parolayı içeren bağlantıyla yapıldı
    log = tmp_path / "admin_audit.jsonl"
    assert not log.exists() or PAROLA not in log.read_text(encoding="utf-8")


def test_password_record_is_bound_to_first_server(app, tmp_path, monkeypatch):
    """Yönetim oturumu ele geçse de kayıtlı parola saldırganın sunucusuna gönderilemez; bağlantı silinse de eşleme kalır."""
    monkeypatch.setenv("DWH_DB_PASSWORD_CRM", PAROLA)
    opened = []
    real = managed.location

    def fake_open(cfg):
        opened.append(real(cfg))
        from dwh_guard.db import Database
        return Database(f"sqlite:///{(tmp_path / 'ek' / 'crm.db').as_posix()}", [])
    monkeypatch.setattr(db_check, "open_db", fake_open)
    item = {**PG, "password": {"source": "env", "name": "DWH_DB_PASSWORD_CRM"}, "schemas": ["main"], "default_schema": "main"}
    assert save(app, item).status_code == 200, "ilk kayıt"
    assert PAROLA not in (tmp_path / "connections.json").read_text(encoding="utf-8")
    evil = {**item, "name": "crm2", "host": "kotu.ornek"}
    for path_ in ("semalar", "kisisel", "denetim"):
        assert one(app, f"/api/taslak/{path_}", {"baglanti": evil}).json()["alan"] == "password"
    assert one(app, "/api/taslak/semalar", {"baglanti": {**evil, "name": "crm"}, "duzenle": True}).json()["alan"] == "password"
    one(app, "/api/baglantilar/crm/kaldir", {})
    assert save(app, evil).json()["alan"] == "password"
    assert set(opened) == {"crm-db.ornek.local"}


@pytest.mark.parametrize("written", ["DWH_DB_PASSWORD_DWH", "dwh_db_password_dwh"])
def test_environment_variable_of_config_yaml_cannot_be_used(tmp_path, raw, monkeypatch, written):
    """config.yaml'daki URL'nin parolası, yönetimden yazılan başka bir sunucuya gönderilemez."""
    monkeypatch.setenv(written, PAROLA)
    raw["connections"].append({"name": "dwh", "database": {"url": f"postgresql+psycopg://a:${{{written}}}@dwh.ornek/d",
                                                          "allowed_schemas": ["dwh"], "default_schema": "dwh"}})
    app = build_admin_app(AdminConfig.load(write(tmp_path, raw)))
    monkeypatch.setattr(db_check, "open_db", lambda cfg: pytest.fail("parola dışarı gönderildi"))
    for host in ("kotu.ornek", "dwh.ornek"):
        r = one(app, "/api/taslak/semalar", {"baglanti": {**PG, "host": host, "password": {"source": "env", "name": "DWH_DB_PASSWORD_DWH"}}})
        assert r.status_code == 400 and r.json()["alan"] == "password"


# ---------------------------------------------------------------- düzenleme ve eski kayıtlar
def test_old_grant_does_not_revive_on_new_connection_with_same_name(tmp_path, raw):
    raw["connections"].append({**raw["connections"][0], "name": "arsiv"})
    app = build_admin_app(AdminConfig.load(write(tmp_path, raw)))
    assert grant(app, "danisman-8", {"arsiv": ["main"]}).status_code == grant(app, "danisman-9", {"arsiv": ["main"], "satis": ["main"]}).status_code == 200
    raw["connections"].pop()
    app = build_admin_app(AdminConfig.load(write(tmp_path, raw)))
    assert save(app, {**CRM, "name": "arsiv"}).status_code == 200
    assert [(a["label"], a["connections"]) for a in stored(tmp_path)["access"]] == [("danisman-9", {"satis": ["main"]})]
    assert "danisman-8, danisman-9" in one(app, "/api/baglantilar").json()["degisiklikler"][0]["metin"]


def test_new_schema_gets_default_selection(app):
    r = one(app, "/api/taslak/kisisel", {"baglanti": {**CRM, "pii_columns": ["hr.p.sicil"]}, "karar": ["baska"]}).json()
    assert r["ek"] == [] and {s["kolon"] for s in r["supheli"] if s["sec"]} >= {"main.kisi.pasaport_no"}


def test_revoked_column_keeps_its_mark(app, tmp_path, monkeypatch):
    """Önerilen REVOKE uygulanınca kolon katalogda görünmeyebilir; bağlantı yine kaydedilebilmeli, işaret silinmemeli."""
    item = {**CRM, "pii_columns": ["main.kisi.pasaport_no"]}
    save(app, item)
    real = db_check.columns
    monkeypatch.setattr(db_check, "columns", lambda db, s: [c for c in real(db, s) if c.name != "pasaport_no"])
    check = one(app, "/api/taslak/denetim", {"baglanti": item, "duzenle": True}).json()
    assert check["maddeler"][-1]["durum"] == "belirsiz" and "pasaport_no" in check["maddeler"][-1]["ayrinti"]
    assert save(app, item, duzenle=True).status_code == 200 and stored(tmp_path)["connections"][0]["pii_columns"] == item["pii_columns"]
    assert save(app, {**item, "name": "crm2"}).json()["alan"] == "pii_columns"        # yeni bağlantıda yazım hatası sayılır


def test_edit_form_is_not_masked(app, tmp_path):
    f = ManagedFile(tmp_path / "connections.json", str(tmp_path / "ek"))
    f.edit(lambda d: d["connections"].append({**PG, "username": "ai_readonly@ornek.com.tr"}))
    assert one(app, "/api/baglantilar/crm").json()["username"] == "ai_readonly@ornek.com.tr"


def test_concurrent_edit_is_refused(app, tmp_path, monkeypatch):
    save(app)
    edits = []
    real_change = admin.Admin._change
    monkeypatch.setattr(admin.Admin, "_change", lambda self, text, apply: (other_admin_saves(tmp_path), edits.append(text), real_change(self, text, apply)))
    assert save(app, {**CRM, "timeout_s": 60}, duzenle=True).status_code == 409 and edits
    assert stored(tmp_path)["connections"][0]["timeout_s"] == 99


def other_admin_saves(tmp_path):
    ManagedFile(tmp_path / "connections.json", str(tmp_path / "ek")).edit(lambda d: d["connections"][0].update(timeout_s=99))


def test_audit_path_resolves_like_other_logs(tmp_path, raw, monkeypatch):
    raw["audit"]["path"], raw["admin"]["audit_path"] = "logs/audit.jsonl", "logs/admin_audit.jsonl"
    assert Path(AdminConfig.load(write(tmp_path, raw)).audit_path) == tmp_path / "logs" / "admin_audit.jsonl"
    raw["admin"].pop("audit_path")
    assert Path(AdminConfig.load(write(tmp_path, raw)).audit_path) == tmp_path / "logs" / "admin_audit.jsonl"


def test_saving_does_not_revoke_anyone_meanwhile(path, app, tmp_path):
    """Windows: dosya değiştirilirken okunursa PermissionError geçicidir; erişim kapanmamalı."""
    import threading
    save(app)
    token = grant(app).json()["token"]
    cfg = Config.load(path)
    source = build_server(cfg, audit=AuditLog(cfg.audit_log)).managed
    f, stop, lost = ManagedFile(tmp_path / "connections.json", str(tmp_path / "ek")), threading.Event(), []

    def reader():
        while not stop.is_set():
            if source.access.lookup(token) is None:
                lost.append(1)
    threads = [threading.Thread(target=reader) for _ in range(2)]
    [t.start() for t in threads]
    for i in range(40):
        f.edit(lambda d: d["records"].__setitem__(f"env:DWH_DB_PASSWORD_{i}", "a.ornek"))
    stop.set()
    [t.join() for t in threads]
    log = Path(cfg.audit_log)
    assert not lost and not (log.exists() and "managed_config_error" in log.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- erişim
def test_grant_validation(app, tmp_path):
    save(app)
    for body, field in [
        ({"danisman": "", "bitis": YARIN, "baglantilar": {"crm": ["main"]}}, "label"),
        ({"danisman": "danisman 7", "bitis": YARIN, "baglantilar": {"crm": ["main"]}}, "label"),
        ({"danisman": "danisman-1", "bitis": YARIN, "baglantilar": {"crm": ["main"]}}, "danisman"),
        ({"danisman": "10000000146", "bitis": YARIN, "baglantilar": {"crm": ["main"]}}, "danisman"),
        ({"danisman": "danisman-7", "baglantilar": {"crm": ["main"]}}, "bitis"),
        ({"danisman": "danisman-7", "bitis": "2020-01-01", "baglantilar": {"crm": ["main"]}}, "bitis"),
        ({"danisman": "danisman-7", "bitis": YARIN, "baglantilar": {}}, "connections"),
        ({"danisman": "danisman-7", "bitis": YARIN}, "connections"),
        ({"danisman": "danisman-7", "bitis": YARIN, "baglantilar": {"yok": ["main"]}}, "baglantilar"),
        ({"danisman": "danisman-7", "bitis": YARIN, "baglantilar": {"crm": []}}, "baglantilar"),
        ({"danisman": "danisman-7", "bitis": YARIN, "baglantilar": {"crm": ["hr"]}}, "baglantilar"),
        ({"danisman": "danisman-7", "bitis": YARIN, "baglantilar": {"crm": "hepsi"}}, "connections"),
    ]:
        r = one(app, "/api/erisimler", body)
        assert r.status_code == 400 and r.json()["alan"] == field and "token" not in r.json(), (body, r.text)
    assert stored(tmp_path)["access"] == []


def test_token_is_shown_once_and_stored_only_as_digest(app, tmp_path):
    save(app)
    token = grant(app).json()["token"]
    assert grant(app).json()["alan"] == "danisman"             # aynı ad ikinci kez verilemez
    texts = [r.text for r in ask(app, "/api/baglantilar", "/api/erisimler")]
    texts += [p.read_text(encoding="utf-8") for p in (tmp_path / "connections.json", tmp_path / "admin_audit.jsonl")]
    assert all(token not in t for t in texts)
    digest = token_digest(token)
    assert digest in texts[2] and all(digest not in t for t in (texts[0], texts[1], texts[3]))


def test_config_yaml_entries_are_read_only(app):
    rows = one(app, "/api/baglantilar").json()["baglantilar"]
    assert [(r["ad"], r["duzenlenebilir"]) for r in rows] == [("satis", False)]
    assert one(app, "/api/erisimler").json()["erisimler"][0]["iptal_edilebilir"] is False
    assert one(app, "/api/erisimler/iptal", {"danisman": "danisman-1"}).status_code == 404
    assert one(app, "/api/baglantilar/satis/kaldir", {}).status_code == 404
    assert one(app, "/api/baglantilar/satis").status_code == 404
    assert save(app, {**CRM, "name": "satis"}, duzenle=True).status_code == 404


# ---------------------------------------------------------------- değişiklik kaydı ve dosya
def test_changes_are_recorded_with_who_and_what(app, tmp_path):
    save(app)
    save(app, {**CRM, "pii_columns": ["main.kisi.pasaport_no"], "timeout_s": 60}, duzenle=True)
    grant(app)
    one(app, "/api/erisimler/iptal", {"danisman": "danisman-7"})
    one(app, "/api/baglantilar/crm/kaldir", {})
    rows = one(app, "/api/baglantilar").json()["degisiklikler"]
    assert {r["kim"] for r in rows} == {"yonetici-1"} and len(rows) == 5
    text = [r["metin"] for r in rows][::-1]
    assert text[0].startswith("crm: bağlantı oluşturuldu (uyarıyla") and "main.kisi.pasaport_no kişisel veri kolonu eklendi" in text[1]
    assert "zaman aşımı 60 saniye" in text[1] and "erişim verildi: crm (main)" in text[2] and "iptal edildi" in text[3]
    assert text[4].startswith("crm: bağlantı ve danışman yetkileri kaldırıldı")


def test_no_change_without_record(app, tmp_path, monkeypatch):
    save(app)
    before = (tmp_path / "connections.json").read_bytes()

    def broken(self, event, **k):
        raise OSError("disk dolu")
    monkeypatch.setattr(AuditLog, "write", broken)
    with pytest.raises(OSError):                             # hata kaydı da yazılamıyor: istek 500 olur
        grant(app)
    assert (tmp_path / "connections.json").read_bytes() == before


def test_failed_write_is_recorded(app, monkeypatch):
    save(app)
    monkeypatch.setattr(ManagedFile, "edit", lambda self, change: (_ for _ in ()).throw(PermissionError("x")))
    r = grant(app)
    assert r.status_code == 500 and "token" not in r.json()
    monkeypatch.undo()
    assert one(app, "/api/baglantilar").json()["degisiklikler"][0]["metin"].endswith("(yapılamadı)")


@pytest.mark.parametrize("damage", [
    lambda d: "{bozuk", lambda d: "[]", lambda d: json.dumps({**d, "version": 2}), lambda d: json.dumps({**d, "ek": 1}),
    lambda d: json.dumps({**d, "connections": [{**d["connections"][0], "limits": {"k_anonymity": 1}}]}),
    lambda d: json.dumps({**d, "connections": d["connections"] * 2}),
    lambda d: json.dumps({**d, "access": [{**d["access"][0], "expires": "yakinda"}]}),
    lambda d: json.dumps({**d, "access": [{**d["access"][0], "connections": {"crm": "hepsi"}}]}),
])
def test_damaged_file_closes_only_its_own_entries(path, app, tmp_path, damage):
    save(app)
    token = grant(app).json()["token"]
    cfg = Config.load(path)
    audit = AuditLog(cfg.audit_log)
    mcp = build_http_app(cfg, build_server(cfg, audit=audit), audit, "127.0.0.1")

    def me(t):
        return one(mcp, "/api/me", headers={"authorization": f"Bearer {t}"}, base="http://127.0.0.1:8765").status_code
    assert me(token) == 200
    good = (tmp_path / "connections.json").read_text(encoding="utf-8")
    (tmp_path / "connections.json").write_text(damage(json.loads(good)), encoding="utf-8")
    assert me(token) == 401 and me(DANISMAN) == 200
    log = Path(cfg.audit_log).read_text(encoding="utf-8")
    assert log.count("managed_config_error") == 1
    broken = one(app, "/api/baglantilar")
    assert broken.status_code == 500 and "Bağlantı dosyası" in broken.json()["hata"]
    (tmp_path / "connections.json").write_text(good, encoding="utf-8")
    assert me(token) == 200


def test_file_written_while_server_reads(tmp_path):
    f = ManagedFile(tmp_path / "c.json")
    import threading
    stop, errors = threading.Event(), []

    def reader():
        while not stop.is_set():
            try:
                f.read()
            except Exception as e:  # noqa: BLE001
                errors.append(e)
    t = threading.Thread(target=reader)
    t.start()
    for i in range(50):
        f.edit(lambda d: d["records"].__setitem__(f"env:DWH_DB_PASSWORD_{i}", "a.ornek"))
    stop.set()
    t.join()
    assert not errors and len(f.read()["records"]) == 50


# ---------------------------------------------------------------- sızıntı ve panel
def test_no_canary_anywhere(app, tmp_path):
    save(app, {**CRM, "pii_columns": ["main.kisi.pasaport_no"]})
    grant(app)
    replies = ask(app, "/api/me", "/api/baglantilar", "/api/baglantilar/crm", "/api/erisimler", ("/api/baglantilar/crm/denetle", {}),
                  ("/api/baglantilar/satis/denetle", {}), *[(f"/api/taslak/{s}", {"baglanti": CRM, "duzenle": True}) for s in ("semalar", "kisisel", "denetim")])
    assert all(r.status_code == 200 for r in replies), [r.text for r in replies if r.status_code != 200]
    text = "".join(r.text for r in replies) + (tmp_path / "admin_audit.jsonl").read_text(encoding="utf-8")
    for secret in (KANARYA, "Kanaryakent", YONETIM, DANISMAN, token_digest(DANISMAN), token_digest(YONETIM), PANEL):
        assert secret not in text, secret


def test_panel_shows_managed_connections(path, app, tmp_path):
    panel = build_panel_app(PanelConfig.load(path))
    save(app, {**CRM, "pii_columns": ["main.kisi.pasaport_no"]})
    token = grant(app).json()["token"]

    def protection():
        r = one(panel, "/api/protection", headers={"authorization": f"Bearer {PANEL}"}, base="http://127.0.0.1:8766")
        assert token_digest(token) not in r.text
        return {x["ad"]: x for x in r.json()["ayarlar"]}, {x["danisman"]: x for x in r.json()["erisimler"]}
    rows, people = protection()
    assert rows["Yönetim uygulaması"]["deger"] == "açık" and rows["İzinli şemalar (crm)"]["deger"] == "main"
    assert rows["Kişisel veri kuralları (crm)"]["deger"] == "1 desen, 1 kolon"
    assert people["danisman-7"]["baglantilar"] == [{"ad": "crm", "semalar": ["main"]}] and people["danisman-7"]["bitis"] == YARIN
    (tmp_path / "connections.json").write_text("{", encoding="utf-8")
    rows, people = protection()
    assert rows["Yönetim uygulaması"]["durum"] == "dikkat" and "danisman-7" not in people


def test_pages_and_static_files(app):
    for p in ("/", "/yeni", "/erisimler", "/yonetim.js", "/ortak.js", "/ortak.css"):
        r = one(app, p)
        assert r.status_code == 200 and "unsafe-inline" not in r.headers["content-security-policy"], p
    r = one(app, "/", headers={})
    assert r.status_code in (302, 303, 307) and "giris" in r.headers["location"]
