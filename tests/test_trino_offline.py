"""Trino'ya bağlanmadan doğrulanabilenler: lehçe, katalog kuralları, karmaşık tip gizleme, yapılandırma."""
import json

import anyio
import pytest

from conftest import PII_PATTERNS
from dwh_guard.guard import GuardViolation, SqlGuard
from dwh_guard.server import HIDDEN_TEXT, suppress_free_text


@pytest.fixture()
def g():
    return SqlGuard("trino", PII_PATTERNS, [], ["dwh"], "dwh", allowed_catalogs=["iceberg"])


@pytest.mark.parametrize("sql", [
    "SELECT COUNT(*) FROM dwh.musteri",
    "SELECT COUNT(*) FROM iceberg.dwh.musteri",
    "SELECT count_if(tutar > 100) AS n FROM dwh.siparis",
    "SELECT approx_distinct(tckn) FROM dwh.musteri",
    "SELECT MAX(date_trunc('month', siparis_tarihi)) FROM dwh.siparis",
    "SELECT SUM(TRY_CAST(tutar AS DOUBLE)) FROM dwh.siparis",
    "SELECT COUNT(*) FILTER (WHERE durum = 'IPTAL') FROM dwh.siparis",
    "SELECT COUNT(*) FROM dwh.siparis CROSS JOIN UNNEST(ARRAY[1, 2]) AS t(x)",
])
def test_trino_allowed(g, sql):
    g.check(sql)


@pytest.mark.parametrize("sql,why", [
    ("SELECT COUNT(*) FROM postgresql.dwh.musteri", "Katalog"),
    ("SELECT COUNT(*) FROM system.runtime.queries", "Katalog|Şema"),
    ("SELECT COUNT(*) FROM information_schema.columns", "Şema"),
    ("SELECT COUNT(*) FROM TABLE(system.query(query => 'select * from x'))", "Tablo fonksiyon"),
    ("SELECT histogram(sehir) FROM dwh.musteri", "toplama"),
    ("SELECT map_agg(sehir, musteri_id) FROM dwh.musteri", "toplama"),
    ("SELECT approx_most_frequent(3, sehir, 100) FROM dwh.musteri", "toplama"),
    ("SELECT COUNT(*) FROM UNNEST(ARRAY['10000000146']) AS t(x) JOIN dwh.musteri m ON m.tckn = t.x", "PII"),
    ("SELECT COUNT(*) FROM dwh.musteri WHERE contains(ARRAY['10000000146'], tckn)", "PII"),
    # Iceberg metadata tabloları ($files, $manifests, $snapshots)
    ('SELECT COUNT(*) FROM dwh."musteri$files"', "Metadata"),
    ('SELECT COUNT(*) FROM dwh."musteri$manifests"', "Metadata"),
    ('SELECT COUNT(*) FROM dwh."musteri$snapshots"', "Metadata"),
    # Karakter / bayt kodlama atlatma fonksiyonları
    ("SELECT MAX(CODEPOINT(CAST(SUBSTR(sehir, 1, 1) AS VARCHAR(1)))) FROM dwh.musteri", "Fonksiyon"),
    ("SELECT MAX(TO_HEX(TO_UTF8(sehir))) FROM dwh.musteri", "Fonksiyon"),
    # Issue #11: Karakter pozisyonu / arama fonksiyonları ve PII sıralama karşılaştırması
    ("SELECT MAX(strpos('ABCÇDEFGĞHIİJ', substr(sehir, 1, 1))) FROM dwh.musteri", "Fonksiyon"),
    ("SELECT MAX(position(substr(sehir, 1, 1) IN 'ABC')) FROM dwh.musteri", "Fonksiyon"),
    ("SELECT MAX(regexp_position(sehir, 'a')) FROM dwh.musteri", "Fonksiyon"),
    ("SELECT COUNT(*) FROM dwh.musteri a JOIN dwh.musteri b ON a.dogum_tarihi < b.dogum_tarihi "
     "WHERE a.musteri_id = 42", "PII"),
])
def test_trino_rejected(g, sql, why):
    import re
    with pytest.raises(GuardViolation) as ei:
        g.check(sql)
    assert re.search(why, str(ei.value)), str(ei.value)


def test_no_catalogs_configured_rejects_three_part_names():
    g = SqlGuard("trino", PII_PATTERNS, [], ["dwh"], "dwh")
    with pytest.raises(GuardViolation, match="Katalog"):
        g.check("SELECT COUNT(*) FROM iceberg.dwh.musteri")


def test_suppress_nested_types():
    lit = {"OK"}
    assert suppress_free_text(["İstanbul", 3, "2025-01-01"], lit) == [HIDDEN_TEXT, 3, "2025-01-01"]
    assert suppress_free_text(("Ali", ("OK", 1.5)), lit) == [HIDDEN_TEXT, ["OK", 1.5]]
    assert suppress_free_text({"Ankara": 5}, lit) == [[HIDDEN_TEXT, 5]]
    assert suppress_free_text("OK", lit) == "OK"


def test_url_credentials_are_url_encoded(tmp_path, monkeypatch):
    from sqlalchemy.engine import make_url
    from dwh_guard.config import Config
    monkeypatch.setenv("T_USER", "ornek-kullanici")
    monkeypatch.setenv("T_PASS", "S3cr&t!@:/#%")
    p = tmp_path / "c.yaml"
    p.write_text("database:\n  url: trino://${T_USER}:${T_PASS}@h:30094/iceberg/dwh\n"
                 "  allowed_schemas: [dwh]\npii: {column_patterns: [tckn]}\naudit: {path: a.jsonl}\n", encoding="utf-8")
    u = make_url(Config.load(p).db_url)
    assert u.username == "ornek-kullanici" and u.password == "S3cr&t!@:/#%" and u.host == "h"
    # URL'nin tamamı tek değişkense kodlanmaz
    monkeypatch.setenv("T_URL", "sqlite:///x.db")
    p.write_text("database:\n  url: ${T_URL}\n  allowed_schemas: [main]\npii: {column_patterns: [tckn]}\n"
                 "audit: {path: a.jsonl}\n", encoding="utf-8")
    assert Config.load(p).db_url.endswith("x.db")


def test_keyring_credentials(tmp_path, monkeypatch):
    keyring = pytest.importorskip("keyring")
    from sqlalchemy.engine import make_url
    from dwh_guard.config import Config

    class Cred:
        username, password = "ornek-kullanici", "p@ss&w:rd/"

    monkeypatch.setattr(keyring, "get_credential", lambda svc, user: Cred() if svc == "dwh-trino" else None)
    p = tmp_path / "c.yaml"
    p.write_text("database:\n  url: trino://h:30094/iceberg/dwh\n  credentials: {keyring_service: dwh-trino}\n"
                 "  allowed_schemas: [dwh]\npii: {column_patterns: [tckn]}\naudit: {path: a.jsonl}\n", encoding="utf-8")
    u = make_url(Config.load(p).db_url)
    assert (u.username, u.password, u.port, u.database) == ("ornek-kullanici", "p@ss&w:rd/", 30094, "iceberg/dwh")
    p.write_text("database:\n  url: trino://h:1/x\n  credentials: {keyring_service: yok}\n  allowed_schemas: [dwh]\n"
                 "pii: {column_patterns: [tckn]}\naudit: {path: a.jsonl}\n",
                 encoding="utf-8")
    with pytest.raises(ValueError, match="keyring"):
        Config.load(p)


def test_trino_config_and_server_wiring(tmp_path):
    """Trino URL'li yapılandırma yüklenir, sunucu kurulur ve araçlar listelenir (DB'ye bağlanmadan)."""
    pytest.importorskip("trino.sqlalchemy")
    from mcp import Client
    from dwh_guard.config import Config
    from dwh_guard.server import build_server
    p = tmp_path / "c.yaml"
    p.write_text(json.dumps({
        "database": {"url": "trino://ai_readonly@trino.example:8443/iceberg/dwh", "allowed_catalogs": ["iceberg"],
                     "allowed_schemas": ["dwh"], "default_schema": "dwh",
                     "connect_args": {"http_scheme": "https",
                                      "session_properties": {"query_max_execution_time": "30s"}}},
        "pii": {"column_patterns": PII_PATTERNS}, "audit": {"path": "a.jsonl"},
    }), encoding="utf-8")
    cfg = Config.load(p)
    assert cfg.dialect == "trino" and cfg.allowed_catalogs == ["iceberg"]
    assert cfg.connect_args["session_properties"]["query_max_execution_time"] == "30s"
    server = build_server(cfg)

    async def go():
        async with Client(server) as c:
            return {t.name for t in (await c.list_tools()).tools}

    assert "run_check" in anyio.run(go)
