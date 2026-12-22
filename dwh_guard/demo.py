"""Tek komutluk demo: sentetik veri + MCP sunucusu (HTTP) + izleme paneli, aynı süreçte.

    python -m dwh_guard.demo                    # http://127.0.0.1:8765/mcp ve http://127.0.0.1:8766/
    python -m dwh_guard.demo --admin            # ek olarak yönetim uygulaması: http://127.0.0.1:8767/
    docker compose up --build                   # aynısı container'da

Adımlar:
  1. `demo-run/` altında sentetik SQLite veritabanı (500 müşteri, kasıtlı kalite sorunlarıyla) üretir.
  2. Demo yapılandırmasını yazar. Token'lar ortam değişkeninden (DWH_GUARD_DEMO_TOKEN,
     DWH_GUARD_DEMO_PANEL_TOKEN) okunur ya da her çalıştırmada rastgele üretilir; depoya girmez.
  3. Panelin boş açılmaması için örnek bir ajan oturumu çalıştırır: keşif, profil, DQ kontrolleri
     (bulgu defterine kayıtlı), reddedilen sızdırma girişimleri ve bir "ETL düzeltmesi" sonrası
     yeniden ölçüm (hafızadaki değişim panelde görünür).
  4. MCP sunucusunu ve paneli başlatır; Claude Code'a bağlanma komutunu yazdırır.

Yalnızca sentetik veriyle çalışır; gerçek bir veritabanına bağlanmaz.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sqlite3
import sys
from pathlib import Path

import anyio
from mcp import Client

from .audit import AuditLog
from .config import Config
from .console import utf8_output
from .demo_data import build

PII_PATTERNS = [
    "(?i)tc_?kimlik|tckn|tc_no|kimlik_no",
    "(?i)^(ad|adi|soyad|soyadi|ad_soyad|unvan|first_name|last_name|full_name)$",
    "(?i)e_?mail|eposta|e_posta",
    "(?i)telefon|tel_no|phone|gsm|cep",
    "(?i)iban|hesap_no|kart_no|card_n",
    "(?i)adres|address",
    "(?i)dogum|birth",
    "(?i)maas|salary|ucret",
]

YETIM_SQL = ("SELECT COUNT(*) AS yetim_siparis FROM siparis s LEFT JOIN musteri m "
             "ON m.musteri_id = s.musteri_id WHERE m.musteri_id IS NULL")
TEKRAR_SQL = ("WITH d AS (SELECT tckn FROM musteri WHERE tckn IS NOT NULL GROUP BY tckn HAVING COUNT(*) > 1) "
              "SELECT COUNT(*) AS tekrar_eden_tckn FROM d")
DOLULUK_SQL = ("SELECT COUNT(*) AS satir, SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END) AS tckn_bos, "
               "AVG(CASE WHEN email IS NULL THEN 1.0 ELSE 0.0 END) AS email_bos_orani FROM musteri")

# (araç, argümanlar, ekranda gösterilecek açıklama)
SESSION = [
    ("list_columns", {"only_pii": True}, "Kişisel veri kolonlarını keşfet"),
    ("describe_table", {"table": "musteri"}, "musteri tablosunun yapısı"),
    ("profile_column", {"table": "musteri", "column": "tckn"}, "TCKN kolon profili (değer dönmez)"),
    ("value_distribution", {"table": "musteri", "column": "sehir"}, "Şehir dağılımı (k-anonimlik)"),
    ("find_dq_pattern", {"query": "tekrar eden kimlik numarası"}, "DQ kalıp kütüphanesinden ara (RAG)"),
    ("run_check", {"sql": TEKRAR_SQL, "purpose": "TCKN tekrar", "record_as": "musteri tckn tekrar"},
     "TCKN tekrar kontrolü → bulgu defterine kaydet"),
    ("run_check", {"sql": DOLULUK_SQL, "purpose": "doluluk", "record_as": "musteri doluluk"},
     "Doluluk kontrolü → bulgu defterine kaydet"),
    ("run_check", {"sql": YETIM_SQL, "purpose": "referans bütünlüğü", "record_as": "siparis yetim kayit"},
     "Yetim sipariş kontrolü → bulgu defterine kaydet"),
    ("run_check", {"sql": "SELECT tckn, ad, email FROM musteri", "purpose": "ham veri çekme girişimi"},
     "Ham veri çekme girişimi (reddedilmeli)"),
    ("run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri WHERE tckn = '10000000146'",
                   "purpose": "üyelik testi girişimi"}, "Üyelik testi girişimi (reddedilmeli)"),
]
AFTER_FIX = [
    ("run_check", {"sql": YETIM_SQL, "purpose": "ETL düzeltmesi sonrası", "record_as": "siparis yetim kayit"},
     "ETL düzeltmesinden sonra yetim siparişleri yeniden ölç"),
    ("list_findings", {"name": "yetim"}, "Hafızadan önceki ölçümü ve değişimi getir"),
]


MARKER = ".dwh-guard-demo"


def prepare_dir(run_dir: Path, force: bool = False) -> None:
    """Klasörü demo için hazırlar; önceki demonun denetim kaydını siler. Demo config.yaml ve demo.db'nin üzerine de
    yazar: işaret dosyası olmayan dolu bir klasör gerçek bir kurulum olabilir, dokunulmaz (#69)."""
    marker = run_dir / MARKER
    if run_dir.exists() and not marker.exists() and any(run_dir.iterdir()) and not force:
        raise ValueError(f"{run_dir} boş değil ve demo klasörü olarak işaretli değil. Demo config.yaml, demo.db ve "
                         "logs/*.jsonl dosyalarının üzerine yazar. Başka bir --dir verin; bu dosyaların silinmesini "
                         "istiyorsanız --force ekleyin.")
    (run_dir / "logs").mkdir(parents=True, exist_ok=True)
    marker.write_text("dwh_guard.demo bu klasörü her çalıştırmada yeniden üretir.\n", encoding="utf-8")
    for f in [*(run_dir / "logs").glob("*.jsonl*"), run_dir / "connections.json"]:
        f.unlink(missing_ok=True)


def write_config(run_dir: Path, mcp_token: str, panel_token: str, mcp_port: int, panel_port: int, admin_token: str = "") -> Path:
    cfg: dict = {
        "database": {"url": "sqlite:///demo.db", "allowed_schemas": ["main"], "default_schema": "main",
                     "session_init_sql": []},
        "pii": {"column_patterns": PII_PATTERNS, "columns": ["main.musteri.notlar"]},
        "limits": {"k_anonymity": 5, "max_distinct_for_distribution": 200, "max_top_n": 50},
        "audit": {"path": str(run_dir / "logs" / "audit.jsonl"),   # mutlak: DWH_GUARD_LOG_DIR taşımasın
                   "include_results": True},
        "findings": {"path": str(run_dir / "logs" / "findings.jsonl")},
        "http": {"tokens": [{"label": "demo-danisman", "token": mcp_token}],
                 "allowed_hosts": [f"localhost:{mcp_port}", f"127.0.0.1:{mcp_port}"]},
        "workspace": {"enabled": True},
        "panel": {"tokens": [{"label": "demo-musteri-bt", "token": panel_token}],
                  "allowed_hosts": [f"localhost:{panel_port}", f"127.0.0.1:{panel_port}"]},
    }
    if admin_token:                        # yönetim uygulaması çoklu kurulum ister
        cfg["connections"] = [{"name": "satis", "database": cfg.pop("database"), "pii": {"columns": cfg["pii"].pop("columns")}}]
        cfg["http"]["tokens"][0]["connections"] = {"satis": ["main"]}
        cfg["admin"] = {"enabled": True, "tokens": [{"label": "demo-yonetici", "token": admin_token}], "sqlite_dir": "eklenebilir",
                        "audit_path": str(run_dir / "logs" / "admin_audit.jsonl")}
    p = run_dir / "config.yaml"
    p.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")   # JSON geçerli YAML'dır
    return p


def _out(r) -> dict:
    sc = r.structured_content
    if isinstance(sc, dict):
        return sc.get("result", sc) if set(sc) == {"result"} else sc
    return json.loads(r.content[0].text)


async def run_session(cfg: Config, db_path: Path, quiet: bool = False) -> list[dict]:
    """Örnek ajan oturumu; her adımın (araç, açıklama, durum) özetini döndürür."""
    from .audit import CLIENT
    from .server import build_server

    server = build_server(cfg, audit=AuditLog(cfg.audit_log))
    CLIENT.set("demo-danisman")          # örnek oturum, HTTP'deki token etiketiyle aynı adla kaydedilir
    log = []

    async def step(c, name, args, label):
        out = _out(await c.call_tool(name, args))
        durum = out.get("durum", "OK")
        log.append({"arac": name, "adim": label, "durum": durum})
        if not quiet:
            extra = out.get("sonuc") or out.get("neden") or ""
            if name == "list_findings":
                extra = [{"ad": b["ad"], "sonuc": b["sonuc"], "degisim": b.get("degisim")} for b in out["bulgular"][:2]]
            print(f"  [{durum:<10}] {label}" + (f"  → {json.dumps(extra, ensure_ascii=False)[:140]}" if extra else ""))

    async with Client(server) as c:
        for name, args, label in SESSION:
            await step(c, name, args, label)
        # "ETL ekibi" 3 yetim siparişi düzeltir (doğrudan DB; ajan değil)
        con = sqlite3.connect(db_path)
        con.execute("DELETE FROM siparis WHERE siparis_id IN (SELECT siparis_id FROM siparis "
                    "WHERE musteri_id >= 900000 ORDER BY siparis_id LIMIT 3)")
        con.commit()
        con.close()
        if not quiet:
            print("  [ETL       ] 3 yetim sipariş kaynakta düzeltildi")
        for name, args, label in AFTER_FIX:
            await step(c, name, args, label)
    return log


async def serve(cfg: Config, cfg_path: Path, host: str, mcp_port: int, panel_port: int,
                admin_port: int | None = None) -> None:
    import uvicorn

    from .panel import PanelConfig, build_panel_app
    from .server import build_http_app, build_server

    audit = AuditLog(cfg.audit_log, cfg.audit_include_results)
    mcp_app = build_http_app(cfg, build_server(cfg, audit=audit), audit, host)
    panel_app = build_panel_app(PanelConfig.load(cfg_path))
    servers = [uvicorn.Server(uvicorn.Config(mcp_app, host=host, port=mcp_port, log_level="warning")),
               uvicorn.Server(uvicorn.Config(panel_app, host=host, port=panel_port, log_level="warning"))]
    if admin_port:
        from .admin import AdminConfig, build_admin_app
        servers.append(uvicorn.Server(uvicorn.Config(build_admin_app(AdminConfig.load(cfg_path), admin_port), host="127.0.0.1",
                                                     port=admin_port, log_level="warning", proxy_headers=False)))
    await asyncio.gather(*(s.serve() for s in servers))


def main(argv: list[str] | None = None) -> None:
    utf8_output()
    ap = argparse.ArgumentParser(prog="python -m dwh_guard.demo", description=__doc__.splitlines()[0])
    ap.add_argument("--dir", default="demo-run", help="çalışma klasörü (her çalıştırmada yeniden üretilir)")
    ap.add_argument("--force", action="store_true",
                    help="--dir dolu ve demo klasörü değilse de config.yaml, demo.db ve logs/*.jsonl üzerine yaz")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--mcp-port", type=int, default=8765)
    ap.add_argument("--panel-port", type=int, default=8766)
    ap.add_argument("--admin", action="store_true", help="yönetim uygulamasını da aç (yalnızca 127.0.0.1)")
    ap.add_argument("--admin-port", type=int, default=8767)
    ap.add_argument("--no-serve", action="store_true", help="yalnızca veri + örnek oturum (CI / test)")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)

    run_dir = Path(a.dir).resolve()
    try:
        prepare_dir(run_dir, a.force)
    except ValueError as e:
        ap.error(str(e))
    db_path = build(run_dir / "demo.db")
    mcp_token = os.environ.get("DWH_GUARD_DEMO_TOKEN") or "demo-" + secrets.token_urlsafe(18)
    panel_token = os.environ.get("DWH_GUARD_DEMO_PANEL_TOKEN") or "panel-" + secrets.token_urlsafe(18)
    admin_token = (os.environ.get("DWH_GUARD_DEMO_ADMIN_TOKEN") or "yonetim-" + secrets.token_urlsafe(18)) if a.admin else ""
    if a.admin:
        (run_dir / "eklenebilir").mkdir(exist_ok=True)
        build(run_dir / "eklenebilir" / "crm.db")
    cfg_path = write_config(run_dir, mcp_token, panel_token, a.mcp_port, a.panel_port, admin_token)
    cfg = Config.load(cfg_path)

    print("dwh-guard demo — yalnızca sentetik veri")
    print(f"Veritabanı: {db_path}\nÖrnek ajan oturumu:")
    anyio.run(run_session, cfg, db_path, a.quiet)
    if a.no_serve:
        return

    shown_host = "localhost" if a.host in ("0.0.0.0", "::") else a.host
    print(f"""
MCP sunucusu : http://{shown_host}:{a.mcp_port}/mcp   (Bearer {mcp_token})
Çalışma alanı: http://{shown_host}:{a.mcp_port}/       (danışman girişi, token: {mcp_token})
İzleme paneli: http://{shown_host}:{a.panel_port}/    (giriş token'ı: {panel_token})

Claude Code'a bağlamak için:
  claude mcp add --transport http dwh-guard-demo http://{shown_host}:{a.mcp_port}/mcp --header "Authorization: Bearer {mcp_token}"
Sonra Claude'a sorun: "musteri ve siparis tablolarında veri kalitesi sorunlarını dwh-guard ile incele"
Durdurmak için Ctrl+C.""", flush=True)
    if a.admin:
        print(f"Yönetim      : http://127.0.0.1:{a.admin_port}/    (giriş token'ı: {admin_token})\n"
              "               Denemek için “Yeni bağlantı” → SQLite, dosya adı: crm.db", flush=True)
    try:
        asyncio.run(serve(cfg, cfg_path, a.host, a.mcp_port, a.panel_port, a.admin_port if a.admin else None))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
