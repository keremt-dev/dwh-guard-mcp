"""dwh-guard MCP sunucusu.

Müşteri ağında çalışır; DB kimlik bilgisi yalnızca burada bulunur. Yapay zeka ajanına
yalnızca metadata, profil istatistikleri ve tek satırlık toplu kontrol sonuçları döner.

Çalıştırma:
  python -m dwh_guard.server --config config.yaml                 # stdio (yerel deneme)
  python -m dwh_guard.server --config config.yaml --transport http --host 0.0.0.0 --port 8765
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

import sqlglot
from sqlglot import exp
from mcp.server.mcpserver import MCPServer
from sqlalchemy import types as sqltypes

from .access import AccessTable
from .audit import CLIENT, CLIENT_SCHEMAS, AuditLog, Timer
from .config import Config
from .console import utf8_output
from .db import Database, sanitize_error, to_jsonable, type_family
from .dq_report import findings_view
from .findings import FindingStore, clean_name
from .guard import GuardViolation, SqlGuard, allowed_pii_uses, to_sql
from .masking import mask_value, numbered_key
from .patterns import default_index, fold
from .risk import THROTTLE_REASON, RiskMonitor
from .web import BearerAuth, is_loopback

INSTRUCTIONS = """\
Bu sunucu müşteri veri ambarına KORUMALI erişim sağlar. Ham satır verisi ASLA dönmez.
- Keşif: list_schemas, list_tables, describe_table (pii=true kolonlara dikkat), get_view_definition.
- Profil: profile_column (sayımlar, NULL oranı, uzunluklar; PII olmayan sayısal/tarih kolonlarda min/max).
- Dağılım: value_distribution (yalnızca PII olmayan, düşük kardinaliteli kolonlar; k-anonimlik uygulanır).
- Kontrol: run_check(sql) yalnızca TEK SATIR toplu sonuç döndüren SELECT kabul eder:
  * En dış SELECT'te GROUP BY, *, OVER(), UNION yok; her kolon COUNT/SUM/AVG/MIN/MAX/STDDEV içinde olmalı.
  * Gruplu mantığı CTE içinde yapın, dışarıda özetleyin. Ör. tekrar kontrolü:
    WITH d AS (SELECT tckn FROM s.t GROUP BY tckn HAVING COUNT(*) > 1) SELECT COUNT(*) AS tekrar FROM d
  * PII kolonları yalnızca COUNT/COUNT(DISTINCT), IS [NOT] NULL, kolon=kolon (eşitlik) join, GROUP BY,
    PARTITION BY, LENGTH() içinde kullanılabilir; literal ile karşılaştırma/LIKE/IN/MIN/MAX yasak.
  * PII'ye dokunan sorguda LIMIT/TOP/FETCH kullanırken PII kolonu döndürmeyin, döndürülen bütün kolonları ORDER BY'a yazın;
    ROW_NUMBER'ı PARTITION BY <pii> ile kullanın ya da yerine RANK() yazın.
  * Her sonuç kolonuna AS ile ayrı bir ad verin.
  * PII desenine uyan alias adları (ör. tckn_sayisi) kullanmayın; PII sanılıp reddedilir.
  * Sonuçta DB'den gelen serbest metin gizlenir; SQL'de sizin yazdığınız literal'ler ('OK'/'HATA') döner.
- validate_sql: ETL/DML SQL'ini ÇALIŞTIRMADAN derler (EXPLAIN; SQL Server'da SHOWPLAN, Oracle'da
  DBMS_SQL.PARSE) ve run_check uyumluluğunu söyler. Planda satır tahmini/maliyet yoktur; PII kolonu ile
  sabit değer aynı ifadedeyse plan dönmez (plan_notu), derleme sonucu yine döner.
- Aynı sorguyu yalnızca değerleri değiştirerek tekrarlamak (ikili arama), art arda reddedilen sorgular ve
  k-anonimlik sınırını yoklamak risk uyarısı olarak denetim kaydına yazılır; veri araçları geçici olarak
  kapatılabilir.
- Hafıza: run_check(sql, record_as="ad") sonucu DQ bulgu defterine kaydeder (sunucu doğrulanmış toplu
  sonucu ve literal'leri gizlenmiş SQL'i saklar). list_findings önceki bulguları ve değişimi getirir;
  bir kontrolü yeniden çalıştırmadan önce önceki sonucu görmek için kullanın.
- Kalıp: find_dq_pattern("tekrar eden kimlik") run_check uyumlu hazır DQ SQL kalıplarını getirir; yeni bir
  kontrol yazmadan önce en yakın kalıbı uyarlayın.
Reddedilen sorgularda 'neden' alanını okuyup sorguyu yeniden yazın.
"""

_DATEISH = re.compile(r"^\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?([+-]\d{2}:?\d{2}|Z)?)?$")
_NUMERIC = re.compile(r"^-?\d+(\.\d+)?$")
_EXPLAIN_PREFIX = {
    # Trino: TYPE VALIDATE yalnızca anlamsal doğrulama yapar (plan/istatistik dönmez, daha ucuz)
    # PostgreSQL: COSTS OFF -> cost/rows/width yazılmaz (satır tahmini değer yoklamasına yarar, #33)
    "postgres": "EXPLAIN (COSTS OFF) ", "trino": "EXPLAIN (TYPE VALIDATE) ", "mysql": "EXPLAIN ",
    "sqlite": "EXPLAIN QUERY PLAN ", "snowflake": "EXPLAIN ", "oracle": None, "tsql": None,
}
# EXPLAIN öneki olmayan lehçelerde çalıştırmadan derleme yöntemi (bkz. db.Database):
#   tsql   -> SET SHOWPLAN_XML ON ... OFF (oturum ayarı; havuza sızmaması db katmanında garanti edilir)
#   oracle -> DBMS_SQL.PARSE (EXPLAIN PLAN, PLAN_TABLE'a yazdığı için kullanılmaz)
_COMPILE_ONLY = {"tsql": "showplan", "oracle": "parse"}
_EXPLAINABLE = (exp.Select, exp.Union, exp.Intersect, exp.Except, exp.Insert, exp.Update, exp.Delete, exp.Merge)
HIDDEN_TEXT = "[METİN GİZLENDİ]"
_CATALOG_TTL_S = 60
_BROWSE_LIMIT = 500
_PROFILE_MAX_COLUMNS = 300
_RETRY_WITHIN_S = 5                       # profile_table: yalnızca hızlı düşen sorgu PII kolonları olmadan yinelenir
_SHOWPLAN_TOKEN = re.compile(r"<(?:RelOp|StmtSimple)\b[^>]*>|</RelOp>")
_XML_ATTR = re.compile(r'(\w+)="([^"]*)"')


def summarize_showplan(xml: str, max_lines: int = 80) -> list[str]:
    """SQL Server SHOWPLAN_XML çıktısından yalnızca operatör ağacını çıkarır.

    Tahmini satır sayıları ve maliyetler BİLEREK alınmaz: istatistik histogramından gelirler ve
    literal'li bir koşulun kaç satır tuttuğunu (değer yoklama) ele verebilirler."""
    lines: list[str] = []
    depth = 0
    for m in _SHOWPLAN_TOKEN.finditer(xml):
        tok = m.group(0)
        if tok.startswith("</"):
            depth = max(0, depth - 1)
            continue
        attrs = dict(_XML_ATTR.findall(tok))
        if tok.startswith("<StmtSimple"):
            depth = 0
            label = attrs.get("StatementType", "?")
        else:
            phys, logical = attrs.get("PhysicalOp", "?"), attrs.get("LogicalOp", "")
            label = phys if logical in ("", phys) else f"{phys} ({logical})"
        if len(lines) < max_lines:
            lines.append("  " * depth + label)
        if tok.startswith("<RelOp") and not tok.endswith("/>"):
            depth += 1
        elif tok.startswith("<StmtSimple"):
            depth = 1
    return lines


# EXPLAIN çıktısındaki tahminler (#33). Satır tahmini istatistik histogramından gelir; literal'li bir
# koşulun kaç satır tuttuğunu, yani değerin tabloda olup olmadığını ele verebilir.
#   Tablo biçimli planlarda atılan kolonlar (küçük harf): MySQL EXPLAIN, Snowflake EXPLAIN
_PLAN_ESTIMATE_COLUMNS = {"rows", "filtered", "cost", "partitionsassigned", "partitionstotal", "bytesassigned"}
#   Metin planlarda: PostgreSQL / MySQL TREE "(cost=0.00..1.25 rows=1 width=8)", Trino "Estimates: {...}"
_PLAN_COST_GROUP = re.compile(r"\s*\((?:cost|actual)\b[^()]*\)", re.I)
_PLAN_TRINO_ESTIMATES = re.compile(r"\s*Estimates:\s*\{[^}]*\}", re.I)
#   Kalan "anahtar=sayı" / "anahtar": sayı biçimleri (özel validate_prefix, JSON planlar): sayı '?' olur
_PLAN_NUMERIC_KEY = re.compile(
    r'(?i)("?\b[a-z_]*(?:rows|cost|width|filtered|loops|time|bytes|partitions|memory|cpu|network)[a-z_]*"?'
    r'\s*[=:]\s*"?)-?\d+(?:\.\d+)?(?:e[+-]?\d+)?(?:\.\.\d+(?:\.\d+)?)?')


def scrub_plan(cols: list[str] | None, rows: list[tuple], max_lines: int = 80) -> list[str]:
    """EXPLAIN sonucunu satır listesine çevirir; satır tahminlerini, maliyetleri ve bölüm budama
    sayılarını çıkarır. Operatör ağacı (Seq Scan, Hash Join ...) ve ajanın kendi yazdığı koşullar kalır."""
    drop = {i for i, c in enumerate(cols or []) if str(c).lower() in _PLAN_ESTIMATE_COLUMNS}
    lines: list[str] = []
    for r in rows:
        # Trino/PostgreSQL planı tek hücrede çok satırlı metin olabilir
        cells = " | ".join(str(x) for i, x in enumerate(r) if i not in drop)
        for line in cells.splitlines():
            line = _PLAN_TRINO_ESTIMATES.sub("", _PLAN_COST_GROUP.sub("", line))
            lines.append(_PLAN_NUMERIC_KEY.sub(r"\1?", line))
            if len(lines) >= max_lines:
                return lines
    return lines


def unique_columns(cols: list[str]) -> list[str]:
    """Sonuç sözlüğünde değer kaybolmasın diye aynı adlı (n, n_2) ve adsız (kolon_1) kolonları ayırır (#60).

    PostgreSQL adsız sayımların hepsine `count` der, SQL Server boş ad döndürür. Sıra korunur; sorguda
    zaten geçen bir ad üretilmez."""
    names = [str(c or "") or f"kolon_{i}" for i, c in enumerate(cols, 1)]
    taken, seen, out = set(names), set(), []
    for n in names:
        if n in seen:
            n = numbered_key(n, taken)
            taken.add(n)
        seen.add(n)
        out.append(n)
    return out


def hidden_count_alias(tree: exp.Expression) -> str:
    """run_check_min_rows'un eklediği gizli sayaç kolonları için ad öneki (sonuna sıra no eklenir).

    Harfle başlar ve yalnızca küçük harf/rakam/_ içerir: tırnaksız ad olarak bütün lehçelerde geçerlidir
    (Oracle tırnaksız adın harfle başlamasını ister, #31). Sorgudaki hiçbir adla çakışmaz."""
    used = {i.name.lower() for i in tree.find_all(exp.Identifier) if i.name}
    n, tag = 0, "dwh_guard_cnt"
    while any(u.startswith(tag) for u in used):
        n += 1
        tag = f"dwh_guard{n}_cnt"
    return tag


def suppress_free_text(v: Any, literals: set[str]) -> Any:
    """run_check sonucundaki DB kaynaklı metni gizler — dizi/map/row içindekiler dahil
    (Trino: MAX(ARRAY[sehir]), MAX(split(...)) gibi). Sayı, tarih ve SQL'de ajanın
    kendi yazdığı literal'ler korunur."""
    if isinstance(v, str):
        if v in literals or _DATEISH.match(v) or _NUMERIC.match(v):
            return v
        return HIDDEN_TEXT
    if isinstance(v, dict):   # Trino MAP: anahtarlar da veri olabilir -> [anahtar, değer] çiftleri
        return [[suppress_free_text(to_jsonable(k), literals), suppress_free_text(to_jsonable(x), literals)]
                for k, x in v.items()]
    if isinstance(v, (list, tuple)):   # ARRAY, ROW
        return [suppress_free_text(x, literals) for x in v]
    return v


@dataclass
class Toolset:
    """Aynı `call()` hattından geçen araçlar. `mcp`: ajanın gördüğü; `web`: yalnızca danışman çalışma alanının kullandığı."""
    mcp: dict[str, Callable[..., dict]] = field(default_factory=dict)
    web: dict[str, Callable[..., dict]] = field(default_factory=dict)
    allowed_schemas: Callable[[], list[str] | None] = lambda: None
    connections: Callable[[], list[dict]] | None = None     # çoklu kurulum: danışmanın görebildiği bağlantılar
    close: Callable[[], None] = lambda: None                 # DB havuzunu kapatır


def effective_schemas(configured: Iterable[str], granted: Iterable[str] | None) -> list[str] | None:
    """None = sınırsız (config'te allowed_schemas yok, danışman kısıtı yok).
    Liste = yalnızca bu şemalar; danışman kısıtı varsa kesişim BOŞ olabilir ve o zaman hiçbir şema izinli değildir
    (boş liste "sınırsız" sayılmaz)."""
    configured = list(configured)
    if granted is None:
        return configured or None
    return [s for s in granted if not configured or s in configured]


def build_server(cfg: Config, db: Database | None = None, audit: AuditLog | None = None,
                 risk: RiskMonitor | None = None, findings: FindingStore | None = None) -> MCPServer:
    instructions, managed = INSTRUCTIONS, None
    if cfg.connections is None:
        toolset = build_tools(cfg, db, audit, risk, findings)
    else:
        from .connections import INSTRUCTIONS as MULTI, ConnectionHub
        audit = audit or _audit_log(cfg)
        hub = ConnectionHub(cfg, audit, risk, findings)
        toolset = hub.toolset
        if cfg.managed_file:
            from .managed import ManagedSource
            managed = ManagedSource(cfg, hub, audit)
        instructions = MULTI + INSTRUCTIONS
    server = MCPServer("dwh-guard", instructions=instructions, version="0.2.0")
    for fn in toolset.mcp.values():
        server.add_tool(fn)
    server.toolset = toolset              # build_http_app çalışma alanını aynı araçlarla kurar
    server.managed = managed
    return server


def _audit_log(cfg: Config) -> AuditLog:
    return AuditLog(cfg.audit_log, cfg.audit_include_results, max_bytes=cfg.audit_max_bytes, backup_count=cfg.audit_backup_count)


class CallPipeline:
    """Her araç çağrısının geçtiği tek hat: risk kısıtlaması -> araç -> hata temizliği -> maskeleme -> denetim kaydı -> risk."""

    def __init__(self, audit: AuditLog, risk: RiskMonitor, schema_names: Iterable[str] = ()):
        self.audit, self.risk, self.schema_names = audit, risk, set(schema_names)

    def __call__(self, tool: str, args: dict, fn: Callable[[], dict], sql_for_errors: str = "",
                 logged: Callable[[dict], dict] = lambda r: r) -> dict:
        """logged: başarılı sonucun denetim kaydına yazılacak hâli (uzun listelerde yalnızca sayısı)."""
        left = self.risk.throttle_remaining(tool)
        if left:
            # Çok-turlu çıkarım şüphesi (risk.action: throttle): veri araçları geçici olarak kapalı.
            # Durdurulan çağrı çalıştırılmaz ve yeni risk sayımı üretmez.
            result = {"durum": "REDDEDILDI",
                      "neden": f"{THROTTLE_REASON}: art arda daraltıcı / yoklayıcı sorgular tespit edildi; "
                               f"veri araçları {left} sn sonra yeniden açılacak. Tekil kayıt aramak yerine "
                               "toplu kontrollerle devam edin."}
            self.audit.write("tool_call", tool=tool, args=args, status="rejected", reason=result["neden"],
                             masked_items=0, duration_ms=0.0, throttled=True, result=result)
            return result
        with Timer() as t:
            try:
                result = fn()
                status = "ok"
                reason = None
            except GuardViolation as e:
                result = {"durum": "REDDEDILDI", "neden": str(e)}
                if e.pii_column:
                    result["izinli_kullanim"] = allowed_pii_uses(e.pii_column)
                status, reason = "rejected", str(e)
            except LookupError as e:
                result = {"durum": "HATA", "hata": str(e)}
                status, reason = "error", str(e)
            except Exception as e:  # DB hataları: mesaj temizlenir
                msg = sanitize_error(e, sql_for_errors, self.schema_names)
                result = {"durum": "HATA", "hata": msg}
                status, reason = "error", msg
        result, masked = mask_value(result)
        self.audit.write("tool_call", tool=tool, args=args, status=status, reason=reason,
                         masked_items=masked, duration_ms=t.ms, result=logged(result) if status == "ok" else result)
        try:
            self.risk.observe(tool, status, reason, args.get("sql") if tool == "run_check" else None)
        except Exception as e:  # tespit katmanındaki bir hata aracı bozmasın; kayda düşsün
            self.audit.write("risk_error", tool=tool, error=type(e).__name__)
        return result


def build_tools(cfg: Config, db: Database | None = None, audit: AuditLog | None = None,
                risk: RiskMonitor | None = None, findings: FindingStore | None = None) -> Toolset:
    db = db or Database(
        cfg.db_url, cfg.session_init_sql, cfg.connect_args,
        pool_size=cfg.pool_size, max_overflow=cfg.max_overflow, pool_timeout=cfg.pool_timeout,
        query_timeout_s=cfg.query_timeout_s,
    )
    audit = audit or _audit_log(cfg)
    risk = risk or RiskMonitor(cfg.risk, audit, cfg.dialect, cfg.default_schema)
    findings = findings or FindingStore(cfg.findings_path or str(Path(cfg.audit_log).with_name("findings.jsonl")))
    # Şemasız sorguda DB hatası varsayılan şemayı da yazar; bu adlar veri değildir, gizlenmesin.
    call = CallPipeline(audit, risk, {s for s in (cfg.default_schema, *cfg.allowed_schemas) if s})
    guard = SqlGuard(cfg.dialect, cfg.pii_patterns, cfg.pii_columns, cfg.allowed_schemas, cfg.default_schema,
                     cfg.allowed_catalogs, cfg.allowed_qualified_functions, cfg.allowed_functions)
    toolset = Toolset(close=lambda: db.engine.dispose())

    def tool(fn: Callable[..., dict]) -> Callable[..., dict]:
        toolset.mcp[fn.__name__] = fn
        return fn

    def web_tool(fn: Callable[..., dict]) -> Callable[..., dict]:
        toolset.web[fn.__name__] = fn
        return fn

    def effective_allowed_schemas() -> list[str] | None:
        return effective_schemas(cfg.allowed_schemas, CLIENT_SCHEMAS.get())

    toolset.allowed_schemas = effective_allowed_schemas

    # ---------- ortak yardımcılar ----------
    def resolve_schema(schema: str | None) -> str | None:
        s = (schema or cfg.default_schema or "")
        allowed = effective_allowed_schemas()
        if allowed is not None and s.lower() not in allowed:
            raise GuardViolation(f"Şema izinli değil: {s or '(boş)'} — izinli: {allowed}")
        return s or None

    def get_columns(schema: str | None, table: str) -> list[dict]:
        insp = db.inspector()
        names = set(insp.get_table_names(schema=schema)) | set(insp.get_view_names(schema=schema))
        if table not in names:
            raise LookupError(f"Tablo/view bulunamadı: {schema}.{table}")
        return insp.get_columns(table, schema=schema)

    def column_rows(s: str | None) -> list[tuple]:
        """Şemadaki bütün kolonlar: (tablo, kolon, tip)."""
        def _via_inspector() -> list[tuple]:
            insp = db.inspector()
            acc: list[tuple] = []
            for t in insp.get_table_names(schema=s) + insp.get_view_names(schema=s):
                acc += [(t, c["name"], str(c["type"])) for c in insp.get_columns(t, schema=s)]
            return acc

        if cfg.dialect in ("sqlite", "oracle"):
            return _via_inspector()
        try:
            # Büyük/küçük harf duyarsız: allowed_schemas ve RBAC zaten küçük harfle karşılaştırır;
            # Snowflake/MSSQL/tırnaklı PostgreSQL şemaları büyük harfli saklanabilir.
            params: dict[str, Any] = {"s": s.lower() if s else s}
            where = "lower(table_schema) = :s"
            if len(cfg.allowed_catalogs) == 1 and cfg.dialect == "trino":
                where += " AND lower(table_catalog) = :c"
                params["c"] = cfg.allowed_catalogs[0]
            return db.query(
                f"SELECT table_name, column_name, data_type FROM information_schema.columns "
                f"WHERE {where} ORDER BY table_name, ordinal_position", params, 200000)[1]
        except Exception:
            return _via_inspector()

    def find_column(schema: str | None, table: str, column: str) -> dict:
        for c in get_columns(schema, table):
            if c["name"] == column:
                return c
        raise LookupError(f"Kolon bulunamadı: {schema}.{table}.{column}")

    def tbl(schema: str | None, table: str) -> exp.Table:
        # Ad tırnak içinde yazılır; Oracle'da gerçek (büyük harfli) yazımına çevrilir
        return exp.table_(db.denormalize(table), db=db.denormalize(schema), quoted=True)

    def col(column: str) -> exp.Column:
        return exp.column(db.denormalize(column), quoted=True)

    def run_built(select: exp.Select, max_rows: int) -> tuple[list[str], list[tuple]]:
        return db.execute(to_sql(select, cfg.dialect), max_rows)

    # ---------- keşif araçları ----------
    @tool
    def list_schemas() -> dict:
        """İzinli şemaları listeler."""
        def fn():
            names = db.inspector().get_schema_names()
            allowed = effective_allowed_schemas()
            if allowed is not None:
                names = [n for n in names if n.lower() in allowed]
            return {"semalar": names}
        return call("list_schemas", {}, fn)

    @tool
    def list_tables(schema: str | None = None) -> dict:
        """Şemadaki tablo ve view adlarını listeler."""
        def fn():
            s = resolve_schema(schema)
            insp = db.inspector()
            return {"sema": s, "tablolar": insp.get_table_names(schema=s), "viewler": insp.get_view_names(schema=s)}
        return call("list_tables", {"schema": schema}, fn)

    @tool
    def describe_table(table: str, schema: str | None = None) -> dict:
        """Kolonlar (ad, tip, nullable, pii), birincil ve yabancı anahtarlar. Veri dönmez."""
        def fn():
            s = resolve_schema(schema)
            cols = get_columns(s, table)
            insp = db.inspector()
            try:
                pk = insp.get_pk_constraint(table, schema=s).get("constrained_columns", [])
            except Exception:
                pk = []
            try:
                fks = [{"kolonlar": f["constrained_columns"],
                        "referans": f"{f.get('referred_schema') or s}.{f['referred_table']}",
                        "referans_kolonlar": f["referred_columns"]}
                       for f in insp.get_foreign_keys(table, schema=s)]
            except Exception:
                fks = []
            return {
                "tablo": f"{s}.{table}",
                "kolonlar": [{"ad": c["name"], "tip": str(c["type"]), "nullable": c.get("nullable"),
                              "pii": guard.is_pii_column(s, table, c["name"])} for c in cols],
                "birincil_anahtar": pk,
                "yabanci_anahtarlar": fks,
            }
        return call("describe_table", {"schema": schema, "table": table}, fn)

    @tool
    def list_columns(schema: str | None = None, contains: str | None = None, only_pii: bool = False,
                     limit: int = 2000) -> dict:
        """Şemadaki TÜM tabloların kolonlarını tek seferde listeler (tablo, kolon, tip, pii).
        contains: kolon ya da tablo adında geçen metin (büyük/küçük harf duyarsız). Veri dönmez."""
        def fn():
            s = resolve_schema(schema)
            lim = max(1, min(int(limit), 10000))
            rows = column_rows(s)
            out = []
            needle = (contains or "").lower()
            for t, c, ty in rows:
                if needle and needle not in t.lower() and needle not in c.lower():
                    continue
                pii = guard.is_pii_column(s, t, c)
                if only_pii and not pii:
                    continue
                out.append({"tablo": t, "kolon": c, "tip": str(ty), "pii": pii})
            return {"sema": s, "toplam": len(out), "kesildi": len(out) > lim, "kolonlar": out[:lim]}
        return call("list_columns", {"schema": schema, "contains": contains, "only_pii": only_pii}, fn)

    @tool
    def get_view_definition(view: str, schema: str | None = None) -> dict:
        """View'ın SQL tanımını döner (içindeki kişisel veri desenleri maskelenir)."""
        def fn():
            s = resolve_schema(schema)
            insp = db.inspector()
            if view not in insp.get_view_names(schema=s):
                raise LookupError(f"View bulunamadı: {s}.{view}")
            return {"view": f"{s}.{view}", "tanim": insp.get_view_definition(view, schema=s)}
        return call("get_view_definition", {"schema": schema, "view": view}, fn)

    # ---------- profil araçları ----------
    @tool
    def profile_column(table: str, column: str, schema: str | None = None) -> dict:
        """Kolon profili: satır/dolu/farklı değer sayısı, NULL oranı; metin için uzunluklar;
        PII olmayan sayısal/tarih kolonlar için min/max/ortalama. Örnek değer DÖNMEZ."""
        def fn():
            s = resolve_schema(schema)
            info = find_column(s, table, column)
            fam = type_family(info["type"])
            pii = guard.is_pii_column(s, table, column)
            c = col(column)

            def avg(e: exp.Expression, integer: bool) -> exp.Expression:
                # T-SQL AVG(tamsayı) tamsayı döndürür, ondalığı atar (#62). DECIMAL/FLOAT olduğu gibi kalır.
                return exp.Avg(this=exp.cast(e, "double") if integer and cfg.dialect == "tsql" else e)

            exprs = [
                exp.Count(this=exp.Star()).as_("satir_sayisi"),
                exp.Count(this=c.copy()).as_("dolu_sayisi"),
                exp.Count(this=exp.Distinct(expressions=[c.copy()])).as_("farkli_deger_sayisi"),
            ]
            if fam == "string":
                exprs += [exp.Min(this=exp.Length(this=c.copy())).as_("min_uzunluk"),
                          exp.Max(this=exp.Length(this=c.copy())).as_("max_uzunluk"),
                          avg(exp.Length(this=c.copy()), True).as_("ort_uzunluk")]
            elif fam in ("numeric", "temporal") and not pii:
                exprs += [exp.Min(this=c.copy()).as_("min_deger"), exp.Max(this=c.copy()).as_("max_deger")]
                if fam == "numeric":
                    exprs.append(avg(c.copy(), isinstance(info["type"], sqltypes.Integer)).as_("ortalama"))
            cols, rows = run_built(exp.select(*exprs).from_(tbl(s, table)), 1)
            out = {k: to_jsonable(v) for k, v in zip(cols, rows[0])}
            n = out.get("satir_sayisi") or 0
            out["null_orani"] = round(1 - (out.get("dolu_sayisi") or 0) / n, 4) if n else None
            if isinstance(out.get("ort_uzunluk"), float):
                out["ort_uzunluk"] = round(out["ort_uzunluk"], 2)
            return {"kolon": f"{s}.{table}.{column}", "tip": str(info["type"]), "aile": fam, "pii": pii,
                    "profil": out}
        return call("profile_column", {"schema": schema, "table": table, "column": column}, fn)

    @tool
    def value_distribution(table: str, column: str, schema: str | None = None, top_n: int = 20) -> dict:
        """PII OLMAYAN, düşük kardinaliteli bir kolonun değer dağılımı (en sık top_n değer).
        k-anonimlik: k'dan az satırı olan gruplar tek tek gösterilmez, toplu sayılır."""
        def fn():
            s = resolve_schema(schema)
            find_column(s, table, column)
            if guard.is_pii_column(s, table, column):
                raise GuardViolation(f"'{column}' PII kolonu; değer dağılımı verilemez. profile_column kullanın.")
            n = max(1, min(int(top_n), cfg.max_top_n))
            c = col(column)
            _, rows = run_built(exp.select(exp.Count(this=exp.Distinct(expressions=[c.copy()])))
                                .from_(tbl(s, table)), 1)
            distinct = int(rows[0][0] or 0)
            if distinct > cfg.max_distinct_for_distribution:
                raise GuardViolation(
                    f"Kolonda {distinct} farklı değer var (sınır {cfg.max_distinct_for_distribution}); "
                    "yüksek kardinaliteli kolonlar tanımlayıcı olabilir, dağılım verilmez.")
            q = (exp.select(c.copy().as_("deger"), exp.Count(this=exp.Star()).as_("adet"))
                 .from_(tbl(s, table)).group_by(c.copy())
                 .order_by(exp.Ordered(this=exp.column("adet"), desc=True)))
            _, rows = run_built(q, max(distinct, 1) + 1)
            k = cfg.k_anonymity
            shown, sup_groups, sup_rows = [], 0, 0
            for val, cnt in rows:
                cnt = int(cnt)
                if cnt < k:
                    sup_groups += 1
                    sup_rows += cnt
                elif len(shown) < n:
                    shown.append({"deger": to_jsonable(val), "adet": cnt})
                else:
                    sup_groups += 1
                    sup_rows += cnt
            return {"kolon": f"{s}.{table}.{column}", "farkli_deger_sayisi": distinct, "k": k,
                    "dagilim": shown,
                    "gizlenen_veya_kalan": {"grup_sayisi": sup_groups, "satir_sayisi": sup_rows}}
        return call("value_distribution",
                    {"schema": schema, "table": table, "column": column, "top_n": top_n}, fn)

    # ---------- kontrol araçları ----------
    @tool
    def run_check(sql: str, purpose: str = "", record_as: str = "") -> dict:
        """Tek satırlık TOPLU sonuç döndüren bir SELECT çalıştırır (veri kalitesi / mutabakat
        kontrolleri). Kurallar sunucu talimatlarında. purpose: kontrolün amacı (denetim kaydına yazılır).
        record_as: verilirse başarılı sonuç bu adla DQ bulgu defterine kaydedilir (ör. "musteri tckn tekrar")."""
        result = _run_check(sql, purpose)
        if record_as and result.get("durum") == "OK":
            try:
                name = clean_name(record_as)
                tables = guard.check(sql).tables
                rec = findings.add(name=name, sql=sql, dialect=cfg.dialect, tables=tables,
                                   result=result.get("sonuc", {}), client=CLIENT.get(), purpose=purpose)
                result["bulgu"] = {"id": rec["id"], "ad": rec["ad"], "kaydedildi": True}
                audit.write("finding_recorded", tool="run_check", finding_id=rec["id"], name=rec["ad"],
                            tables=rec["tablolar"])
            except (ValueError, GuardViolation) as e:
                result["bulgu"] = {"kaydedildi": False, "neden": str(e)}
        return result

    def _run_check(sql: str, purpose: str) -> dict:
        def fn():
            g = guard.check(sql)
            if CLIENT_SCHEMAS.get() is not None and g.tree is not None:
                guard.check_tables(g.tree, set(effective_allowed_schemas() or []))
                # Oracle: token şemalarıyla yapılan denetim şemasız adları niteleyebilir; çalıştırılan
                # SQL denetlenen ağaçtan üretilsin.
                g.sql = to_sql(g.tree, cfg.dialect)
            exec_sql = g.sql
            hidden: list[str] = []
            if cfg.run_check_min_rows > 0 and g.has_value_aggs and g.tree is not None:
                # Her değer agregatının KENDİ katkı veren satır sayısı ölçülür (yalnızca en dış
                # COUNT(*) değil): FILTER, CASE ile seçim, skaler alt sorgu ve NULL dolgusu atlatmaları.
                guard.check_conditional_value_aggs(g.tree)
                checked = g.tree.copy()
                counts = guard.value_agg_row_counts(checked)
                tag = hidden_count_alias(checked)
                for i, cnt in enumerate(counts):
                    hidden.append(f"{tag}{i}")
                    checked.append("expressions", cnt.as_(hidden[-1]))
                exec_sql = to_sql(checked, cfg.dialect)
            cols, rows = db.execute(exec_sql, 1)
            row = rows[0] if rows else tuple(None for _ in cols)
            pairs = list(zip(cols, row))
            if hidden:
                # Gizli sayaçlar projeksiyonun SONUNA eklendi: ada göre değil konuma göre ayrılır
                # (Oracle/Snowflake tırnaksız adı büyük harfle döndürür; kullanıcı aynı adı kullanabilir).
                user_pairs, cnt_pairs = pairs[:-len(hidden)], pairs[-len(hidden):]
                cnt_vals = [int(v or 0) for _, v in cnt_pairs]
                if (len(pairs) != len(g.tree.expressions) + len(hidden)
                        or [str(k).lower() for k, _ in cnt_pairs] != hidden
                        or min(cnt_vals) < cfg.run_check_min_rows):
                    raise GuardViolation(
                        f"Bir değer agregatı {cfg.run_check_min_rows} satırdan az kayıttan hesaplandı "
                        "(k-anonimlik); değer agregatları gizlendi."
                    )
                pairs = user_pairs
            names = unique_columns([k for k, _ in pairs])
            out = {n: suppress_free_text(to_jsonable(v), g.string_literals) for n, (_, v) in zip(names, pairs)}
            res = {"durum": "OK", "sonuc": out, "calistirilan_sql": g.sql}
            if names != [k for k, _ in pairs]:
                res["kolon_notu"] = ("Aynı adlı ya da adsız sonuç kolonları SELECT sırasıyla şöyle adlandırıldı: "
                                     f"{', '.join(names)}. Her kolona AS ile ayrı bir ad verin.")
            return res
        return call("run_check", {"sql": sql, "purpose": purpose}, fn, sql_for_errors=sql)

    # ---------- hafıza ve kalıp araçları ----------
    @tool
    def list_findings(name: str | None = None, table: str | None = None, limit: int = 20) -> dict:
        """DQ bulgu defterindeki önceki kontrol sonuçlarını en yeniden eskiye döndürür (hafıza).
        Aynı ad ve aynı tablolarla önceki bir kayıt varsa sonucu (onceki) ve sayısal değişim (degisim) eklenir.
        name: bulgu adında geçen metin; table: tablo adı (ör. musteri ya da main.musteri)."""
        def fn():
            return findings.list(name=name, table=table, allowed_schemas=effective_allowed_schemas(),
                                 limit=limit)
        return call("list_findings", {"name": name, "table": table, "limit": limit}, fn)

    @tool
    def find_dq_pattern(query: str, top_k: int = 3) -> dict:
        """run_check uyumlu veri kalitesi SQL kalıplarını arar (RAG): doluluk, tekrar, kopya satır,
        biçim/uzunluk, yetim kayıt, aralık dışı değer, tarih tutarlılığı, geçersiz kod, mutabakat, OK/HATA.
        Kalıplar demo şemasını kullanır; tablo/kolon adlarını kendi tablonuza göre değiştirin."""
        def fn():
            hits = default_index().search(query, top_k)
            return {"kaliplar": [{"no": p.no, "baslik": p.baslik, "aciklama": p.aciklama, "sql": p.sql,
                                  "skor": score} for p, score in hits],
                    "not": "Kalıbı uyarlayıp run_check ile çalıştırın; önce validate_sql ile deneyebilirsiniz."}
        return call("find_dq_pattern", {"query": query, "top_k": top_k}, fn)

    @tool
    def validate_sql(sql: str) -> dict:
        """SQL'i ÇALIŞTIRMADAN doğrular: sözdizimi, derleme (tablo/kolon var mı; EXPLAIN,
        SQL Server'da SHOWPLAN, Oracle'da DBMS_SQL.PARSE) ve run_check kurallarına uygunluk.
        ETL/DML SQL'i yazarken kullanın."""
        def fn():
            try:
                stmts = [x for x in sqlglot.parse(sql, read=cfg.dialect) if x is not None]
            except sqlglot.errors.ParseError as e:
                return {"sozdizimi": "HATA", "hata": str(e).splitlines()[0]}
            if len(stmts) != 1:
                raise GuardViolation("Tam olarak bir SQL ifadesi gönderilmeli.")
            tree = stmts[0]
            guard.check_explain_safety(tree)
            if CLIENT_SCHEMAS.get() is not None:
                guard.check_tables(tree, set(effective_allowed_schemas() or []))
            out: dict[str, Any] = {"sozdizimi": "OK", "ifade_turu": type(tree).__name__}
            try:
                guard.check(sql)
                out["run_check_uyumlu"] = True
            except GuardViolation as e:
                out["run_check_uyumlu"] = False
                out["run_check_nedeni"] = str(e)
                if e.pii_column:
                    out["izinli_kullanim"] = allowed_pii_uses(e.pii_column)
            prefix = cfg.validate_prefix or _EXPLAIN_PREFIX.get(cfg.dialect)
            # validate_prefix verilmişse eski davranış: önek + ifade (kullanıcının bilinçli seçimi)
            mode = None if prefix else _COMPILE_ONLY.get(cfg.dialect)
            create_as_select = isinstance(tree, exp.Create) and isinstance(tree.expression, exp.Select)
            if prefix is None and mode is None:
                out["derleme"] = f"{cfg.dialect} için EXPLAIN desteklenmiyor (prototip)."
            elif not isinstance(tree, _EXPLAINABLE) and not create_as_select:
                out["derleme"] = f"{type(tree).__name__} türü EXPLAIN ile doğrulanmaz."
            elif mode is None:
                try:
                    cols, rows = db.execute(prefix + to_sql(tree, cfg.dialect), 200)
                    out["derleme"] = "OK"
                    out["plan"] = scrub_plan(cols, rows)
                except Exception as e:
                    out["derleme"] = "HATA"
                    out["hata"] = sanitize_error(e, sql, call.schema_names)
            else:
                # SQL Server / Oracle: DDL bu yollara HİÇ gönderilmez (Oracle'da DBMS_SQL.PARSE DDL'i
                # ayrıştırırken çalıştırır). CREATE ... AS SELECT için yalnızca içteki sorgu derlenir.
                target = tree.expression if create_as_select else tree
                stmt = to_sql(target, cfg.dialect)
                if mode == "showplan" and isinstance(target, exp.Merge):
                    stmt += ";"   # SQL Server MERGE'ü noktalı virgülsüz derlemez (Msg 10713)
                try:
                    if mode == "showplan":
                        _, rows = db.showplan_tsql(stmt)
                        out["plan"] = summarize_showplan(" ".join(str(x) for r in rows for x in r))
                        out["derleme_yontemi"] = "SET SHOWPLAN_XML (tahmini plan; ifade çalıştırılmadı)"
                    else:
                        db.parse_only_oracle(stmt)
                        out["plan"] = []
                        out["derleme_yontemi"] = ("DBMS_SQL.PARSE (yalnızca ayrıştırma; plan üretilmez, "
                                                  "PLAN_TABLE'a yazılmaz)")
                    out["derleme"] = "OK"
                    if create_as_select:
                        out["derleme_notu"] = "CREATE çalıştırılmadı; yalnızca içteki SELECT derlendi."
                except Exception as e:
                    out["derleme"] = "HATA"
                    out["hata"] = sanitize_error(e, sql, call.schema_names)
            if out.get("plan") and (reason := guard.plan_probe_reason(tree)):
                out["plan"] = []
                out["plan_notu"] = reason
            return out
        return call("validate_sql", {"sql": sql}, fn, sql_for_errors=sql)

    # ---------- yalnızca çalışma alanı ----------
    catalog: dict[str | None, tuple[float, list[tuple], set[str]]] = {}

    @web_tool
    def browse_tables(schema: str | None = None, contains: str = "") -> dict:
        """Tablo ve view listesi (kolon sayısıyla). contains: tablo ya da kolon adında aranan metin. Veri dönmez."""
        def fn():
            s = resolve_schema(schema)
            now = time.monotonic()
            if s not in catalog or now - catalog[s][0] > _CATALOG_TTL_S:     # her tuşta katalog yeniden okunmasın
                catalog[s] = (now, column_rows(s), set(db.inspector().get_view_names(schema=s)))
            _, rows, views = catalog[s]
            needle, found = fold(contains).strip(), {}
            for t, c, _ in rows:
                item = found.setdefault(t, {"ad": t, "tur": "view" if t in views else "tablo", "kolon": 0, "eslesen": []})
                item["kolon"] += 1
                if needle and needle in fold(c):
                    item["eslesen"].append(c)
            out = [x for x in found.values() if not needle or x["eslesen"] or needle in fold(x["ad"])]
            return {"sema": s, "toplam": len(out), "kesildi": len(out) > _BROWSE_LIMIT,
                    "tablolar": [{**x, "eslesen": x["eslesen"][:5]} for x in out[:_BROWSE_LIMIT]]}
        return call("browse_tables", {"schema": schema, "contains": contains}, fn,
                    logged=lambda r: {"toplam": r["toplam"]})

    @web_tool
    def profile_table(table: str, schema: str | None = None) -> dict:
        """Tablonun satır sayısı ve her kolonun boş oranı (tek sorgu). Kolon değeri dönmez."""
        def fn():
            s = resolve_schema(schema)
            cols = get_columns(s, table)
            if len(cols) > _PROFILE_MAX_COLUMNS:
                raise GuardViolation(f"Tabloda {len(cols)} kolon var (sınır {_PROFILE_MAX_COLUMNS}); kolonları tek tek profilleyin.")

            def count(cs):
                # COUNT(kolon) değil: LOB/TEXT kolonunda SQL Server ve Oracle COUNT(kolon)'u kabul etmez
                filled = [exp.Count(this=exp.Case().when(exp.Not(this=exp.Is(this=col(c["name"]), expression=exp.Null())), "1"))
                          .as_(f"k{i}") for i, c in enumerate(cs)]
                return run_built(exp.select(exp.Count(this=exp.Star()).as_("n"), *filled).from_(tbl(s, table)), 1)[1][0]

            skipped, started = [], time.monotonic()
            try:
                row = count(cols)
            except Exception:
                # Önerilen kurulumda DB kullanıcısının PII kolonuna yetkisi yoktur; tek yetkisiz kolon bütün sorguyu düşürür.
                # Yetki hatası hemen gelir: geç gelen hata (zaman aşımı) büyük tabloyu ikinci kez taratmasın.
                skipped = [c["name"] for c in cols if guard.is_pii_column(s, table, c["name"])]
                if not skipped or time.monotonic() - started > _RETRY_WITHIN_S:
                    raise
                cols = [c for c in cols if c["name"] not in skipped]
                row = count(cols)
            n = int(row[0] or 0)
            return {"tablo": f"{s}.{table}", "satir_sayisi": n, "okunamayan": skipped, "bos_orani": {
                c["name"]: round(1 - int(v or 0) / n, 4) if n else None for c, v in zip(cols, row[1:])}}
        return call("profile_table", {"schema": schema, "table": table}, fn)

    @web_tool
    def findings_history(query: str = "", trend: str = "") -> dict:
        """Bulgu defterinin ölçüm geçmişiyle görünümü (dq_report.findings_view); yalnızca izinli şemalardaki bulgular."""
        def fn():
            return findings_view(findings.history(effective_allowed_schemas()), cfg.dialect, query=query, trend=trend)
        return call("findings_history", {"query": query, "trend": trend}, fn,
                    logged=lambda r: {"toplam": r["toplam"]})

    return toolset


# ---------- HTTP: Sağlık ucu (Bearer doğrulama: web.py) ----------
class HealthEndpoint:
    """GET /health için salt-durum ASGI sarmalayıcı (kimlik bilgisi/metadata sızdırmaz)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path") == "/health" and scope.get("method") == "GET":
            body = json.dumps({"status": "ok"}).encode()
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


def build_http_app(cfg: Config, server: MCPServer, audit: AuditLog, host: str, insecure_no_auth: bool = False,
                   access: AccessTable | None = None):
    from mcp.server.transport_security import TransportSecuritySettings

    if cfg.allowed_hosts:
        ts = TransportSecuritySettings(enable_dns_rebinding_protection=True,
                                       allowed_hosts=cfg.allowed_hosts, allowed_origins=[])
    else:
        print("UYARI: http.allowed_hosts boş; DNS rebinding koruması kapalı. "
              "Üretim ortamında sunucu host adını http.allowed_hosts içine ekleyin.", file=sys.stderr)
        ts = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    app = server.streamable_http_app(stateless_http=True, json_response=True, transport_security=ts, host=host)
    if insecure_no_auth:
        if cfg.workspace_enabled:
            raise SystemExit("workspace.enabled, --insecure-no-auth ile kullanılamaz: danışman token'ıyla girilir.")
        return HealthEndpoint(app)
    if access is None:
        access = server.managed.access if server.managed else AccessTable(cfg.access)
    if not access and not cfg.managed_file:          # yönetim uygulaması açıksa ilk danışman sonradan eklenebilir
        raise SystemExit("HTTP modunda en az bir token gerekli (http.tokens). Yerel deneme için --insecure-no-auth.")
    mcp_app = BearerAuth(app, access, audit, rate_limit=cfg.auth_rate_limit, rate_window_s=cfg.auth_rate_window_s)
    if not cfg.workspace_enabled:
        return HealthEndpoint(mcp_app)
    from .workspace import build_workspace_app
    return HealthEndpoint(_ByPath("/mcp", mcp_app, build_workspace_app(cfg, server.toolset, audit, access)))


class _ByPath:
    """`/mcp` MCP sunucusuna, diğer yollar çalışma alanına. Lifespan MCP'nindir (oturum yöneticisini o başlatır)."""

    def __init__(self, prefix: str, inside, outside):
        self.prefix, self.inside, self.outside = prefix, inside, outside

    async def __call__(self, scope, receive, send):
        path = scope.get("path") or ""
        inside = scope["type"] != "http" or path == self.prefix or path.startswith(self.prefix + "/")
        await (self.inside if inside else self.outside)(scope, receive, send)


def main(argv: list[str] | None = None) -> None:
    utf8_output()
    ap = argparse.ArgumentParser(prog="dwh-guard")
    ap.add_argument("--config", required=True)
    ap.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--ssl-certfile")
    ap.add_argument("--ssl-keyfile")
    ap.add_argument("--insecure-no-auth", action="store_true")
    a = ap.parse_args(argv)

    cfg = Config.load(a.config)
    audit = _audit_log(cfg)
    server = build_server(cfg, audit=audit)
    if a.transport == "stdio":
        if cfg.workspace_enabled:
            print("UYARI: workspace.enabled yalnızca --transport http ile çalışır; çalışma alanı açılmadı.", file=sys.stderr)
        server.run("stdio")
        return
    import uvicorn
    app = build_http_app(cfg, server, audit, a.host, a.insecure_no_auth)
    if cfg.workspace_enabled and not a.ssl_certfile and not is_loopback(a.host):
        print("UYARI: çalışma alanı loopback dışı bir adreste TLS'siz; danışman token'ı ağda açık metin gider. "
              "--ssl-certfile/--ssl-keyfile verin ya da önüne TLS sonlandıran bir vekil koyun.", file=sys.stderr)
    uvicorn.run(app, host=a.host, port=a.port, ssl_certfile=a.ssl_certfile, ssl_keyfile=a.ssl_keyfile,
                log_level="warning")


if __name__ == "__main__":
    main()
