"""dwh-guard izleme paneli: denetim kaydını (JSONL) okuyup özetleyen, salt-okur bir web arayüzü.

Güvenlik sınırları
  * Veritabanına BAĞLANMAZ; DB kimlik bilgisini yüklemez. Yalnızca `audit.path`'i, onun
    döndürülmüş kopyalarını (`.1`, `.2`, ...) ve DQ bulgu defterini (`findings.path`) okur.
  * Ayrı süreç, ayrı port (varsayılan 127.0.0.1:8766) ve AYRI admin token'ı (`panel.tokens`).
    MCP danışman token'ları (`http.tokens`) paneli açamaz; iki liste çakışırsa panel başlamaz.
  * Sayfalar ve API kimlik doğrulama ister: tarayıcıda giriş sayfası + oturum çerezi, betiklerde Bearer ya da
    Basic (parola = token). Yalnızca `/health` ve giriş sayfasının dosyaları açıktır (bkz. web.py).
  * Denetim kaydındaki `result` alanı hiç okunmaz/gösterilmez. SQL metnindeki TÜM literal'ler ve
    yorumlar `?` / `/*…*/` ile değiştirilir; serbest metinler (`reason`, `purpose`, client
    etiketi) `masking.py` ile maskelenir ve tırnak içi değerler gizlenir (redact.py). Temizlik okuma
    anında yapılır; ham kayıt bellekte tutulmaz. Arama da temizlenmiş metinde yapılır: ekranda görünmeyen bir
    değer aranarak "var mı" diye yoklanamaz.
  * Hiçbir ayar buradan değiştirilemez; "Koruma durumu" config'i okur ve token değerlerini hiç göstermez.

Çalıştırma:
  python -m dwh_guard.panel --config config.yaml                 # http://127.0.0.1:8766
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import threading
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .access import Access, AccessTable, token_digests
from .audit import AuditLog
from .config import _DIALECTS, CONNECTION_NAME, _access, _expand, _list, log_base, read_config
from .console import utf8_output
from .dq_report import findings_csv, findings_markdown, findings_view, md_cell as _md, md_table as _md_table, to_csv
from .findings import ALL_CONNECTIONS, FindingStore
from .masking import mask_text
from .panel_status import access_rows, attention, managed_dialects, protection_rows
from .patterns import fold
from .redact import redact_sql, redact_text, sql_literals
from .risk import ACTIONS as RISK_ACTIONS, SIGNALS as RISK_SIGNALS
from .web import SecurityHeaders, StaticFile, WebAuth, is_loopback

STATIC_DIR = Path(__file__).resolve().parent / "panel_static"
TOOL_STATUSES = ("ok", "rejected", "error")
AUTH_EVENTS = ("auth_failed", "auth_rate_limited", "panel_auth_failed", "panel_auth_rate_limited",
               "panel_origin_rejected", "web_auth_failed", "web_auth_rate_limited", "web_origin_rejected")
SOURCES = ("ajan", "web")                # eski kayıtlarda kaynak yok; o zaman yalnızca ajan vardı
PAGES = ("/", "/olaylar", "/bulgular", "/koruma")
_RISK_KEY = re.compile(r"[0-9a-f]{12}")
_TABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{0,63}(?:\.[A-Za-z_][A-Za-z0-9_$]{0,63}){0,2}")
# Ekrandaki Türkçe karşılıklar aramada da bulunur (app.js'teki STATUS, SIGNAL ve AUTH metinleri).
_SEARCH_LABELS = {
    "ok": "çalıştı", "rejected": "reddedildi", "error": "hata", "risk_alert": "risk uyarısı",
    "rejections": "art arda ret", "literal_variants": "aynı kalıp, farklı değerler",
    "filtered_checks": "aynı tabloya çok sayıda filtreli kontrol", "k_anonymity_hits": "küçük grup sınırı",
    "auth_failed": "danışman girişi başarısız", "auth_rate_limited": "danışman girişi engellendi (hız sınırı)",
    "panel_auth_failed": "panel girişi başarısız", "panel_auth_rate_limited": "panel girişi engellendi (hız sınırı)",
    "panel_origin_rejected": "başka siteden gelen istek reddedildi",
    "web_auth_failed": "çalışma alanı girişi başarısız", "web_auth_rate_limited": "çalışma alanı girişi engellendi (hız sınırı)",
    "web_origin_rejected": "başka siteden gelen istek reddedildi",
}
_MAX_LINE = 1024 * 1024       # bundan uzun satır (bozuk/kötü niyetli) atlanır


# ---------------------------------------------------------------- yapılandırma
@dataclass
class PanelConfig:
    audit_path: str
    access: list[Access]                        # panel.tokens: yalnızca etiket ve SHA-256 özeti
    panel_audit_path: str
    allowed_hosts: list[str] = field(default_factory=list)
    auth_rate_limit: int = 5
    auth_rate_window_s: int = 300
    recent_limit: int = 200
    dialect: str | None = None                  # SQL'i gizlerken kullanılan sqlglot lehçesi
    dialects: dict[str, str] = field(default_factory=dict)      # çoklu kurulum: bağlantı -> lehçe
    findings_path: str = ""                     # DQ bulgu defteri (hafıza); salt-okunur gösterilir
    config_path: str = ""                       # "Koruma durumu" config'i buradan okur

    def all_dialects(self) -> dict[str, str]:
        """config.yaml'daki ve yönetim uygulamasından o an tanımlı bağlantıların lehçeleri."""
        return {**managed_dialects(self.config_path), **self.dialects}

    @staticmethod
    def load(path: str | Path) -> "PanelConfig":
        """Yalnızca `audit` ve `panel` bölümlerini (çakışma kontrolü için `http.tokens`'ı)
        okur. `database` bölümüne dokunmaz: DB URL'si/parolası için ortam değişkeni ya da
        keyring gerekmez."""
        base = Path(path).resolve().parent
        try:
            raw = read_config(path)
            base = log_base(base)
            aud = _expand(raw.get("audit") or {})
            pnl = _expand(raw.get("panel") or {})
            items = pnl.get("tokens") or []
            access = [a for i, item in enumerate(items) if (a := _access({"label": "panel", **item}, f"panel.tokens[{i}]", None))]
        except ValueError as e:
            raise SystemExit(str(e)) from None

        def resolve(p: str) -> str:
            return str(p if Path(p).is_absolute() else base / p)

        audit_path = resolve(aud.get("path", "audit.jsonl"))
        if not access:
            raise SystemExit("Panel için en az bir admin token gerekli (panel.tokens).")
        if any(item.get("token") and len(str(item["token"])) < 16 for item in items):
            raise SystemExit("Panel token'ı en az 16 karakter olmalı.")
        # Danışman ve yönetim token'ları paneli açamamalı: aynı değer iki listede olamaz.
        for section in ("http", "admin"):
            if token_digests((raw.get(section) or {}).get("tokens")) & {a.digest for a in access}:
                raise SystemExit(f"panel.tokens ile {section}.tokens aynı token'ı içeriyor; panel için ayrı token verin.")
        default_panel_audit = str(Path(audit_path).with_name("panel_audit.jsonl"))
        # Lehçe: database.sqlglot_dialect ya da URL şeması. URL genişletilmez (ortam değişkeni /
        # keyring gerekmez); `${...}` ile başlayan URL'de şema bilinemez, lehçe boş kalır.
        dialect = _dialect_of(raw.get("database"))
        dialects = {str(c.get("name") or "").strip().lower(): d for c in raw.get("connections") or []
                    if isinstance(c, dict) and (d := _dialect_of(c.get("database")))}
        return PanelConfig(
            audit_path=audit_path,
            access=access,
            panel_audit_path=resolve(pnl["audit_path"]) if pnl.get("audit_path") else default_panel_audit,
            allowed_hosts=[h.lower() for h in _list(pnl, "allowed_hosts", "panel")],
            auth_rate_limit=int(pnl.get("auth_rate_limit", 5)),
            auth_rate_window_s=int(pnl.get("auth_rate_window_s", 300)),
            recent_limit=max(1, min(int(pnl.get("recent_limit", 200)), 2000)),
            dialect=dialect,
            dialects=dialects,
            findings_path=resolve((_expand(raw.get("findings") or {})).get("path")
                                  or str(Path(audit_path).with_name("findings.jsonl"))),
            config_path=str(Path(path).resolve()),
        )


def _dialect_of(db: Any) -> str | None:
    db = db if isinstance(db, dict) else {}
    url = str(db.get("url") or "")
    if db.get("sqlglot_dialect"):
        return str(db["sqlglot_dialect"])
    return None if url.startswith("${") else _DIALECTS.get(url.split(":", 1)[0].split("+", 1)[0].lower())


def _num(v: Any, kind=float) -> Any:
    try:
        return kind(v)
    except (TypeError, ValueError):
        return None


def sanitize_event(rec: dict, dialect: str | None = None, dialects: dict[str, str] | None = None) -> dict | None:
    """Ham denetim kaydını panelde gösterilebilir biçime çevirir. `result` ve bilinmeyen
    alanlar ATILIR (beyaz liste). SQL'deki değerler nedende ve diğer argümanlarda da gizlenir."""
    if not isinstance(rec, dict):
        return None
    ts = _parse_ts(rec.get("ts"))
    if ts is None:
        return None
    event = str(rec.get("event") or "?")[:64]
    client, _ = mask_text(str(rec.get("client") or "?")[:128])
    out: dict[str, Any] = {"ts": ts.isoformat(timespec="milliseconds"), "_t": ts.timestamp(),
                           "event": event, "client": client}
    if event in ("tool_call", "risk_alert"):
        out["source"] = rec.get("source") if rec.get("source") in SOURCES else "ajan"
        name = rec.get("connection")
        if isinstance(name, str) and CONNECTION_NAME.fullmatch(name) and mask_text(name)[1] == 0:
            out["connection"] = name
            dialect = (dialects or {}).get(name, dialect)
    if event == "tool_call":
        status = rec.get("status") if rec.get("status") in TOOL_STATUSES else "error"
        out["tool"] = re.sub(r"[^A-Za-z0-9_]", "", str(rec.get("tool") or "?"))[:64] or "?"
        out["status"] = status
        out["masked_items"] = _num(rec.get("masked_items"), int) or 0
        out["throttled"] = rec.get("throttled") is True
        out["duration_ms"] = _num(rec.get("duration_ms"))
        args_in = rec.get("args") if isinstance(rec.get("args"), dict) else {}
        literals: set[str] = set()
        for k, v in list(args_in.items())[:20]:
            if str(k) == "sql" and v is not None:
                literals |= sql_literals(str(v)[:20000], dialect)
        reason, _ = redact_text(rec.get("reason"), literals) if rec.get("reason") else ("", 0)
        out["reason"] = reason
        args: dict[str, Any] = {}
        for k, v in list(args_in.items())[:20]:
            key, _ = mask_text(str(k)[:64])
            if v is None:
                continue
            if key == "sql":
                args[key], _ = redact_sql(str(v)[:20000], dialect)
            elif isinstance(v, bool) or isinstance(v, (int, float)):
                args[key] = v if isinstance(v, bool) or abs(v) < 10_000 else "?"
            else:
                args[key], _ = redact_text(str(v)[:2000], literals)
        out["args"] = args
    elif event == "risk_alert":
        # Beyaz liste: yalnızca bilinen sinyal/aksiyon, sınırlı tamsayılar, 12 haneli özet ve
        # düz tanımlayıcı biçimli tablo adları. Başka her alan (ör. sql) atılır.
        out["tool"] = re.sub(r"[^A-Za-z0-9_]", "", str(rec.get("tool") or ""))[:64]
        out["signal"] = rec.get("signal") if rec.get("signal") in RISK_SIGNALS else "?"
        out["action"] = rec.get("action") if rec.get("action") in RISK_ACTIONS else "?"
        for k in ("count", "threshold", "window_s", "cooldown_s"):
            v = rec.get(k)
            out[k] = v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10_000_000 else None
        key = rec.get("key")
        out["key"] = key if isinstance(key, str) and _RISK_KEY.fullmatch(key) else ""
        tables = rec.get("tables") if isinstance(rec.get("tables"), list) else []
        out["tables"] = [t for t in tables[:10]
                         if isinstance(t, str) and _TABLE_NAME.fullmatch(t) and mask_text(t)[1] == 0]
    elif event in AUTH_EVENTS:
        remote = str(rec.get("remote") or "?")[:64]
        try:
            remote = str(ipaddress.ip_address(remote))
        except ValueError:
            remote = "?"
        out["remote"] = remote
        out["path"] = re.sub(r"[^A-Za-z0-9_/\-.]", "", str(rec.get("path") or ""))[:128]
        out["expired"] = rec.get("expired") is True
    return out


def _parse_ts(v: Any) -> datetime | None:
    if not isinstance(v, str):
        return None
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- okuma
def audit_files(path: str | Path) -> list[Path]:
    """Ana dosya ve döndürülmüş kopyaları, ESKİDEN YENİYE sıralı (`.5`, ..., `.1`, ana)."""
    p = Path(path)
    rotated: list[tuple[int, Path]] = []
    if p.parent.exists():
        for f in p.parent.glob(p.name + ".*"):
            suffix = f.name[len(p.name) + 1:]
            if suffix.isdigit():
                rotated.append((int(suffix), f))
    files = [f for _, f in sorted(rotated, reverse=True)]
    if p.exists():
        files.append(p)
    return files


class AuditReader:
    """Dosya bazlı önbellek: (yol, boyut, mtime) değişmedikçe dosya yeniden ayrıştırılmaz.
    Önbellekte yalnızca TEMİZLENMİŞ olaylar tutulur."""

    def __init__(self, *paths: str | Path, dialect: str | None = None, dialects: Callable[[], dict[str, str]] = dict):
        self.paths = [Path(p) for p in paths if p]
        self.dialect, self._dialects, self.dialects = dialect, dialects, dialects()
        self._cache: dict[str, tuple[tuple[int, int], list[dict], int]] = {}
        self._lock = threading.Lock()

    def _load_file(self, f: Path) -> tuple[list[dict], int]:
        try:
            st = f.stat()
        except OSError:
            return [], 0
        key = (st.st_size, st.st_mtime_ns)
        with self._lock:
            hit = self._cache.get(str(f))
            if hit and hit[0] == key:
                return hit[1], hit[2]
        events, bad = [], 0
        try:
            with f.open("rb") as fh:
                for raw in fh:
                    if len(raw) > _MAX_LINE:
                        bad += 1
                        continue
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        ev = sanitize_event(json.loads(line.decode("utf-8", "replace")), self.dialect, self.dialects)
                    except (ValueError, RecursionError):
                        ev = None
                    if ev is None:
                        bad += 1
                    else:
                        events.append(ev)
        except OSError:
            return [], 0
        with self._lock:
            self._cache[str(f)] = (key, events, bad)
            live = {str(x) for p in self.paths for x in audit_files(p)}
            for k in list(self._cache):
                if k not in live:
                    del self._cache[k]
        return events, bad

    def read(self) -> tuple[list[dict], dict]:
        if (dialects := self._dialects()) != self.dialects:         # yeni bağlantının SQL'i doğru lehçeyle gizlensin
            with self._lock:
                self.dialects = dialects
                self._cache.clear()
        events: list[dict] = []
        files_info = []
        bad_total = 0
        for p in self.paths:
            for f in audit_files(p):
                evs, bad = self._load_file(f)
                events.extend(evs)
                bad_total += bad
                files_info.append({"dosya": f.name, "olay": len(evs)})
        events.sort(key=lambda e: e["_t"])
        return events, {"dosyalar": files_info, "okunamayan_satir": bad_total}


# ---------------------------------------------------------------- özet
_RANGES = {"1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7),
           "30d": timedelta(days=30)}
_MAX_BUCKETS = 500


def _bucket_seconds(span_s: float) -> int:
    for b in (60, 300, 900, 3600, 6 * 3600, 86400):
        if span_s / b <= 72:
            return b
    return 7 * 86400


def select_events(events: list[dict], *, range_: str = "24h", since: str | None = None,
                  until: str | None = None, client: str | None = None, tool: str | None = None,
                  status: str | None = None, source: str | None = None, query: str | None = None,
                  connection: str | None = None, now: datetime | None = None
                  ) -> tuple[datetime | None, datetime | None, list[dict], list[dict]]:
    """Zaman aralığı ve filtreler: (başlangıç, bitiş, aralıktaki olaylar, filtreye uyanlar).
    `status`: ok / rejected / error, `auth` (yalnızca giriş olayları) ya da `risk` (yalnızca risk uyarıları).
    `query`: bütün sözcükleri temizlenmiş metinde geçen olaylar."""
    now = now or datetime.now(timezone.utc)
    t_from = _parse_ts(since) if since else None
    t_to = _parse_ts(until) if until else None
    if t_from is None and range_ in _RANGES:
        t_from = now - _RANGES[range_]
    lo = t_from.timestamp() if t_from else float("-inf")
    hi = t_to.timestamp() if t_to else float("inf")
    in_range = [e for e in events if lo <= e["_t"] <= hi]

    words = fold(query or "").split()

    def match(e: dict) -> bool:
        if client and e.get("client") != client or source and e.get("source") != source:
            return False
        if connection and e.get("connection") != connection:
            return False
        if words and not all(w in _haystack(e) for w in words):
            return False
        if e["event"] == "tool_call":
            return (not tool or e["tool"] == tool) and (not status or e["status"] == status)
        if e["event"] == "risk_alert":
            return (not tool or e.get("tool") == tool) and status in (None, "", "risk")
        if e["event"] in AUTH_EVENTS:
            # kimlik olaylarında araç yok; araç ya da durum filtresi seçiliyse dışarıda kalır
            return not tool and status in (None, "", "auth")
        return False

    return t_from, t_to, in_range, [e for e in in_range if match(e)]


def _haystack(e: dict) -> str:
    if "_ara" not in e:
        parts = [e["event"], e.get("client"), e.get("connection"), e.get("tool"), e.get("reason"), e.get("signal"), e.get("remote"),
                 e.get("path"), *(e.get("tables") or []), *(e.get("args") or {}).values(),
                 *(_SEARCH_LABELS.get(e.get(k)) for k in ("event", "status", "signal"))]
        e["_ara"] = fold(" ".join(str(p) for p in parts if p not in (None, "")))
    return e["_ara"]


def list_events(events: list[dict], *, page: int = 1, limit: int = 25, **filters: Any) -> dict:
    """Filtreye uyan olayların bir sayfası, en yeni önce."""
    sel = select_events(events, **filters)[3]
    pages = max(1, -(-len(sel) // limit))
    page = max(1, min(page, pages))
    end = len(sel) - (page - 1) * limit
    return {"olaylar": [_public(e) for e in reversed(sel[max(0, end - limit):end])],
            "toplam": len(sel), "sayfa": page, "sayfa_sayisi": pages, "adet": limit}


def _public(e: dict) -> dict:
    return {k: v for k, v in e.items() if not k.startswith("_")}


def summarize(events: list[dict], *, range_: str = "24h", since: str | None = None,
              until: str | None = None, client: str | None = None, tool: str | None = None,
              status: str | None = None, source: str | None = None, query: str | None = None, limit: int = 200,
              connection: str | None = None, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    t_from, t_to, in_range, sel = select_events(events, range_=range_, since=since, until=until,
                                                client=client, tool=tool, status=status, source=source, query=query,
                                                connection=connection, now=now)
    clients = sorted({e["client"] for e in in_range if e["event"] in ("tool_call", "risk_alert")})
    tools = sorted({e["tool"] for e in in_range if e["event"] == "tool_call"})
    calls = [e for e in sel if e["event"] == "tool_call"]
    auths = [e for e in sel if e["event"] in AUTH_EVENTS]
    risks = [e for e in sel if e["event"] == "risk_alert"]

    st = Counter(e["status"] for e in calls)
    n = len(calls)
    durations = sorted(e["duration_ms"] for e in calls if isinstance(e.get("duration_ms"), (int, float)))
    p95 = durations[min(len(durations) - 1, int(round(0.95 * (len(durations) - 1))))] if durations else None

    # zaman serisi
    if calls or auths:
        start = t_from.timestamp() if t_from else min(e["_t"] for e in calls + auths)
        end = t_to.timestamp() if t_to else now.timestamp()
        end = max(end, max(e["_t"] for e in calls + auths))
        # Çok ileri `until`: seri en geç şimdiye (ya da son olaya) kadar çizilir.
        end = min(end, max(now.timestamp(), max(e["_t"] for e in calls + auths)))
    else:
        start = t_from.timestamp() if t_from else now.timestamp() - 86400
        end = now.timestamp()
    # 1970 öncesi zaman damgası Windows'ta fromtimestamp'i bozar; kova sayısı da sınırlanır.
    start = max(start, 0.0, now.timestamp() - 3650 * 86400)
    end = max(end, start)
    b = _bucket_seconds(max(end - start, 60))
    b = max(b, int(-(-(end - start) // (_MAX_BUCKETS - 2))))
    first = int(start // b) * b
    nb = int((end - first) // b) + 1
    series = [{"t": datetime.fromtimestamp(first + i * b, timezone.utc).isoformat(timespec="seconds"),
               "ok": 0, "rejected": 0, "error": 0, "auth": 0} for i in range(nb)]
    for e in calls:
        series[min(nb - 1, max(0, int((e["_t"] - first) // b)))][e["status"]] += 1
    for e in auths:
        series[min(nb - 1, max(0, int((e["_t"] - first) // b)))]["auth"] += 1

    def breakdown(key: str) -> list[dict]:
        acc: dict[str, Counter] = defaultdict(Counter)
        masked: Counter = Counter()
        for e in calls:
            acc[e[key]][e["status"]] += 1
            masked[e[key]] += e["masked_items"]
        rows = [{"ad": k, "toplam": sum(c.values()), "ok": c["ok"], "rejected": c["rejected"],
                 "error": c["error"], "maskelenen": masked[k]} for k, c in acc.items()]
        return sorted(rows, key=lambda r: (-r["toplam"], r["ad"]))

    reasons = Counter((e["tool"], e["reason"]) for e in calls if e["status"] == "rejected")
    errors = Counter((e["tool"], e["reason"]) for e in calls if e["status"] == "error")
    by_remote: dict[tuple[str, str], int] = Counter((e["event"], e["remote"]) for e in auths)

    recent = [_public(e) for e in reversed(sel[-max(1, limit):])]

    client_rows = breakdown("client")
    last_call = {e["client"]: e["ts"] for e in calls}
    alerts_by = Counter(e["client"] for e in risks)
    for r in client_rows:
        r.update(risk=alerts_by[r["ad"]], son=last_call[r["ad"]])

    # Risk: danışman bazında sinyal sayıları ve durdurulan (throttle) çağrılar
    risk_acc: dict[str, Counter] = defaultdict(Counter)
    risk_last: dict[str, str] = {}
    for e in risks:
        risk_acc[e["client"]][e["signal"]] += 1
        risk_last[e["client"]] = e["ts"]
    for e in calls:
        if e.get("throttled"):
            risk_acc[e["client"]]["durdurulan"] += 1
    risk_rows = [{"client": c, "toplam": sum(v for k, v in cnt.items() if k != "durdurulan"),
                  "durdurulan": cnt["durdurulan"], "son": risk_last.get(c),
                  **{sig: cnt[sig] for sig in RISK_SIGNALS}} for c, cnt in risk_acc.items()]
    risk_rows.sort(key=lambda r: (-r["toplam"], -r["durdurulan"], r["client"]))

    return {
        "aralik": {"baslangic": t_from.isoformat() if t_from else None,
                   "bitis": t_to.isoformat() if t_to else None, "kova_sn": b},
        "secenekler": {"clientlar": clients, "araclar": tools},
        "ozet": {
            "cagri": n, "ok": st["ok"], "reddedilen": st["rejected"], "hata": st["error"],
            "hata_orani": round(st["error"] / n, 4) if n else 0.0,
            "red_orani": round(st["rejected"] / n, 4) if n else 0.0,
            "maskelenen_oge": sum(e["masked_items"] for e in calls),
            "maskeli_cagri": sum(1 for e in calls if e["masked_items"]),
            "giris_hatasi": sum(1 for e in auths if e["event"].endswith("auth_failed")),
            "hiz_siniri": sum(1 for e in auths if e["event"].endswith("rate_limited")),
            "sure_p95_ms": p95,
            "danisman": len({e["client"] for e in calls}),
            "risk_uyarisi": len(risks),
            "durdurulan": sum(1 for e in calls if e.get("throttled")),
        },
        "zaman_serisi": series,
        "araclar": breakdown("tool"),
        "clientlar": client_rows,
        "red_nedenleri": [{"arac": t, "neden": r, "adet": c} for (t, r), c in reasons.most_common(25)],
        "hata_nedenleri": [{"arac": t, "neden": r, "adet": c} for (t, r), c in errors.most_common(25)],
        "giris_olaylari": [{"olay": ev, "ip": ip, "adet": c}
                           for (ev, ip), c in sorted(by_remote.items(), key=lambda x: -x[1])[:50]],
        "risk_uyarilari": [_public(e) for e in reversed(risks[-100:])],
        "risk_ozet": risk_rows,
        "son_olaylar": recent,
    }


# ---------------------------------------------------------------- dışa aktarım
_EXPORT_MAX_ROWS = 100_000
_CSV_COLUMNS = ("zaman", "olay", "danisman", "kaynak", "baglanti", "arac", "durum", "durduruldu", "sinyal", "adet", "esik", "aksiyon",
                "tablolar", "neden", "amac", "sql", "maskelenen", "sure_ms", "ip", "yol")


def export_csv(sel: list[dict]) -> str:
    """Filtreye uyan TEMİZLENMİŞ olaylar; panelde görünenden fazlası yok (result/literal yok)."""
    rows = []
    for e in sel[-_EXPORT_MAX_ROWS:]:
        args = e.get("args") or {}
        rows.append({"zaman": e["ts"], "olay": e["event"], "danisman": e.get("client"),
                     "kaynak": e.get("source"), "baglanti": e.get("connection"), "arac": e.get("tool"),
                     "durum": e.get("status"), "durduruldu": "evet" if e.get("throttled") else "",
                     "sinyal": e.get("signal"), "adet": e.get("count"), "esik": e.get("threshold"),
                     "aksiyon": e.get("action"), "tablolar": " ".join(e.get("tables") or []),
                     "neden": e.get("reason"), "amac": args.get("purpose"), "sql": args.get("sql"),
                     "maskelenen": e.get("masked_items"), "sure_ms": e.get("duration_ms"),
                     "ip": e.get("remote"), "yol": e.get("path")})
    return to_csv(_CSV_COLUMNS, rows)


def export_markdown(d: dict, *, viewer: str | None, filters: dict, now: datetime | None = None) -> str:
    """Müşteri güvenlik/KVKK ekibine verilebilecek özet rapor (summarize çıktısından; ham kayıt yok)."""
    now = now or datetime.now(timezone.utc)
    o, a = d["ozet"], d["aralik"]
    lines = ["# dwh-guard denetim raporu", "",
             f"- Oluşturulma: {_md(now.isoformat(timespec='seconds'))}",
             f"- Aralık: {_md(a['baslangic'] or 'başlangıç yok')} → {_md(a['bitis'] or 'şimdi')}",
             f"- Filtreler: {_md(', '.join(f'{k}={v}' for k, v in filters.items() if v) or 'yok')}",
             f"- Hazırlayan (panel kullanıcısı): {_md(viewer)}",
             "- Kapsam: denetim kaydının temizlenmiş özeti. SQL literal'leri, sorgu sonuçları ve kişisel "
             "veri desenleri rapora alınmaz.", "",
             "## Özet", ""]
    lines += _md_table(["Gösterge", "Değer"], [
        ["Araç çağrısı", o["cagri"]], ["Reddedilen", f"{o['reddedilen']} ({o['red_orani']:.1%})"],
        ["Hata", f"{o['hata']} ({o['hata_orani']:.1%})"], ["Maskelenen öğe", o["maskelenen_oge"]],
        ["Risk uyarısı", o["risk_uyarisi"]], ["Risk nedeniyle durdurulan çağrı", o["durdurulan"]],
        ["Başarısız giriş", o["giris_hatasi"]], ["Hız sınırı (429)", o["hiz_siniri"]],
        ["Danışman sayısı", o["danisman"]]])
    lines += ["## Risk uyarıları", ""]
    lines += _md_table(["Zaman", "Danışman", "Sinyal", "Adet / eşik", "Pencere (sn)", "Aksiyon", "Tablolar"],
                       [[r["ts"], r["client"], r["signal"], f"{r.get('count')} / {r.get('threshold')}",
                         r.get("window_s"), r["action"], " ".join(r.get("tables") or [])]
                        for r in d["risk_uyarilari"]])
    lines += ["## Danışman bazında risk", ""]
    lines += _md_table(["Danışman", "Uyarı", *RISK_SIGNALS, "Durdurulan", "Son uyarı"],
                       [[r["client"], r["toplam"], *[r[s] for s in RISK_SIGNALS], r["durdurulan"], r["son"]]
                        for r in d["risk_ozet"]])
    for title, key in (("Araç bazında", "araclar"), ("Danışman bazında", "clientlar")):
        lines += [f"## {title}", ""]
        lines += _md_table(["Ad", "Toplam", "ok", "Red", "Hata", "Maskelenen"],
                           [[r["ad"], r["toplam"], r["ok"], r["rejected"], r["error"], r["maskelenen"]]
                            for r in d[key]])
    for title, key in (("Red nedenleri", "red_nedenleri"), ("Hata nedenleri", "hata_nedenleri")):
        lines += [f"## {title}", ""]
        lines += _md_table(["Araç", "Neden", "Adet"], [[r["arac"], r["neden"], r["adet"]] for r in d[key]])
    lines += ["## Başarısız giriş / hız sınırı", ""]
    lines += _md_table(["Olay", "IP", "Adet"], [[r["olay"], r["ip"], r["adet"]] for r in d["giris_olaylari"]])
    return "\n".join(lines)


# ---------------------------------------------------------------- HTTP
class _PanelAuditLog(AuditLog):
    """Panel kaydı yazılamazsa (ör. denetim klasörü container'a salt-okunur bağlı) panel çalışmaya
    devam eder; giriş/başarısız deneme kaydedilemediği bir kez stderr'e yazılır."""

    _warned = False
    with_source = False                      # panel olayları bir araç çağrısı değildir

    def write(self, event: str, **fields: Any) -> None:
        try:
            super().write(event, **fields)
        except OSError as e:
            if not self._warned:
                self._warned = True
                print(f"UYARI: panel denetim kaydı yazılamıyor ({self.path}): {e}. "
                      "panel.audit_path'i yazılabilir bir yola verin.", file=sys.stderr)


def build_panel_app(cfg: PanelConfig):
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    reader = AuditReader(cfg.audit_path, cfg.panel_audit_path, dialect=cfg.dialect, dialects=cfg.all_dialects)
    panel_audit = _PanelAuditLog(cfg.panel_audit_path, include_results=False)
    findings = FindingStore(cfg.findings_path or Path(cfg.audit_path).with_name("findings.jsonl"), create_dir=False
                            ).scoped(ALL_CONNECTIONS)
    index = StaticFile(STATIC_DIR / "index.html")

    def viewer(request: Request) -> str:
        return request.scope["state"]["user"]

    def log(event: str, request: Request, **fields: Any) -> None:
        panel_audit.write(event, viewer=viewer(request), remote=request.client.host if request.client else "?", **fields)

    def filters_of(request: Request) -> dict[str, str | None]:
        q = request.query_params
        return {"range_": q.get("range") or "24h", **{k: q.get(k) or None for k in (
            "since", "until", "client", "tool", "status", "source", "connection")}, "query": (q.get("q") or "")[:200] or None}

    def number(request: Request, name: str, default: int, top: int) -> int:
        try:
            return max(1, min(int(request.query_params.get(name, default)), top))
        except ValueError:
            return default

    def download(body: str, name: str, fmt: str) -> Response:
        ctype = {"csv": "text/csv", "md": "text/markdown"}[fmt] + "; charset=utf-8"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
        return Response(body.encode("utf-8"), headers={
            "content-type": ctype, "content-disposition": f'attachment; filename="dwh-guard-{name}-{stamp}.{fmt}"'})

    async def page(request: Request) -> Response:
        log("panel_view", request, page=request.url.path)
        return index

    async def api_summary(request: Request) -> Response:
        f = filters_of(request)
        events, info = reader.read()
        data = summarize(events, limit=number(request, "limit", cfg.recent_limit, cfg.recent_limit), **f)
        in_range = select_events(events, range_=f["range_"], since=f["since"], until=f["until"])[2]
        data["ilgi"] = attention(in_range, protection_rows(cfg.config_path)[0], info["okunamayan_satir"])
        data["kaynak"] = info
        data["izleyen"] = viewer(request)
        return JSONResponse(data)

    async def api_events(request: Request) -> Response:
        events, _ = reader.read()
        f = filters_of(request)
        out = list_events(events, page=number(request, "page", 1, 10**6), limit=number(request, "limit", 25, 200), **f)
        in_range = select_events(events, range_=f["range_"], since=f["since"], until=f["until"])[2]
        out["secenekler"] = {
            "clientlar": sorted({e["client"] for e in in_range if e["event"] in ("tool_call", "risk_alert")}),
            "araclar": sorted({e["tool"] for e in in_range if e["event"] == "tool_call"}),
            "baglantilar": sorted({e["connection"] for e in in_range if e.get("connection")})}
        # İstemci sonraki sayfaları bu ana kadar ister: araya giren yeni olay sayfaları kaydırmasın.
        out["an"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        return JSONResponse(out)

    async def api_export(request: Request) -> Response:
        fmt = request.query_params.get("format", "csv")
        if fmt not in ("csv", "md"):
            return JSONResponse({"error": "format csv ya da md olmalı"}, status_code=400)
        f = filters_of(request)
        shown = {("range" if k == "range_" else k): v for k, v in f.items() if v}
        events, _ = reader.read()
        # Arama metni kayda yazılmaz: BT yanlışlıkla bir kişinin bilgisini aramış olabilir.
        log("panel_export", request, format=fmt, filters={k: v for k, v in shown.items() if k != "query"})
        if fmt == "csv":
            return download(export_csv(select_events(events, **f)[3]), "denetim", fmt)
        shown["query"] = redact_text(shown.get("query"))[0]
        return download(export_markdown(summarize(events, limit=1, **f), viewer=viewer(request), filters=shown),
                        "denetim", fmt)

    def findings_of(request: Request) -> dict:
        q = request.query_params
        return findings_view(findings.history(), cfg.dialect, dialects=cfg.all_dialects(), query=(q.get("q") or "")[:200], trend=q.get("trend") or "")

    async def api_findings(request: Request) -> Response:
        return JSONResponse(findings_of(request))

    async def api_findings_export(request: Request) -> Response:
        fmt = request.query_params.get("format", "csv")
        if fmt not in ("csv", "md"):
            return JSONResponse({"error": "format csv ya da md olmalı"}, status_code=400)
        view = findings_of(request)
        log("panel_export", request, format=fmt, content="findings")
        return download(findings_csv(view) if fmt == "csv" else findings_markdown(view, viewer=viewer(request)),
                        "bulgular", fmt)

    async def api_protection(request: Request) -> Response:
        rows, note = protection_rows(cfg.config_path)
        return JSONResponse({"ayarlar": rows, "guncelleme" if rows else "hata": note,
                             "erisimler": access_rows(cfg.config_path, reader.read()[0])})

    async def api_me(request: Request) -> Response:
        return JSONResponse({"kullanici": viewer(request)})

    app = Starlette(routes=[
        *[Route(p, page) for p in PAGES],
        Route("/app.js", StaticFile(STATIC_DIR / "app.js"), methods=["GET"]),
        Route("/api/me", api_me), Route("/api/summary", api_summary), Route("/api/events", api_events),
        Route("/api/export", api_export), Route("/api/findings", api_findings),
        Route("/api/findings/export", api_findings_export), Route("/api/protection", api_protection)])

    access = AccessTable(cfg.access)

    def verify(token: str) -> str | None:
        found = access.lookup(token)
        return found.label if found else None

    auth = WebAuth(app, verify, panel_audit, cookie="dwh_guard_panel", event="panel", pages=PAGES,
                   rate_limit=cfg.auth_rate_limit, rate_window_s=cfg.auth_rate_window_s)
    return SecurityHeaders(auth, allowed_hosts=cfg.allowed_hosts)


def main(argv: list[str] | None = None) -> None:
    utf8_output()
    ap = argparse.ArgumentParser(prog="dwh-guard-panel", description="dwh-guard denetim kaydı izleme paneli")
    ap.add_argument("--config", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--ssl-certfile")
    ap.add_argument("--ssl-keyfile")
    a = ap.parse_args(argv)
    cfg = PanelConfig.load(a.config)
    if not is_loopback(a.host) and not a.ssl_certfile:
        print("UYARI: panel loopback dışı bir adrese TLS'siz bağlanıyor; admin token ağda açık metin "
              "gider. --ssl-certfile/--ssl-keyfile verin ya da 127.0.0.1'de bırakın.", file=sys.stderr)
    if not is_loopback(a.host) and not cfg.allowed_hosts:
        print("UYARI: panel.allowed_hosts boş; Host başlığı denetlenmiyor.", file=sys.stderr)
    import uvicorn
    uvicorn.run(build_panel_app(cfg), host=a.host, port=a.port, ssl_certfile=a.ssl_certfile,
                ssl_keyfile=a.ssl_keyfile, log_level="warning")


if __name__ == "__main__":
    main()
