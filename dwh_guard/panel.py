"""dwh-guard izleme paneli: denetim kaydını (JSONL) okuyup özetleyen, salt-okur bir web arayüzü.

Güvenlik sınırları
  * Veritabanına BAĞLANMAZ; DB kimlik bilgisini yüklemez. Yalnızca `audit.path`'i, onun
    döndürülmüş kopyalarını (`.1`, `.2`, ...) ve DQ bulgu defterini (`findings.path`) okur.
  * Ayrı süreç, ayrı port (varsayılan 127.0.0.1:8766) ve AYRI admin token'ı (`panel.tokens`).
    MCP danışman token'ları (`http.tokens`) paneli açamaz; iki liste çakışırsa panel başlamaz.
  * `/health` dışındaki her yol kimlik doğrulama ister (Basic: parola=token, ya da Bearer).
  * Denetim kaydındaki `result` alanı hiç okunmaz/gösterilmez. SQL metnindeki TÜM literal'ler ve
    yorumlar `?` / `/*…*/` ile değiştirilir; serbest metinler (`reason`, `purpose`, client
    etiketi) `masking.py` ile maskelenir ve tırnak içi değerler gizlenir. Temizlik okuma
    anında yapılır; ham kayıt bellekte tutulmaz.

Çalıştırma:
  python -m dwh_guard.panel --config config.yaml                 # http://127.0.0.1:8766
"""
from __future__ import annotations

import argparse
import base64
import csv
import io
import hmac
import ipaddress
import json
import re
import sys
import threading
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


from .audit import AuditLog
from .config import _DIALECTS, _expand, _list, log_base, read_config
from .console import utf8_output
from .masking import mask_text
from .risk import ACTIONS as RISK_ACTIONS, SIGNALS as RISK_SIGNALS
from .server import BearerAuth

STATIC_DIR = Path(__file__).resolve().parent / "panel_static"
TOOL_STATUSES = ("ok", "rejected", "error")
AUTH_EVENTS = ("auth_failed", "auth_rate_limited", "panel_auth_failed", "panel_auth_rate_limited")
_MAX_LINE = 1024 * 1024       # bundan uzun satır (bozuk/kötü niyetli) atlanır


# ---------------------------------------------------------------- yapılandırma
@dataclass
class PanelConfig:
    audit_path: str
    tokens: dict[str, str]                      # admin token -> etiket
    panel_audit_path: str
    allowed_hosts: list[str] = field(default_factory=list)
    auth_rate_limit: int = 5
    auth_rate_window_s: int = 300
    recent_limit: int = 200
    dialect: str | None = None                  # SQL'i gizlerken kullanılan sqlglot lehçesi
    findings_path: str = ""                     # DQ bulgu defteri (hafıza); salt-okunur gösterilir

    @staticmethod
    def load(path: str | Path) -> "PanelConfig":
        """Yalnızca `audit` ve `panel` bölümlerini (çakışma kontrolü için `http.tokens`'ı)
        okur. `database` bölümüne dokunmaz: DB URL'si/parolası için ortam değişkeni ya da
        keyring gerekmez."""
        base = Path(path).resolve().parent
        try:
            raw = read_config(path)
            base = log_base(base)
        except ValueError as e:
            raise SystemExit(str(e)) from None
        aud = _expand(raw.get("audit") or {})
        pnl = _expand(raw.get("panel") or {})

        def resolve(p: str) -> str:
            return str(p if Path(p).is_absolute() else base / p)

        audit_path = resolve(aud.get("path", "audit.jsonl"))
        tokens: dict[str, str] = {}
        for item in pnl.get("tokens", []) or []:
            if item.get("token"):
                tokens[str(item["token"])] = str(item.get("label", "panel"))
        if not tokens:
            raise SystemExit("Panel için en az bir admin token gerekli (panel.tokens).")
        for tok in tokens:
            if len(tok) < 16:
                raise SystemExit("Panel token'ı en az 16 karakter olmalı.")
        # MCP danışman token'ları paneli açamamalı: aynı değer iki listede olamaz.
        mcp_tokens = set()
        for item in ((raw.get("http") or {}).get("tokens") or []):
            try:
                tok = _expand(item.get("token"))
            except ValueError:        # ortam değişkeni bu süreçte tanımlı değil -> karşılaştırılamaz
                continue
            if tok:
                mcp_tokens.add(str(tok))
        if any(hmac.compare_digest(a.encode(), b.encode()) for a in tokens for b in mcp_tokens):
            raise SystemExit("panel.tokens ile http.tokens aynı token'ı içeriyor; panel için ayrı token verin.")
        default_panel_audit = str(Path(audit_path).with_name("panel_audit.jsonl"))
        # Lehçe: database.sqlglot_dialect ya da URL şeması. URL genişletilmez (ortam değişkeni /
        # keyring gerekmez); `${...}` ile başlayan URL'de şema bilinemez, lehçe boş kalır.
        db = raw.get("database") or {}
        dialect = db.get("sqlglot_dialect")
        url = str(db.get("url") or "")
        if not dialect and url and not url.startswith("${"):
            dialect = _DIALECTS.get(url.split(":", 1)[0].split("+", 1)[0].lower())
        return PanelConfig(
            audit_path=audit_path,
            tokens=tokens,
            panel_audit_path=resolve(pnl["audit_path"]) if pnl.get("audit_path") else default_panel_audit,
            allowed_hosts=[h.lower() for h in _list(pnl, "allowed_hosts", "panel")],
            auth_rate_limit=int(pnl.get("auth_rate_limit", 5)),
            auth_rate_window_s=int(pnl.get("auth_rate_window_s", 300)),
            recent_limit=max(1, min(int(pnl.get("recent_limit", 200)), 2000)),
            dialect=str(dialect) if dialect else None,
            findings_path=resolve((_expand(raw.get("findings") or {})).get("path")
                                  or str(Path(audit_path).with_name("findings.jsonl"))),
        )


# ---------------------------------------------------------------- temizleme
def _literal_token_types() -> set:
    from sqlglot.tokens import TokenType
    names = ("STRING", "NUMBER", "NATIONAL_STRING", "RAW_STRING", "HEREDOC_STRING", "HEX_STRING",
             "BIT_STRING", "BYTE_STRING", "UNICODE_STRING", "NATIONAL_RAW_STRING")
    return {getattr(TokenType, n) for n in names if hasattr(TokenType, n)}


_LITERALS = _literal_token_types()
_FALLBACK_COMMENT = re.compile(r"--[^\n]*|/\*.*?(?:\*/|$)", re.DOTALL)
_FALLBACK_STRING = re.compile(r"[NnXxBbEeUu]?'(?:[^']|'')*(?:'|$)", re.DOTALL)
_DIGITS = re.compile(r"(?<![A-Za-z_])\d+(?:\.\d+)?")


_FALLBACK_QUOTED_ID = re.compile(r'"(?:[^"]|"")*(?:"|$)|`[^`]*(?:`|$)|\[[^\]]*(?:\]|$)', re.DOTALL)
_PLAIN_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,127}$")


def _tokenizer(dialect: str | None):
    if dialect:
        from sqlglot.dialects import Dialect
        try:
            return Dialect.get_or_raise(dialect).tokenizer()
        except Exception:
            pass
    from sqlglot.tokens import Tokenizer
    return Tokenizer()


def _scan_sql(sql: str, dialect: str | None = None) -> tuple[str, set[str]]:
    """Literal'leri `?`, yorumları `/*…*/` yapar ve gizlenen değerleri döndürür. Tırnaklı bir
    tanımlayıcı düz tanımlayıcı biçiminde değilse (boşluk vb. içeriyorsa) değer sayılıp gizlenir:
    ör. Trino'da yanlışlıkla `ad = "Ahmet Yilmaz"` yazılması. MySQL/BigQuery gibi lehçelerde çift
    tırnak zaten metin değeridir; bu yüzden ayrıştırma yapılandırmadaki lehçeyle yapılır."""
    values: set[str] = set()
    try:
        from sqlglot.tokens import TokenType
        tokens = _tokenizer(dialect).tokenize(sql)
        out: list[str] = []
        pos = 0
        for t in tokens:
            gap = sql[pos:t.start]
            out.append(gap if not gap.strip() else " /*…*/ ")
            if t.token_type in _LITERALS:
                out.append("?")
                values.add(t.text)
            elif t.token_type == TokenType.IDENTIFIER and not _PLAIN_IDENT.match(t.text):
                out.append("?")
                values.add(t.text)
            else:
                out.append(sql[t.start:t.end + 1])
            pos = t.end + 1
        tail = sql[pos:]
        out.append(tail if not tail.strip() else " /*…*/")
        return "".join(out), values
    except Exception:
        text = _FALLBACK_COMMENT.sub(" /*…*/ ", sql)
        for rx in (_FALLBACK_STRING, _FALLBACK_QUOTED_ID):
            for m in rx.finditer(text):
                values.add(m.group(0).strip("'\"`[]"))
        text = _FALLBACK_STRING.sub("?", text)
        text = _FALLBACK_QUOTED_ID.sub(
            lambda m: m.group(0) if _PLAIN_IDENT.match(m.group(0)[1:-1] or "-") else "?", text)
        text = _DIGITS.sub("?", text)
        return text, values


def redact_sql(sql: str, dialect: str | None = None) -> tuple[str, int]:
    """SQL'deki tüm literal'leri `?`, yorumları `/*…*/` yapar. Biçim (boşluklar, tanımlayıcılar)
    korunur. sqlglot ayrıştıramazsa (ör. kapanmamış tırnak) düzenli ifadeyle aynı işi yapar.
    Ardından masking.py son savunma olarak uygulanır. (metin, maskelenen öğe sayısı) döner."""
    if not sql:
        return "", 0
    text, _ = _scan_sql(sql, dialect)
    return mask_text(text)


def sql_literals(sql: str, dialect: str | None = None) -> set[str]:
    """SQL'deki metin değerleri (red/hata nedeninde ve purpose'ta da gizlenmek üzere)."""
    if not sql:
        return set()
    return {v for v in _scan_sql(sql, dialect)[1] if len(v.strip()) >= 2}


_SQUOTED = re.compile(r"'[^'\n]*'")
_DQUOTED = re.compile(r'"[^"\n]*"|`[^`\n]*`')
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_.$]{0,127}$")
_LONG_DIGITS = re.compile(r"\d{4,}")
_RISK_KEY = re.compile(r"[0-9a-f]{12}")
_TABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{0,63}(?:\.[A-Za-z_][A-Za-z0-9_$]{0,63}){0,2}")


def redact_text(text: Any, literals: set[str] | frozenset[str] = frozenset()) -> tuple[str, int]:
    """Serbest metin (red/hata nedeni, purpose): masking.py, aynı kaydın SQL'indeki değerler
    (`literals`), tırnak içinde düz tanımlayıcı OLMAYAN her şey ve 4+ haneli sayılar gizlenir. Guard mesajları kolon/alias adlarını tırnakla verir; bunlar okunur kalır. DB hata
    mesajları ve bazı guard mesajları SQL'deki değeri geri yazar (ör. `Cannot cast 'Ayse'`);
    `literals` bu yolu kapatır."""
    if text is None:
        return "", 0
    masked, n = mask_text(str(text))
    # Değerler maskeden SONRA aranır (maskelenmiş hâlleriyle birlikte): böylece maskeleme etiketi
    # ([MASKED:TCKN] vb.) korunur, kısmen maskelenen bir değerin kalan kısmı da gizlenir.
    variants = {v for lit in literals for v in (lit, mask_text(lit)[0]) if len(v.strip()) >= 2}
    for v in sorted(variants, key=len, reverse=True):
        if v.startswith("[MASKED:") and v.endswith("]"):
            continue                       # yalnızca maske etiketinden ibaret: zaten gizli
        masked = re.sub(r"(?<!\w)" + re.escape(v) + r"(?!\w)", "?", masked, flags=re.IGNORECASE)

    def keep_ident(m: re.Match) -> str:
        q = m.group(0)
        inner = q[1:-1]
        return q if _IDENT.match(inner) or inner.startswith("[MASKED:") else f"{q[0]}?{q[-1]}"

    masked = _SQUOTED.sub(keep_ident, masked)
    masked = _DQUOTED.sub(keep_ident, masked)
    masked = _LONG_DIGITS.sub("?", masked)
    return masked[:500], n


def _num(v: Any, kind=float) -> Any:
    try:
        return kind(v)
    except (TypeError, ValueError):
        return None


def sanitize_event(rec: dict, dialect: str | None = None) -> dict | None:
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

    def __init__(self, *paths: str | Path, dialect: str | None = None):
        self.paths = [Path(p) for p in paths if p]
        self.dialect = dialect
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
                        ev = sanitize_event(json.loads(line.decode("utf-8", "replace")), self.dialect)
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
                  status: str | None = None, now: datetime | None = None
                  ) -> tuple[datetime | None, datetime | None, list[dict], list[dict]]:
    """Zaman aralığı ve filtreler: (başlangıç, bitiş, aralıktaki olaylar, filtreye uyanlar).
    `status`: ok / rejected / error, `auth` (yalnızca giriş olayları) ya da `risk` (yalnızca risk uyarıları)."""
    now = now or datetime.now(timezone.utc)
    t_from = _parse_ts(since) if since else None
    t_to = _parse_ts(until) if until else None
    if t_from is None and range_ in _RANGES:
        t_from = now - _RANGES[range_]
    lo = t_from.timestamp() if t_from else float("-inf")
    hi = t_to.timestamp() if t_to else float("inf")
    in_range = [e for e in events if lo <= e["_t"] <= hi]

    def match(e: dict) -> bool:
        if client and e.get("client") != client:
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


def _public(e: dict) -> dict:
    return {k: v for k, v in e.items() if not k.startswith("_")}


def summarize(events: list[dict], *, range_: str = "24h", since: str | None = None,
              until: str | None = None, client: str | None = None, tool: str | None = None,
              status: str | None = None, limit: int = 200, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    t_from, t_to, in_range, sel = select_events(events, range_=range_, since=since, until=until,
                                                client=client, tool=tool, status=status, now=now)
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
        "clientlar": breakdown("client"),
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
_CSV_COLUMNS = ("zaman", "olay", "danisman", "arac", "durum", "durduruldu", "sinyal", "adet", "esik", "aksiyon",
                "tablolar", "neden", "amac", "sql", "maskelenen", "sure_ms", "ip", "yol")


def _csv_cell(v: Any) -> Any:
    """Metin hücresi =, +, -, @ ile başlıyorsa Excel/LibreOffice formül olarak çalıştırmasın."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def export_csv(sel: list[dict]) -> str:
    """Filtreye uyan TEMİZLENMİŞ olaylar; panelde görünenden fazlası yok (result/literal yok)."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=_CSV_COLUMNS, extrasaction="ignore", lineterminator="\r\n")
    w.writeheader()
    for e in sel[-_EXPORT_MAX_ROWS:]:
        args = e.get("args") or {}
        row = {"zaman": e["ts"], "olay": e["event"], "danisman": e.get("client"), "arac": e.get("tool"),
               "durum": e.get("status"), "durduruldu": "evet" if e.get("throttled") else "",
               "sinyal": e.get("signal"), "adet": e.get("count"), "esik": e.get("threshold"),
               "aksiyon": e.get("action"), "tablolar": " ".join(e.get("tables") or []),
               "neden": e.get("reason"), "amac": args.get("purpose"), "sql": args.get("sql"),
               "maskelenen": e.get("masked_items"), "sure_ms": e.get("duration_ms"),
               "ip": e.get("remote"), "yol": e.get("path")}
        w.writerow({k: _csv_cell(v) for k, v in row.items()})
    return "﻿" + buf.getvalue()


def _md(v: Any) -> str:
    """Markdown tablo hücresi: satır sonu, |, ` ve HTML açılı parantezleri etkisizleştirilir."""
    if v is None or v == "":
        return "—"
    t = str(v).replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")
    return t.replace("<", "&lt;").replace(">", "&gt;")


def _md_table(head: list[str], rows: list[list[Any]]) -> list[str]:
    if not rows:
        return ["_Kayıt yok._", ""]
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(_md(c) for c in r) + " |" for r in rows]
    return out + [""]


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
_SEC_HEADERS = [
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"content-security-policy",
     b"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
     b"frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
]


async def _send_json(send, status: int, obj: Any, extra: list | None = None) -> None:
    body = json.dumps(obj, ensure_ascii=False).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json; charset=utf-8"), *(extra or [])]})
    await send({"type": "http.response.body", "body": body})


class SecurityHeaders:
    """Her yanıta güvenlik başlıklarını ekler; `panel.allowed_hosts` doluysa Host başlığını denetler
    (DNS rebinding)."""

    def __init__(self, app, allowed_hosts: list[str] | None = None):
        self.app = app
        self.allowed_hosts = {h.lower() for h in (allowed_hosts or [])}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def wrapped(msg):
            if msg["type"] == "http.response.start":
                names = {k.lower() for k, _ in msg.get("headers", [])}
                msg = {**msg, "headers": [*msg.get("headers", []),
                                          *[h for h in _SEC_HEADERS if h[0] not in names]]}
            await send(msg)

        if self.allowed_hosts:
            headers = {k.lower(): v for k, v in scope.get("headers", [])}
            host = headers.get(b"host", b"").decode("latin-1").lower()
            if host not in self.allowed_hosts:
                return await _send_json(wrapped, 421, {"error": "misdirected_request"})
        if scope.get("path") == "/health" and scope.get("method") == "GET":
            return await _send_json(wrapped, 200, {"status": "ok"})
        await self.app(scope, receive, wrapped)


class PanelAuth(BearerAuth):
    """Basic (parola = admin token; kullanıcı adı yok sayılır) ya da Bearer admin token.
    Hız sınırı mantığı BearerAuth'tan gelir; başarısız denemeler panel denetim kaydına yazılır."""

    def __init__(self, app, tokens: dict[str, str], audit: AuditLog, rate_limit: int, rate_window_s: int):
        super().__init__(app, tokens, audit, rate_limit=rate_limit, rate_window_s=rate_window_s)

    def _presented(self, scope) -> str | None:
        """None = Authorization başlığı yok; "" = başlık var ama çözülemedi (deneme sayılır)."""
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        auth = headers.get(b"authorization", b"").decode("latin-1").strip()
        if not auth:
            return None
        scheme, _, cred = auth.partition(" ")
        if scheme.lower() == "bearer":
            return cred.strip()
        if scheme.lower() == "basic":
            try:
                decoded = base64.b64decode(cred.strip(), validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                return ""
            return decoded.partition(":")[2]
        return ""

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        ip = str((scope.get("client") or ("?", 0))[0])
        now = time.monotonic()
        if self._check_rate_limited(ip, now):
            self.audit.write("panel_auth_rate_limited", remote=ip, path=scope.get("path"))
            return await _send_json(send, 429, {"error": "too_many_requests"},
                                    [(b"retry-after", str(self.rate_window_s).encode())])
        presented = self._presented(scope)
        label = None
        if presented:
            for tok, lab in self.tokens.items():
                if hmac.compare_digest(tok.encode(), presented.encode()):
                    label = lab
        if label is None:
            if presented is not None:      # tarayıcının ilk (başlıksız) isteği deneme sayılmaz
                self._record_failure(ip, now)
                self.audit.write("panel_auth_failed", remote=ip, path=scope.get("path"))
            return await _send_json(send, 401, {"error": "unauthorized"},
                                    [(b"www-authenticate", b'Basic realm="dwh-guard panel", charset="UTF-8"')])
        scope = {**scope, "state": {**(scope.get("state") or {}), "panel_user": label}}
        await self.app(scope, receive, send)


class _PanelAuditLog(AuditLog):
    """Panel kaydı yazılamazsa (ör. denetim klasörü container'a salt-okunur bağlı) panel çalışmaya
    devam eder; giriş/başarısız deneme kaydedilemediği bir kez stderr'e yazılır."""

    _warned = False

    def write(self, event: str, **fields: Any) -> None:
        try:
            super().write(event, **fields)
        except OSError as e:
            if not self._warned:
                self._warned = True
                print(f"UYARI: panel denetim kaydı yazılamıyor ({self.path}): {e}. "
                      "panel.audit_path'i yazılabilir bir yola verin.", file=sys.stderr)


_SAFE_LITERAL = re.compile(r"^[A-ZÇĞİÖŞÜ_]{1,20}$")


def _finding_value(v: Any) -> Any:
    """Bulgu sonucundaki değer: sayı, mantıksal, boş ve tarih aynen; ajanın yazdığı kısa BÜYÜK HARF
    etiketler ('OK', 'HATA') aynen; diğer metinler gösterilmez."""
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, str) and (_SAFE_LITERAL.match(v) or re.match(r"^\d{4}-\d{2}-\d{2}", v)):
        return v
    return "[metin]"


def findings_view(path: str | Path, dialect: str | None = None, limit: int = 100) -> dict:
    """DQ bulgu defterinin panel için temizlenmiş görünümü (yalnızca toplu sonuçlar)."""
    from .findings import FindingStore

    p = Path(path)
    if not p.exists():
        return {"bulgular": [], "toplam": 0, "kesildi": False}
    out = FindingStore(p, create_dir=False).list(limit=limit)
    rows = []
    for r in out["bulgular"]:
        sql, _ = redact_sql(str(r.get("sql", ""))[:20000], dialect)
        rows.append({
            "ts": r.get("ts"), "client": mask_text(str(r.get("client", "")))[0],
            "ad": mask_text(str(r.get("ad", "")))[0], "tablolar": r.get("tablolar", []),
            "sonuc": {str(k): _finding_value(v) for k, v in (r.get("sonuc") or {}).items()},
            "degisim": {str(k): v for k, v in (r.get("degisim") or {}).items() if isinstance(v, (int, float))},
            "sql": sql,
        })
    return {"bulgular": rows, "toplam": out["toplam"], "kesildi": out["kesildi"]}


def build_panel_app(cfg: PanelConfig):
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    reader = AuditReader(cfg.audit_path, cfg.panel_audit_path, dialect=cfg.dialect)
    panel_audit = _PanelAuditLog(cfg.panel_audit_path, include_results=False)
    static = {name: (STATIC_DIR / name).read_bytes() for name in ("index.html", "app.js", "app.css")}
    ctypes = {"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8",
              "app.css": "text/css; charset=utf-8"}

    def page(name: str):
        async def handler(request: Request) -> Response:
            if name == "index.html":
                panel_audit.write("panel_view", viewer=request.scope["state"].get("panel_user"),
                                  remote=request.client.host if request.client else "?")
            return Response(static[name], media_type=ctypes[name].split(";")[0],
                            headers={"content-type": ctypes[name]})
        return handler

    async def api_summary(request: Request) -> Response:
        q = request.query_params
        try:
            limit = max(1, min(int(q.get("limit", cfg.recent_limit)), cfg.recent_limit))
        except ValueError:
            limit = cfg.recent_limit
        events, info = reader.read()
        data = summarize(events, range_=q.get("range", "24h"), since=q.get("since") or None,
                         until=q.get("until") or None, client=q.get("client") or None,
                         tool=q.get("tool") or None, status=q.get("status") or None, limit=limit)
        data["kaynak"] = info
        data["izleyen"] = request.scope["state"].get("panel_user")
        return JSONResponse(data)

    async def api_export(request: Request) -> Response:
        q = request.query_params
        fmt = q.get("format", "csv")
        if fmt not in ("csv", "md"):
            return JSONResponse({"error": "format csv ya da md olmalı"}, status_code=400)
        filters = {k: q.get(k) or None for k in ("range", "since", "until", "client", "tool", "status")}
        events, _ = reader.read()
        now = datetime.now(timezone.utc)
        viewer = request.scope["state"].get("panel_user")
        panel_audit.write("panel_export", viewer=viewer, format=fmt,
                          remote=request.client.host if request.client else "?",
                          filters={k: v for k, v in filters.items() if v})
        kw = dict(range_=filters["range"] or "24h", since=filters["since"], until=filters["until"],
                  client=filters["client"], tool=filters["tool"], status=filters["status"], now=now)
        stamp = now.strftime("%Y%m%d-%H%M")
        if fmt == "csv":
            body = export_csv(select_events(events, **kw)[3])
            ctype, name = "text/csv; charset=utf-8", f"dwh-guard-denetim-{stamp}.csv"
        else:
            body = export_markdown(summarize(events, limit=1, **kw), viewer=viewer, filters=filters, now=now)
            ctype, name = "text/markdown; charset=utf-8", f"dwh-guard-denetim-{stamp}.md"
        return Response(body.encode("utf-8"), media_type=ctype.split(";")[0],
                        headers={"content-type": ctype, "content-disposition": f'attachment; filename="{name}"'})

    async def api_findings(request: Request) -> Response:
        return JSONResponse(findings_view(cfg.findings_path, cfg.dialect) if cfg.findings_path
                            else {"bulgular": [], "toplam": 0, "kesildi": False})

    routes = [Route("/", page("index.html")), Route("/app.js", page("app.js")),
              Route("/app.css", page("app.css")), Route("/api/summary", api_summary),
              Route("/api/export", api_export), Route("/api/findings", api_findings)]
    app = Starlette(routes=routes)
    return SecurityHeaders(
        PanelAuth(app, cfg.tokens, panel_audit, cfg.auth_rate_limit, cfg.auth_rate_window_s),
        allowed_hosts=cfg.allowed_hosts,
    )


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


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
    if not _is_loopback(a.host) and not a.ssl_certfile:
        print("UYARI: panel loopback dışı bir adrese TLS'siz bağlanıyor; admin token ağda açık metin "
              "gider. --ssl-certfile/--ssl-keyfile verin ya da 127.0.0.1'de bırakın.", file=sys.stderr)
    if not _is_loopback(a.host) and not cfg.allowed_hosts:
        print("UYARI: panel.allowed_hosts boş; Host başlığı denetlenmiyor.", file=sys.stderr)
    import uvicorn
    uvicorn.run(build_panel_app(cfg), host=a.host, port=a.port, ssl_certfile=a.ssl_certfile,
                ssl_keyfile=a.ssl_keyfile, log_level="warning")


if __name__ == "__main__":
    main()
