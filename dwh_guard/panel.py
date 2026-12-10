"""dwh-guard izleme paneli: denetim kaydını (JSONL) okuyup özetleyen, salt-okur bir web arayüzü.

Güvenlik sınırları
  * Veritabanına BAĞLANMAZ; DB kimlik bilgisini yüklemez. Yalnızca `audit.path` ve onun
    döndürülmüş kopyalarını (`.1`, `.2`, ...) okur.
  * Ayrı süreç, ayrı port (varsayılan 127.0.0.1:8766) ve AYRI admin token'ı (`panel.tokens`).
    MCP danışman token'ları (`http.tokens`) paneli açamaz; iki liste çakışırsa panel başlamaz.
  * `/health` dışındaki her yol kimlik doğrulama ister (Basic: parola=token, ya da Bearer).
  * Kayıttaki `result` alanı hiç okunmaz/gösterilmez. SQL metnindeki TÜM literal'ler ve
    yorumlar `?` / `/*…*/` ile değiştirilir; serbest metinler (`reason`, `purpose`, client
    etiketi) `masking.py` ile maskelenir ve tırnak içi değerler gizlenir. Temizlik okuma
    anında yapılır; ham kayıt bellekte tutulmaz.

Çalıştırma:
  python -m dwh_guard.panel --config config.yaml                 # http://127.0.0.1:8766
"""
from __future__ import annotations

import argparse
import base64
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

import yaml

from .audit import AuditLog
from .config import _DIALECTS, _expand
from .masking import mask_text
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

    @staticmethod
    def load(path: str | Path) -> "PanelConfig":
        """Yalnızca `audit` ve `panel` bölümlerini (çakışma kontrolü için `http.tokens`'ı)
        okur. `database` bölümüne dokunmaz: DB URL'si/parolası için ortam değişkeni ya da
        keyring gerekmez."""
        base = Path(path).resolve().parent
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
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
            allowed_hosts=[h.lower() for h in pnl.get("allowed_hosts", []) or []],
            auth_rate_limit=int(pnl.get("auth_rate_limit", 5)),
            auth_rate_window_s=int(pnl.get("auth_rate_window_s", 300)),
            recent_limit=max(1, min(int(pnl.get("recent_limit", 200)), 2000)),
            dialect=str(dialect) if dialect else None,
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


def summarize(events: list[dict], *, range_: str = "24h", since: str | None = None,
              until: str | None = None, client: str | None = None, tool: str | None = None,
              status: str | None = None, limit: int = 200, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    t_from = _parse_ts(since) if since else None
    t_to = _parse_ts(until) if until else None
    if t_from is None and range_ in _RANGES:
        t_from = now - _RANGES[range_]
    lo = t_from.timestamp() if t_from else float("-inf")
    hi = t_to.timestamp() if t_to else float("inf")

    in_range = [e for e in events if lo <= e["_t"] <= hi]
    clients = sorted({e["client"] for e in in_range if e["event"] == "tool_call"})
    tools = sorted({e["tool"] for e in in_range if e["event"] == "tool_call"})

    def match(e: dict) -> bool:
        if client and e.get("client") != client:
            return False
        if e["event"] == "tool_call":
            return (not tool or e["tool"] == tool) and (not status or e["status"] == status)
        if e["event"] in AUTH_EVENTS:
            # kimlik olaylarında araç yok; araç ya da durum filtresi seçiliyse dışarıda kalır
            return not tool and status in (None, "", "auth")
        return False

    sel = [e for e in in_range if match(e)]
    calls = [e for e in sel if e["event"] == "tool_call"]
    auths = [e for e in sel if e["event"] in AUTH_EVENTS]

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

    recent = []
    for e in reversed(sel[-max(1, limit):]):
        r = {k: v for k, v in e.items() if not k.startswith("_")}
        recent.append(r)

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
        },
        "zaman_serisi": series,
        "araclar": breakdown("tool"),
        "clientlar": breakdown("client"),
        "red_nedenleri": [{"arac": t, "neden": r, "adet": c} for (t, r), c in reasons.most_common(25)],
        "hata_nedenleri": [{"arac": t, "neden": r, "adet": c} for (t, r), c in errors.most_common(25)],
        "giris_olaylari": [{"olay": ev, "ip": ip, "adet": c}
                           for (ev, ip), c in sorted(by_remote.items(), key=lambda x: -x[1])[:50]],
        "son_olaylar": recent,
    }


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

    routes = [Route("/", page("index.html")), Route("/app.js", page("app.js")),
              Route("/app.css", page("app.css")), Route("/api/summary", api_summary)]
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
