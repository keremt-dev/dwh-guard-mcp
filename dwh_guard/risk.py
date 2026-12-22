"""Çok-turlu çıkarım koruması: istemci (token etiketi) bazında kayan pencerede risk sinyalleri.

Tek tek geçerli görünen sorgular art arda kullanılarak tekil bir kayıt daraltılabilir:
  * ikili arama / fark alma: aynı sorgu kalıbı yalnızca literal'leri değişerek tekrar tekrar
    (`... WHERE id = 42 AND tutar > 12500`, `> 18750`, ...),
  * aynı tabloya kısa sürede çok sayıda filtreli kontrol,
  * k-anonimlik / run_check_min_rows sınırının yoklanması,
  * art arda reddedilen sorgular (kuralları deneme-yanılmayla aşmaya çalışma).

Eşik aşıldığında denetim kaydına `risk_alert` yazılır. `action: throttle` ise o istemcinin veri
araçları (run_check, profile_column, value_distribution, validate_sql) `cooldown_s` boyunca
reddedilir; metadata araçları çalışmaya devam eder.

Kayda ve belleğe HİÇBİR literal değer yazılmaz: sorgu kalıbı ve literal kümesi yalnızca kısa
SHA-256 özetleriyle tutulur. Durum süreç belleğindedir (yeniden başlatmada sıfırlanır) ve istemci
/ anahtar sayısı sınırlıdır.

Bu bir tespit ve caydırma katmanıdır, kanıtlanmış bir gizlilik garantisi (diferansiyel gizlilik)
değildir: eşiğin altında kalan yavaş bir saldırı ya da birden çok token ile yapılan saldırı fark
edilmeyebilir. Asıl koruma DB yetkileri ve denetim kaydının izlenmesidir.
"""
from __future__ import annotations

import copy
import hashlib
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field, fields
from typing import Any, Callable

import sqlglot
from sqlglot import exp

from .audit import CLIENT

ACTIONS = ("warn", "throttle")
DATA_TOOLS = frozenset({"run_check", "profile_column", "profile_table", "value_distribution", "validate_sql"})
SIGNALS = ("rejections", "literal_variants", "filtered_checks", "k_anonymity_hits")
THROTTLE_REASON = "Risk koruması"


@dataclass
class RiskConfig:
    enabled: bool = True
    action: str = "warn"                    # warn: yalnızca risk_alert yaz; throttle: + geçici durdurma
    window_s: int = 600                     # kayan pencere
    max_rejections: int = 10                # pencerede reddedilen çağrı
    max_literal_variants: int = 15          # aynı sorgu kalıbının farklı literal kümeleri
    max_filtered_checks_per_table: int = 40  # aynı tabloya WHERE/FILTER içeren run_check
    max_k_hits: int = 3                     # k-anonimlik (run_check_min_rows) reddi
    cooldown_s: int = 300                   # throttle süresi
    max_clients: int = 1000                 # bellek sınırı
    max_keys_per_client: int = 500          # istemci başına izlenen kalıp / tablo

    @staticmethod
    def from_dict(raw: dict | None) -> "RiskConfig":
        raw = raw or {}
        known = {f.name: f for f in fields(RiskConfig)}
        unknown = set(raw) - set(known)
        if unknown:
            raise ValueError(f"Bilinmeyen risk ayarı: {sorted(unknown)}")
        kw: dict[str, Any] = {}
        for k, v in raw.items():
            if k == "enabled":
                kw[k] = bool(v)
            elif k == "action":
                kw[k] = str(v).lower()
            else:
                kw[k] = max(1, int(v))
        cfg = RiskConfig(**kw)
        if cfg.action not in ACTIONS:
            raise ValueError(f"risk.action 'warn' ya da 'throttle' olmalı (gelen: {cfg.action!r}).")
        return cfg


def _h(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:12]


@dataclass
class _ClientState:
    rejections: deque = field(default_factory=deque)          # zaman damgaları
    k_hits: deque = field(default_factory=deque)
    variants: OrderedDict = field(default_factory=OrderedDict)  # kalıp özeti -> deque[(t, literal özeti)]
    tables: OrderedDict = field(default_factory=OrderedDict)    # tablo -> deque[t]
    alerted: dict = field(default_factory=dict)               # (sinyal, anahtar) -> son uyarı zamanı
    throttled_until: float = 0.0
    last_seen: float = 0.0


class RiskMonitor:
    def __init__(self, cfg: RiskConfig, audit, dialect: str, default_schema: str | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.cfg = cfg
        self.audit = audit
        self.dialect = dialect
        self.default_schema = default_schema or ""
        self.clock = clock
        self.connection = ""                 # çoklu kurulum: kalıp ve tablo sayaçları bağlantıya göre ayrılır
        self._clients: OrderedDict[str, _ClientState] = OrderedDict()
        self._lock = threading.Lock()

    def scoped(self, dialect: str, default_schema: str | None, connection: str) -> "RiskMonitor":
        """Aynı danışman pencerelerini paylaşan, başka bir bağlantının sorgularını okuyan görünüm."""
        view = copy.copy(self)               # _clients ve _lock ortaktır
        view.dialect, view.default_schema, view.connection = dialect, default_schema or "", connection
        return view

    # ---------- durdurma ----------
    def throttle_remaining(self, tool: str) -> int:
        """Bu istemcinin veri aracı çağrısı durdurulmuşsa kalan saniye, değilse 0."""
        if not self.cfg.enabled or self.cfg.action != "throttle" or tool not in DATA_TOOLS:
            return 0
        with self._lock:
            st = self._clients.get(CLIENT.get())
            left = (st.throttled_until - self.clock()) if st else 0
        return max(0, int(left + 0.999))

    # ---------- gözlem ----------
    def _state(self, client: str, now: float) -> _ClientState:
        st = self._clients.get(client)
        if st is None:
            st = self._clients[client] = _ClientState()
        st.last_seen = now
        self._clients.move_to_end(client)
        while len(self._clients) > self.cfg.max_clients:
            self._clients.popitem(last=False)
        return st

    @staticmethod
    def _trim(q: deque, cutoff: float, ts=lambda x: x) -> None:
        while q and ts(q[0]) < cutoff:
            q.popleft()

    def _keyed(self, od: OrderedDict, key: str) -> deque:
        q = od.get(key)
        if q is None:
            q = od[key] = deque()
        od.move_to_end(key)
        while len(od) > self.cfg.max_keys_per_client:
            od.popitem(last=False)
        return q

    def _own(self, key: str) -> str:
        return f"{self.connection}\x1f{key}" if self.connection else key

    def _parse(self, sql: str) -> tuple[str, str, list[str], bool] | None:
        """(kalıp özeti, literal kümesi özeti, tablolar, filtreli mi) — literal'ler yalnızca özetlenir."""
        try:
            stmts = [s for s in sqlglot.parse(sql, read=self.dialect) if s is not None]
        except (sqlglot.errors.ParseError, sqlglot.errors.TokenError, RecursionError, ValueError):
            return None
        if len(stmts) != 1:
            return None
        tree = stmts[0]
        lits = sorted(f"{int(lit.is_string)}:{lit.this}" for lit in tree.find_all(exp.Literal))
        shape = tree.transform(
            lambda n: exp.Placeholder() if isinstance(n, exp.Literal) else n).sql(dialect=self.dialect)
        ctes = {c.alias_or_name.lower() for c in tree.find_all(exp.CTE)}
        tables = sorted({f"{(t.db or self.default_schema).lower()}.{t.name.lower()}".lstrip(".")
                         for t in tree.find_all(exp.Table)
                         if t.name and not (not t.db and t.name.lower() in ctes)})
        filtered = bool(tree.find(exp.Where, exp.Filter, exp.Having))
        return _h(self._own(shape)), _h("\x1f".join(lits)), tables, filtered

    def observe(self, tool: str, status: str, reason: str | None, sql: str | None = None) -> list[dict]:
        """Bir araç çağrısının sonucunu kaydeder; eşik aşılırsa risk_alert yazar ve döner."""
        if not self.cfg.enabled:
            return []
        c = self.cfg
        now = self.clock()
        cutoff = now - c.window_s
        client = CLIENT.get()
        parsed = self._parse(sql) if (sql and tool == "run_check") else None
        hits: list[tuple[str, int, int, str, list[str]]] = []   # sinyal, adet, eşik, anahtar, tablolar
        with self._lock:
            st = self._state(client, now)
            if status == "rejected":
                st.rejections.append(now)
                if reason and "k-anonimlik" in reason:
                    st.k_hits.append(now)
            self._trim(st.rejections, cutoff)
            self._trim(st.k_hits, cutoff)
            if len(st.rejections) >= c.max_rejections:
                hits.append(("rejections", len(st.rejections), c.max_rejections, "", []))
            if len(st.k_hits) >= c.max_k_hits:
                hits.append(("k_anonymity_hits", len(st.k_hits), c.max_k_hits, "", []))
            if parsed is not None:
                shape, lits, tables, filtered = parsed
                q = self._keyed(st.variants, shape)
                q.append((now, lits))
                self._trim(q, cutoff, ts=lambda x: x[0])
                n_var = len({v for _, v in q})
                if n_var >= c.max_literal_variants:
                    hits.append(("literal_variants", n_var, c.max_literal_variants, shape, tables))
                if filtered:
                    for t in tables:
                        tq = self._keyed(st.tables, self._own(t))
                        tq.append(now)
                        self._trim(tq, cutoff)
                        if len(tq) >= c.max_filtered_checks_per_table:
                            hits.append(("filtered_checks", len(tq), c.max_filtered_checks_per_table, _h(self._own(t)), [t]))
            # Aynı (sinyal, anahtar) için pencere başına tek uyarı
            for k in [k for k, t in st.alerted.items() if t < cutoff]:
                del st.alerted[k]
            fresh = []
            for sig, n, thr, key, tables in hits:
                if (sig, key) in st.alerted:
                    continue
                st.alerted[(sig, key)] = now
                if c.action == "throttle":
                    st.throttled_until = max(st.throttled_until, now + c.cooldown_s)
                fresh.append((sig, n, thr, key, tables))
        alerts = []
        for sig, n, thr, key, tables in fresh:
            rec: dict[str, Any] = {"signal": sig, "count": n, "threshold": thr, "window_s": c.window_s,
                                   "action": c.action, "key": key, "tables": tables, "tool": tool}
            if c.action == "throttle":
                rec["cooldown_s"] = c.cooldown_s
            self.audit.write("risk_alert", **rec)
            alerts.append(rec)
        return alerts
