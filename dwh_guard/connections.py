"""Çoklu bağlantı: her bağlantı kendi veritabanı, şemaları ve kişisel veri kurallarıyla ayrı bir araç takımıdır.

Yönlendirici araç adına bakıp çağrıyı danışmanın YETKİLİ olduğu bağlantının araçlarına verir; SQL çalıştırmaz ve kendi veri
yolu yoktur. Aracın kendisi `server.build_tools`'tan gelir, bütün kurallar (risk, guard, maskeleme, kayıt) orada uygulanır.

  * Danışman yetkisi olmayan bağlantının adını hiçbir yanıtta görmez: olmayan bağlantı ile yetkisiz bağlantının yanıtı aynıdır.
  * Risk penceresi danışman etiketine göredir ve bağlantılar arasında ortaktır: sınır, bağlantı değiştirerek katlanamaz.
  * Bir bağlantının kurulamaması (ör. parola kaydı yok) diğerlerini etkilemez.
"""
from __future__ import annotations

import inspect
import threading
from collections.abc import Callable, Mapping
from typing import Any

from .audit import CLIENT_CONNECTIONS, CLIENT_SCHEMAS, CONNECTION, AuditLog, bound
from .config import Config
from .findings import FindingStore
from .guard import GuardViolation
from .risk import RiskMonitor
from .workspace import NO_CONNECTION

INSTRUCTIONS = """\
Bu sunucuda birden çok veritabanı bağlantısı olabilir. Önce list_connections ile yetkili olduğunuz bağlantıları görün ve
araçlara connection="ad" verin; tek bağlantınız varsa boş bırakılabilir. Bir sorgu yalnızca tek bağlantıda çalışır.
"""
_DOC = "\nconnection: list_connections'ın döndürdüğü bağlantı adı; tek bağlantınız varsa boş bırakılabilir."
_UNAVAILABLE = "Bağlantı şu an kullanılamıyor (sunucudaki ayarı ya da kimlik bilgisi eksik). BT ekibine bildirin."


class _Runtime:
    """Bir bağlantının araçları. İlk çağrıda kurulur: parola kasasına ulaşılamaması sunucunun açılmasını engellemez."""

    def __init__(self, cfg: Config, build: Callable[[Config], Any]):
        self.cfg, self._build = cfg, build
        self._toolset = None
        self._lock = threading.Lock()

    def toolset(self):
        with self._lock:
            if self._toolset is None:
                self._toolset = self._build(self.cfg.with_credentials())
            return self._toolset

    def close(self) -> None:
        with self._lock:
            if self._toolset is not None:
                self._toolset.close()


class ConnectionHub:
    def __init__(self, cfg: Config, audit: AuditLog, risk: RiskMonitor | None = None, findings: FindingStore | None = None):
        from .server import CallPipeline, Toolset, build_tools
        self.risk = risk or RiskMonitor(cfg.risk, audit, "")
        findings = findings or FindingStore(cfg.findings_path)
        self._gate = CallPipeline(audit, self.risk)
        self._audit = audit
        self._runtimes: dict[str, _Runtime] = {}
        self.refresh: Callable[[], None] = lambda: None      # yönetim dosyası değiştiyse `update` çağırır

        def build(c: Config):
            return build_tools(c, None, audit, self.risk.scoped(c.dialect, c.default_schema, c.name), findings.scoped(c.name))
        self._build = build
        self.update(cfg.connections)

        # Araçların imzası ve açıklaması bağlantıdan bağımsızdır; bu örnek takım hiçbir veritabanına bağlanmaz.
        template = build_tools(cfg.template(), None, audit, self.risk, findings)
        self.toolset = Toolset(connections=self.describe)
        for kind in ("mcp", "web"):
            for name, fn in getattr(template, kind).items():
                getattr(self.toolset, kind)[name] = fn if name in NO_CONNECTION else self._routed(kind, name, fn)
        self.toolset.mcp = {"list_connections": self._list_connections(), **self.toolset.mcp}

    def update(self, connections: Mapping[str, Config]) -> None:
        """Bağlantı listesini değiştirir. Değişmeyen bağlantının havuzu ve önbelleği korunur."""
        old = self._runtimes
        self._runtimes = {n: old[n] if n in old and old[n].cfg == c else _Runtime(c, self._build) for n, c in connections.items()}
        for n, rt in old.items():
            if self._runtimes.get(n) is not rt:
                rt.close()

    def visible(self) -> dict[str, tuple[str, ...] | None]:
        """Bu danışmanın bağlantıları -> şema kısıtı. Kimliksiz yerel kullanımda (stdio) hepsi."""
        self.refresh()
        grants, runtimes = CLIENT_CONNECTIONS.get(), self._runtimes
        if grants is None:
            return {n: None for n in runtimes}
        return {n: s for n, s in grants.items() if n in runtimes}

    def describe(self) -> list[dict]:
        from .server import effective_schemas
        out = []
        for name, grant in self.visible().items():
            rt = self._runtimes.get(name)
            if rt is None:                       # bu arada kaldırıldı
                continue
            schemas, default = effective_schemas(rt.cfg.allowed_schemas, grant), rt.cfg.default_schema
            out.append({"ad": name, "veritabani": rt.cfg.dialect, "semalar": schemas, "varsayilan_sema":
                        default if default and (schemas is None or default.lower() in schemas) else None})
        return out

    def _list_connections(self) -> Callable[..., dict]:
        def list_connections() -> dict:
            """Yetkili olduğunuz veritabanı bağlantılarını, türünü ve izinli şemalarını listeler."""
            return self._gate("list_connections", {}, lambda: {"baglantilar": self.describe()})
        return list_connections

    def _routed(self, kind: str, tool: str, template: Callable[..., dict]) -> Callable[..., dict]:
        def fn(*, connection: str = "", **kwargs: Any) -> dict:
            return self._call(kind, tool, connection, kwargs)
        sig = inspect.signature(template, eval_str=True)
        fn.__name__ = fn.__qualname__ = tool
        fn.__doc__ = inspect.cleandoc(template.__doc__ or "") + _DOC
        fn.__signature__ = sig.replace(parameters=[*sig.parameters.values(), inspect.Parameter(
            "connection", inspect.Parameter.KEYWORD_ONLY, default="", annotation=str)])
        return fn

    def _call(self, kind: str, tool: str, connection: str, kwargs: dict[str, Any]) -> dict:
        visible = self.visible()
        asked = str(connection or "").strip()[:100]
        name = asked.lower() or (next(iter(visible)) if len(visible) == 1 else "")
        rt = self._runtimes.get(name) if name in visible else None
        if rt is None:
            own = f" Bağlantılarınız: {', '.join(visible)}." if visible else " Tanımlı bağlantınız yok."
            message = (f"Bağlantı bulunamadı ya da yetkiniz yok: {asked}." if asked else "Bağlantı adı gerekli (connection).") + own

            def refuse() -> dict:
                raise GuardViolation(message)
            return self._gate(tool, {**kwargs, "connection": asked}, refuse)
        grant = visible[name]
        with bound((CLIENT_SCHEMAS, None if grant is None else list(grant)), (CONNECTION, name)):
            try:
                run = getattr(rt.toolset(), kind)[tool]
            except Exception as e:                       # ör. keyring kaydı yok, sürücü kurulu değil
                self._audit.write("connection_error", error=type(e).__name__)

                def unavailable() -> dict:
                    raise LookupError(_UNAVAILABLE)
                return {"baglanti": name, **self._gate(tool, kwargs, unavailable)}
            return {"baglanti": name, **run(**kwargs)}
