"""Yönetim uygulaması: bağlantı ekleme ve danışman erişimleri. Ayrı süreçtir, varsayılan KAPALIDIR.

  python -m dwh_guard.admin --config config.yaml          # http://127.0.0.1:8767

  * Yalnızca bu makineden açılır: dinlenen adres değiştirilemez, başka adresten gelen istek ve başka Host reddedilir. Uzaktan
    kullanmak için SSH tüneli açın.
  * Kendi token listesi vardır (`admin.tokens`); danışman ve panel token'larıyla kesişemez.
  * Yalnızca bağlantıları, şemaları, EK kişisel veri kolonlarını ve erişimleri değiştirir. Maskeleme, k-anonimlik, risk eşikleri
    ve kolon adı desenleri config.yaml'dadır; buradan görünmez ve değişmez.
  * Veritabanı parolası hiçbir isteğe ya da yanıta girmez; yalnızca parola kaydının adı yazılır.
  * Her değişiklik önce `admin_audit.jsonl`'ye yazılır; yazılamıyorsa değişiklik yapılmaz.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any

from . import db_check
from .access import Access, AccessTable, new_token, token_digest, token_digests
from .audit import CLIENT, AuditLog, bound
from .config import Config, _access, _expand, log_base, managed_path, read_config
from .console import utf8_output
from .db import sanitize_error
from .managed import ENGINES, FieldError, FileError, ManagedFile, clean_access, clean_connection, location, record_key, resolve, to_config
from .masking import mask_text, mask_value
from .panel import AuditReader
from .pii_suggest import ColumnMeta, suggest
from .web import SecurityHeaders, StaticFile, WebAuth, client_ip, expired_note, is_loopback, read_body, send_json

STATIC_DIR = Path(__file__).with_name("admin_static")
PAGES = ("/", "/yeni", "/erisimler")
_MAX_BODY = 512 * 1024
_MIN_TOKEN = 16
_CHANGES = 20
_FAILED = "baglanamadi"
_REASONS = {"kimlik": "Kimlik numarası olabilir", "ad_soyad": "Kişi adı olabilir", "iletisim": "İletişim bilgisi olabilir",
            "adres": "Adres ya da konum olabilir", "dogum": "Doğum tarihi olabilir", "finans": "Finansal bilgi olabilir",
            "ozel_nitelikli": "Özel nitelikli kişisel veri olabilir", "serbest_metin": "Serbest metin, kişisel veri içerebilir"}


@dataclass
class AdminConfig:
    cfg: Config
    access: list[Access]
    audit_path: str
    config_env: frozenset[str] = frozenset()     # config.yaml'ın kullandığı ortam değişkenleri: yönetimden kullanılamaz
    auth_rate_limit: int = 5
    auth_rate_window_s: int = 300

    @staticmethod
    def load(path: str | Path) -> "AdminConfig":
        try:
            raw = read_config(path)
            admin = raw.get("admin") or {}
            if managed_path(admin, Path(path).resolve().parent) is None:
                raise SystemExit("Yönetim uygulaması kapalı. Açmak için config'e admin.enabled: true ve admin.tokens ekleyin.")
            cfg = Config.load(path)
            access = [a for i, item in enumerate(admin.get("tokens") or [])
                      if (a := _access(_expand(item), f"admin.tokens[{i}]", None))]
            if any(len(str(_expand(item.get("token")) or "x" * _MIN_TOKEN)) < _MIN_TOKEN for item in admin.get("tokens") or []):
                raise SystemExit(f"Yönetim token'ı en az {_MIN_TOKEN} karakter olmalı.")
        except ValueError as e:
            raise SystemExit(str(e)) from None
        if not access:
            raise SystemExit("Yönetim uygulaması için en az bir token gerekli (admin.tokens).")
        panel_tokens = (raw.get("panel") or {}).get("tokens")
        try:
            _expand(panel_tokens)
        except ValueError as e:
            print(f"UYARI: panel.tokens yönetim token'ıyla karşılaştırılamadı ({e}). Config'te token yerine token_sha256 "
                  "kullanın.", file=sys.stderr)
        others = {a.digest for a in cfg.access} | token_digests(panel_tokens)
        if any(a.digest in others for a in access):
            raise SystemExit("admin.tokens, http.tokens ya da panel.tokens ile aynı token'ı içeriyor; yönetim için ayrı token verin.")
        custom = _expand(admin.get("audit_path"))            # göreli yol, audit.path ve panel.audit_path gibi çözülür
        audit_path = log_base(Path(path).resolve().parent) / str(custom) if custom else Path(cfg.audit_log).with_name("admin_audit.jsonl")
        # Windows'ta değişken adı büyük/küçük harf ayırmaz: ${dwh_db_password_x} de aynı parolayı okur
        used = frozenset(n.upper() for n in re.findall(r"\$\{(\w+)", json.dumps(raw, default=str)))
        return AdminConfig(cfg, access, str(audit_path), used, int(admin.get("auth_rate_limit", 5)), int(admin.get("auth_rate_window_s", 300)))


class _AdminAudit(AuditLog):
    with_source = False


class LoopbackOnly:
    """Başka makineden gelen isteği reddeder; süreç yanlışlıkla ağa açılsa bile."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and not is_loopback(client_ip(scope)):
            return await send_json(send, 403, {"error": "yalnızca bu makineden"})
        await self.app(scope, receive, send)


class CheckFailed(Exception):
    """Bağlantı kurulamadı; mesaj ekranda ve listede gösterilir."""


class Refused(Exception):
    def __init__(self, message: str, status: int = 409, **extra: Any):
        super().__init__(message)
        self.status, self.extra = status, extra


def _connection_error(e: Exception, cfg: Config) -> str:
    """Bağlantı hatasının ekranda gösterilecek nedeni. Parola ve DB'den gelen değer içermez."""
    record = cfg.password_env or (cfg.credentials[0] if cfg.credentials else "")
    if type(e).__module__.startswith("keyring"):
        return "Parola kasasına ulaşılamadı"
    if isinstance(e, ImportError) or type(e).__name__ == "NoSuchModuleError":
        extra = next((x.extra for x in ENGINES.values() if x.dialect == cfg.dialect), "")
        return f"Veritabanı sürücüsü kurulu değil: pip install dwh-guard-mcp[{extra}]"
    if isinstance(e, ValueError) and record and record in str(e):
        return f"Parola kaydı bulunamadı: {record}"
    if isinstance(e, TimeoutError) or "timeout" in str(e).lower():
        return "Sunucu zamanında yanıt vermedi"
    text = sanitize_error(e, known_names={n for n in (location(cfg), cfg.default_schema or "") if n})
    return mask_text(text)[0][:240]


class Admin:
    """İşlemler; HTTP katmanından bağımsızdır. Veritabanına giden her yol yalnızca katalog okur (db_check)."""

    def __init__(self, ac: AdminConfig, audit: AuditLog):
        self.cfg, self.audit = ac.cfg, audit
        self.file = ManagedFile(ac.cfg.managed_file, ac.cfg.managed_sqlite_dir)
        self._config_env = ac.config_env
        self.sqlite = bool(ac.cfg.managed_sqlite_dir)
        self._usage = AuditReader(ac.cfg.audit_log)         # "son kullanım"; ayrıştırılmış kayıt önbellekte kalır
        self._slots = threading.Semaphore(4)                # aynı anda açılan denetim bağlantısı

    # ---------- değişiklik kaydı ----------
    def _change(self, text: str, apply: Callable[[dict], Any]) -> None:
        """Kayıt ÖNCE yazılır: iz bırakmadan değişiklik yapılamaz."""
        self.audit.write("admin_change", metin=text)
        try:
            self.file.edit(apply)
        except Exception as e:
            self.audit.write("admin_change_failed", metin=text, error=type(e).__name__)
            raise

    def changes(self) -> list[dict]:
        rows = []
        for path in (Path(f"{self.audit.path}.1"), self.audit.path):
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if isinstance(r, dict) and r.get("event") in ("admin_change", "admin_change_failed"):
                    failed = " (yapılamadı)" if r["event"] == "admin_change_failed" else ""
                    rows.append({"ts": r.get("ts"), "kim": r.get("client"), "metin": str(r.get("metin")) + failed})
        return rows[-_CHANGES:][::-1]

    # ---------- bağlantılar ----------
    def _all(self) -> tuple[dict, dict[str, Config], list[Access]]:
        data = self.file.read()
        return data, *resolve(self.cfg, data)

    def _open(self, cfg: Config, work: Callable[[Any, Config], Any]) -> Any:
        """Bağlantıyı açar, `work(db, cfg)` çağırır ve havuzu kapatır. Her hata CheckFailed olur."""
        db = None
        with self._slots:
            try:
                ready = cfg.with_credentials()
                db = db_check.open_db(ready)
                return work(db, ready)
            except FieldError:
                raise
            except Exception as e:
                raise CheckFailed(_connection_error(e, cfg)) from None
            finally:
                if db is not None:
                    db.engine.dispose()

    def _check(self, db, cfg: Config) -> tuple[list[dict], list]:
        cols = db_check.columns(db, cfg.allowed_schemas)
        return db_check.check(db, cfg, cols), cols

    def _verdict(self, items: list[dict]) -> dict:
        state = db_check.overall(items)
        first = next((i for want in (db_check.BLOCK, db_check.WARN, db_check.UNKNOWN) for i in items if i["durum"] == want), None)
        return {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "durum": state, "neden": first["ad"] if first else ""}

    def connections(self) -> list[dict]:
        data, all_, file_access = self._all()
        managed = {c["name"]: c for c in data["connections"]}
        people = [*file_access, *self.cfg.access]
        out = []
        for name, c in all_.items():
            own = managed.get(name) if name not in (self.cfg.connections or {}) else None
            engine = ENGINES[own["type"]].label if own else next((e.label for e in ENGINES.values() if e.dialect == c.dialect), c.dialect)
            out.append({"ad": name, "veritabani": engine, "sunucu": location(c), "semalar": c.allowed_schemas or None,
                        "danisman": sum(name in (a.connections or {}) for a in people), "duzenlenebilir": own is not None,
                        "denetim": data["checks"].get(name)})
        return out

    def recheck(self, name: str) -> None:
        _, all_, _ = self._all()
        if name not in all_:
            raise Refused("Böyle bir bağlantı yok.", 404)
        try:
            verdict = self._verdict(self._open(all_[name], lambda db, c: self._check(db, c)[0]))
        except CheckFailed as e:
            verdict = {**self._verdict([]), "durum": _FAILED, "neden": str(e)}
        self.audit.write("admin_check", baglanti=name, durum=verdict["durum"])
        self.file.edit(lambda d: d["checks"].__setitem__(name, verdict))

    def connection(self, name: str) -> dict:
        """Düzenleme formu için kayıt."""
        for c in self.file.read()["connections"]:
            if c["name"] == name and name not in (self.cfg.connections or {}):
                return c
        raise Refused("Böyle bir bağlantı yok ya da config.yaml'da tanımlı; oradan değiştirilir.", 404)

    def _draft(self, body: dict, complete: bool) -> tuple[dict, Config]:
        """(denetlenmiş kayıt, Config). Ad çakışması ve parola kaydının başka sunucuya gönderilmesi burada durur."""
        keep = {} if complete else {k: v for k, v in (body.get("baglanti") or {}).items()
                                    if k in ("name", "type", "host", "port", "database", "username", "password")}
        item = clean_connection(body.get("baglanti") if complete else keep, self.cfg.managed_sqlite_dir, complete=complete)
        data, all_, _ = self._all()
        editing = body.get("duzenle") is True
        if editing:
            self.connection(item["name"])
        elif item["name"] in all_:
            raise FieldError("name", "Bu adda bir bağlantı var; başka bir ad verin.")
        cfg = to_config(self.cfg, item)
        # Var olan bir parola kaydı başka bir makineye gönderilemez: yönetim oturumu ele geçse de parola dışarı çıkmasın
        if cfg.password_env in self._config_env:
            raise FieldError("password", "Bu ortam değişkenini config.yaml kullanıyor. Bu bağlantı için ayrı bir değişken tanımlayın.")
        if key := record_key(cfg):
            owner = {**{record_key(c): location(c) for c in all_.values()}, **data["records"]}.get(key)
            if owner is not None and str(owner).lower() != location(cfg).lower():
                raise FieldError("password", "Bu parola kaydı başka bir sunucuya ait. Yeni sunucu için ayrı bir kayıt adı verin.")
        return item, cfg

    def draft_schemas(self, body: dict) -> dict:
        _, cfg = self._draft(body, complete=False)
        found = self._open(cfg, lambda db, c: db_check.schemas(db))
        self.audit.write("admin_browse", baglanti=cfg.name, sunucu=location(cfg), sema=len(found))
        return {"semalar": found}

    def draft_pii(self, body: dict) -> dict:
        _, cfg = self._draft({**body, "baglanti": {**(body.get("baglanti") or {}), "pii_columns": []}}, complete=True)
        # Kullanıcının daha önce karar verdiği şemalarda seçimi korunur; yeni şemanın kolonlarına varsayılan uygulanır
        decided = {str(s).lower() for s in body.get("karar") or []} if isinstance(body.get("karar"), list) else set()
        schemas = set(cfg.allowed_schemas)
        chosen = {c for c in (str(x).lower() for x in (body.get("baglanti") or {}).get("pii_columns") or []) if _within(c, schemas)}
        cols = self._open(cfg, lambda db, c: db_check.columns(db, c.allowed_schemas))
        marked = db_check.is_pii(cfg)
        auto = {c.qualified for c in cols if marked(c)}
        found = suggest([ColumnMeta(c.schema, c.table, c.name, c.type, regex_pii=c.qualified in auto) for c in cols])
        listed = [{"kolon": s.qualified, "neden": _REASONS.get(s.category, "Kişisel veri olabilir"), "risk": s.risk,
                   "sec": s.qualified in chosen if _within(s.qualified, decided) else s.category != "serbest_metin"} for s in found]
        extra = sorted(chosen - auto - {s["kolon"] for s in listed})
        return {"toplam": len(cols), "isaretli": len(auto), "supheli": listed, "ek": extra}

    def _inspect(self, body: dict) -> tuple[dict, list[dict], str]:
        item, cfg = self._draft(body, complete=True)
        kept = set(self.connection(item["name"])["pii_columns"]) if body.get("duzenle") is True else set()

        def work(db, c: Config):
            names = {s["ad"].lower() for s in db_check.schemas(db)}
            if missing := [s for s in item["schemas"] if s not in names]:
                raise FieldError("schemas", f"Bu şemalar veritabanında görünmüyor: {', '.join(missing)}")
            items, cols = self._check(db, c)
            unknown = sorted(set(item["pii_columns"]) - {x.qualified for x in cols})
            # Yetkisi kaldırılan kolon kataloğda görünmez: işaretini silmeye zorlamak korumayı azaltırdı
            hidden = [x for x in unknown if x in kept or db_check.hides_columns(db)]
            if hidden:
                items.append(db_check.hidden_columns(hidden))
            return items, db_check.commands(db, c, cols), [x for x in unknown if x not in hidden]
        items, commands, unknown = self._open(cfg, work)
        if unknown:
            raise FieldError("pii_columns", f"Seçilen şemalarda böyle bir kolon yok: {', '.join(unknown[:5])}")
        return item, items, commands

    def draft_check(self, body: dict) -> dict:
        _, items, commands = self._inspect(body)
        return {"durum": db_check.overall(items), "maddeler": items, "komutlar": commands}

    def save(self, body: dict) -> dict:
        """Denetim burada yeniden yapılır; istemcinin gönderdiği denetim sonucuna güvenilmez."""
        item, items, _ = self._inspect(body)
        cfg = to_config(self.cfg, item)
        state = db_check.overall(items)
        if state == db_check.BLOCK:
            raise Refused("Yazma yetkisi olan kullanıcıyla bağlantı kaydedilmez. Yetkiyi kaldırıp yeniden denetleyin.",
                          durum=state, maddeler=items)
        if state != db_check.OK and body.get("uyariyla") is not True:
            raise Refused("Denetimde uyarı var. Kaydetmek için uyarıları onaylayın.", durum=state, maddeler=items)
        verdict, name = self._verdict(items), item["name"]
        before = self.file.read()
        old = next((c for c in before["connections"] if c["name"] == name), None)
        if (old is not None) != (body.get("duzenle") is True):
            raise Refused("Bağlantı bu sırada değişti; sayfayı yenileyip yeniden deneyin.")
        stale = [a["label"] for a in before["access"] if old is None and name in a["connections"]]
        text = f"{name}: " + (describe_change(old, item) if old else "bağlantı oluşturuldu")
        if state != db_check.OK:
            text += f" (uyarıyla: {verdict['neden']})"
        if stale:
            text += f"; aynı adlı eski bağlantının yetkileri kaldırıldı: {', '.join(stale[:10])}"

        def apply(d: dict) -> None:
            if next((c for c in d["connections"] if c["name"] == name), None) != old:
                raise Refused("Bağlantı bu sırada değişti; sayfayı yenileyip yeniden deneyin.")
            if old is None:                  # eski bir bağlantının yetkisi yeni veritabanına geçmesin
                _drop_grants(d, name)
            d["connections"] = [item if c["name"] == name else c for c in d["connections"]] + ([] if old else [item])
            d["checks"][name] = verdict
            if key := record_key(cfg):
                d["records"][key] = location(cfg)
        self._change(text, apply)
        return {"ad": name}

    def delete(self, name: str) -> dict:
        self.connection(name)

        def apply(d: dict) -> None:
            d["connections"] = [c for c in d["connections"] if c["name"] != name]
            d["checks"].pop(name, None)
            _drop_grants(d, name)
        self._change(f"{name}: bağlantı ve danışman yetkileri kaldırıldı", apply)
        return {"ad": name}

    # ---------- erişimler ----------
    def accesses(self) -> dict:
        _, all_, from_file = self._all()
        last = {e["client"]: e["ts"] for e in self._usage.read()[0] if e["event"] == "tool_call"}
        rows = [{"danisman": a.label, "bitis": a.expires.isoformat() if a.expires else None,
                 "doldu": a.expires is not None and a.expires < date.today(), "son": last.get(a.label), "iptal_edilebilir": own,
                 "baglantilar": [{"ad": n, "semalar": None if s is None else list(s)} for n, s in (a.connections or {}).items()]}
                for own, group in ((False, self.cfg.access), (True, from_file)) for a in group]
        return {"erisimler": rows, "baglantilar": [{"ad": n, "semalar": c.allowed_schemas} for n, c in all_.items() if c.allowed_schemas]}

    def grant(self, body: dict) -> dict:
        """Yeni erişim. Token yalnızca bu yanıtta bir kez döner."""
        _, all_, from_file = self._all()
        label, wanted = str(body.get("danisman") or "").strip(), body.get("baglantilar")
        try:
            expires = date.fromisoformat(str(body.get("bitis") or ""))
        except ValueError:
            raise FieldError("bitis", "Bitiş tarihini seçin.") from None
        if expires < date.today():
            raise FieldError("bitis", "Bitiş tarihi geçmişte olamaz.")
        token = new_token()
        record = {"label": label, "token_sha256": token_digest(token), "expires": expires.isoformat(), "connections": wanted}
        entry = clean_access(record, all_)
        if any(a.label.lower() == label.lower() for a in (*from_file, *self.cfg.access)):
            raise FieldError("danisman", "Bu adla bir erişim var. Önce onu iptal edin ya da başka bir ad verin.")
        if mask_text(label)[1]:
            raise FieldError("danisman", "Danışman adına kişisel numara ya da e-posta yazmayın.")
        if set(wanted) != set(entry.connections):
            raise FieldError("baglantilar", "Seçilen bağlantılardan biri artık yok; sayfayı yenileyin.")
        for name, schemas in entry.connections.items():
            allowed = all_[name].allowed_schemas
            if not schemas or not set(schemas) <= set(allowed):
                raise FieldError("baglantilar", f"{name}: en az bir izinli şema seçin.")
        record["connections"] = {n: list(s) for n, s in entry.connections.items()}
        shown = "; ".join(f"{n} ({', '.join(s)})" for n, s in entry.connections.items())

        def apply(d: dict) -> None:
            if any(a["label"].lower() == label.lower() for a in d["access"]):
                raise Refused("Bu adla bir erişim bu sırada eklendi.")
            d["access"].append(record)
        self._change(f"{label}: erişim verildi: {shown}, bitiş {expires.strftime('%d.%m.%Y')}", apply)
        return {"danisman": label, "token": token, "bitis": expires.isoformat()}

    def revoke(self, body: dict) -> dict:
        label = str(body.get("danisman") or "")

        def without(d: dict) -> list[dict]:
            return [a for a in d["access"] if a["label"] != label]
        data = self.file.read()
        if len(without(data)) == len(data["access"]):
            raise Refused("Böyle bir erişim yok ya da config.yaml'da tanımlı; oradan kaldırılır.", 404)
        self._change(f"{label}: erişim iptal edildi", lambda d: d.__setitem__("access", without(d)))
        return {"danisman": label}


def _within(column: str, schemas: set[str]) -> bool:
    return any(column.startswith(s + ".") for s in schemas)


def _drop_grants(d: dict, name: str) -> None:
    for a in d["access"]:
        a["connections"].pop(name, None)
    d["access"] = [a for a in d["access"] if a["connections"]]


def describe_change(old: dict, new: dict) -> str:
    """Değişiklik kaydının metni; yalnızca adlar yer alır."""
    parts = []
    for key, one, many in (("schemas", "şeması", "şemaları"), ("pii_columns", "kişisel veri kolonu", "kişisel veri kolonları")):
        for names, verb in ((sorted(set(new[key]) - set(old[key])), "eklendi"), (sorted(set(old[key]) - set(new[key])), "çıkarıldı")):
            if names:
                parts.append(f"{', '.join(names[:10])}{' …' if len(names) > 10 else ''} {one if len(names) == 1 else many} {verb}")
    labels = {"host": "sunucu", "port": "port", "database": "veritabanı", "username": "kullanıcı", "type": "tür"}
    parts += [f"{label} değişti: {new.get(k)}" for k, label in labels.items() if old.get(k) != new.get(k)]
    parts += ["parola kaydı değişti"] if old.get("password") != new.get("password") else []
    parts += [f"varsayılan şema {new['default_schema']}"] if old["default_schema"] != new["default_schema"] else []
    parts += [f"zaman aşımı {new['timeout_s']} saniye"] if old["timeout_s"] != new["timeout_s"] else []
    return "; ".join(parts) or "değişiklik olmadan yeniden kaydedildi"


def build_admin_app(ac: AdminConfig, port: int = 8767):
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    audit = _AdminAudit(ac.audit_path, include_results=False)
    admin = Admin(ac, audit)
    access = AccessTable(ac.access)
    index = StaticFile(STATIC_DIR / "index.html")

    async def page(request: Request) -> Response:
        return index

    def respond(out: Any, status: int = 200, mask: bool = True) -> JSONResponse:
        # Yeni token bu yanıtta bir kez gösterilir; genel maskeleme onu gizlemesin diye ayrı eklenir
        token = out.pop("token", None) if isinstance(out, dict) else None
        body = mask_value(out)[0] if mask else out
        return JSONResponse({**body, "token": token} if token else body, status_code=status)

    async def run(request: Request, work: Callable[[], Any], mask: bool = True) -> Response:
        user: Access = request.scope["state"]["user"]
        with bound((CLIENT, user.label)):
            try:
                return respond(await run_in_threadpool(work), mask=mask)
            except FieldError as e:
                return respond({"hata": str(e), "alan": e.field}, 400)
            except CheckFailed as e:
                return respond({"hata": f"Bağlanamadı: {e}", "durum": _FAILED}, 409)
            except Refused as e:
                return respond({"hata": str(e), **e.extra}, e.status)
            except FileError as e:
                audit.write("admin_error", path=request.url.path, error=type(e).__name__)
                return respond({"hata": f"{e} Dosyayı düzeltene kadar oradan gelen bağlantı ve erişimler kapalıdır."}, 500)
            except Exception as e:  # noqa: BLE001 (ayrıntı yalnızca kayda; ekrana genel mesaj)
                audit.write("admin_error", path=request.url.path, error=type(e).__name__)
                return respond({"hata": "İşlem yapılamadı. Bağlantı dosyası ya da değişiklik kaydı yazılamıyor olabilir."}, 500)

    def get(work: Callable[..., Any], mask: bool = True):
        async def endpoint(request: Request) -> Response:
            return await run(request, partial(work, **request.path_params), mask)
        return endpoint

    def post(work: Callable[..., Any]):
        async def endpoint(request: Request) -> Response:
            if not request.headers.get("content-type", "").lower().startswith("application/json"):
                return respond({"hata": "application/json gerekli."}, 415)
            try:
                body = json.loads(await read_body(request.receive, _MAX_BODY) or b"")
            except (ValueError, RecursionError):
                body = None
            if not isinstance(body, dict):
                return respond({"hata": "Geçersiz istek gövdesi."}, 400)
            return await run(request, partial(work, body, **request.path_params))
        return endpoint

    def overview() -> dict:
        return {"baglantilar": admin.connections(), "degisiklikler": admin.changes()}

    def recheck(body: dict, name: str) -> dict:
        admin.recheck(name)
        return overview()

    async def api_me(request: Request) -> Response:
        return respond({"kullanici": request.scope["state"]["user"].label, "turler": [
            {"kod": k, "ad": e.label, "port": e.port} for k, e in ENGINES.items() if k != "sqlite" or admin.sqlite]})

    app = Starlette(routes=[
        *[Route(p, page) for p in PAGES],
        Route("/yonetim.js", StaticFile(STATIC_DIR / "yonetim.js"), methods=["GET"]),
        Route("/api/me", api_me),
        Route("/api/baglantilar", get(overview), methods=["GET"]),
        Route("/api/baglantilar", post(admin.save), methods=["POST"]),
        # Formu dolduran kayıt maskelenmez: e-posta biçimli kullanıcı adı bozulup geri kaydedilirdi
        Route("/api/baglantilar/{name}", get(admin.connection, mask=False), methods=["GET"]),
        Route("/api/baglantilar/{name}/denetle", post(recheck), methods=["POST"]),
        Route("/api/baglantilar/{name}/kaldir", post(lambda body, name: admin.delete(name)), methods=["POST"]),
        Route("/api/taslak/semalar", post(admin.draft_schemas), methods=["POST"]),
        Route("/api/taslak/kisisel", post(admin.draft_pii), methods=["POST"]),
        Route("/api/taslak/denetim", post(admin.draft_check), methods=["POST"]),
        Route("/api/erisimler", get(admin.accesses), methods=["GET"]),
        Route("/api/erisimler", post(admin.grant), methods=["POST"]),
        Route("/api/erisimler/iptal", post(admin.revoke), methods=["POST"]),
    ])
    auth = WebAuth(app, access.lookup, audit, cookie="dwh_guard_yonetim", event="admin", pages=PAGES, rate_limit=ac.auth_rate_limit,
                   rate_window_s=ac.auth_rate_window_s, label=lambda u: u.label, still_valid=access.current,
                   note=partial(expired_note, access))
    hosts = [f"{h}:{port}" for h in ("localhost", "127.0.0.1", "[::1]")]
    return LoopbackOnly(SecurityHeaders(auth, allowed_hosts=hosts))


def main(argv: list[str] | None = None) -> None:
    utf8_output()
    ap = argparse.ArgumentParser(prog="dwh-guard-admin", description="dwh-guard yönetim uygulaması (yalnızca bu makineden)")
    ap.add_argument("--config", required=True)
    ap.add_argument("--port", type=int, default=8767)
    a = ap.parse_args(argv)
    ac = AdminConfig.load(a.config)
    import uvicorn
    print(f"Yönetim uygulaması: http://127.0.0.1:{a.port}/ (yalnızca bu makineden)", file=sys.stderr)
    # Vekil başlıklarına güvenilmez: istemci adresi X-Forwarded-For ile değiştirilemesin
    uvicorn.run(build_admin_app(ac, a.port), host="127.0.0.1", port=a.port, log_level="warning", proxy_headers=False)


if __name__ == "__main__":
    main()
