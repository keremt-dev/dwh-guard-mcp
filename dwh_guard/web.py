"""Web arayüzlerinin ortak güvenlik katmanı: Bearer doğrulama, tarayıcı oturumu, Origin denetimi, güvenlik başlıkları.

  * Tarayıcı bir kez token ile girer; sonra yalnızca rastgele oturum kimliği taşıyan HttpOnly + SameSite=Strict çerez
    kullanılır. Token tarayıcıda saklanmaz; sunucu oturum kimliğinin yalnızca özetini bellekte tutar.
  * Çerezler porta göre ayrılmaz (localhost:8765 ile :8766 aynı çerezleri alır): her arayüzün çerez adı ve oturum
    deposu ayrıdır, birinin oturumu öbüründe geçmez.
  * Durum değiştiren her istekte Origin denetlenir. Tarayıcı bu başlığı kendisi yazar; betikler (Bearer/Basic) yazmaz.
  * 401 yanıtı `Basic` istemez: tarayıcı kendi parola penceresini açmasın, giriş sayfası görünsün.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit

from .access import AccessTable
from .audit import AuditLog, acting_as

SHARED_DIR = Path(__file__).resolve().parent / "web_static"
CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                 ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}
LOGIN_PAGE = "/giris"
LOGIN_API = "/api/login"
LOGOUT_API = "/api/logout"
# Girişten önce de gereken ya da üç arayüzün paylaştığı dosyalar; hiçbiri veri içermez.
PUBLIC_ASSETS = {LOGIN_PAGE: "giris.html", "/giris.js": "giris.js", "/ortak.js": "ortak.js", "/ortak.css": "ortak.css",
                 "/bulgular.js": "bulgular.js"}
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
_LOGIN_MAX_BODY = 4096

SEC_HEADERS = [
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


# ---------------------------------------------------------------- yardımcılar
def header(scope, name: bytes) -> str:
    return next((v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == name), "")


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def client_ip(scope) -> str:
    return str((scope.get("client") or ("?", 0))[0])


async def send_json(send, status: int, obj: Any, extra: list | None = None) -> None:
    body = json.dumps(obj, ensure_ascii=False).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json; charset=utf-8"), *(extra or [])]})
    await send({"type": "http.response.body", "body": body})


async def read_body(receive, limit: int) -> bytes | None:
    """İstek gövdesi; `limit` aşılırsa None."""
    body = b""
    while True:
        msg = await receive()
        if msg["type"] != "http.request":
            return None
        body += msg.get("body", b"")
        if len(body) > limit:
            return None
        if not msg.get("more_body"):
            return body


def same_origin(scope, *, explicit_credential: bool = False) -> bool:
    """Durum değiştiren istek bu arayüzün kendi sayfasından mı geliyor?

    Origin varsa host:port birebir Host başlığıyla aynı olmalıdır; `null` ve başka port reddedilir. Origin yoksa istek
    yalnızca tarayıcı dışından (Authorization başlığını açıkça gönderen betik) kabul edilir."""
    origin = header(scope, b"origin")
    if not origin:
        return explicit_credential and header(scope, b"sec-fetch-site") in ("", "same-origin", "none")
    try:
        o = urlsplit(origin)
    except ValueError:
        return False
    if o.scheme not in ("http", "https") or (scope.get("scheme") == "https" and o.scheme != "https"):
        return False
    return bool(o.netloc) and o.netloc.lower() == header(scope, b"host").lower()


# ---------------------------------------------------------------- hız sınırı ve Bearer
class FailureLimiter:
    """IP başına başarısız deneme sayacı (kayan pencere)."""

    def __init__(self, rate_limit: int, rate_window_s: int, max_tracked_ips: int = 10000):
        self.rate_limit = max(0, int(rate_limit))
        self.rate_window_s = max(1, int(rate_window_s))
        # Uzun süre çalışan sunucuda farklı IP'lerden gelen taramalar belleği büyütmesin:
        # boşalan kayıtlar silinir, pencere başına bir kez tam temizlik yapılır ve izlenen IP
        # sayısı sınırlanır (en eski başarısızlığı olan IP düşer).
        self.max_tracked_ips = max(1, int(max_tracked_ips))
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._next_sweep = 0.0
        self._lock = threading.Lock()

    def _prune(self, ip: str, cutoff: float) -> deque[float] | None:
        """Kilit altında çağrılır: IP'nin süresi dolan kayıtlarını atar, boşaldıysa anahtarı siler."""
        q = self._failures.get(ip)
        if q is None:
            return None
        while q and q[0] < cutoff:
            q.popleft()
        if not q:
            del self._failures[ip]
            return None
        return q

    def _check_rate_limited(self, ip: str, now: float) -> bool:
        if self.rate_limit <= 0:
            return False
        with self._lock:
            q = self._prune(ip, now - self.rate_window_s)
            return q is not None and len(q) >= self.rate_limit

    def _record_failure(self, ip: str, now: float) -> None:
        if self.rate_limit <= 0:
            return
        cutoff = now - self.rate_window_s
        with self._lock:
            if now >= self._next_sweep:
                for key in list(self._failures):
                    self._prune(key, cutoff)
                self._next_sweep = now + self.rate_window_s
            q = self._prune(ip, cutoff)
            if q is None:
                q = self._failures[ip] = deque()
            q.append(now)
            self._failures.move_to_end(ip)
            while len(self._failures) > self.max_tracked_ips:
                self._failures.popitem(last=False)


def match_token(tokens: dict[str, str], presented: str) -> str | None:
    """Listedeki token'ın kendisi ya da None. Bütün liste gezilir (süre, hangi token'ın tuttuğunu ele vermez)."""
    found = None
    for tok in tokens:
        if hmac.compare_digest(tok.encode(), presented.encode()):
            found = tok
    return found


def expired_note(access: AccessTable, token: str) -> dict[str, Any]:
    """Süresi dolmuş token'ın denetim alanları: BT, danışmanın neden giremediğini görsün."""
    a = access.expired(token) if token else None
    return {"client": a.label, "expired": True} if a else {}


class BearerAuth(FailureLimiter):
    """Saf ASGI ara katmanı. Token -> danışman kimliği ve yetkisi; IP bazlı 401 hız sınırlaması."""

    def __init__(self, app, access: AccessTable, audit: AuditLog,
                 rate_limit: int = 10, rate_window_s: int = 60, max_tracked_ips: int = 10000):
        super().__init__(rate_limit, rate_window_s, max_tracked_ips)
        self.app, self.access, self.audit = app, access, audit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        ip = client_ip(scope)
        now = time.monotonic()
        if self._check_rate_limited(ip, now):
            self.audit.write("auth_rate_limited", remote=ip, path=scope.get("path"))
            return await send_json(send, 429, {"error": "too_many_requests"},
                                   [(b"retry-after", str(self.rate_window_s).encode())])
        auth = header(scope, b"authorization")
        token = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
        access = self.access.lookup(token) if token else None
        if access is None:
            self._record_failure(ip, now)
            self.audit.write("auth_failed", remote=ip, path=scope.get("path"), **expired_note(self.access, token))
            return await send_json(send, 401, {"error": "unauthorized"}, [(b"www-authenticate", b"Bearer")])
        with acting_as(access):
            await self.app(scope, receive, send)


# ---------------------------------------------------------------- tarayıcı oturumu
@dataclass
class _Session:
    principal: Any
    created: float
    seen: float


class SessionStore:
    """Bellekte oturumlar: kimliğin SHA-256 özeti -> kullanıcı. Süreç yeniden başlayınca hepsi düşer."""

    def __init__(self, idle_s: int = 3600, max_age_s: int = 8 * 3600, max_sessions: int = 1000,
                 clock: Callable[[], float] = time.monotonic):
        self.idle_s, self.max_age_s, self.max_sessions, self.clock = idle_s, max_age_s, max_sessions, clock
        self._items: OrderedDict[str, _Session] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _key(sid: str) -> str:
        return hashlib.sha256(sid.encode("utf-8", "replace")).hexdigest()

    def create(self, principal: Any) -> str:
        sid = secrets.token_urlsafe(32)
        now = self.clock()
        with self._lock:
            self._items[self._key(sid)] = _Session(principal, now, now)
            while len(self._items) > self.max_sessions:
                self._items.popitem(last=False)
        return sid

    def get(self, sid: str) -> Any | None:
        if not sid:
            return None
        now, key = self.clock(), self._key(sid)
        with self._lock:
            s = self._items.get(key)
            if s is None:
                return None
            if now - s.seen > self.idle_s or now - s.created > self.max_age_s:
                del self._items[key]
                return None
            s.seen = now
            self._items.move_to_end(key)
            return s.principal

    def drop(self, sid: str) -> None:
        with self._lock:
            self._items.pop(self._key(sid), None)


class SecurityHeaders:
    """Her yanıta güvenlik başlıklarını ekler; `allowed_hosts` doluysa Host başlığını denetler (DNS rebinding).
    `/health` kimlik istemeden yanıtlanır."""

    def __init__(self, app, allowed_hosts: list[str] | None = None):
        self.app = app
        self.allowed_hosts = {h.lower() for h in (allowed_hosts or [])}

    def _host_allowed(self, host: str) -> bool:
        # `ad:*` MCP SDK'nın allowed_hosts biçimidir: her port
        return host in self.allowed_hosts or host.rpartition(":")[0] + ":*" in self.allowed_hosts

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def wrapped(msg):
            if msg["type"] == "http.response.start":
                names = {k.lower() for k, _ in msg.get("headers", [])}
                msg = {**msg, "headers": [*msg.get("headers", []), *[h for h in SEC_HEADERS if h[0] not in names]]}
            await send(msg)

        if self.allowed_hosts and not self._host_allowed(header(scope, b"host").lower()):
            return await send_json(wrapped, 421, {"error": "misdirected_request"})
        if scope.get("path") == "/health" and scope.get("method") == "GET":
            return await send_json(wrapped, 200, {"status": "ok"})
        await self.app(scope, receive, wrapped)


class WebAuth(FailureLimiter):
    """Tarayıcı oturumu + betikler için Bearer/Basic. İçteki uygulama kullanıcıyı `scope["state"]["user"]`da bulur.

    verify(token) -> kullanıcı nesnesi ya da None (giriş ve Authorization başlığı).
    note(token) -> reddedilen token için denetim alanları (süresi dolduysa).
    still_valid(kullanıcı) -> oturum açıkken token iptal edildi / süresi doldu mu (her istekte sorulur).
    pages: girişsiz açılınca 401 yerine giriş sayfasına yönlendirilen yollar.
    event: denetim olayı öneki (`panel` -> panel_login, panel_auth_failed, ...)."""

    def __init__(self, app, verify: Callable[[str], Any | None], audit: AuditLog, *, cookie: str, event: str,
                 pages: tuple[str, ...], rate_limit: int, rate_window_s: int,
                 still_valid: Callable[[Any], bool] = lambda u: True,
                 note: Callable[[str], dict] = lambda token: {}, label: Callable[[Any], str] = str,
                 sessions: SessionStore | None = None):
        super().__init__(rate_limit, rate_window_s)
        self.app, self.verify, self.audit = app, verify, audit
        self.cookie, self.event, self.pages = cookie, event, pages
        self.still_valid, self.label, self.note = still_valid, label, note
        self.sessions = sessions or SessionStore()
        self.public = {path: StaticFile(SHARED_DIR / name) for path, name in PUBLIC_ASSETS.items()}

    # ---------- çerez ----------
    def _cookie_name(self, scope) -> str:
        # __Host- öneki: çerez yalnızca HTTPS'te ve bu host için yazılabilir (alt alan adı üzerine yazamaz)
        return ("__Host-" if scope.get("scheme") == "https" else "") + self.cookie

    def _session_id(self, scope) -> str:
        try:
            morsel = SimpleCookie(header(scope, b"cookie")).get(self._cookie_name(scope))
        except CookieError:
            return ""
        return morsel.value if morsel else ""

    def _set_cookie(self, scope, value: str, max_age: int) -> tuple[bytes, bytes]:
        secure = "; Secure" if scope.get("scheme") == "https" else ""
        return (b"set-cookie", f"{self._cookie_name(scope)}={value}; Path=/; Max-Age={max_age}; HttpOnly; "
                               f"SameSite=Strict{secure}".encode())

    # ---------- kimlik ----------
    @staticmethod
    def _presented(scope) -> str | None:
        """None = Authorization başlığı yok; "" = başlık var ama çözülemedi (deneme sayılır)."""
        auth = header(scope, b"authorization").strip()
        if not auth:
            return None
        scheme, _, cred = auth.partition(" ")
        if scheme.lower() == "bearer":
            return cred.strip()
        if scheme.lower() == "basic":            # kullanıcı adı yok sayılır, parola = token
            try:
                return base64.b64decode(cred.strip(), validate=True).decode("utf-8").partition(":")[2]
            except (ValueError, UnicodeDecodeError):
                return ""
        return ""

    async def _limited(self, scope, send) -> None:
        self.audit.write(f"{self.event}_auth_rate_limited", remote=client_ip(scope), path=scope.get("path"))
        await send_json(send, 429, {"error": "too_many_requests", "bekle_sn": self.rate_window_s},
                        [(b"retry-after", str(self.rate_window_s).encode())])

    async def _denied(self, scope, send, now: float, token: str = "") -> None:
        note = self.note(token) if token else {}
        self._record_failure(client_ip(scope), now)
        self.audit.write(f"{self.event}_auth_failed", remote=client_ip(scope), path=scope.get("path"), **note)
        await self._unauthorized(send, expired=bool(note.get("expired")))

    async def _unauthorized(self, send, expired: bool = False) -> None:
        # "Süresi doldu" yalnızca doğru token'ı gönderene söylenir
        await send_json(send, 401, {"error": "expired" if expired else "unauthorized"},
                        [(b"www-authenticate", f'Bearer realm="dwh-guard {self.event}"'.encode())])

    async def _login(self, scope, receive, send, now: float) -> None:
        if not same_origin(scope):
            return await send_json(send, 403, {"error": "origin"})
        if self._check_rate_limited(client_ip(scope), now):
            return await self._limited(scope, send)
        if not header(scope, b"content-type").lower().startswith("application/json"):
            return await send_json(send, 415, {"error": "application/json gerekli"})
        body = await read_body(receive, _LOGIN_MAX_BODY)
        try:
            token = json.loads(body or b"").get("token")
        except (ValueError, AttributeError, RecursionError):
            token = None
        token = token.strip() if isinstance(token, str) else ""
        user = self.verify(token) if token else None
        if user is None:
            return await self._denied(scope, send, now, token)
        self.sessions.drop(self._session_id(scope))       # yeni girişte eski oturum kapanır
        sid = self.sessions.create(user)
        self.audit.write(f"{self.event}_login", viewer=self.label(user), remote=client_ip(scope))
        await send_json(send, 200, {"durum": "ok"}, [self._set_cookie(scope, sid, self.sessions.max_age_s)])

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path, method, now = scope.get("path"), scope.get("method"), time.monotonic()
        if method in ("GET", "HEAD") and path in self.public:
            return await self.public[path](scope, receive, send)
        if path == LOGIN_API and method == "POST":
            return await self._login(scope, receive, send, now)

        presented = self._presented(scope)
        if presented is not None:
            if self._check_rate_limited(client_ip(scope), now):
                return await self._limited(scope, send)
            user = self.verify(presented) if presented else None
            if user is None:
                return await self._denied(scope, send, now, presented)
        else:
            # Geçerli oturum hız sınırına takılmaz: aynı ağdan yapılan yanlış denemeler açık oturumu düşürmesin.
            sid = self._session_id(scope)
            user = self.sessions.get(sid)
            if user is not None and not self.still_valid(user):
                self.sessions.drop(sid)
                user = None
            if user is None:
                if method == "GET" and path in self.pages:
                    target = LOGIN_PAGE + (f"?sonra={quote(path)}" if path != "/" else "")
                    await send({"type": "http.response.start", "status": 303,
                                "headers": [(b"location", target.encode()), (b"content-length", b"0")]})
                    return await send({"type": "http.response.body", "body": b""})
                return await self._unauthorized(send)
        if method not in SAFE_METHODS and not same_origin(scope, explicit_credential=presented is not None):
            self.audit.write(f"{self.event}_origin_rejected", remote=client_ip(scope), path=path)
            return await send_json(send, 403, {"error": "origin"})
        if path == LOGOUT_API and method == "POST":
            self.sessions.drop(self._session_id(scope))
            return await send_json(send, 200, {"durum": "ok"}, [self._set_cookie(scope, "", 0)])
        await self.app({**scope, "state": {**(scope.get("state") or {}), "user": user}}, receive, send)


class StaticFile:
    """Dosyayı açılışta belleğe alan küçük ASGI yanıtı (istek yolundan dosya yolu üretilmez)."""

    def __init__(self, path: Path):
        self.body, self.ctype = path.read_bytes(), CONTENT_TYPES[path.suffix].encode()

    async def __call__(self, scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", self.ctype), (b"content-length", str(len(self.body)).encode())]})
        await send({"type": "http.response.body", "body": b"" if scope.get("method") == "HEAD" else self.body})
