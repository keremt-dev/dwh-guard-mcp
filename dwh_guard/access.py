"""Danışman erişimleri: token'ın kendisi değil SHA-256 özeti tutulur; süresi ve yetkisi vardır.

Token rastgele üretildiği için (256 bit) düz SHA-256 yeterlidir; özetten token geri bulunamaz. Config'e özet yazmak için:

  python -m dwh_guard.access          # yeni token üretir: token danışmana, token_sha256 config'e
"""
from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date

DIGEST = re.compile(r"[0-9a-f]{64}")


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_digests(items: Any) -> set[str]:
    """Config'teki bir token listesinin özetleri. Bu süreçte tanımlı olmayan ortam değişkeni karşılaştırılamaz ve atlanır."""
    from .config import _expand
    out = set()
    for item in items or []:
        for key in ("token", "token_sha256"):
            try:
                value = str(_expand(item.get(key)) or "")
            except ValueError:
                continue
            if value:
                out.add(token_digest(value) if key == "token" else value.strip().lower())
    return out


def new_token() -> str:
    return "dwhg_" + secrets.token_urlsafe(32)


@dataclass(frozen=True)
class Access:
    label: str
    digest: str = field(repr=False)
    schemas: tuple[str, ...] | None = None              # tek bağlantılı kurulum; None = config'teki bütün izinli şemalar
    expires: date | None = None                         # son geçerli gün (dahil)
    connections: Mapping[str, tuple[str, ...] | None] | None = None      # çoklu kurulum: bağlantı -> şemalar (None = tümü)


class AccessTable:
    """Geçerli erişimler. Liste çalışırken değişebilir (`replace`); iptal edilen token bir sonraki istekte geçmez."""

    def __init__(self, accesses: Iterable[Access] = (), today: Callable[[], date] = date.today,
                 refresh: Callable[[], None] = lambda: None):
        self._today, self._refresh = today, refresh          # refresh: liste bir dosyadan geliyorsa değişikliği okur
        self.replace(accesses)

    def replace(self, accesses: Iterable[Access]) -> None:
        self._items = {a.digest: a for a in accesses}

    def __bool__(self) -> bool:
        return bool(self._items)

    def _live(self, a: Access | None) -> bool:
        return a is not None and (a.expires is None or self._today() <= a.expires)

    def lookup(self, token: str) -> Access | None:
        self._refresh()
        a = self._items.get(token_digest(token))
        return a if self._live(a) else None

    def expired(self, token: str) -> Access | None:
        """Token doğru ama süresi dolmuşsa erişim; kayıtta kimin denediği görünsün diye."""
        a = self._items.get(token_digest(token))
        return a if a is not None and not self._live(a) else None

    def current(self, access: Access) -> bool:
        """Açık oturum: erişim iptal edildiyse, yetkisi değiştiyse ya da süresi dolduysa False."""
        self._refresh()
        return self._items.get(access.digest) == access and self._live(access)


def main() -> None:
    token = new_token()
    print("Danışmana verin (bir daha gösterilmez):", token, sep="\n  ")
    print("Config'te http.tokens altına yazın:", f"token_sha256: {token_digest(token)}", sep="\n  ")


if __name__ == "__main__":
    from .console import utf8_output
    utf8_output()
    main()
