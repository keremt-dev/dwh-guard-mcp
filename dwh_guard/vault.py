"""Tersine çevrilebilir maskeleme kasası (issue #17): `dwh-guard-redact`.

Danışman bir hata kaydını, log satırını ya da örnek SQL'i Claude'a göndermeden önce anonimleştirir:

    dwh-guard-redact encode --pano      # panodaki metin: TCKN/IBAN/e-posta ... -> [TCKN_1], [IBAN_1]
    (anonim metni Claude'a yapıştır, yanıtı kopyala)
    dwh-guard-redact decode --pano      # yanıttaki yer tutucular YEREL olarak gerçek değerlere döner
    dwh-guard-redact close              # kasayı sil (TTL dolunca kendiliğinden silinir)

Kurallar:
* Aynı oturumda aynı değer her zaman aynı yer tutucuya eşlenir (boşluklu/boşluksuz IBAN dahil).
* Metinde zaten `[TCKN_1]` gibi bir dizgi varsa numara ayrılır, gerçek değerle çakışmaz.
* Kasa diskte AES-GCM ile şifrelidir. Anahtar Windows'ta DPAPI ile (yalnızca aynı Windows kullanıcısı
  açabilir), diğer sistemlerde keyring ile korunur; koruyucu yoksa kasa açılmaz (düz metin yedeği yok).
* Kasa TTL'lidir (varsayılan 8 saat). Süresi dolan kasa açılmaya çalışılınca ya da `purge` ile silinir.
* Bu modül denetim kaydına ya da log'a hiçbir şey yazmaz; stderr özetinde yalnızca tür ve sayı vardır.
* Geri açılmış metin yalnızca danışmanın ekranı içindir: Claude'a geri yapıştırılmamalıdır.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

from dwh_guard.console import utf8_output
from dwh_guard.masking import mask_text

PLACEHOLDER = re.compile(r"\[[A-Z]+_\d+\]")
_NAME_OK = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_NER_LABELS = {"PERSON": "KISI", "ADDRESS": "ADRES"}
_COMPACT = {"TCKN", "IBAN", "KART", "TELEFON", "VKN", "PLAKA", "PASAPORT"}
DEFAULT_TTL = 8 * 3600


class VaultError(RuntimeError):
    """Kasa açılamadı / bozuk / koruyucu yok."""


class VaultExpired(VaultError):
    """Kasanın süresi doldu; dosya silindi."""


class NERUnavailable(VaultError):
    """--ner istendi ama dwh_guard.ner_tr yok."""


def _norm(label: str, value: str) -> str:
    if label in _COMPACT:
        return re.sub(r"[^0-9A-Za-z]", "", value).upper()
    if label == "EMAIL":
        return value.lower()
    return value


class Vault:
    """Bellek içi eşleme: (tür, normalize değer) <-> [TÜR_N]."""

    def __init__(self, use_ner: bool = False, data: dict | None = None):
        self.use_ner = use_ner
        self._fwd: dict[str, str] = {}        # "TCKN\x00100..." -> "[TCKN_1]"
        self._rev: dict[str, str] = {}        # "[TCKN_1]" -> ilk görülen yazım
        self._next: dict[str, int] = {}
        self._reserved: set[str] = set()      # girdide zaten bulunan yer tutucu biçimli dizgiler
        if data:
            self._fwd = dict(data.get("fwd", {}))
            self._rev = dict(data.get("rev", {}))
            self._next = {k: int(v) for k, v in data.get("next", {}).items()}
            self._reserved = set(data.get("reserved", []))

    def to_data(self) -> dict:
        return {"fwd": self._fwd, "rev": self._rev, "next": self._next, "reserved": sorted(self._reserved)}

    def _placeholder(self, label: str, value: str) -> str:
        key = f"{label}\x00{_norm(label, value)}"
        ph = self._fwd.get(key)
        if ph is None:
            n = self._next.get(label, 0) + 1
            while f"[{label}_{n}]" in self._reserved or f"[{label}_{n}]" in self._rev:
                n += 1
            self._next[label] = n
            ph = f"[{label}_{n}]"
            self._fwd[key] = ph
            self._rev[ph] = value
        return ph

    def encode(self, text: str) -> str:
        for lit in PLACEHOLDER.findall(text):
            if lit not in self._rev:
                self._reserved.add(lit)
        if self.use_ner:
            try:
                from dwh_guard import ner_tr
            except ImportError as e:
                raise NERUnavailable("--ner için dwh_guard/ner_tr.py gerekli (issue #15).") from e
            ents = [e for e in ner_tr.detect(text) if e.label in _NER_LABELS]
            for e in sorted(ents, key=lambda e: e.start, reverse=True):
                value = text[e.start:e.end]
                value = re.split(r"['’]", value)[0] if e.label == "PERSON" else value
                end = e.start + len(value)
                text = text[:e.start] + self._placeholder(_NER_LABELS[e.label], value) + text[end:]
        out, _ = mask_text(text, replace=self._placeholder)
        return out

    def decode_report(self, text: str) -> tuple[str, list[str]]:
        unknown: list[str] = []

        def sub(m: re.Match) -> str:
            tok = m.group(0)
            if tok in self._rev:
                return self._rev[tok]
            if tok not in self._reserved and tok not in unknown:
                unknown.append(tok)
            return tok
        return PLACEHOLDER.sub(sub, text), unknown

    def decode(self, text: str) -> str:
        return self.decode_report(text)[0]

    def stats(self) -> dict:
        per: dict[str, int] = {}
        for ph in self._rev:
            label = ph[1:].rsplit("_", 1)[0]
            per[label] = per.get(label, 0) + 1
        return {"toplam": len(self._rev), "turler": dict(sorted(per.items()))}

    def clear(self) -> None:
        """En iyi çaba: Python dizgileri bellekte üzerine yazılamaz, yalnızca referanslar bırakılır."""
        self._fwd.clear()
        self._rev.clear()
        self._next.clear()
        self._reserved.clear()


# ---------------------------------------------------------------- anahtar koruyucular
class DPAPIProtector:
    """Windows DPAPI (CryptProtectData): yalnızca aynı Windows kullanıcısı geri açabilir."""
    name = "dpapi"
    _ENTROPY = b"dwh-guard-vault-v1"

    def _call(self, fn_name: str, data: bytes) -> bytes:
        import ctypes
        from ctypes import wintypes

        class BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        def blob(b: bytes) -> BLOB:
            buf = ctypes.create_string_buffer(b, len(b))
            return BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))

        crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
        src, ent, out = blob(data), blob(self._ENTROPY), BLOB()
        fn = getattr(crypt32, fn_name)
        ok = fn(ctypes.byref(src), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out))  # UI_FORBIDDEN
        if not ok:
            raise VaultError(f"DPAPI {fn_name} başarısız (kod {ctypes.GetLastError()}).")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            kernel32.LocalFree(out.pbData)

    def protect(self, key: bytes) -> bytes:
        return self._call("CryptProtectData", key)

    def unprotect(self, blob: bytes) -> bytes:
        return self._call("CryptUnprotectData", blob)


class KeyringProtector:
    """Windows dışı: sarma anahtarı işletim sistemi anahtarlığında (keyring) tutulur."""
    name = "keyring"
    _SERVICE, _USER = "dwh-guard-vault", "wrap-key"

    def _wrap_key(self) -> bytes:
        import keyring
        val = keyring.get_password(self._SERVICE, self._USER)
        if not val:
            val = base64.b64encode(os.urandom(32)).decode()
            keyring.set_password(self._SERVICE, self._USER, val)
        return base64.b64decode(val)

    def protect(self, key: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + _aesgcm(self._wrap_key()).encrypt(nonce, key, b"wrap")

    def unprotect(self, blob: bytes) -> bytes:
        return _aesgcm(self._wrap_key()).decrypt(blob[:12], blob[12:], b"wrap")


def default_protector():
    if sys.platform == "win32":
        return DPAPIProtector()
    try:
        import keyring  # noqa: F401
    except ImportError as e:
        raise VaultError("Anahtar koruyucu yok: Windows dışında `pip install keyring` gerekli.") from e
    return KeyringProtector()


def _aesgcm(key: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as e:
        raise VaultError('Şifreleme için: pip install "dwh-guard-mcp[vault]" (cryptography).') from e
    return AESGCM(key)


# ---------------------------------------------------------------- şifreli depo
def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _secure_delete(p: Path) -> None:
    """En iyi çaba: içeriğin üzerine rastgele bayt yazıp siler (SSD'de garanti değildir)."""
    try:
        n = p.stat().st_size
        with open(p, "r+b") as f:
            f.write(os.urandom(n))
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    try:
        p.unlink()
    except FileNotFoundError:
        pass


class VaultStore:
    def __init__(self, directory: str | Path | None = None, protector=None, ttl_seconds: int = DEFAULT_TTL,
                 clock: Callable[[], float] = time.time):
        self.dir = Path(directory) if directory else Path(tempfile.gettempdir()) / "dwh-guard-vault"
        self._protector = protector
        self.ttl = int(ttl_seconds)
        self.clock = clock
        self._meta: dict[str, dict] = {}     # oturum -> {"key": bytes, "header": dict}

    @property
    def protector(self):
        if self._protector is None:
            self._protector = default_protector()
        return self._protector

    def _path(self, name: str) -> Path:
        if not isinstance(name, str) or not _NAME_OK.match(name):
            raise VaultError("Geçersiz oturum adı (yalnızca harf, rakam, _ ve -; en çok 64 karakter).")
        return self.dir / f"{name}.vault"

    @staticmethod
    def _aad(h: dict) -> bytes:
        return json.dumps({k: h[k] for k in ("v", "created", "expires", "protector", "key")},
                          sort_keys=True).encode()

    def open(self, name: str, create: bool = True, use_ner: bool = False) -> Vault:
        p = self._path(name)
        if p.exists():
            try:
                h = json.loads(p.read_text(encoding="utf-8"))
                expired = float(h["expires"]) <= self.clock()
            except (ValueError, KeyError, TypeError) as e:
                raise VaultError("Kasa dosyası bozuk.") from e
            if expired:
                _secure_delete(p)
                self._meta.pop(name, None)
                if not create:
                    raise VaultExpired("Kasanın süresi doldu ve silindi; yer tutucular geri açılamaz.")
            else:
                try:
                    if h.get("protector") != self.protector.name:
                        raise VaultError("Kasa başka bir anahtar koruyucuyla oluşturulmuş.")
                    key = self.protector.unprotect(base64.b64decode(h["key"]))
                    pt = _aesgcm(key).decrypt(base64.b64decode(h["nonce"]), base64.b64decode(h["ct"]),
                                              self._aad(h))
                except VaultError:
                    raise
                except Exception as e:  # InvalidTag, DPAPI, base64 ...
                    raise VaultError("Kasa çözülemedi (değiştirilmiş ya da başka kullanıcıya ait).") from e
                self._meta[name] = {"key": key, "header": h}
                return Vault(use_ner=use_ner, data=json.loads(pt.decode("utf-8")))
        elif not create:
            raise VaultError(f"'{name}' oturumu için kasa yok; önce encode çalıştırın.")
        key = os.urandom(32)
        now = self.clock()
        h = {"v": 1, "created": now, "expires": now + self.ttl, "protector": self.protector.name,
             "key": _b64(self.protector.protect(key))}
        self._meta[name] = {"key": key, "header": h}
        return Vault(use_ner=use_ner)

    def save(self, name: str, vault: Vault) -> Path:
        p = self._path(name)
        meta = self._meta.get(name)
        if meta is None:
            raise VaultError("Kasa önce open() ile açılmalı.")
        h = dict(meta["header"])
        nonce = os.urandom(12)
        ct = _aesgcm(meta["key"]).encrypt(nonce, json.dumps(vault.to_data(), ensure_ascii=False).encode("utf-8"),
                                          self._aad(h))
        h.update(nonce=_b64(nonce), ct=_b64(ct))
        self.dir.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.dir, 0o700)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(h), encoding="utf-8")
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        os.replace(tmp, p)
        return p

    def info(self, name: str) -> dict | None:
        p = self._path(name)
        if not p.exists():
            return None
        h = json.loads(p.read_text(encoding="utf-8"))
        return {"created": h.get("created"), "expires": h.get("expires"), "protector": h.get("protector")}

    def close(self, name: str) -> bool:
        p = self._path(name)
        self._meta.pop(name, None)
        if p.exists():
            _secure_delete(p)
            return True
        return False

    def purge_expired(self) -> int:
        n = 0
        if not self.dir.is_dir():
            return 0
        for p in self.dir.glob("*.vault"):
            try:
                exp = float(json.loads(p.read_text(encoding="utf-8"))["expires"])
            except (OSError, ValueError, KeyError, TypeError):
                exp = 0.0                      # bozuk kasa da silinir
            if exp <= self.clock():
                _secure_delete(p)
                n += 1
        return n


# ---------------------------------------------------------------- pano
def clipboard_get() -> str:
    if sys.platform == "win32":
        cmd = ["powershell", "-NoProfile", "-Command",
               "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Raw"]
    elif sys.platform == "darwin":
        cmd = ["pbpaste"]
    else:
        cmd = ["xclip", "-selection", "clipboard", "-o"]
    r = subprocess.run(cmd, capture_output=True, check=True)
    return r.stdout.decode("utf-8").rstrip("\r\n")


def clipboard_set(text: str) -> None:
    if sys.platform == "win32":
        cmd = ["powershell", "-NoProfile", "-Command",
               "[Console]::InputEncoding=[Text.Encoding]::UTF8; [Console]::In.ReadToEnd() | Set-Clipboard"]
    elif sys.platform == "darwin":
        cmd = ["pbcopy"]
    else:
        cmd = ["xclip", "-selection", "clipboard"]
    subprocess.run(cmd, input=text.encode("utf-8"), check=True)


# ---------------------------------------------------------------- CLI
def _err(msg: str) -> None:
    sys.stderr.write(msg + "\n")


def _summary(st: dict) -> str:
    return ", ".join(f"{k}×{v}" for k, v in st["turler"].items()) or "yok"


def cli(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="dwh-guard-redact", description=__doc__.split("\n\n")[0])
    ap.add_argument("komut", choices=["encode", "decode", "status", "close", "purge"])
    ap.add_argument("--oturum", default="varsayilan")
    ap.add_argument("--kasa-dizini", default=None, help="varsayılan: <TEMP>/dwh-guard-vault")
    ap.add_argument("--ttl-saat", type=float, default=DEFAULT_TTL / 3600)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--pano", action="store_true", help="girdi panodan okunur, sonuç panoya yazılır")
    g.add_argument("--dosya", help="girdi dosyası (sonuç stdout'a)")
    ap.add_argument("--ner", action="store_true", help="ad-soyad ve adresleri de [KISI_N]/[ADRES_N] yap (#15)")
    a = ap.parse_args(argv)
    store = VaultStore(a.kasa_dizini, protector=default_protector() if a.komut in ("encode", "decode") else None,
                       ttl_seconds=int(a.ttl_saat * 3600))
    try:
        if a.komut == "purge":
            _err(f"{store.purge_expired()} süresi dolmuş kasa silindi.")
            return 0
        if a.komut == "close":
            _err("Kasa silindi." if store.close(a.oturum) else "Silinecek kasa yok.")
            return 0
        if a.komut == "status":
            info = store.info(a.oturum)
            if info is None:
                print(f"'{a.oturum}': kasa yok.")
                return 0
            store._protector = store._protector or default_protector()
            v = store.open(a.oturum, create=False)
            st = v.stats()
            left = max(0, int(info["expires"] - store.clock()))
            print(f"'{a.oturum}': {st['toplam']} eşleme ({_summary(st)}); "
                  f"süre sonu {left // 3600} sa {left % 3600 // 60} dk; koruyucu {info['protector']}")
            return 0
        if a.pano:
            text = clipboard_get()
        elif a.dosya:
            text = Path(a.dosya).read_text(encoding="utf-8")
        else:
            text = sys.stdin.read()
        if a.komut == "encode":
            v = store.open(a.oturum, create=True, use_ner=a.ner)
            before = v.stats()["toplam"]
            out = v.encode(text)
            store.save(a.oturum, v)
            st = v.stats()
            _err(f"Anonimleştirildi: kasada {st['toplam']} eşleme ({_summary(st)}), bu metinde "
                 f"{st['toplam'] - before} yeni. Oturum '{a.oturum}'.")
        else:
            v = store.open(a.oturum, create=False)
            out, unknown = v.decode_report(text)
            if unknown:
                _err(f"Uyarı: kasada olmayan {len(unknown)} yer tutucu olduğu gibi bırakıldı: {', '.join(unknown[:10])}")
            _err("Geri açılmış metin gerçek veri içerir: Claude'a geri yapıştırmayın.")
    except VaultError as e:
        _err(f"dwh-guard-redact: {e}")
        return 2
    except subprocess.CalledProcessError:
        _err("dwh-guard-redact: panoya erişilemedi.")
        return 2
    if a.pano:
        clipboard_set(out)
        _err("Sonuç panoya yazıldı.")
    else:
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
    return 0


def main() -> None:
    utf8_output()
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(cli())


if __name__ == "__main__":
    main()
