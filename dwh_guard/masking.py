"""Çıkış maskeleme: sunucudan çıkan HER metin bu filtreden geçer.

Kişisel veri desenleri (TCKN, IBAN, e-posta, telefon, kart no) bulunursa
[MASKED:TÜR] ile değiştirilir. Bu, PII kolon sınıflandırmasının kaçırdığı
durumlar için son savunma hattıdır; asıl koruma SQL guard'dadır.
"""
from __future__ import annotations

import re
from typing import Any


def _tckn_valid(s: str) -> bool:
    if len(s) != 11 or not s.isdigit() or s[0] == "0":
        return False
    d = [int(c) for c in s]
    d10 = ((sum(d[0:9:2]) * 7) - sum(d[1:8:2])) % 10
    d11 = sum(d[:10]) % 10
    return d[9] == d10 and d[10] == d11


def _vkn_valid(s: str) -> bool:
    """Türk Vergi Kimlik Numarası (10 hane) algoritma doğrulaması."""
    if len(s) != 10 or not s.isdigit():
        return False
    d = [int(c) for c in s]
    total = 0
    for i in range(9):
        tmp = (d[i] + 9 - i) % 10
        val = (tmp * (2 ** (9 - i))) % 9
        if tmp != 0 and val == 0:
            val = 9
        total += val
    check = (10 - (total % 10)) % 10
    return d[9] == check


def _iban_valid(s: str) -> bool:
    """ISO 13616 IBAN mod-97 doğrulaması."""
    cleaned = re.sub(r"\s+", "", s).upper()
    if not (15 <= len(cleaned) <= 34) or not cleaned[:2].isalpha() or not cleaned[2:4].isdigit():
        return False
    if cleaned.startswith("TR") and len(cleaned) != 26:
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric) % 97 == 1


def _luhn_valid(s: str) -> bool:
    digits = [int(c) for c in s if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(digits)):
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_SECRET_CONN = re.compile(
    r"(?:postgres(?:ql)?|mysql|mssql|trino|oracle|mongodb|redis)(?:\+[a-z0-9_]+)?://"
    r"[^\s/:@\"'<>]+:[^\s/@\"'<>]+@[^\s\"'<>]+",
    re.IGNORECASE,
)
_SECRET_TOKEN = re.compile(
    r"\b(?:sk-ant-[A-Za-z0-9\-_]{16,}|sk-[A-Za-z0-9\-_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9\-._~+/]{20,}=*)\b"
)
_SECRET_KV = re.compile(
    r"(?i)\b(?:password|passwd|pwd|api_key|apikey|secret_key|access_token)\s*[:=]\s*['\"]?[^\s'\",;}{]{6,}['\"]?"
)
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# Büyük/küçük harf duyarsız (DB'de "tr33..." biçiminde de saklanabilir); mod-97 yanlış pozitifi süzer.
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[0-9A-Z]{4}){3,7}(?:\s?[0-9A-Z]{1,4})?\b", re.IGNORECASE)
# Prefiksli (+90 / 0) GSM + sabit hatlar (02xx-05xx, 08xx, 09xx)
_PHONE_PREFIXED = re.compile(
    r"(?<!\d)(?:\+90[\s\-]?|0)\s?\(?[2-589]\d{2}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}(?!\d)"
)
# Prefikssiz 10 haneli GSM (ayraçlı ya da AYRAÇSIZ: Türk DWH'larında "5321234567" yaygın).
# 5 ile başlayan 10 haneli bir ID'nin maskelenmesi bilinçli bir yanlış pozitiftir: bu katman son
# savunmadır ve PII sayılmayan bir kolondan dönen sayısal metin serbest-metin gizlemesinden geçer.
_PHONE_FMT_GSM = re.compile(r"(?<!\d)\(?5\d{2}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}(?!\d)")
_VKN_LABELED = re.compile(r"(?i)(\b(?:vkn|vergi[_\s]?(?:kimlik[_\s]?)?no)\s*[:=#]?\s*)(\d{10})(?!\d)")
_CARD = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")
_TCKN = re.compile(r"(?<!\d)[1-9]\d{10}(?!\d)")


def mask_text(text: str) -> tuple[str, int]:
    """Metni maskeler; (maskelenmiş metin, maskelenen öğe sayısı) döner."""
    count = 0

    def sub(pattern: re.Pattern, label: str, check=None):
        nonlocal text, count

        def repl(m: re.Match) -> str:
            nonlocal count
            if check is not None and not check(m.group(0)):
                return m.group(0)
            count += 1
            return f"[MASKED:{label}]"

        text = pattern.sub(repl, text)

    def sub_vkn(m: re.Match) -> str:
        nonlocal count
        if not _vkn_valid(m.group(2)):
            return m.group(0)
        count += 1
        return f"{m.group(1)}[MASKED:VKN]"

    sub(_SECRET_CONN, "SECRET")
    sub(_SECRET_TOKEN, "SECRET")
    sub(_SECRET_KV, "SECRET")
    sub(_EMAIL, "EMAIL")
    sub(_IBAN, "IBAN", _iban_valid)
    sub(_CARD, "KART", _luhn_valid)
    sub(_TCKN, "TCKN", _tckn_valid)
    text = _VKN_LABELED.sub(sub_vkn, text)
    sub(_PHONE_PREFIXED, "TELEFON")
    sub(_PHONE_FMT_GSM, "TELEFON")
    return text, count


def mask_value(value: Any) -> tuple[Any, int]:
    """dict/list/str yapılarını özyinelemeli maskeler (dict anahtarları dahil)."""
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        total = 0
        out = {}
        for k, v in value.items():
            if isinstance(k, str):
                mk, nk = mask_text(k)
            else:
                mk, nk = k, 0
            mv, nv = mask_value(v)
            out[mk] = mv
            total += nk + nv
        return out, total
    if isinstance(value, (list, tuple)):
        total = 0
        out_list = []
        for v in value:
            mv, n = mask_value(v)
            out_list.append(mv)
            total += n
        return out_list, total
    if isinstance(value, int) and not isinstance(value, bool):
        # Sayı olarak dönen TCKN / kart numarası
        s = str(value)
        if _tckn_valid(s):
            return "[MASKED:TCKN]", 1
        if len(s) >= 13 and _luhn_valid(s):
            return "[MASKED:KART]", 1
    return value, 0
