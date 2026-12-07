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


_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_IBAN = re.compile(r"\bTR\d{2}(?:\s?[0-9A-Z]{4}){5}\s?[0-9A-Z]{2}\b", re.IGNORECASE)
_PHONE = re.compile(r"(?<!\d)(?:\+90|0)?\s?\(?5\d{2}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}(?!\d)")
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

    sub(_EMAIL, "EMAIL")
    sub(_IBAN, "IBAN")
    sub(_CARD, "KART", _luhn_valid)
    sub(_TCKN, "TCKN", _tckn_valid)
    sub(_PHONE, "TELEFON")
    return text, count


def mask_value(value: Any) -> tuple[Any, int]:
    """dict/list/str yapılarını özyinelemeli maskeler."""
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        total = 0
        out = {}
        for k, v in value.items():
            out[k], n = mask_value(v)
            total += n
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
