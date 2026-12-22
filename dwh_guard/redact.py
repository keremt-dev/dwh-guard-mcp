"""SQL ve serbest metin temizliği: ekranda ya da bulgu defterinde değer kalmasın.

SQL'deki TÜM literal'ler ve yorumlar `?` / `/*…*/` olur; serbest metin (`reason`, `purpose`) `masking.py` ile maskelenir
ve tırnak içindeki tanımlayıcı olmayan her şey gizlenir. Panel, bulgu defteri ve web arayüzü aynı işlevleri kullanır.
"""
from __future__ import annotations

import re
from typing import Any

from .masking import mask_text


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
    (`literals`), tırnak içinde düz tanımlayıcı OLMAYAN her şey ve 4+ haneli sayılar gizlenir. Guard mesajları
    kolon/alias adlarını tırnakla verir; bunlar okunur kalır. DB hata mesajları ve bazı guard mesajları SQL'deki değeri geri yazar (ör. `Cannot cast 'Ayse'`);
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
