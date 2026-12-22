"""DQ kalıp araması (RAG): `find_dq_pattern` aracının arkasındaki küçük arama motoru.

Kaynak: `dwh_guard/data/dq-kaliplari.md` — Skill'in referans dosyasıyla birebir aynıdır (test edilir).
Skill desteklemeyen istemciler (Codex, Cursor, özel ajanlar) aynı kalıplara MCP üzerinden erişir;
Skill kullanan Claude Code ise tüm dosyayı yüklemek yerine yalnızca ilgili kalıbı çekebilir.

Yöntem: bölüm başına bir belge (başlık + açıklama + SQL'deki tanımlayıcılar), Türkçe normalizasyon
(küçük harf, aksan kaldırma, ilk 5 harf ile kök), birkaç İngilizce eş anlamlı ve BM25 sıralaması.
Ek bağımlılık ya da embedding servisi gerekmez; müşteri ağında çevrimdışı çalışır.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data" / "dq-kaliplari.md"

_TR = str.maketrans({"ı": "i", "İ": "i", "I": "i", "ğ": "g", "Ğ": "g", "ü": "u", "Ü": "u",
                     "ş": "s", "Ş": "s", "ö": "o", "Ö": "o", "ç": "c", "Ç": "c", "â": "a", "î": "i"})
_WORD = re.compile(r"[a-z0-9]+")
_STOP = {"ve", "ile", "bir", "bu", "icin", "da", "de", "mi", "ne", "kac", "olan", "gibi", "the", "a",
         "of", "in", "on", "for", "to", "is", "are", "how", "many", "var", "yok", "nasil", "hangi",
         "select", "from", "where", "as", "case", "when", "then", "else", "end", "and", "or", "not"}
# İngilizce / gündelik ifade -> kalıp dosyasındaki terim
_SYNONYMS = {
    "duplicate": "tekrar", "duplicates": "tekrar", "dup": "tekrar", "unique": "tekrar", "mukerrer": "tekrar",
    "cift": "tekrar", "null": "bos", "missing": "eksik", "empty": "bos", "completeness": "doluluk",
    "orphan": "yetim", "referential": "referans", "integrity": "butunluk", "foreign": "referans",
    "reconciliation": "mutabakat", "reconcile": "mutabakat", "source": "kaynak", "target": "hedef",
    "format": "bicim", "length": "uzunluk", "pattern": "bicim", "range": "aralik", "outlier": "aralik",
    "negative": "negatif", "date": "tarih", "invalid": "gecersiz", "code": "kod", "status": "durum",
    "copy": "kopya", "row": "satir", "rows": "satir", "count": "sayi", "identity": "kimlik", "id": "kimlik",
    "eslesmeyen": "yetim", "sahipsiz": "yetim", "karsilastirma": "mutabakat", "fark": "mutabakat",
}


def fold(text: str) -> str:
    """Aksansız küçük harf: arama Türkçe karaktere ve büyük/küçük harfe takılmasın."""
    return str(text).translate(_TR).lower()


def _stem(tok: str) -> str:
    return tok[:5]


def tokenize(text: str) -> list[str]:
    out = []
    for w in _WORD.findall(fold(text)):
        w = _SYNONYMS.get(w, w)
        if w in _STOP or len(w) < 2:
            continue
        out.append(_stem(w))
    return out


@dataclass(frozen=True)
class Pattern:
    no: int
    baslik: str
    aciklama: str
    sql: str


_SECTION = re.compile(r"^## (\d+)\. (.+?)$(.*?)(?=^## |\Z)", re.S | re.M)
_SQL = re.compile(r"```sql\n(.*?)```", re.S)


@lru_cache(maxsize=4)
def load_patterns(path: str = str(DATA)) -> tuple[Pattern, ...]:
    text = Path(path).read_text(encoding="utf-8")
    out = []
    for m in _SECTION.finditer(text):
        body = m.group(3)
        sql = _SQL.search(body)
        desc = _SQL.sub("", body).strip()
        out.append(Pattern(int(m.group(1)), m.group(2).strip(), " ".join(desc.split()),
                           sql.group(1).strip() if sql else ""))
    return tuple(out)


class PatternIndex:
    """BM25 (k1=1.5, b=0.75). Başlık terimleri iki kez sayılır (başlık en güçlü sinyaldir)."""

    def __init__(self, patterns: tuple[Pattern, ...], k1: float = 1.5, b: float = 0.75):
        self.patterns = patterns
        self.k1, self.b = k1, b
        self.docs = [Counter(tokenize(p.baslik) * 2 + tokenize(p.aciklama) + tokenize(p.sql)) for p in patterns]
        self.lens = [sum(d.values()) for d in self.docs]
        self.avg = (sum(self.lens) / len(self.lens)) if self.lens else 1.0
        df: Counter = Counter()
        for d in self.docs:
            df.update(d.keys())
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    def search(self, query: str, top_k: int = 3) -> list[tuple[Pattern, float]]:
        q = tokenize(query)
        scored = []
        for p, d, ln in zip(self.patterns, self.docs, self.lens):
            s = 0.0
            for t in q:
                f = d.get(t, 0)
                if f:
                    s += self.idf[t] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * ln / self.avg))
            if s > 0:
                scored.append((p, round(s, 3)))
        scored.sort(key=lambda x: (-x[1], x[0].no))
        return scored[:max(1, min(int(top_k), 10))]


@lru_cache(maxsize=1)
def default_index() -> PatternIndex:
    return PatternIndex(load_patterns())
