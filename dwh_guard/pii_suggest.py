"""Metadata tabanlı PII kolon önerisi (issue #15).

Regex desenlerinin (pii.column_patterns) kaçırdığı kısaltmalı ya da belirsiz kolon adlarını
(`k_nm`, `kimlik`, `m_irtibat`, `usr_desc`, `dgm_trh` ...) skorlar ve config.yaml'a yapıştırılabilir
bir `pii.columns` taslağı üretir.

Girdi YALNIZCA metadata'dır: şema/tablo/kolon adı, veri tipi, regex sonucu ve isteğe bağlı toplu
uzunluk profili (profile_column: min/max/ort. uzunluk, doluluk, tekillik oranı). Ham satır ya da
örnek değer okunmaz ve isteğe bağlı LLM'e de gönderilmez.

Katmanlar:
  1. Sezgisel sınıflandırıcı (bağımlılıksız): Türkçe/İngilizce kök ve kısaltma sözlüğü, tablo
     bağlamı (müşteri/personel/hasta ...), tip ve uzunluk profili.
  2. İsteğe bağlı LLMScorer: OpenAI uyumlu YEREL/kurumsal uç nokta (Ollama, vLLM, LM Studio ...).
     Erişilemezse sezgisel sonuçlar yine döner (sessiz başarısızlık değil: last_error dolar).
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

RISKS = ("dusuk", "orta", "yuksek")
_RISK_RANK = {r: i for i, r in enumerate(RISKS)}


@dataclass(frozen=True)
class ColumnMeta:
    schema: str | None
    table: str
    column: str
    type: str
    regex_pii: bool = False
    profile: dict | None = None

    @property
    def qualified(self) -> str:
        return ".".join(p for p in (self.schema, self.table, self.column) if p).lower()


@dataclass
class Suggestion:
    qualified: str
    category: str
    risk: str
    score: float
    reasons: list[str] = field(default_factory=list)
    type: str = ""

    def to_dict(self) -> dict:
        return {"kolon": self.qualified, "kategori": self.category, "risk": self.risk,
                "skor": round(self.score, 2), "gerekce": self.reasons, "tip": self.type}


def risk_of(score: float) -> str:
    return "yuksek" if score >= 0.7 else "orta" if score >= 0.4 else "dusuk"


# ---------------------------------------------------------------- sözlük
_FOLD = str.maketrans("ıİşŞğĞüÜöÖçÇâÂîÎûÛ", "iisSgGuUoOcCaAiIuU")


def fold(s: str) -> str:
    return s.translate(_FOLD).lower()


def tokens(name: str) -> list[str]:
    """`MaasTutari` -> [maas, tutari]; `dgm_trh` -> [dgm, trh]; `aciklama_1` -> [aciklama]."""
    s = re.sub(r"([a-zçğıöşü])([A-ZÇĞİÖŞÜ])", r"\1_\2", name)
    s = re.sub(r"([A-ZÇĞİÖŞÜ]+)([A-ZÇĞİÖŞÜ][a-zçğıöşü])", r"\1_\2", s)
    return [t for t in re.split(r"[^0-9a-z]+", fold(s)) if t and not t.isdigit()]


# kategori -> (taban skor, tam eşleşen kelimeler, önek kökleri (>=4 harf), açıklama)
_CATS: dict[str, tuple[float, set[str], tuple[str, ...], str]] = {
    "kimlik": (0.8, {"tc", "tckn", "tcno", "ssn", "nin", "nid", "kimlikno"},
               ("kimlik", "nufus", "pasaport", "passport", "ehliyet", "identity"), "kimlik numarası"),
    "ad_soyad": (0.6, {"ad", "adi", "isim", "ismi", "name", "unvan", "unvani", "fullname"},
                 ("soyad", "surname", "firstname", "lastname", "adsoyad"), "kişi adı"),
    "iletisim": (0.75, {"tel", "gsm", "cep", "fax", "faks", "mail", "email", "eposta", "msisdn"},
                 ("telefon", "phone", "mobile", "irtibat", "iletisim", "contact", "e-posta"),
                 "iletişim bilgisi"),
    "adres": (0.75, {"adr", "mah", "cad", "sk", "zip", "posta", "lat", "lon", "lng"},
              ("adres", "address", "mahalle", "sokak", "cadde", "postakod", "ikamet", "koordinat",
               "enlem", "boylam", "konum", "location"), "adres/konum"),
    "dogum": (0.8, {"dob", "yas", "age"}, ("dogum", "birth"), "doğum tarihi/yaş"),
    "finans": (0.8, {"iban", "kart", "card", "bakiye", "borc", "prim", "wage"},
               ("maas", "salary", "ucret", "bordro", "gelir", "income", "ikramiye", "balance",
                "kredikart"), "finansal kişisel veri"),
    "ozel_nitelikli": (0.85, {"din", "irk", "tani", "hiv", "ilac"},
                       ("saglik", "teshis", "hastalik", "diagnos", "mezhep", "etnik", "sendika",
                        "sabika", "mahkumiyet", "biyometrik", "biometric", "parmakizi", "engelli",
                        "cinsel", "siyasi", "recete", "religion", "health"),
                       "KVKK md.6 özel nitelikli veri"),
    "serbest_metin": (0.45, {"desc", "not", "notu", "notlar", "note", "notes", "yorum", "comment",
                             "remark", "remarks", "mesaj", "message", "metin", "text", "memo"},
                      ("aciklama", "description", "comment", "serbest"), "serbest metin (PII içerebilir)"),
}
# Kısaltmalar: tam eşleşir, taban skoru x0.8 (belirsiz)
_ABBR = {"nm": "ad_soyad", "isim": "ad_soyad", "dgm": "dogum", "dgmtrh": "dogum", "adrs": "adres",
         "eml": "iletisim", "tlf": "iletisim", "tckml": "kimlik", "klk": "kimlik", "aclm": "serbest_metin",
         "acklm": "serbest_metin", "dsc": "serbest_metin"}
# Çok kelimeli ifadeler (ardışık token'lar)
_PHRASES = {("kan", "grubu"): "ozel_nitelikli", ("kan", "grup"): "ozel_nitelikli",
            ("blood", "type"): "ozel_nitelikli", ("parmak", "izi"): "ozel_nitelikli",
            ("ek", "bilgi"): "serbest_metin"}
_DATE_TOKENS = {"trh", "tarih", "tarihi", "date", "dt", "tar"}
_PERSON_CTX = {"musteri", "mst", "mus", "kisi", "personel", "prs", "calisan", "employee", "emp",
               "customer", "cust", "user", "usr", "kullanici", "uye", "member", "hasta", "patient",
               "ogrenci", "student", "vatandas", "citizen", "abone", "subscriber", "yolcu", "passenger",
               "sahip", "owner", "veli", "yakin", "aday", "candidate", "sigortali", "borclu"}
_NON_PERSON_CTX = {"urun", "product", "sube", "branch", "firma", "sirket", "company", "kategori",
                   "category", "sehir", "il", "ilce", "ulke", "country", "dosya", "file", "tablo",
                   "table", "kolon", "column", "rapor", "report", "kampanya", "proje", "project",
                   "banka", "bank", "magaza", "store", "depo", "birim", "departman", "dept", "unit",
                   "kurum", "model", "marka", "brand", "kanal", "channel", "durum", "status", "tip",
                   "type", "tur", "sistem", "uygulama", "app", "servis", "service", "host", "db",
                   "schema", "sema", "job", "is", "gorev", "task", "etiket", "label", "alan", "field"}
_STRING_TYPE = re.compile(r"(?i)char|text|string|clob|varchar|nvarchar")


def _cat_hits(toks: list[str]) -> dict[str, tuple[float, str]]:
    hits: dict[str, tuple[float, str]] = {}

    def add(cat: str, score: float, why: str):
        if score > hits.get(cat, (0.0, ""))[0]:
            hits[cat] = (score, why)

    for i, t in enumerate(toks):
        for cat, (base, exact, stems, _) in _CATS.items():
            if t in exact:
                add(cat, base, f"'{t}' adı {_CATS[cat][3]} çağrıştırıyor")
            elif any(t.startswith(s) for s in stems):
                add(cat, base, f"'{t}' kökü {_CATS[cat][3]} çağrıştırıyor")
        if t in _ABBR:
            cat = _ABBR[t]
            add(cat, _CATS[cat][0] * 0.8, f"'{t}' kısaltması {_CATS[cat][3]} olabilir")
        if i + 1 < len(toks) and (t, toks[i + 1]) in _PHRASES:
            cat = _PHRASES[(t, toks[i + 1])]
            add(cat, _CATS[cat][0], f"'{t}_{toks[i + 1]}' ifadesi {_CATS[cat][3]}")
    joined = "".join(toks)       # ayraçsız birleşik adlar: dogumtarihi, tckimlikno, kangrubu
    for cat, (base, _, stems, desc) in _CATS.items():
        if cat not in hits and any(len(s) >= 5 and s in joined for s in stems):
            add(cat, base * 0.9, f"ad '{joined}' içinde {desc} kökü var")
    if "kangrubu" in joined and "ozel_nitelikli" not in hits:
        add("ozel_nitelikli", _CATS["ozel_nitelikli"][0], "'kan grubu' özel nitelikli sağlık verisi")
    return hits


def _profile_signal(meta: ColumnMeta) -> tuple[str, float, str] | None:
    p = meta.profile or {}
    if not p or not _STRING_TYPE.search(meta.type or ""):
        return None
    lo, hi, avg = p.get("min_uzunluk"), p.get("max_uzunluk"), p.get("ort_uzunluk")
    filled, distinct = p.get("dolu_sayisi") or 0, p.get("farkli_deger_sayisi") or 0
    uniq = distinct / filled if filled else 0.0
    if lo is not None and lo == hi and lo in (10, 11, 16, 26):
        kind = {11: "TCKN", 10: "VKN/telefon", 16: "kart numarası", 26: "TR IBAN"}[lo]
        score = 0.45 + (0.2 if uniq >= 0.9 else 0.0)
        why = f"sabit {lo} karakter uzunluk ({kind} biçimine uygun)"
        if uniq >= 0.9:
            why += f", %{round(uniq * 100)} tekil değer"
        return ("kimlik" if lo in (10, 11) else "finans"), score, why
    if filled and avg is not None and hi is not None and avg >= 40 and hi >= 200:
        return "serbest_metin", 0.5, f"uzun serbest metin (ort. {round(avg)} / en çok {hi} karakter)"
    return None


def score_column(meta: ColumnMeta) -> Suggestion | None:
    """Tek kolonu skorlar. Regex zaten PII sayıyorsa ya da sinyal yoksa None."""
    if meta.regex_pii:
        return None
    col_toks, tbl_toks = tokens(meta.column), tokens(meta.table)
    hits = _cat_hits(col_toks)
    reasons: dict[str, list[str]] = {c: [w] for c, (_, w) in hits.items()}
    scores = {c: s for c, (s, _) in hits.items()}
    is_string = bool(_STRING_TYPE.search(meta.type or ""))

    # 'ad', 'name' ürün/şube/şehir adı da olabilir: kişi dışı bağlam varsa öneri yok
    if "ad_soyad" in scores:
        ctx = set(col_toks) | set(tbl_toks)
        if ctx & _NON_PERSON_CTX and not set(col_toks) & _PERSON_CTX:
            del scores["ad_soyad"]
        elif meta.type and not is_string:
            del scores["ad_soyad"]
    if "serbest_metin" in scores and meta.type and not is_string:
        del scores["serbest_metin"]
    if "dogum" in scores and (set(col_toks) & _DATE_TOKENS or re.search(r"(?i)date|time", meta.type or "")):
        scores["dogum"] += 0.15
        reasons["dogum"].append("tarih ile birlikte (doğum tarihi)")

    prof = _profile_signal(meta)
    if prof:
        cat, s, why = prof
        if cat in scores:
            scores[cat] += s / 2
        else:
            scores[cat] = s
        reasons.setdefault(cat, []).append(why)
    if not scores:
        return None

    person_ctx = (set(col_toks) | set(tbl_toks)) & _PERSON_CTX
    if person_ctx:
        for c in scores:
            if c != "serbest_metin":
                scores[c] += 0.1
        ctx_why = f"kişi bağlamı: {', '.join(sorted(person_ctx))}"
    else:
        ctx_why = ""
    if "serbest_metin" in scores:   # serbest metin tek başına en fazla 'orta'
        scores["serbest_metin"] = min(scores["serbest_metin"], 0.65)
    cat = max(scores, key=lambda c: scores[c])
    score = min(scores[cat], 1.0)
    why = list(reasons.get(cat, []))
    if ctx_why and cat != "serbest_metin":
        why.append(ctx_why)
    return Suggestion(meta.qualified, cat, risk_of(score), score, why, meta.type)


# ---------------------------------------------------------------- isteğe bağlı LLM
_LLM_SYSTEM = (
    "Bir veri ambarı kolonunun kişisel veri (KVKK/GDPR) içerip içermediğini YALNIZCA metadata'dan "
    "tahmin ediyorsun. Ham satır okunmadı, örnek değer yok. Her kolon için risk (yuksek/orta/dusuk), "
    "kategori (kimlik, ad_soyad, iletisim, adres, dogum, finans, ozel_nitelikli, serbest_metin, yok) ve "
    "kısa Türkçe gerekçe ver. YALNIZCA şu biçimde JSON dizi döndür: "
    '[{"kolon": "...", "risk": "...", "kategori": "...", "gerekce": "..."}]'
)


class LLMScorer:
    """OpenAI uyumlu /chat/completions uç noktası (yerel/kurumsal model önerilir).

    Gönderilen: kolon adı, tip, regex sonucu ve uzunluk/tekillik oranları. Değer gönderilmez.
    API anahtarı yalnızca parametre ya da ortam değişkeninden (DWH_GUARD_LLM_API_KEY) okunur.
    """

    def __init__(self, base_url: str, model: str, api_key: str | None = None, timeout: float = 60,
                 batch_size: int = 40, opener: Callable | None = None):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self.batch_size = batch_size
        self._open = opener or urllib.request.urlopen
        self.last_error: str | None = None
        self.elapsed_ms = 0.0

    @classmethod
    def from_env(cls) -> "LLMScorer":
        import os
        base, model = os.environ.get("DWH_GUARD_LLM_BASE_URL"), os.environ.get("DWH_GUARD_LLM_MODEL")
        if not base or not model:
            raise ValueError("DWH_GUARD_LLM_BASE_URL ve DWH_GUARD_LLM_MODEL ortam değişkenleri gerekli.")
        return cls(base, model, os.environ.get("DWH_GUARD_LLM_API_KEY"))

    @staticmethod
    def _describe(m: ColumnMeta) -> dict:
        d: dict[str, Any] = {"kolon": m.qualified, "tip": m.type}
        p = m.profile or {}
        for k in ("min_uzunluk", "max_uzunluk", "ort_uzunluk"):
            if p.get(k) is not None:
                d[k] = p[k]
        filled = p.get("dolu_sayisi")
        if filled:
            d["tekillik_orani"] = round((p.get("farkli_deger_sayisi") or 0) / filled, 3)
        if p.get("null_orani") is not None:
            d["null_orani"] = p["null_orani"]
        return d

    def _call(self, batch: list[ColumnMeta]) -> list[dict]:
        body = {"model": self.model, "temperature": 0,
                "messages": [{"role": "system", "content": _LLM_SYSTEM},
                             {"role": "user", "content": json.dumps([self._describe(m) for m in batch],
                                                                    ensure_ascii=False)}]}
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(f"{self.base_url}/chat/completions",
                                     data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        with self._open(req, timeout=self.timeout) as r:
            resp = json.loads(r.read().decode("utf-8"))
        text = resp["choices"][0]["message"]["content"] or ""
        m = re.search(r"\[.*\]", text, re.S)
        items = json.loads(m.group(0)) if m else []
        return [x for x in items if isinstance(x, dict)]

    def score(self, cols: Iterable[ColumnMeta]) -> dict[str, tuple[str, str, str]]:
        """{nitelikli_ad: (risk, kategori, gerekçe)}; hata olursa boş sözlük ve last_error."""
        cols = list(cols)
        known = {m.qualified for m in cols}
        out: dict[str, tuple[str, str, str]] = {}
        t0 = time.perf_counter()
        try:
            for i in range(0, len(cols), self.batch_size):
                for x in self._call(cols[i:i + self.batch_size]):
                    q, risk = str(x.get("kolon", "")).lower(), str(x.get("risk", "")).lower()
                    if q in known and risk in _RISK_RANK:     # uydurulmuş kolon adı yok sayılır
                        why = re.sub(r"\s+", " ", str(x.get("gerekce", "")))[:200]
                        out[q] = (risk, str(x.get("kategori", "yok"))[:40], why)
        except (urllib.error.URLError, OSError, ValueError, KeyError, IndexError, TypeError) as e:
            self.last_error = f"{type(e).__name__}: {str(e)[:200]}"
        self.elapsed_ms = (time.perf_counter() - t0) * 1000
        return out


# ---------------------------------------------------------------- birleştirme ve çıktı
def suggest(cols: Iterable[ColumnMeta], llm: LLMScorer | None = None, min_risk: str = "orta") -> list[Suggestion]:
    cols = [c for c in cols if not c.regex_pii]
    found: dict[str, Suggestion] = {}
    for c in cols:
        s = score_column(c)
        if s:
            found[s.qualified] = s
    if llm is not None:
        llm_out = llm.score(cols)
        types = {c.qualified: c.type for c in cols}
        for q, (risk, cat, why) in llm_out.items():
            s = found.get(q)
            if s is None:
                if cat == "yok" and risk == "dusuk":
                    continue
                found[q] = Suggestion(q, cat, risk, 0.0, [f"LLM: {why}"], types.get(q, ""))
            else:
                s.reasons.append(f"LLM: {why} ({risk})")
                if _RISK_RANK[risk] > _RISK_RANK[s.risk]:
                    s.risk = risk
    floor = _RISK_RANK[min_risk]
    out = [s for s in found.values() if _RISK_RANK[s.risk] >= floor]
    return sorted(out, key=lambda s: (-_RISK_RANK[s.risk], -s.score, s.qualified))


_SAFE = re.compile(r"^[A-Za-z0-9_.$]+$")


def to_yaml(suggestions: list[Suggestion]) -> str:
    lines = ["# dwh-guard PII kolon önerisi: yalnızca metadata ve toplu profil kullanıldı, ham satır okunmadı.",
             "# Gözden geçirin; uygun olanları config.yaml içindeki pii.columns listesine ekleyin.",
             "pii:"]
    if not suggestions:
        return "\n".join(lines + ["  columns: []", ""])
    lines.append("  columns:")
    width = max(len(s.qualified) for s in suggestions) + 2
    for s in suggestions:
        name = s.qualified if _SAFE.match(s.qualified) else json.dumps(s.qualified, ensure_ascii=False)
        why = "; ".join(r.replace("\n", " ") for r in s.reasons)
        lines.append(f"    - {name.ljust(width)}# {s.risk} · {s.category} · {why}")
    return "\n".join(lines) + "\n"
