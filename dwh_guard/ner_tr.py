"""İsteğe bağlı Türkçe NER DLP katmanı (issue #15).

Regex tabanlı masking.py yapısal PII'yi (TCKN, IBAN, telefon ...) yakalar; serbest metindeki
ad-soyad, açık adres ve KVKK md.6 özel nitelikli ifadeleri yakalayamaz. Bu modül:

* `tr` arka ucu: bağımlılıksız sezgisel tanıyıcı (ad sözlüğü + büyük harf + Türkçe ipuçları:
  "Sayın", "Hanım/Bey", "adı:", "-oğlu", adres bileşenleri). Yalnızca standart kütüphane; hook
  klasörüne masking.py ile birlikte kopyalanabilir.
* `gliner` arka ucu: `pip install "dwh-guard-mcp[ner]"` ile yerel GLiNER modeli. Model yerelde
  çalışır, metin dışarı gönderilmez. Sezgisel sonuçlarla birleştirilir.

Varlık metni Entity içinde tutulmaz (yalnızca konum); `summarize` değer içermez.
"""
from __future__ import annotations

import importlib.util
import os
import re
from dataclasses import dataclass
from typing import Callable

LABELS_TR = {"PERSON": "ad-soyad", "ADDRESS": "açık adres", "SPECIAL": "özel nitelikli veri (KVKK md.6)"}
BLOCKING = frozenset(LABELS_TR)


class NERUnavailable(RuntimeError):
    """İstenen NER arka ucu kurulu değil ya da yüklenemedi."""


@dataclass(frozen=True)
class Entity:
    label: str
    start: int
    end: int
    score: float
    source: str = "tr"


_FOLD = str.maketrans("ıİşŞğĞüÜöÖçÇâÂîÎûÛ", "iisSgGuUoOcCaAiIuU")


def _fold(s: str) -> str:
    return s.translate(_FOLD).lower()


def _tr_lower(s: str) -> str:
    return s.replace("I", "ı").replace("İ", "i").lower()


# Sık Türkçe adlar (ASCII'ye katlanmış). Eksiksiz değildir: sözlük dışı adlar ipuçlarıyla yakalanır.
_GIVEN = set("""
abdullah adem adnan ahmet akif alev ali alp alper altan arda arif arzu asli aslihan asuman ata ayca aycan
aydin aydan ayfer aygul ayhan aylin aynur ayse aysel aysegul aysun aytac aytekin ayten aziz bahar baran
baris basak batuhan bayram belgin belma berk berkay berna betul beyza bilal bilge birol burak burcu
burhan busra cagla cagri can canan cansu cem cemal cemil cengiz cenk ceren cihan cuneyt damla deniz
derya didem dilara dilek dogan duygu ebru ece eda edip elif elvan emel emin emine emir emre engin
enes erdal erdem eren erhan erkan esin esra ezgi faruk fatih fatma ferhat feride fikret filiz fulya
funda gamze gizem gokhan goksel gonul gul gulay gulsen gulten gunay gurkan habib hacer hakan halil
halime hamza hande hasan hatice hayati hayriye hulya huseyin ibrahim ilhan ilker ilknur irem ismail
izzet kaan kader kadir kamil kazim kemal kenan kerem kubra kursat levent mahmut melek melike meltem
merve mesut metin mehmet mine muhammed murat mustafa nalan necati nazli nermin nesrin neslihan nihal
nilay nilufer nur nuran nurcan nuri nurten oguz oguzhan okan omer onur orhan osman ozan ozge ozgur ozlem
pelin pinar ramazan recep remzi resat ridvan rukiye sabri sadik saadet sait salih sami sedat seda
sefa selcuk selim selin sema semih semra serap serdar serhat serkan sevda sevgi sevim sevil seyma sibel
sinan sinem songul suat sukru sule suleyman sumeyye tamer tarik tayfun tolga tuba tugba tuncay turgay
turan tulay ufuk ugur ulas umit umut utku vedat volkan yakup yasemin yasin yavuz yeliz yesim yigit
yildiz yilmaz yunus yusuf zafer zehra zeki zekiye zeynep zuhal
""".split())
# Sık soyadları: belirsiz bir adın (Deniz, Umut ...) ardından gelirse kişi kanıtı sayılır
_SURNAMES = set("""
yilmaz kaya demir sahin celik yildiz yildirim ozturk aydin ozdemir arslan dogan kilic aslan cetin kara
koc kurt ozkan simsek polat ozcan korkmaz cakir erdogan yavuz can acar sen aksoy guler tekin aktas
gunes bozkurt keskin isik ucar kaplan karatas tas avci ozer bulut gok erdem cinar kocak sari gul
""".split())
# Ad olarak da kullanılan ama cümlede sık geçen sözcükler: soyadı/başlık ipucu olmadan kişi sayılmaz
_AMBIGUOUS_GIVEN = {"deniz", "umut", "can", "bahar", "yildiz", "nur", "gul", "umit", "baris", "dogan",
                    "yilmaz", "ata", "alp", "ozgur", "aydin", "ufuk", "kader", "sevgi", "ulas", "berk"}
_TITLE_BEFORE = re.compile(r"(?:\b(?:Sayın|Sn\.|Bay|Bayan|Dr\.|Doç\.|Prof\.|Av\.|Uzm\.|Op\.|Mr\.|Mrs\.|Ms\.)\s+)")
_TITLE_AFTER = {"hanim", "hanimefendi", "bey", "beyefendi", "hoca", "hocam", "abla", "abi", "agabey"}
_NAME_LABEL = re.compile(
    r"(?i)\b(?:ad[ıi]?\s*(?:[-/]|ve)?\s*soyad[ıi]?|ad[ıi]|isim|ismi|ad\s*soyad|full\s*name|name|"
    r"m[üu]şteri|personel|[çc]al[ıi]şan|hasta|ki[şs]i|alıcı|g[öo]nderen|veli|sigortal[ıi])\s*[:=]\s*")
_NAME_SUFFIX_LABEL = re.compile(r"(?i)^\s+(?:isimli|adlı|adındaki|isminde|adında)\b")
# Kişi adından sonra gelince kurum/yer adı olduğunu gösteren sözcükler
_ORG_AFTER = re.compile(
    r"(?i)^\s*(?:şube|sube|bankas|banka|holding|a\.?ş\.?|ltd|şirket|sirket|mağaza|magaza|market|"
    r"mahalle|mah\.|cadde|cad\.|sokak|sok\.|bulvar|hastane|üniversite|universite|okul|lise|"
    r"belediye|vakf|derne|kulüb|kulub|camii|parkı|parki|caddesi|meydan|köprü|kopru|otel|ilçe|ilce|il\b)")
_NOT_SURNAME = {"kenari", "bankasi", "mahallesi", "caddesi", "sokak", "sokagi", "subesi", "holding",
                "market", "magazasi", "hastanesi", "universitesi", "ili", "ilcesi", "parki", "koyu",
                "meydani", "koprusu", "plaza", "tower", "center", "ve", "ile", "veya", "icin", "the", "and",
                "null", "select", "from", "count", "ok", "hata", "true", "false", "ag", "as", "ltd", "sti",
                "kontrolu", "tablosu", "kolonu", "raporu", "dagilimi", "sayisi", "orani"}
_SQLISH = re.compile(r"[_\d]")

_WORD = re.compile(r"[A-Za-zÇĞİÖŞÜçğıöşüÂâÎîÛû]+(?:['’][A-Za-zçğıöşü]+)?")

# Adres bileşenleri
_ADDR_PARTS = [
    ("mahalle", re.compile(r"(?:\b[A-ZÇĞİÖŞÜ][\wçğıöşü]+\s+(?:Mahallesi|Mah\.?|Mh\.)|\bMah\.|\bMh\.)")),
    ("cadde", re.compile(r"(?:\b[A-ZÇĞİÖŞÜ][\wçğıöşü]+\s+(?:Caddesi|Cad\.?|Cd\.)|\bCad\.|\bCd\.)")),
    ("sokak", re.compile(r"(?:\b(?:[A-ZÇĞİÖŞÜ][\wçğıöşü]+|\d+\.?)\s+(?:Sokak|Sokağı|Sok\.?|Sk\.)|\bSok\.|\bSk\.)")),
    ("bulvar", re.compile(r"\b[A-ZÇĞİÖŞÜ][\wçğıöşü]+\s+(?:Bulvarı|Blv\.?|Bulv\.)")),
    ("site", re.compile(r"\b[A-ZÇĞİÖŞÜ][\wçğıöşü]+\s+(?:Apartmanı|Apt\.|Sitesi|Blok|Konutları)")),
    ("no", re.compile(r"(?i)\bNo\s*[:.]?\s*\d+[A-Za-z]?\b")),
    ("daire", re.compile(r"(?i)\b(?:Daire|D\.)\s*[:.]?\s*\d+\b")),
    ("kat", re.compile(r"(?i)\bKat\s*[:.]?\s*\d+\b")),
    ("ililce", re.compile(r"\b[A-ZÇĞİÖŞÜ][a-zçğıöşü]+\s*/\s*[A-ZÇĞİÖŞÜ][a-zçğıöşü]+\b")),
    ("postakodu", re.compile(r"(?<!\d)(?:0[1-9]|[1-7]\d|8[01])\d{3}(?!\d)\s+[A-ZÇĞİÖŞÜ]")),
]
_ADDR_LABEL = re.compile(r"(?i)\b(?:adres(?:i|im)?|ikametgah|address)\s*[:=]\s*")

_SPECIAL = re.compile(
    r"(?i)\b(?:diyabet|şeker hastal|kanser|hiv|aids|hepatit|tanı(?:sı)?|teşhis|hastalığ|hastalık|"
    r"kan grubu|engelli|engellilik|psikiyatri|depresyon|reçete|ilaç tedavi|hamile|gebelik|"
    r"din(?:i|i inanc)|mezhe|etnik|ırk(?:ı|sal)|sendika|sabıka|mahkumiyet|ceza kayd|siyasi görüş|"
    r"parti üyeliğ|cinsel|biyometrik|parmak izi|kalıtsal|genetik)")


def _is_cap(w: str) -> bool:
    return w[:1].isupper()


def _base(w: str) -> str:
    return re.split(r"['’]", w)[0]


def _person_spans(text: str) -> list[Entity]:
    words = [(m.start(), m.end(), m.group(0)) for m in _WORD.finditer(text)]
    out: list[Entity] = []
    used: set[int] = set()

    def emit(i: int, j: int, score: float):
        if any(k in used for k in range(i, j + 1)):
            return
        used.update(range(i, j + 1))
        out.append(Entity("PERSON", words[i][0], words[j][1], score))

    def surname_ok(k: int, allcaps: bool) -> bool:
        if k >= len(words):
            return False
        w = _base(words[k][2])
        f = _fold(w)
        if len(w) < 2 or f in _NOT_SURNAME or _SQLISH.search(w):
            return False
        if allcaps:
            return w.isupper()
        return _is_cap(w) and not (w.isupper() and len(w) > 1)

    def gap_ok(a: int, b: int) -> bool:   # iki sözcük arasında yalnızca boşluk
        return text[words[a][1]:words[b][0]].strip() == ""

    def org_follows(j: int) -> bool:
        return bool(_ORG_AFTER.match(text[words[j][1]:]))

    for i, (s, e, w) in enumerate(words):
        if i in used:
            continue
        bw = _base(w)
        f = _fold(bw)
        allcaps = bw.isupper() and len(bw) > 1
        prefix = text[max(0, s - 40):s]
        titled = bool(re.search(_TITLE_BEFORE.pattern + r"$", prefix))
        labeled = bool(re.search(_NAME_LABEL.pattern + r"$", prefix, re.I))
        if not (_is_cap(bw) and len(bw) >= 2):
            continue
        if allcaps and _fold(_tr_lower(bw)) not in _GIVEN:
            continue
        # Ad [Ad2] Soyad zinciri
        j = i
        while (j + 1 < len(words) and gap_ok(j, j + 1) and surname_ok(j + 1, allcaps)
               and "'" not in words[j][2] and "’" not in words[j][2] and j - i < 2):
            j += 1
        has_surname = j > i
        in_lex = _fold(_tr_lower(bw)) in _GIVEN
        if has_surname and org_follows(j):
            continue
        last = _fold(_tr_lower(_base(words[j][2])))
        if titled and has_surname:
            emit(i, j, 0.9)
        elif labeled and has_surname:
            emit(i, j, 0.9)
        elif has_surname and _NAME_SUFFIX_LABEL.match(text[words[j][1]:]):
            emit(i, j, 0.85)
        elif has_surname and re.search(r"(oglu|ogullari|gil)$", last):
            emit(i, j, 0.8)
        elif in_lex and has_surname and (f not in _AMBIGUOUS_GIVEN or last in _SURNAMES or last in _GIVEN
                                         or "'" in words[j][2] or "’" in words[j][2]):
            emit(i, j, 0.75)
        # Belirsiz ad + bilinmeyen büyük harfli sözcük ("Umut Sigorta", "Bahar Kampanyası"): kişi sayılmaz
        elif in_lex and j == i and i + 1 < len(words) and gap_ok(i, i + 1) \
                and _fold(_tr_lower(_base(words[i + 1][2]))) in _TITLE_AFTER:
            emit(i, i + 1, 0.8)           # "Nermin Hanım"
    return out


def _address_spans(text: str) -> list[Entity]:
    hits = []
    for kind, rx in _ADDR_PARTS:
        for m in rx.finditer(text):
            hits.append((m.start(), m.end(), kind))
    labeled = _ADDR_LABEL.search(text)
    kinds = {k for _, _, k in hits}
    street = kinds & {"mahalle", "cadde", "sokak", "bulvar", "site"}
    if len(kinds) >= 2 and street or (labeled and kinds):
        start = min(h[0] for h in hits)
        end = max(h[1] for h in hits)
        return [Entity("ADDRESS", start, end, min(0.5 + 0.15 * len(kinds), 0.95))]
    return []


def detect(text: str) -> list[Entity]:
    """Sezgisel Türkçe tanıyıcı. Değer döndürmez, yalnızca etiket ve konum."""
    if not text:
        return []
    ents = _person_spans(text) + _address_spans(text)
    if any(e.label == "PERSON" for e in ents):
        for m in _SPECIAL.finditer(text):
            ents.append(Entity("SPECIAL", m.start(), m.end(), 0.8))
    return sorted(ents, key=lambda e: (e.start, e.label))


def should_block(entities: list[Entity]) -> bool:
    return any(e.label in BLOCKING for e in entities)


def summarize(entities: list[Entity]) -> str:
    """Değer içermeyen özet: 'ad-soyad (PERSON) ×2, açık adres (ADDRESS) ×1'."""
    counts: dict[str, int] = {}
    for e in entities:
        counts[e.label] = counts.get(e.label, 0) + 1
    return ", ".join(f"{LABELS_TR.get(k, k)} ({k}) ×{v}" for k, v in sorted(counts.items()))


# ---------------------------------------------------------------- GLiNER (isteğe bağlı)
_GLINER_LABELS = {"person": "PERSON", "address": "ADDRESS", "street address": "ADDRESS",
                  "medical condition": "SPECIAL"}


def _gliner_available() -> bool:
    return importlib.util.find_spec("gliner") is not None


def _merge(primary: list[Entity], extra: list[Entity]) -> list[Entity]:
    out = list(primary)
    for e in extra:
        if not any(p.start < e.end and e.start < p.end for p in out):
            out.append(e)
    return sorted(out, key=lambda e: (e.start, e.label))


def load_backend(name: str, model=None, threshold: float = 0.5) -> Callable[[str], list[Entity]]:
    """`tr` ya da `gliner`. gliner kurulu değilse NERUnavailable (çağıran fail-closed davranır)."""
    name = (name or "tr").strip().lower()
    if name in ("tr", "1", "on", "heuristic"):
        return detect
    if name != "gliner":
        raise NERUnavailable(f"Bilinmeyen NER arka ucu: {name}")
    if model is None:
        if not _gliner_available():
            raise NERUnavailable("gliner kurulu değil: pip install \"dwh-guard-mcp[ner]\"")
        try:
            from gliner import GLiNER
            model = GLiNER.from_pretrained(os.environ.get("DWH_GUARD_NER_MODEL", "urchade/gliner_multi_pii-v1"),
                                           local_files_only=os.environ.get("DWH_GUARD_NER_OFFLINE", "1") == "1")
        except Exception as e:  # model indirilmemiş / bozuk
            raise NERUnavailable(f"GLiNER modeli yüklenemedi: {type(e).__name__}") from e

    def _detect(text: str) -> list[Entity]:
        if not text:
            return []
        preds = model.predict_entities(text, list(_GLINER_LABELS), threshold=threshold)
        ents = [Entity(_GLINER_LABELS[p["label"]], int(p["start"]), int(p["end"]), float(p.get("score", 0)),
                       "gliner") for p in preds if p.get("label") in _GLINER_LABELS]
        if any(e.label == "SPECIAL" for e in ents) and not any(e.label == "PERSON" for e in ents):
            ents = [e for e in ents if e.label != "SPECIAL"]
        return _merge(ents, detect(text))
    return _detect
