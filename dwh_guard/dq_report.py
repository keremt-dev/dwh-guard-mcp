"""DQ bulgu defterinin ekran, CSV ve Markdown görünümü (izleme paneli ve danışman çalışma alanı ortak kullanır).

Yalnızca toplu sonuç gösterilir: sayı, tarih ve danışmanın SQL'e yazdığı kısa etiketler ('OK'). Diğer metinler gizlenir.
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from typing import Any

from .masking import mask_text
from .patterns import fold
from .redact import redact_sql, redact_text

TRENDS = {"": None, "kotulesen": "kotu", "iyilesen": "iyi"}
_HISTORY_LIMIT = 50          # bulgu başına ekrana giden ölçüm
_SAFE_LITERAL = re.compile(r"^[A-ZÇĞİÖŞÜ_]{1,20}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}([ T][\d:.+Z-]{0,24})?$")

# Alan adının parçalarına göre artışın anlamı. Sorun sayacı genel sayıdan önce gelir: `toplam_hata` bir sorundur.
_BAD = ("hata", "bos", "eksik", "yetim", "tekrar", "gecersiz", "kopya", "null", "uyumsuz", "negatif", "aykiri",
        "bozuk", "ihlal", "yanlis", "mukerrer", "duplicate", "orphan", "missing", "invalid", "error")
_GOOD = ("dolu", "gecerli", "uygun", "dogru", "basari", "tutarli", "valid")


# ---------------------------------------------------------------- CSV / Markdown hücreleri
def csv_cell(v: Any) -> Any:
    """Metin hücresi =, +, -, @ ile başlıyorsa Excel/LibreOffice formül olarak çalıştırmasın."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def to_csv(columns: tuple[str, ...], rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore", lineterminator="\r\n")
    w.writeheader()
    for r in rows:
        w.writerow({k: csv_cell(v) for k, v in r.items()})
    return "\ufeff" + buf.getvalue()             # BOM: Excel Türkçe karakterleri doğru açsın


def md_cell(v: Any) -> str:
    """Markdown tablo hücresi: satır sonu, |, ` ve HTML açılı parantezleri etkisizleştirilir."""
    if v is None or v == "":
        return "—"
    t = str(v).replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")
    return t.replace("<", "&lt;").replace(">", "&gt;")


def md_table(head: list[str], rows: list[list[Any]]) -> list[str]:
    if not rows:
        return ["_Kayıt yok._", ""]
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(md_cell(c) for c in r) + " |" for r in rows]
    return out + [""]


# ---------------------------------------------------------------- görünüm
def safe_value(v: Any) -> Any:
    """Bulgu sonucundaki değer: sayı, mantıksal, boş ve tarih aynen; ajanın yazdığı kısa BÜYÜK HARF
    etiketler ('OK', 'HATA') aynen; diğer metinler gösterilmez."""
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, str) and (_SAFE_LITERAL.match(v) or _DATE.match(v)):
        return v
    return "[metin]"


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def direction(field: str, delta: float) -> str:
    """'kotu' | 'iyi' | '' (yönü adından anlaşılmayan alan). Yalnızca renk ve süzgeç için; sayı her zaman gösterilir."""
    if not delta:
        return ""
    parts = [p for p in re.split(r"[^a-z0-9]+", fold(field)) if p]
    # `fark` tam sözcüktür (`farkli_deger` sorun değildir); `hatasiz` da sorun saymaz
    bad = any(p == "fark" or (p.startswith(_BAD) and not p.endswith(("siz", "suz"))) for p in parts)
    if not bad and not any(p.startswith(_GOOD) for p in parts):
        return ""
    return "kotu" if (delta > 0) == bad else "iyi"


def _changes(prev: dict | None, cur: dict) -> list[dict]:
    out = []
    for k, v in cur.items():
        p = (prev or {}).get(k)
        if _is_number(v) and _is_number(p):
            d = round(v - p, 6)
            out.append({"alan": k, "fark": d, "yon": direction(k, d)})
    return out


def _measurement(r: dict) -> dict:
    result = r.get("sonuc") if isinstance(r.get("sonuc"), dict) else {}
    return {"ts": str(r.get("ts") or "")[:40], "client": mask_text(str(r.get("client") or "?")[:128])[0],
            "amac": redact_text(str(r.get("amac") or "")[:300])[0],
            "sonuc": {mask_text(str(k)[:128])[0]: safe_value(v) for k, v in result.items()}}


def findings_view(history: list[dict], dialect: str | None = None, *, dialects: dict[str, str] | None = None,
                  query: str = "", trend: str = "") -> dict:
    """FindingStore.history() çıktısının ekrana giden hâli; arama yalnızca burada görünen metinlerde yapılır."""
    rows = []
    for g in history:
        ms = [_measurement(r) for r in g["olcumler"][-_HISTORY_LIMIT:]]
        last = ms[-1]
        rows.append({
            "ad": mask_text(str(g["ad"]))[0], "tablolar": [mask_text(str(t))[0] for t in g["tablolar"]],
            "baglanti": mask_text(str(g["baglanti"])[:40])[0] if g.get("baglanti") else None,
            "client": last["client"], "ts": last["ts"], "sonuc": last["sonuc"],
            "degisim": _changes(ms[-2]["sonuc"], last["sonuc"]) if len(ms) > 1 else [],
            "olcum_sayisi": len(g["olcumler"]), "gecmis": ms,
            "sql": redact_sql(str(g["olcumler"][-1].get("sql") or "")[:20000], (dialects or {}).get(g.get("baglanti"), dialect))[0],
        })
    total = len(rows)
    if words := fold(query).split():
        rows = [r for r in rows if all(w in fold(" ".join([r["ad"], r["client"], r["baglanti"] or "", *r["tablolar"]])) for w in words)]
    if want := TRENDS.get(trend):
        rows = [r for r in rows if any(c["yon"] == want for c in r["degisim"])]
    return {"bulgular": rows, "toplam": total}


# ---------------------------------------------------------------- dışa aktarım
_CSV_COLUMNS = ("zaman", "bulgu", "danisman", "baglanti", "tablolar", "alan", "deger", "fark", "amac", "sql")


def findings_csv(view: dict) -> str:
    """Her ölçümün her alanı bir satır: Excel'de özet tabloya doğrudan alınabilir."""
    rows = []
    for g in view["bulgular"]:
        prev = None
        for m in g["gecmis"]:
            delta = {c["alan"]: c["fark"] for c in _changes(prev, m["sonuc"])}
            rows += [{"zaman": m["ts"], "bulgu": g["ad"], "danisman": m["client"], "baglanti": g["baglanti"],
                      "tablolar": " ".join(g["tablolar"]),
                      "alan": k, "deger": v, "fark": delta.get(k), "amac": m["amac"], "sql": g["sql"]}
                     for k, v in m["sonuc"].items()]
            prev = m["sonuc"]
    return to_csv(_CSV_COLUMNS, rows)


def _fmt(d: dict) -> str:
    return ", ".join(f"{k} = {'boş' if v is None else v}" for k, v in d.items())


def findings_markdown(view: dict, *, viewer: str | None, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    rows = view["bulgular"]
    lines = ["# dwh-guard veri kalitesi raporu", "",
             f"- Oluşturulma: {md_cell(now.isoformat(timespec='seconds'))}",
             f"- Hazırlayan: {md_cell(viewer)}",
             f"- Bulgu: {len(rows)}",
             "- Kapsam: danışmanların kaydettiği toplu kontrol sonuçları. Satır verisi ve kişisel veri içermez; "
             "SQL'deki değerler ? ile gizlidir.", "", "## Son durum", ""]
    lines += md_table(["Bulgu", "Tablolar", "Son ölçüm", "Değişim", "Ölçüm sayısı", "Zaman", "Danışman"],
                      [[r["ad"], " ".join([*([r["baglanti"] + ":"] if r["baglanti"] else []), *r["tablolar"]]), _fmt(r["sonuc"]),
                        ", ".join(f"{c['alan']} {c['fark']:+g}" for c in r["degisim"]) or
                        ("ilk ölçüm" if r["olcum_sayisi"] == 1 else "—"),
                        r["olcum_sayisi"], r["ts"], r["client"]] for r in rows])
    for r in rows:
        if len(r["gecmis"]) > 1:
            lines += [f"## {md_cell(r['ad'])} — ölçümler", ""]
            lines += md_table(["Zaman", "Danışman", "Amaç", "Sonuç"],
                              [[m["ts"], m["client"], m["amac"], _fmt(m["sonuc"])] for m in r["gecmis"]])
    return "\n".join(lines)
