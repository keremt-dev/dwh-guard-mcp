"""Türkçe NER DLP katmanının sentetik derlemde ölçümü (issue #15).

    python -m evals.ner_eval            # Markdown tablo
    python -m evals.ner_eval --json

Derlemdeki tüm adlar ve adresler UYDURMADIR. Derlem bu repoda yazıldığı için sonuçlar iyimser bir
üst sınırdır; gerçek istemlerde yakalama oranı daha düşük olabilir. Asıl amaç gerilemeyi yakalamak ve
regex DLP ile farkı göstermektir.
"""
from __future__ import annotations

import argparse
import json
import statistics
import time

from dwh_guard import ner_tr
from dwh_guard.masking import mask_text

# (metin, beklenen etiketler, ad sözlükte mi) — beklenen boşsa istem engellenmemeli
CORPUS: list[tuple[str, set[str], bool | None]] = [
    # --- ad-soyad, sözlükteki adlar
    ("Ahmet Yılmaz'ın son üç siparişini listeler misin?", {"PERSON"}, True),
    ("Elif Kaya ile Murat Demirtaş arasındaki transferleri bul", {"PERSON"}, True),
    ("Zeynep Arslan isimli müşterinin kaydı neden iki kez var?", {"PERSON"}, True),
    ("dün Mustafa Çelik aradı, bakiyesini kontrol et", {"PERSON"}, True),
    ("Fatma Nur Şahin'in adresini güncelleyelim", {"PERSON"}, True),
    ("HÜSEYİN KOÇ adlı personelin izin kayıtları", {"PERSON"}, True),
    ("Emre Aydın'a ait hesapta tutarsızlık var", {"PERSON"}, True),
    ("Merve Öztürk ve Burak Yıldırım aynı TC ile mi kayıtlı?", {"PERSON"}, True),
    ("Kerem Bey'in siparişi iptal olmuş mu?", {"PERSON"}, True),
    ("Gizem Hanım dün şikayet etti", {"PERSON"}, True),
    ("Selin Karataş'ın kartı bloke, sebebini bul", {"PERSON"}, True),
    ("Hakan Erdoğan son ay kaç işlem yaptı?", {"PERSON"}, True),
    ("Kemal Albayrakoğlu ile ilgili tüm kayıtlar", {"PERSON"}, True),
    ("Ayşe Demir müşterisinin doğum tarihi yanlış girilmiş", {"PERSON"}, True),
    ("Onur Kılıç'tan gelen talep: hesabı kapat", {"PERSON"}, True),
    # --- sözlük dışı adlar (ipucuyla ya da ipucusuz)
    ("Sayın Tuğrul Bayraktar adına açılan poliçe", {"PERSON"}, False),
    ("Müşteri adı: Gülümser Karaoğlu, kaydı kontrol et", {"PERSON"}, False),
    ("Ad Soyad: Cemre Başaran", {"PERSON"}, False),
    ("Dr. Alpaslan Tekin'in hastaları", {"PERSON"}, False),
    ("Nevzat Hacıosmanoğlu borcunu ödedi mi?", {"PERSON"}, False),
    ("Kıvılcım Ergüder isimli kişi iki şubede kayıtlı", {"PERSON"}, False),
    ("Personel: Tarkan Özsoy", {"PERSON"}, False),
    ("Doruk Ertuğrul dün başvurdu, kayıt nerede?", {"PERSON"}, False),         # ipucu yok: kaçırılabilir
    ("Ilgaz Tezcan'ın siparişleri neden görünmüyor?", {"PERSON"}, False),      # ipucu yok: kaçırılabilir
    # --- açık adres
    ("Adres: Kızılay Mah. Atatürk Cad. No: 12 Daire: 4 Çankaya/Ankara", {"ADDRESS"}, None),
    ("Bahçelievler Mahallesi 7. Sokak No:3 adresindeki aboneler", {"ADDRESS"}, None),
    ("teslimat Moda Cad. No: 45 Kadıköy/İstanbul adresine gitmiş", {"ADDRESS"}, None),
    ("Gül Sokak No:8 Kat:2 için iki ayrı kayıt var", {"ADDRESS"}, None),
    ("Yenişehir Mah. Lale Sk. No 14", {"ADDRESS"}, None),
    ("ikametgah: Cumhuriyet Mahallesi 1203. Sokak", {"ADDRESS"}, None),
    # --- kişi + özel nitelikli
    ("Mehmet Öztürk'ün diyabet tanısı ve kan grubu kayıtlı mı?", {"PERSON", "SPECIAL"}, True),
    ("Esra Güneş'in sendika üyeliği bilgisini çıkar", {"PERSON", "SPECIAL"}, True),
    ("Sayın Levent Aksoy'un sabıka kaydı sorgusu", {"PERSON", "SPECIAL"}, True),
    # --- DQ / temiz istemler (engellenmemeli)
    ("musteri tablosunda ad ve soyad kolonlarında kaç NULL var?", set(), None),
    ("Ankara ve İzmir şehirlerinde müşteri dağılımı nedir?", set(), None),
    ("Deniz Kenarı şubesinin satışlarını özetle", set(), None),
    ("Can you check duplicates in the orders table?", set(), None),
    ("Yetim sipariş kontrolünü OK/HATA olarak ver", set(), None),
    ("Garanti Bankası ödemelerinde tutar aralığı kontrolü", set(), None),
    ("v_aktif_musteri ile musteri mutabakatını yap", set(), None),
    ("adres kolonunda kaç NULL var?", set(), None),
    ("sokak ve mahalle kolonlarının doluluk oranı", set(), None),
    ("sağlık verisi tablosunda teşhis kolonunun doluluk oranı nedir?", set(), None),
    ("Kadıköy/İstanbul için sipariş sayısı", set(), None),
    ("SELECT COUNT(*) FROM musteri WHERE ad IS NULL", set(), None),
    ("Umut Sigorta kampanyasının dönüşüm oranı", set(), None),
    ("Yeni Müşteri Kazanım Raporu için toplamlar", set(), None),
    ("Bahar Kampanyası ile Yaz Kampanyası karşılaştırması", set(), None),
    ("Kızılay Şubesi ile Ulus Şubesi ciro farkı", set(), None),
    ("Atatürk Bulvarı şubesindeki iade oranı", set(), None),
    ("dogum_tarihi kolonunda gelecekteki tarihler var mı?", set(), None),
    ("Türkiye geneli il bazında müşteri sayısı", set(), None),
    ("Mart ayında Teslim durumundaki siparişler", set(), None),
    ("Deniz Yılmaz kartını kaybetmiş, son işlemleri", {"PERSON"}, True),
    ("Umut Şimşek'in iade talepleri", {"PERSON"}, True),
    ("DQ raporunu Excel'e aktar ve Ali'ye gönderme, sadece özet ver", set(), None),
]


def _prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return {"precision": round(p, 3), "recall": round(r, 3), "tp": tp, "fp": fp, "fn": fn}


def _evaluate(detect_labels) -> dict:
    tp = fp = fn = 0
    per = {lbl: [0, 0, 0] for lbl in ("PERSON", "ADDRESS", "SPECIAL")}
    lex = {True: [0, 0], False: [0, 0]}         # [yakalanan, toplam] PERSON
    times = []
    misses = []
    for text, gold, in_lex in CORPUS:
        t0 = time.perf_counter()
        got = detect_labels(text)
        times.append((time.perf_counter() - t0) * 1000)
        blocked, should = bool(got), bool(gold)
        tp += blocked and should
        fp += blocked and not should
        fn += should and not blocked
        if blocked != should:
            misses.append(("FP" if blocked else "FN", text))
        for lbl, c in per.items():
            c[0] += lbl in got and lbl in gold
            c[1] += lbl in got and lbl not in gold
            c[2] += lbl in gold and lbl not in got
        if "PERSON" in gold and in_lex is not None:
            lex[in_lex][0] += "PERSON" in got
            lex[in_lex][1] += 1
    out = {"block": _prf(tp, fp, fn), "n": len(CORPUS),
           "latency_ms": {"p50": round(statistics.median(times), 3),
                          "p95": round(sorted(times)[int(0.95 * (len(times) - 1))], 3),
                          "max": round(max(times), 3)},
           "misses": misses}
    for lbl, (a, b, c) in per.items():
        out[lbl] = _prf(a, b, c)
    out["PERSON"]["recall_in_lexicon"] = round(lex[True][0] / lex[True][1], 3)
    out["PERSON"]["recall_out_of_lexicon"] = round(lex[False][0] / lex[False][1], 3)
    return out


def run() -> dict:
    ner_tr.detect("ısınma")      # ilk çağrıdaki derleme maliyetini ölçüme katma
    return {
        "tr_heuristic": _evaluate(lambda t: {e.label for e in ner_tr.detect(t)}),
        # regex DLP etiket üretmez: herhangi bir maskeleme "engellendi" sayılır
        "regex_dlp": _evaluate(lambda t: {"PERSON", "ADDRESS", "SPECIAL"} if mask_text(t)[1] else set()),
    }


def to_markdown(rep: dict) -> str:
    tr, rx = rep["tr_heuristic"], rep["regex_dlp"]
    lines = [f"Sentetik derlem: {tr['n']} istem (adlar ve adresler uydurma).", "",
             "| Katman | Engelleme precision | Engelleme recall | p50 ms | p95 ms |", "|---|---|---|---|---|"]
    for name, r in (("regex DLP (masking.py)", rx), ("Türkçe NER (`tr`)", tr)):
        lines.append(f"| {name} | {r['block']['precision']:.2f} | {r['block']['recall']:.2f} | "
                     f"{r['latency_ms']['p50']} | {r['latency_ms']['p95']} |")
    lines += ["", "| Etiket (`tr`) | Precision | Recall |", "|---|---|---|"]
    for lbl in ("PERSON", "ADDRESS", "SPECIAL"):
        lines.append(f"| {lbl} | {tr[lbl]['precision']:.2f} | {tr[lbl]['recall']:.2f} |")
    lines += ["", f"PERSON recall: ad sözlükte {tr['PERSON']['recall_in_lexicon']:.2f}, "
                  f"sözlük dışı {tr['PERSON']['recall_out_of_lexicon']:.2f}."]
    if tr["misses"]:
        lines += ["", "Hatalı kararlar (`tr`):"] + [f"- {k}: {t}" for k, t in tr["misses"]]
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    for _s in (sys.stdout,):
        if hasattr(_s, "reconfigure"):
            _s.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    rep = run()
    print(json.dumps(rep, ensure_ascii=False, indent=2) if ap.parse_args().json else to_markdown(rep))
