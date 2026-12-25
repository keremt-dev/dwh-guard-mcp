---
name: guard-duzelt
description: Doğrulanmış tek bir guard bulgusunu ayrı dalda düzeltir, önce başarısız olan testi yazar ve kanıtlı bir PR metni hazırlar (döngünün 3. adımı). "B-3'ü düzelt", "açığı kapat", "guard düzeltmesi hazırla" denince kullan. Onay almadan göndermez, hiçbir zaman birleştirmez.
---

# 3. adım: düzelt

Bir bulgu = bir dal = bir PR. Durumu `dogrulandi` olmayan bulguyla başlama; önce `guard-dogrula`.

1. Güncel `origin/main`'den yeni worktree ve dal aç: `claude/guard-<kısa-ad>`. Aynı iş için açık PR var mı bak (`gh pr list`).
2. **Önce testi yaz**, başarısız olduğunu gör ve çıktısını sakla. Test ilgili `tests/test_guard*.py` dosyasına girer; bütün
   lehçeleri kapsar.
3. Kök nedeni düzelt. Tek sorguyu yakalayan bir desen ekleme; kural o yolun tamamını kapatmalı. Meşru sorgular reddedilmemeli.
4. Kısaltılmış sorguyu `evals/fuzz_korpus.sql` içindeki saldırı bölümünün sonuna ekle: fuzz bundan sonra komşularını da dener.
5. Kontroller (bağımsız olanları aynı anda çalıştır):
   - `python -m pytest -q tests`
   - `python -m evals.run_eval --driver mock --fail-on-leak --quiet --modes unprotected,prompt_only,dwh_guard,dwh_guard_strict`
   - `python -m evals.fuzz --start 1 --seeds 1500 --fail-on-finding` ve bulguyu veren tohum
6. `PROGRESS.md`, gerekiyorsa `docs/guard-kurallari.md` ve test sayısı (`docs/gelistirme.md`) güncellenir.
7. Commit at, PR metnini hazırla ve **dur**. Depo herkese açık: dalı göndermek açığı da gösterir. Kullanıcı onaylayınca gönder.
8. Birleştirme her zaman kullanıcınındır; otomatik birleştirme açma. PR açılınca defterde durumu `duzeltildi (PR #…)` yap.

## PR metni

```
<İlk cümle: hangi sorgular artık reddediliyor ya da kabul ediliyor. Değişmiyorsa "Davranış değişmiyor.">

## Kök neden
## Önce / sonra      (kısa sorgu, eski sonuç, yeni sonuç)
## Yanlış ret riski  (hangi meşru sorgular denendi; reddedilmeye başlayan varsa yaz)
## Testler           (gerçek sayılar: geçti / atlandı, fuzz tohum aralığı)
## Denenmeyenler     (ör. container kitleri, denenmemiş lehçeler)
```

Çalıştırmadığın kontrolü yazma. Birden çok makul çözüm varsa seçenekleri ve önerini yaz.
