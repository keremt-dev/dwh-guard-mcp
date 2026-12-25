---
name: guard-fuzz
description: SQL guard'ı rastgele sorgularla tarar ve bulduğu açıkları yerel bulgu defterine yazar (döngünün 1. adımı). "fuzz çalıştır", "guard'ı tara", "yeni açık ara" denince ya da guard.py değiştikten sonra kullan. Kod değiştirmez, issue açmaz.
---

# 1. adım: hata bul

Ölçüt: guard'ın kabul ettiği sorgu, yalnızca PII değerleri farklı iki veritabanında aynı sonucu vermelidir. Ayrıntı: `evals/fuzz.py`.

**Bulgu defteri:** ana kopyadaki `logs/fuzz/BULGULAR.md` (git'e girmez). Worktree'deysen ana kopyanın yolu
`git worktree list` çıktısının ilk satırıdır. Dosya yoksa oluştur.

1. Defterin başındaki `Son taranan tohum` değerini oku. `git fetch` yap ve taramayı güncel `origin/main` üzerinde çalıştır.
2. Kaldığın yerden dört parçayı aynı anda tara (her biri yaklaşık bir dakika; parça başına `--start` 1500 artar):
   `python -m evals.fuzz --start <N> --seeds 1500`
3. Her bulgu için deftere bir kayıt ekle. Aynı kök nedenli bulguları tek kayıtta topla:

   ```
   ## B-<sıra> — <bir cümle>
   Durum: yeni | Tür: sizinti/cok_satir/cokme | Lehçe: … (kesin/aday) | Tohum: … | Commit: …
   Sorgu: <kısaltılmış sorgu>
   ```
4. `Son taranan tohum` ve taranan commit'i güncelle.
5. Kullanıcıya kısa rapor ver: kaç tohum, kaç kabul edilen sorgu, kaç yeni bulgu. Bulgu yoksa bunu söyle; "guard güvenli" deme,
   yalnızca bu tohumlarda bulunmadığını söyle.

**Yapma**
- Bulguyu GitHub issue'suna, PR'a ya da commit'e yazma. Depo herkese açık; düzeltilmemiş bir açık yayımlanmış olur.
- Bulguyu burada düzeltme. Sıradaki adım: `guard-dogrula`.
