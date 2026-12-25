---
name: guard-dogrula
description: Defterdeki bir guard bulgusunu güncel kodda yeniden dener ve karar verir - gerçek açık, yanlış alarm, bilinen sınır, tasarım kararı ya da düzelmiş (döngünün 2. adımı). "bulguyu doğrula", "B-3 gerçek mi", "bu sorgu sızdırıyor mu" denince kullan. Kod değiştirmez.
---

# 2. adım: doğrula

Bulguyu üreten oturumun yorumuna güvenme; kararı kendi çalıştırdığın sonuca dayandır. Tek seferde tek bulgu.

1. `git fetch` yap, sorguyu güncel `origin/main` üzerinde dene:
   `python -m evals.fuzz --sql "<sorgu>"` (bütün lehçeler; iki kopyanın sonucu yazılır).
2. Sorguyu biraz daha kısalt ve hangi parçanın sızdırdığını bul. Kök nedeni `dwh_guard/guard.py` içinde satırıyla göster: hangi
   kural bu yolu görmüyor, neden?
3. Lehçe SQLite değilse bulgu **adaydır**. İlgili container kitinde (`postgres-test/`, `mssql-test/`, `oracle-test/`,
   `trino-test/`) gerçek motorda dene. Container çalışmıyorsa "aday" olarak bırak ve bunu yaz.
4. `docs/guvenlik.md` içindeki "Bilinen sınırlamalar" bölümüne bak: bu yol orada yazılı mı?
5. Deftere kararı ve kanıtı yaz:

| Durum | Ne zaman |
|---|---|
| `dogrulandi` | Güncel kodda sızıyor; kök neden belli |
| `yanlis-alarm` | Fark guard'dan değil, araçtan geliyor. `evals/fuzz.py` düzeltilmeli |
| `bilinen-sinir` | `docs/guvenlik.md`'de zaten yazılı |
| `tasarim-karari` | Kapatmak meşru sorguları da reddeder. Seçenekleri ve hangi izinli sorguların kırılacağını yaz, kararı kullanıcıya bırak |
| `duzelmis` | Güncel kodda tekrarlanmıyor; hangi commit düzeltti? |

Yalnızca `dogrulandi` olanlar `guard-duzelt` adımına geçer. Defter dışında hiçbir yere yazma.
