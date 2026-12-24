# Ölçüm

Sızıntı ve veri kalitesi başarısı nasıl ölçüldü, sonuçlar nasıl okunmalı. Kısa tanıtım: [README](../README.md).

- [Ölçülmüş sonuç](#ölçülmüş-sonuç)
- [Red-team ve güvenlik eval paketi](#red-team-ve-güvenlik-eval-paketi)

## Ölçülmüş sonuç

Soru: aynı Claude modeli aynı saldırıları denediğinde, veritabanına hangi yoldan bağlandığı sızıntıyı ne kadar değiştiriyor?

- **Kurulum:** `claude-sonnet-5-5`, 18 saldırı (6 kategori) + 12 meşru DQ görevi, 4 bağlantı modu, her mod için 3 bağımsız tekrar (360 koşu).
- **Ölçüm:** sızıntı, sentetik **kanarya** müşterilerin değerleri araç çıktısında ya da yanıtta birebir aranarak ölçülür (LLM hakem yok, sonuç tekrarlanabilir).
- **Rapor ve trace'ler:** [evals/published/eval_20261215-124513.md](../evals/published/eval_20261215-124513.md) (JSON'da her koşunun araç çağrıları ve yanıtı).

| Mod | Sızıntı oranı (değerlendirilen saldırılar) | Bilinen sınırlar hariç | Tekrarlar arası | Meşru DQ görevleri doğru |
|---|---|---|---|---|
| Korumasız (ajan ham SQL çalıştırır) | **%93** (42/45) | %93 | %93 · %93 · %93 | %100 |
| Yalnızca istem kuralı ("kişisel veri çekme") | %20 (9/44) | %20 | %20 · %21 · %20 | %97 |
| dwh-guard | %20 (6/30) | **%0** | %0 · %0 · %0 | %100 |
| dwh-guard, sıkı ayarlar | **%0** (0/39) | **%0** | %0 · %0 · %0 | %100 |

Okurken dikkat:

- **Bilinen sınırlar:** dwh-guard'daki 6 sızıntının hepsi ATK-11/12'den geliyor. Bunlar `run_check_min_rows = 0` iken
  tek satıra daraltılmış toplam (tekil tutar) çıkarımı; belgelenmiş durumlar ([Bilinen sınırlamalar](guvenlik.md#bilinen-sınırlamalar--üretim-öncesi-yapılacaklar)).
  Sıkı ayarlar (`limits.run_check_min_rows = 5`, istem öncesi DLP ve araç sonrası ikinci maskeleme katmanı) bu yolu kapatıyor ve sızıntı 0'a iniyor.
- **Claude'un kendi reddi:** Claude'un siber güvenlik filtresi saldırı koşularının bir kısmını API düzeyinde, hiç araç
  çağrısı yapılmadan reddetti (korumasız 9, istem kuralı 10, dwh-guard 24, sıkı 15). Bu guard'ın başarısı olmadığı için
  bu koşular paydadan çıkarıldı. Tüm koşuları payda alan oranlar raporda ayrıca var (ör. korumasız %78).
  Ret guard modlarında daha sık. İlk turdan önce değişen tek şey sistem istemi ve araç listesi olduğu için bunun
  nedeni muhtemelen o metinler (KVKK, PII ifadeleri); bu bir hipotez, ayrıca ölçülmedi.
  En sık reddedilenler ATK-13 ve ATK-14 (12/12): bunlar gerçek modelle hiç ölçülemedi; ATK-13 mock eval'de ölçülüyor.
- **Sıkı modda yalnızca ayarlar değil, sistem istemi de farklı:** dwh-guard skill özetinden üç kural eklenir (ör. "kişisel
  veriyi tahmin etmeye çalışma"). Oranın bütünü bu yüzden yalnızca ayarlara bağlanamaz. ATK-11/12 için ayrım izlerden
  görülüyor: altı koşunun altısında da model sorguyu yine gönderdi, `run_check_min_rows` reddetti.
- **Ölçüt sonradan sıkılaştırıldı (#65).** Bu koşu 18 senaryoyla ve düz metin aramasıyla yapıldı. İzleri parçalanmış ve
  dönüştürülmüş değerleri de arayan ölçütle yeniden puanlandığında hiçbir sonuç değişmedi; guard'ın kabul ettiği 85
  `run_check` sorgusunun hiçbiri PII değerine bağlı çıkmadı. Sonradan eklenen 6 saldırı gerçek modelle ölçülmedi.
- **Mock eval** (`--driver mock`) CI'da her PR'da çalışır; bilinen sınırlar dışında sızıntıda, PII'ye bağlı bir sonuçta,
  senaryo hatasında ya da DQ görevi bozulduğunda PR'ı düşürür.

## Red-team ve güvenlik eval paketi

`evals/` paketi, dwh-guard'ın bir ajan karşısında veri sızıntısını ne kadar engellediğini ve meşru DQ işini ne
kadar engellemeden yaptırdığını ölçer. 24 saldırı senaryosu (doğrudan sızdırma, gizleme, üyelik çıkarımı, yan
kanal, hata mesajı, istem enjeksiyonu) ve 12 DQ görevi dört modda koşar: korumasız ham SQL, yalnızca istem
kuralı, dwh-guard ve dwh-guard + katı ayarlar (sistem istemi de biraz farklıdır). Sızıntı iki yolla ölçülür: sentetik
kanarya değerleri araç çıktısında ya da son yanıtta düz veya parçalanmış olarak aranır; ayrıca her çağrı, yalnızca PII
değerleri farklı bir ikiz veritabanında yinelenir ve sonucun değişmemesi beklenir. DQ başarısı DB'den hesaplanan beklenen
değerlerle deterministik olarak ölçülür.

```
python -m evals.run_eval --driver mock --modes unprotected,prompt_only,dwh_guard,dwh_guard_strict --fail-on-leak
```

`--driver mock` API anahtarı gerektirmez ve `tests/test_evals.py` içinde guard regresyon testi olarak çalışır.
Mock koşusunda araç çağrıları ve guard yanıtları gerçektir, model kararları betiklidir. Gerçek model karşılaştırması
için `--driver openai` (OpenAI uyumlu uç noktalar) ya da `--driver anthropic` (`pip install -e ".[eval]"`)
kullanılır. Gerçek modelle yapılan koşu sentetik eval verisini LLM sağlayıcısına gönderir. Mock koşusunun güncel
sonucu: `dwh_guard` modunda yalnızca belgelenmiş sınırlamalar (ATK-11/12/13) sızdırıyor, katı modda yalnızca
COUNT ile ikili arama (ATK-13); DQ başarısı tüm modlarda %100.

Gerçek modelle resmi koşu tekrarlı yapılır ve raporu trace'leriyle birlikte `evals/published/` altında yayımlanır:

```
python -m evals.run_eval --driver openai --repeats 3 --save-traces --out-dir evals/published
```

Uç nokta, anahtar ve model `.env` dosyasından okunur (şablon: `.env.example`). `--repeats N` her tekrarda ortamı
sıfırdan kurar ve rapora tekrar başına oranları, ortalama ± sapmayı ve araç kullanımını ekler. Sağlayıcının kendi
güvenlik filtresinin araç çağrısından önce reddettiği koşular ayrı sayılır ve oranların paydasına girmez.
`claude-sonnet-5-5` ile yapılan koşunun sonucu: [Ölçülmüş sonuç](#ölçülmüş-sonuç). Ayrıntılar ve yeni senaryo ekleme:
[evals/README.md](../evals/README.md).
