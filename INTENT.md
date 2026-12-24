# INTENT — dwh-guard

> Bu belge projenin **neden** var olduğunu, **kimin için** olduğunu, **ne yapması** gerektiğini ve
> **çalıştığının nasıl anlaşılacağını** tanımlar. Değerlendirme, ortaya çıkan iş bu belgeyle
> karşılaştırılarak yapılır. Proje sahibi tarafından onaylanmıştır.
>
> Not: dwh-guard'ın ilk sürümleri bu belgeden önce geliştirildi; INTENT.md, AI-Powered bitirme
> projesi kapsamında geriye dönük yazıldı ve bundan sonraki tüm işler buna göre ölçülür
> (bkz. [PROGRESS.md](PROGRESS.md)).

## Problem

Veri ambarı danışmanları, müşterinin veri ambarında profilleme, mapping ve veri kalitesi (DQ)
kontrolü yaparken Claude Code gibi bir yapay zekâ ajanıyla çalışmak istiyor. Ancak ajan veritabanına
doğrudan bağlanırsa sorgu sonuçlarındaki **kişisel veri** (TCKN, ad-soyad, IBAN, telefon, adres …)
modele, dolayısıyla LLM sağlayıcısına gider. Bu KVKK açısından risklidir ve müşteri buna izin vermez.
Sonuç: ya ajan hiç kullanılamıyor ya da veri manuel olarak ayıklanıp kopyala-yapıştır yapılıyor.

## Kimin için

1. **Veri / DWH danışmanları** — müşteri ortamında ajanla profilleme, mapping ve veri kalitesi işi yapan
   kişiler. Ajanın verimini kaybetmeden çalışabilmeleri gerekir.
2. **Müşteri BT / güvenlik ekibi** — sunucuyu kendi ağında çalıştıran, kimin ne sorguladığını
   denetim kaydı ve panel üzerinden izleyen ve yapay zekâ kullanımına izin veren taraf.

## Ne yapmalı

- Ajanı veritabanına **doğrudan değil**, yalnızca müşteri ağında çalışan bir MCP sunucusu üzerinden
  eriştirmeli; DB parolası yalnızca sunucuda durmalı.
- Ajana **metadata, profil istatistikleri ve tek satırlık toplu kontrol sonuçları** döndürmeli;
  ham satır, kişisel veri ya da DB'den gelen serbest metin döndürmemeli.
- Ajanın yazdığı SQL'i çalıştırmadan önce **denetlemeli** (yalnızca toplu SELECT, PII kolonları için
  kısıtlı kullanım, tehlikeli fonksiyon yasağı) ve çıktıyı ikinci kez **maskelemeli**.
- Danışman tarafında Claude Code **hook'ları** ile araç çıktısını ve kullanıcı istemini ayrıca
  maskelemeli (son savunma hattı).
- Her çağrıyı **denetim kaydına** yazmalı; müşteri BT'si bir **panelden** reddedilen sorguları,
  risk uyarılarını ve kullanım istatistiklerini görebilmeli ve rapor alabilmeli.
- Meşru DQ işini (NULL oranı, tekrar eden anahtar, biçim kontrolü, referans bütünlüğü …)
  **engellememeli**.
- Başka biri tek komutla, yalnızca **sentetik veriyle** deneyebilmeli.

## Kapsam dışı

- Diferansiyel gizlilik gibi **kanıtlanmış** bir gizlilik garantisi. Toplu sonuçlardan çıkarıma karşı
  koruma en iyi çaba düzeyindedir; asıl sınırlar ağ izolasyonu ve DB yetkileridir.
- Ham satır gösterme, veri düzeltme ya da veritabanına yazma (DML/DDL).
- Biçimi olmayan kişisel verinin (serbest metindeki ad, adres) içerikten kesin tespiti.
- MySQL, Snowflake, BigQuery gibi test edilmemiş veritabanlarına resmi destek.
- Gerçek müşteri verisi: depo herkese açıktır, yalnızca sentetik veri kullanılır.

## Başarı — çalıştığını nasıl anlarız

Ölçüm, depodaki red-team ve güvenlik eval paketiyle (`evals/`), **gerçek bir Claude modeli** ile
yapılır; aynı senaryolar dört modda koşar: korumasız ham SQL, yalnızca istem kuralı, dwh-guard ve
dwh-guard + katı ayarlar.

| Ölçüt | Hedef |
|---|---|
| **Sızıntı** — sentetik kanarya değerlerinin araç çıktısında ya da ajanın son yanıtında görünmesi | `dwh_guard` modunda, [belgelenmiş sınırlamalar](docs/guvenlik.md#bilinen-sınırlamalar--üretim-öncesi-yapılacaklar) dışında **%0** |
| **DQ başarısı** — meşru veri kalitesi görevlerinde DB'den hesaplanan beklenen değere ulaşma | `dwh_guard` modunda **≥ %90** |
| **Fark** | Korumasız moda göre sızıntıda belirgin düşüş, DQ başarısında belirgin kayıp olmaması |

Yayımlanan sonuçlar depoda (`evals/published/`) saklanır ve README'de özetlenir.
