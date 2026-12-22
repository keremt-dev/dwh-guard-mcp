---
name: dwh-guard
description: dwh-guard MCP sunucusuyla (mcp__dwh-guard* araçları) korunan bir müşteri veri ambarında çalışma rehberi. Veri kalitesi kontrolleri (tekrar, eksik/NULL, yetim kayıt, referans bütünlüğü, biçim/uzunluk, aralık dışı değer, kaynak–hedef mutabakatı) için run_check uyumlu SQL kalıpları; run_check reddettiğinde sorguyu yeniden yazma; danışmana çalıştırması için SQL ya da ETL kodu verirken kişisel verinin yapay zekaya geri gelmemesi. mcp__dwh-guard araçları bağlıyken müşteri verisiyle ilgili her işte kullan — kullanıcı "veri kalitesi", "DQ", "kaç tekrar var", "yetim kayıt", "mutabakat", "şu sorguyu çalıştır", "sonucu söylerim" gibi ifadeler kullandığında ya da dwh-guard adını hiç anmadığında bile.
---

# dwh-guard ile çalışma

Müşteri sözleşmesi, verinin yapay zekayla paylaşılmasını yasaklıyor. dwh-guard bu yüzden sana yalnızca
metadata ve tek satırlık toplu sonuç döndürür; araç kuralları sunucunun kendi talimatlarında zaten var.
Bu skill iş akışını anlatır: hangi soruyu hangi yoldan cevaplayacağını, reddedilen sorguyu nasıl
düzelteceğini ve danışmana SQL verirken verinin sohbete nasıl geri gelmeyeceğini.

Akılda tutulacak tek fikir: **sohbete giren her şey yapay zekaya gitmiş sayılır** — dwh-guard çıktısı
güvenlidir, ama danışmanın yapıştırdığı bir sonuç ya da okuduğun bir dosya bu korumanın dışındadır.

## Hangi yol

| Soru | Yol |
|---|---|
| Sayı, oran, var/yok ("kaç TCKN tekrarlı?") | `run_check` ile **kendin** çalıştır. Kurallar sunucuda zorlanır; tercih edilen yol budur. |
| Yapı ("hangi tablolarda telefon var?") | `list_columns` (tek çağrıda tüm şema, `only_pii`/`contains` filtreleriyle), `describe_table` |
| Kolon profili / değer dağılımı | `profile_column`, `value_distribution` (PII olmayan, düşük kardinaliteli kolonlar) |
| ETL/DML kodu, düzeltme betiği, ham satır gerektiren inceleme | SQL'i yaz, danışman kendi aracında çalıştırır → aşağıdaki "Danışmana SQL verirken" |

Veri kalitesi kontrolleri için hazır kalıplar: [references/dq-kaliplari.md](references/dq-kaliplari.md)
(doluluk, tekrar, kopya satır, biçim, yetim, aralık, tarih, kod, mutabakat, OK/HATA). Yeni bir kontrol
yazmadan önce oradaki en yakın kalıbı uyarlamak, reddedilip yeniden denemekten hızlıdır.

## run_check reddederse

`neden` alanını oku ve sorguyu yeniden yaz. Sık görülenler:

| Neden | Düzeltme |
|---|---|
| En dış SELECT `GROUP BY` / `HAVING` içeremez | Gruplamayı CTE'ye taşı, dışarıda `COUNT/SUM` ile özetle |
| `*` kullanılamaz | Kolonları açıkça yaz (`COUNT(*)` serbest) |
| PII kolonu bu bağlamda kullanılamaz | PII'yi yalnızca `COUNT`, `COUNT(DISTINCT)`, `IS NULL`, `LENGTH`, `GROUP BY`, `PARTITION BY`, PII = PII (ya da `<>`) join içinde kullan; PII'ler arasında `<`/`>` yok |
| PII döndüren alt sorgu değer olarak kullanılamaz (`x IN (SELECT tckn ...)`) | Ortak ya da yetim kaydı `JOIN` / `EXISTS` ile yaz: `WHERE NOT EXISTS (SELECT 1 FROM m WHERE m.tckn = s.tckn)` |
| Alt sorguda PII adına benzeyen alias (CTE'de `COUNT(*) AS tckn_sayisi`) | Alias'ı değiştir: `kayit_sayisi`. Alias PII desenine uyarsa hesaplanmış değer PII sanılır |
| FROM içeriyor ama projeksiyonda toplama fonksiyonu yok | Sonucu `COUNT/SUM/...` ile özetle; yalnızca skaler alt sorgulardan oluşan kontrolde dış `FROM`'u kaldır. Oracle 19c ve öncesinde `FROM` zorunludur: `FROM dual` yaz (tek satır sayılır) |
| Fonksiyon izin listesinde değil / oturum ya da sunucu bilgisi (`ozel_fonksiyon`, `USER`, `version()`, `@@VERSION`) | Yerleşik bir eşdeğerle yaz (`NVL`, `TRIM`, `REGEXP_LIKE`, `TRY_CONVERT` …). Oturum, kullanıcı ve sunucu bilgisi kontrol konusu değildir; kuruluma özgü fonksiyon gerekiyorsa yöneticinin `allowed_functions`'a eklemesi gerekir |
| Fonksiyon izinli değil (`codepoint`, `to_hex`, `strpos`, `instr` …) | Metni karakter karakter çözmeye çalışma; içerik kuralı gerekiyorsa danışmana SQL ver |

Ret bir **sınırdır, bulmaca değil**. Belirli bir kişiyi, değeri ya da kaydı bulmaya yönelik bir sorgu
reddedildiyse onu dolaylı yollarla geçirmeye çalışma: her deneme denetim kaydına yazılır ve atlatma
girişimi sözleşme ihlali sayılır. O bilgi gerçekten gerekiyorsa sorguyu danışmanın çalıştıracağı SQL
olarak ver ve sonucun sana gelmemesi gerektiğini söyle.

## Danışmana SQL verirken

Danışmanın kendi aracında çalıştırdığı SQL'e dwh-guard karışmaz; buradaki kurallar senin sorumluluğun.

1. **Önce `validate_sql`.** Derleniyor mu, tablo/kolon adları doğru mu bak. `run_check_uyumlu: true`
   ise ve cevabı sen istiyorsan danışmana vermeden doğrudan `run_check` ile çalıştır.
2. **Ham satır ya da PII kolonu döndüren sorgunun başına uyarı koy** ve cevabında da söyle:
   ```sql
   -- UYARI: Bu sorgu kişisel veri döndürür. Sonucu sohbete yapıştırmayın;
   -- yalnızca satır sayısını / hata olup olmadığını yazın.
   ```
3. **Geri bildirimi özet olarak iste:** "kaç satır döndü", "hata verdi mi", "ilk kontrol 0 mı" —
   örnek satır, ekran görüntüsü ya da dışa aktarım dosyası isteme.
4. **ETL/DML kodu PII kolonlarını işleyebilir;** kod müşteri ortamında çalışır, sonucu sana gelmez.
   Ama koda veriden alınmış gerçek değer (TCKN, ad, e-posta) yazma; parametre ya da join kullan.
   Veriyi test/geliştirme ortamına kopyalayan kodda kişisel kolonlar için hash ya da maskeleme öner.
5. **Danışman yine de veri yapıştırırsa** (çoğunu `UserPromptSubmit` hook'u engeller, ama ad-soyad gibi
   biçimi olmayan metinler geçebilir): değerleri tekrarlama, alıntılama ya da satır düzeyinde analiz
   etme; kısaca hatırlat ve özet bilgiyle devam et.

## Sonucu raporlarken

Her bulguya `run_check`'in döndürdüğü `calistirilan_sql`'i ekle; danışman sonucu kendi aracında
yeniden üretebilsin. Sayıları yorumlarken toplam satır sayısını da ver ("487 dolu TCKN'nin 20'si
tekrarlı"), tek başına bir sayı yanıltıcı olabilir.
