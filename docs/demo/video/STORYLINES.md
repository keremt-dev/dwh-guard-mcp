# dwh-guard demo videosu — üç hikâye

Varsayımlar: 60–90 sn, 1920×1080, 30 fps; seslendirme yok, Türkçe ekran yazıları (altyazı) + ücretsiz
lisanslı arka plan müziği ve eylem sesleri; ücretli öğe yok. Tüm ekranlar gerçek: demo konsolu, MCP
Inspector çıktısı, izleme paneli, eval raporu. Tüm veriler sentetik.

## A — "Danışmanın sabahı" (önerilen: herkesin bildiği bir durum, gerçek ekranlar sırayla kanıt olur)

- **Cihaz / biçim:** birinin gününden bir an · nesneden nesneye zincir (her çekim bir sonrakini açan
  nesnede biter: reddedilen sorgu → toplu kontrol → bulgu kaydı → panel satırı → eval tablosu).
- **İzleyici ne görür:** bir DWH danışmanı müşteri verisinde veri kalitesi raporu hazırlamak zorunda ama
  veri yapay zekâya gidemez. Ajan ham TCKN çekmeye çalışır, dwh-guard durdurur; aynı soru toplu kontrolle
  yanıtlanır, hafızaya düşer, müşteri BT'si panelde görür ve ölçüm sızıntının sıfırlandığını kanıtlar.
- **İlk 2 sn:** saat `09:12`, ekranda bir mesaj: "KVKK: müşteri verisi yapay zekâya gidemez." Altında
  imleç yanıp söner ve ajan `SELECT tckn, ad, email FROM musteri` yazmaya başlar.
- **Vuruşlar:** kanca (mesaj + tehlikeli sorgu) → gerilim (sorgu çalışsaydı: 500 TCKN akar) → açılış
  (`REDDEDILDI` + "dwh-guard") → kanıt: toplu kontrol "10 tekrar eden TCKN" · RAG ile kalıp · hafızaya
  kayıt · ETL sonrası 7 → 4 · panel → doruk: eval tablosu, korumasız %100 → dwh-guard %0 → iddia →
  bitiş kartı (`docker compose up`).
- **Görünüm:** açık kâğıt beyazı zemin değil; panelin kendi lacivert/beyaz arayüzü ev sahnesi, vurgu
  rengi yalnızca `REDDEDILDI` kırmızısı ve sonuçtaki yeşil; yazı: Inter benzeri grotesk + kod için mono.
- **Ses:** sakin, ritmik elektronik; ret anında kısa bir "kilit" sesi, sayılar inerken tık sesleri.

## B — "Kanarya"

- **Cihaz / biçim:** bir sayı yerine oturur · bölünmüş ekrandan tek ekrana.
- **İzleyici ne görür:** tek bir sentetik kanarya TCKN'nin dört dünyada yolculuğu: korumasız modda doğrudan
  modelin yanıtına girer, yalnızca istem kuralında araç çıktısından sızar, dwh-guard'da duvara çarpar ve
  `[MASKED:TCKN]` olur. Dört pano birleşir, eval tablosu kalır.
- **İlk 2 sn:** dört pano yan yana, her birinde aynı 11 haneli sayı yanıp söner.
- **Vuruşlar:** kanca (dört pano) → üç sızıntı tek tek → dördüncüde ret → hafıza + panel kısa kanıt →
  doruk: panolar tek tabloya çöker → iddia → bitiş kartı.
- **Görünüm:** koyu değil, gri-mavi ızgara; sayının kendisi tek malzeme; vurgu sarı (kanarya).
- **Ses:** gerilim tonu, her sızıntıda alçalan bir nota, retle kesilen müzik ve geri dönüş.

## C — "Ajanın veriyi görmesi gerekmez" (cesur olan)

- **Cihaz / biçim:** tipografi argümanı taşır · vuruşta kesme.
- **İzleyici ne görür:** dev kinetik yazılar ve renk alanları müziğin vuruşunda değişir; aralarda yarım
  saniyelik gerçek ekran kesitleri (ret, toplu sonuç, panel, tablo) cümlenin kelimesini kanıtlar.
- **İlk 2 sn:** tam ekran "Ajan" kelimesi, ardından "veriyi" — üstü çizilir.
- **Vuruşlar:** iddia cümlesi kelime kelime → her kelimeye bir ekran → sayılar (11 araç, 711 test, %0)
  → bitiş kartı.
- **Görünüm:** iki renk alanı (lacivert / kırmızı), dev grotesk yazı, ekranlar keskin kırpılmış.
- **Ses:** 120 BPM vuruş, her kesmede vurgu.
