# SPEC — "Danışmanın sabahı" (STORYLINES.md / A)

GOAL:    İzleyici, yapay zekâ ajanının müşteri verisini görmeden DQ işini yaptığını ve bunun ölçüldüğünü hatırlar.
OUTPUT:  HyperFrames, 1920 × 1080, 30 fps, seslendirmesiz; Türkçe altyazı izi + müzik + eylem sesleri.
TIME:    72 s × 30 = 2160 kare.

LOOK:
- Açık dünya (kanca, ölçüm): zemin #E8ECF1 düz, mürekkep #10151C; yazı Inter 900 (başlık 120–180 px, -2% aralık), Inter 400 gövde 40–48 px.
- Terminal dünyası (ajan, kanıt): tam kadraj #0D1117 (ürünün kendi ortamı; boşlukta yüzen küçük pencere DEĞİL),
  metin #D6DEE8, istem yeşili #3FB950, JetBrains Mono 40–60 px.
- Panel dünyası: panelin gerçek ekran görüntüsü (assets/screens/panel-full.png), 1.6–2.2× yaklaşma.
- Vurgu: kırmızı #E5484D yalnızca ret ve korumasız sızıntıda; yeşil #2EA043 yalnızca düzeltme ve %0'da.
- Gölge, parıltı, gren yok.

OBJECTS: saat (09:12, büyük rakam), müşteri BT'sinden gelen mesaj kartı (gönderen + metin, köşeli kart),
         terminal (istem satırı, araç çağrısı bloğu, sonuç JSON'u), ret damgası (çerçeveli REDDEDILDI),
         panel (gerçek görüntü), mod çubukları (eval).

MOTION:  varış expo.out 0.5–0.7 s; kamera power2.inOut 0.6–0.8 s; çıkış power3.in 0.3 s; tuş vuruşu 1 kare/karakter;
         sayı inişi back.out(1.6) yalnızca konumda; geçişler: nesne dünyaya dönüşür (s1→s2), whip (s2→s3),
         renk taşması (s3 içi), bulanık değiş-tokuş (s4 satırları), kamera itmesi (s5), sert kesme + koyulaşma (s6→s7).

SHOTS:
- s1 0–7: 09:12 + BT mesajı; sağ altta terminal kartı belirir ve kadrajı doldurur (s2'nin zemini olur). Ses: bildirim tıkı.
- s2 7–15: istem yazılır, ajan `SELECT tckn, ad, email FROM musteri` yazar; "korumasız bağlantıda" satırlar akar, sayaç 500'e koşar.
- s3 15–22: whip → REDDEDILDI damgası + gerçek neden satırı; renk taşması, "dwh-guard" harf harf.
- s4 22–38: dört fiil, her biri tek satır, 1.6× büyük: toplu kontrol (10) · kalıp araması (No 6) · bulgu kaydı (7) · ETL sonrası 7 → 4 (−3).
- s5 38–50: gerçek panel; KPI "Reddedilen 3"e it, bulgu defterine kaydır, "yetim_siparis −3" satırına it.
- s6 50–62: açık dünya; dört mod çubuğu sıfırdan büyür; korumasız kırmızı, dwh-guard %0 yeşil. Doruk.
- s7 62–72: iddia satırı; "dwh-guard" yazılır; `docker compose up` + depo adresi, 3 s tutulur.
- Altyazı izi: her vuruşta 1 satır, alttan 96 px, 44 px Inter 700, metne göre boyutlu %35 koyu zemin.

BANNED: koyu boşlukta yüzen küçük öğeler; parıltı/neon; mor-mavi gradyan; krem kâğıt + serif; her şeyin
        yukarı kayarak belirmesi; üç kart yan yana; köşeye iliştirilmiş logo; uydurma panel; hap biçimli etiketler.

QA: 0.5 s (kanca okunur), 6.6 s (kart kadrajı dolduruyor), 13 s (sayaç), 16.5 s (damga), 21 s (başlık),
    25 s / 29 s / 33 s / 37 s (dört fiil), 41 s / 48 s (panel), 60 s (çubuklar dolu), 71 s (bitiş kartı).
