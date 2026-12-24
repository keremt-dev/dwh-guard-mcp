# SPEC — "Danışmanın sabahı" (STORYLINES.md / A)

GOAL:    İzleyici, yapay zekâ ajanının müşteri verisini görmeden DQ işini yaptığını ve bunun ölçüldüğünü hatırlar.
OUTPUT:  HyperFrames, 1920 × 1080, 30 fps, seslendirmesiz; Türkçe altyazı izi + müzik + eylem sesleri.
TIME:    72 s × 30 = 2160 kare.

LOOK ("Karartma", web arayüzleriyle aynı dil; `dwh_guard/web_static/ortak.css`):
- Tek kural: siyah blok = kapalı (gizlenen, sunucuda kalan), beyaz açıklık = dışarı çıkan. Kırmızı yalnızca sızıntıda.
- Beyaz dünya (kanca, ajan işi, panel, ölçüm): zemin #FFFFFF, mürekkep #121211, soluk #5B5A56, düzlem #F1F0EC.
- Siyah dünya (korumasız istem, ret, kapanış): zemin #121211, metin #FFFFFF, soluk #C9C8C2, bant #282826.
- Kırmızı #D42A19 (siyah üstünde #FF6F5C): yalnızca korumasız sızıntı.
- Yazı: Atkinson Hyperlegible Next 700 / 400 ve Mono (`assets/fonts/`, OFL). Başlık 84–270 px, gövde 32–54 px.
- Panel: gerçek ekran görüntüleri (`assets/screens/panel-genel.png`, `panel-bulgular.png`), en çok 1.9× yaklaşma.
- Köşe yuvarlama, gölge, parıltı, gren yok.

OBJECTS: saat (09:12), müşteri BT'sinin mesajı, karartma bandı (mesajda, logoda, iddia satırında, sayfa geçişinde),
         terminal bloğu, ret bandı, siyah blok içindeki açıklık (araç sonucu), panel (gerçek görüntü), mod çubukları (eval).

MOTION:  varış expo.out 0.5–0.7 s; kamera power2.inOut 0.6–0.8 s; çıkış power3.in 0.3 s; tuş vuruşu 1 kare/karakter;
         sayı inişi back.out(1.6) yalnızca konumda; geçişler: nesne dünyaya dönüşür (s1→s2, s3 içi), whip (s2→s3),
         açıklık kapanıp açılır (s4), kamera itmesi ve karartma bandı (s5), sert kesme (s6→s7).

SHOTS:
- s1 0–7: 09:12 + BT mesajı; "müşteri verisi" okunduktan sonra kararır; terminal bloğu büyüyüp kadrajı doldurur.
- s2 7–15: istem yazılır, ajan `SELECT tckn, ad, email FROM musteri` yazar; "korumasız bağlantıda" satırlar akar, sayaç 500'e koşar.
- s3 15–22: beyaz ret bandı kadraja çarpar, neden satırı yazılır; aynı bant genişleyip zemini olur, logo yazılır, bandı çizilir.
- s4 22–38: dört iş; her sonuç siyah bloktaki açıklıktan görünür: toplu kontrol (10), kalıp (No 6), bulgu (7), yeniden ölçüm (7 → 4).
- s5 38–50: gerçek panel; başlığa ("551 çağrının 47'si reddedildi") it, grafiğe in; karartma bandı geçer, Bulgular açılır,
  "3 azaldı" altı çizilir, ölçüm grafiğine it. Çağrılar uydurma denetim kaydından gelir.
- s6 50–62: dört mod çubuğu; korumasız kırmızı, dwh-guard boş çerçeve ve %0. Doruk.
- s7 62–72: iddia satırında "veriyi" kararır; logo; `docker compose up` + depo adresi, 3 s tutulur.
- Altyazı izi: her vuruşta 1 satır, alttan 96 px, 44 px Atkinson 700, metne göre boyutlu siyah zemin.

BANNED: koyu boşlukta yüzen küçük öğeler; parıltı/neon; mor-mavi gradyan; krem kâğıt + serif; her şeyin
        yukarı kayarak belirmesi; üç kart yan yana; köşeye iliştirilmiş logo; uydurma panel; hap biçimli etiketler.

QA: 0.5 s (kanca okunur), 6.6 s (kart kadrajı dolduruyor), 13 s (sayaç), 16.5 s (damga), 21 s (başlık),
    25 s / 29 s / 33 s / 37 s (dört fiil), 41 s / 48 s (panel), 60 s (çubuklar dolu), 71 s (bitiş kartı).
