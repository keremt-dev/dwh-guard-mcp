# PROGRESS — geliştirme günlüğü

Bu dosya neyin, neden değiştiğini; hangi kararın neden alındığını ve neyin işe yaramadığını tutar.
En yeni kayıt en üsttedir. Amaç ve başarı ölçütü: [INTENT.md](INTENT.md).

---

## 2026-12-27 — SQL Guard: motorun kendi verdiği kolon adları

- Gece taraması kod okurken buldu: SQLite alt sorgudaki ikinci `a` kolonuna `a:1` der. PII izi yazılan adla sürüldüğü için
  `MAX("a:1")` TCKN'yi doğrudan okuyordu. Aynı aileden: `AS "true"` (`column2` olur), CTE kolon listesi, adsız ifadenin metniyle aynı ad
  (`SELECT 1, tckn AS "1"`) ve takma adlı parantezli JOIN.
- İkinci açık: SQLite `"*".u.v` yazımını `u.v` sayar. Guard kaynağı bulamayınca kolonu gerçek tablo kolonu kabul ediyor, satır sırası
  denetimini atlıyordu. Artık kaynağı bulunamayan kolon "çözülemedi" sayılır.
- Karar: `:1` biçimini aramak yerine motorun ad üretmesine yol açan yazımlar reddedilir (`_check_engine_names`). Lehçe ayrımı yapılmadı.
- Bedeli: PII'ye dokunan sorguda, okunmasa bile yinelenen kolon adı (`SELECT m.musteri_id, s.musteri_id`) ve `(a JOIN b) AS t` reddedilir.
- **İşe yaramayan:** ilk düzeltme yalnızca SELECT listesine bakıyordu; `(x JOIN y) AS t` üzerinden `t."a:1"` hâlâ sızdırıyordu. Rastgele fuzz
  bu ailenin hiçbirini bulmamıştı; kalıplar `evals/fuzz_korpus.sql`'e eklendi.

## 2026-12-25 — SQL Guard: satır sırasını dolaylı taşıyan işlemler

- Bulut gece taramasının deneme koşusu buldu: PII'ye göre gruplanmış alt sorgunun satırları PII sırasında gelir; "sıradan bağımsız" sayılan
  işlemler de bu sırayı dışarı taşıyabiliyordu. `SUM`/`AVG` taşması, `MIN`/`MAX`/`DISTINCT`/`GROUP BY`'da eşit sayılan farklı yazımlar
  (`0` ile `0.0`), `EXISTS`/`IN`'in ilk eşleşmede durması ve SQLite'ta çok satırlı skaler alt sorgu (`musteri_id = (SELECT i FROM …)`).
- Karar: alt sorguyu değil, girdiyi sınırla. PII'ye göre gruplanmış alt sorguyu yasaklamak tekrar kontrolü gibi en yaygın DQ kalıplarını
  kırardı. `_check_order_exact` toplamın büyüklüğünü (en çok 1e15), değerlerin aynı yazıldığını ve `EXISTS`/`IN`'in hata veremeyeceğini
  denetler. Takma adlar alt sorgu ve CTE içinden izlenir; tanınmayan ifade reddedilir.
- Bedeli: SQL Server ve MySQL'de `GROUP BY COALESCE(sehir, 'yok')` artık reddedilir (harmanlama 'yok' ile 'YOK'u eşit sayar).
- **İşe yaramayan:** ilk sürüm `COALESCE(kolon, sabit)`i zararsız sayıyordu; `COALESCE(NULLIF(i, 1), 95.0)` sızdırdı. Saldırgan hangi
  satırın NULL olacağını seçebilir. `CEIL((i - 95) / 100.0)` de eksi sıfır üretip sızdırıyordu. Rastgele fuzz bu ailenin hiçbirini bulmadı; hepsi kod okunarak bulundu.

## 2026-12-25 — SQL Guard: gruplanmamış kolonun okunduğu yollar

- SQLite ve MySQL'de GROUP BY'da olmayan kolon gruptan rastgele bir satırın değerini verir; satırlar PII sırasında geliyorsa bu, "en yaşlı
  müşteri"yi döndürür. Kural yalnızca SELECT listesindeki çıplak kolona bakıyordu. Açık kalan dört yol kapatıldı: pencere fonksiyonunun
  girdisi (`MAX(i) OVER ()`), HAVING, `ORDER BY i LIMIT 1` ve ilişkili alt sorgu.
- Kök neden: pencere içindeki `MAX` da toplama sayılıyordu; alt sorgular ise hiç incelenmeden güvenli kabul ediliyordu. Kural artık
  gruplamadan sonra okunan her yeri denetler. Diğer lehçelerde kural değişmedi: motorun böyle bir sorguyu reddetmesi beklenir (gerçek sunucuda denenmedi).
- Bedeli: PII'ye dokunan gruplu sorguda alt sorgunun niteleyicisiz kolonu, dış tabloda olabileceği için reddedilebilir; ret mesajı
  takma adla nitelemeyi söyler.
- **İşe yaramayan:** fuzz bu açığı kendisi bulmadı, başka bir düzeltme için kod okunurken görüldü. Kalıplar derlemeye eklenince dördü de
  yakalanıyor, ama sıfırdan üreten bölüm 3000 tohumda hâlâ bulamıyor. Fuzz en çok bilinen kalıpların komşularında işe yarıyor.

## 2026-12-25 — Guard için fuzz döngüsü

- `evals/fuzz.py`: tohumdan rastgele SQL üretir, guard'ın kabul ettiğini `build_twin` ile kurulan iki kopyada çalıştırır. Beklenen sonucu
  elle yazmak gerekmez: sonuç kopyalar arasında değişiyorsa sızıntıdır. Beş lehçe; CI'da 1000 tohum (yalnızca Ubuntu, belirlenimci).
- Üç skill (`.claude/skills/guard-*`): bul, doğrula, düzelt. Düzeltilmemiş bulgu yerel defterde kalır; depo herkese açık.
- **İşe yaramayan:** ilk sürüm "0 bulgu" diyordu ama kördü. Dokuz guard kuralı tek tek kapatılınca altısının yokluğunu fark etmedi: üyelik
  saldırılarındaki TCKN veritabanında yoktu, `LIMIT 1` hep NULL grubunu seçiyordu. Kapatılmış açıkların testlerinden derlenen
  `evals/fuzz_korpus.sql` ile sekizi yakalanıyor; dokuzuncuyu (`ORDER BY 2`) başka bir kural da kapatıyor. Ölçümün beş kuralı artık `tests/test_fuzz.py` içinde testtir.
- Derleme yazılırken bulunan yanlış ret ayrı PR'da düzeltildi: SQLite ve MySQL'de `COUNT(*) FILTER (WHERE tckn IS NULL)` reddediliyordu.
  `_check_ungrouped_columns` FILTER koşulundaki kolonu gruplanmamış sayıyordu; oysa koşul grubun bütün satırlarında okunur.

## 2026-12-24 — README kısaldı, ayrıntılar docs/ altında

- README 1232 satırdı; ziyaretçi, kurulumu yapan ve geliştiren ajan aynı dosyayı okuyordu. Şimdi yaklaşık 150 satır: ne olduğu, nasıl
  çalıştığı, demo, ölçüm özeti, kurulumun ana adımları, sınırlar ve belge listesi.
- Ayrıntılar kelimesi kelimesine sekiz belgeye taşındı (`docs/`). Hiçbir bölüm silinmedi; README'nin eski bölüm bağlantıları (`#…`) çalışmaz.
- Ajanların okuyacağı kurallar `AGENTS.md`'de kaldı; hangi konunun hangi belgede olduğunu gösteren bir tablo eklendi. Test sayısı artık
  `docs/gelistirme.md`'de.
- Çizim `docs/img/nasil-calisir.html`'den alınan iki PNG'dir (açık/koyu). **İşe yaramayan:** Mermaid; GitHub'ın yakınlaştırma düğmeleri
  çizimin köşesini örtüyor, telefonda okunmuyor.

## 2026-12-24 — Tanıtım README'nin üstünde

- Videonun tamamı sessiz GIF olarak README'nin başında oynar (`docs/demo/dwh-guard-demo.gif`, 1200 px, 8,2 MB). Düz renkli tasarım 64 renge
  sığdığı için kısaltmak gerekmedi. 32 renkte siyah üstündeki açık kırmızı yazının kenarları bozuluyordu.
- **İşe yaramayan:** GitHub depodaki MP4'ü README'de oynatmıyor, dosya sayfasında da "dosya çok büyük" diyor. Bu yüzden bağlantı videoyu
  indirir. Sesli oynatıcı için videonun GitHub'ın düzenleyicisinden yüklenmesi gerekir.

## 2026-12-24 — Video demo yeni tasarımla yenilendi

- Hikâye, süre (72 sn), müzik ve altyazılar aynı; bütün sahneler "Karartma" diline çevrildi: siyah blok kapalı olan, beyaz açıklık dışarı
  çıkan, kırmızı yalnızca korumasız sızıntı. Panel sahnesi yeni Genel bakış ve Bulgular ekranlarını gösterir.
- Eski damgada "REDDEDILDI" noktasız I ile yazılmıştı; düzeldi.
- Kalıp ve bulgu sahnelerinde siyah bloğun başlığı "Yalnızca bu döndü" değil: `find_dq_pattern` ve `list_findings` ekrandakinden fazlasını
  döndürür (hazır SQL, önceki ölçümler).
- Yazı tipi video klasöründe de duruyor (`assets/fonts/`); HyperFrames yalnızca kendi paketindeki yazı tiplerini adıyla bulur.
- **Denenmeyen:** ses kulakla dinlenmedi, yalnızca ölçüldü.

## 2026-12-24 — README'ye yeni logo ve ekran görüntüsü

- README'nin başına logo kondu, eski panel görüntüsü yeni tasarımla değiştirildi. İkisinin de açık ve koyu sürümü var; GitHub temasına göre
  biri görünür (`<picture>`).
- **Dosyalar artık depoda** (`docs/img/`): eski görüntü GitHub'ın yükleme adresindeydi ve tarayıcı çubuğu da kadrajdaydı.
- Logo, ekrandaki `dwh▬guard` yazısının harf konumlarından eğriye çevrildi. SVG içinde yazı tipine başvurulsaydı GitHub onu yüklemez, logo
  başka bir yazı tipiyle görünürdü.
- Görüntü 14 günlük uydurma denetim kaydıyla çekildi; resmi demo ilk açılışta daha az çağrı gösterir.

## 2026-12-24 — Web arayüzlerinin görünümü baştan tasarlandı: "Karartma"

**Neden:** üç arayüz hazır şablon gibi görünüyordu (kart, yuvarlak köşe, tek mavi vurgu); ürünün ne yaptığını anlatmıyordu. Üç yön
hazırlandı, proje sahibi "Karartma"yı seçti.

- **Tek kural:** siyah blok kapalı ya da reddedilen, beyaz açıklık dışarı çıkan bilgi, kırmızı yalnızca dikkat gereken. Logo (`dwh▬guard`),
  sorgu sonucu, gizlenen SQL değeri, kişisel veri kolonu, grafikteki retler ve giriş sayfası aynı kuralı kullanır.
- **Kişisel veri etiketi** artık uyarı renginde değil: koruma çalışıyor demektir, sorun değil.
- **Genel bakış** bir cümleyle başlar ("591 çağrının 51’i reddedildi"); sayı kutuları tek satıra indi. Grafik, gün ya da saat dilimi
  başına bir satırdır; ret nedenlerinin ilk dördü açıkta durur.
- **Yan menü üst banda taşındı.** Olaylar tablosunda "Kaynak" kolonu 1360 px'te kırpılıyordu; altı kolon sığmıyorsa ayrıntı alta iner,
  telefonda satırlar kayıt kartına dönüşür. Uzun ve boşluksuz adlar kolonu genişletmez.
- **Yazı tipi:** Atkinson Hyperlegible Next ve Mono (OFL 1.1), Latin ve Türkçe karakterlere indirgenip pakete kondu (toplam 59 KB). CSP'ye yalnızca
  `font-src 'self'` eklendi. Görsel üretim servisi kullanılmadı, işaret elle yazılmış SVG'dir.
- İlk istek düşünce ekran "okunuyor…" yazısında kalıyordu; artık "okunamadı" yazar.
- **İşe yaramayanlar:** grafikte zaman kovası sayısı artınca parçaların en küçük genişliği telefonda satırı taşırdı, parçalar artık
  sıkışabiliyor. Kolonu `nowrap` yapmak uzun danışman adında tabloyu yeniden taşırdı, yerine en büyük genişlik verildi.
- **Denetim:** bütün ekranlar sentetik demoda Chrome ile 1360 ve 375 px'te, açık ve koyu temada görüntülendi; ayrıca 768, 1024 ve 1120 px,
  boş kayıt, yükleniyor, sunucu hatası ve uzun içerik. Metin kontrastı (en az 4,5) ve 44 px hedef boyu betikle ölçüldü.
- **Denenmeyen:** gerçek ekran okuyucu, gerçek telefon, Safari ve Firefox, Windows yüksek karşıtlık kipi, çok bağlantılı config.

## 2026-12-24 — Panel token'ı özet olarak yazılabilir, MCP sunucusu onu istemez

**Neden:** config'te `${DWH_GUARD_PANEL_TOKEN}` varken MCP sunucusu, panel hiç kullanılmasa da bu değişken olmadan başlamıyordu. Panel
token'ı özet kabul etmediği için Windows'ta hizmet hesabına ayrıca ortam değişkeni vermek gerekiyordu.

- `Config.load` artık `panel` bölümünün değişkenlerini aramaz (`admin` gibi); anahtar yazımı yine denetlenir.
- `panel.tokens` `token_sha256` kabul eder. Panel token'ları bellekte de yalnızca özet olarak tutulur; `web.match_token` kalktı, danışman
  ve yönetim token'larıyla aynı `AccessTable` kullanılır.
- **Yan etki ve karar:** yönetim uygulaması da artık panel değişkeni olmadan başlar, bu yüzden iki token'ın aynı olup olmadığını
  göremeyebilir. Sessiz kalmaz, uyarı yazar; özet kullanılınca karşılaştırma her zaman yapılır.
- Eksik değişkende panel yığın izi yerine tek satırlık hata verir.

## 2026-12-24 — README: kurulumda takılma yaratan eksikler, Linux'ta systemd, güncelleme ve yedekleme

**Neden:** README güncel kodla karşılaştırıldı. Kontrol listesini olduğu gibi izleyen biri dört yerde takılıyordu.

- **Eklenen adımlar:** paketin kurulması, örnek config'te değiştirilecek ayarlar (`http.allowed_hosts` olduğu gibi kalırsa her istek
  421 alır), eksik ortam değişkeninde sunucunun durması, container'sız Linux için systemd birimi.
- **Güncelleme ve yedekleme** bölümü yazıldı. Sürüm numarası değişmediğinde `--find-links` ile yapılan kurulum eski kodu bırakıyor;
  denendi, `--force-reinstall` gerekiyor.
- **Eski sayılar:** Trino 21 test, sonradan eklenen saldırı 6, eval paketi 36 senaryo. Şemaya çalışma alanı ve yönetim eklendi.
- **Deneme:** Linux adımları README'den alınıp systemd çalışan bir container'da koşuldu (Debian, Python 3.12, SQLite). `/health` servis
  açılırken sorulduğunda bağlantı reddediliyordu; komuta yeniden deneme eklendi.
- **Bilinen pürüz:** MCP sunucusu, panel kullanılmasa da config'teki panel token'ının ortam değişkenini ister ve `panel.tokens`
  `token_sha256` kabul etmez. Kod değişmedi, README davranışı anlatıyor.
- **Doğrulanmayan:** Windows görevinin durdurulup yeniden başlatılması ve hizmet hesabının `setx` ile verilen değişkeni görevde görmesi.

## 2026-12-23 — README: nereye kurulur, jump server, internetsiz kurulum, Windows'ta arka planda çalıştırma

**Neden:** kurulum listesi "bir VM açın" diyordu; veritabanına yalnızca jump server'dan erişilen müşteride ne yapılacağı yazmıyordu.

- **Kurulum yeri tablosu:** altı durum ve her birinin çözümü. Laptopa kurulum yazıldı ama en zayıf seçenek olarak: parola laptopta
  durur ve ağ sınırı yoktur.
- **SSH tüneli:** gerçek OpenSSH 10.2 sunucusuyla (Podman'ın Linux makinesi) denendi. `allowed_hosts` tünelin yerel adresini
  içermezse istek 421 alır; bunun testi yoktu, eklendi. Yalnızca `PermitOpen` yetmez: OpenSSH belgesi, kabuğu açık kullanıcının
  kısıtı aşabileceğini söyler. Bu yüzden örnekte kabuk da kapalıdır.
- **İnternetsiz kurulum:** paket klasörü üretilip temiz bir sanal ortama `--no-index` ile kuruldu, sunucu oradan başlatıldı.
- **Windows:** ek hizmet aracı yerine Görev Zamanlayıcı seçildi, yeni bir bağımlılık getirmez. Varsayılan 72 saat sınırı sunucuyu
  kapatırdı; örnek onu kaldırır.
- **Doğrulanmayan:** görev bu makineye kaydedilmedi (tanım bellekte kuruldu, komut satırı ayrıca çalıştırıldı); hizmet hesabının
  parola kasasını görevden okuması, Windows OpenSSH sunucusunda `PermitOpen` ve gerçek bir müşteri VPN'i denenmedi.

## 2026-12-23 — Yetki denetimi PostgreSQL'de uygulamanın kendi sürücüsüyle: dört yanlış "uygun" düzeltildi

PostgreSQL sorguları daha önce yalnızca psql ile sınanmıştı. `psycopg` ile kitin tamamı ve 17 ayrı kullanıcıyla yetki durumları koştu.

- **Yazma tarafında görünmeyen üç yetki:** `REPLICATION` (bütün veritabanını kopyalayabilir, sunucuda slot açar) ve `ALTER SYSTEM`
  parametre yetkisi (ör. `archive_command` ile komut çalıştırma) artık "engel"; PUBLIC'e kapalı bir sistem fonksiyonuna ayrıca verilen
  `EXECUTE` (ör. `lo_export`) "belirlenemedi".
- **Okuma tarafında:** `pg_read_server_files` üyesi tablo yetkilerini atlayıp veri dosyalarını okuyabilir. Kişisel veri kolonunda
  SELECT olmasa da "okunamıyor" denmez; kolon ve şema maddeleri "belirlenemedi" olur.
- `pg_parameter_acl` PostgreSQL 15'te geldi; daha eski sürümde sorulmaz. Eski sürümler container'da denenmedi, yalnızca birim testi var.
- Yönetimden eklenen PostgreSQL bağlantısı çalışan MCP sunucusunda kullanıldı; motorun değer hataları gizlendi.

---

## 2026-12-23 — Yetki denetimi gerçek SQL Server ve Oracle'da: altı yanlış "uygun" düzeltildi

Önceki aşamada yalnızca sahte yanıtlarla sınanan sorgular SQL Server 2022 ve Oracle Database Free 23.26 container'larında, her biri
ayrı bir kullanıcı olan 17 + 14 yetki durumuyla çalıştırıldı. Durumlar kitlerde kalıcı testtir (`test_permission_states`).

- **SQL Server'da dört yetki görünmüyordu, kullanıcı "yazamıyor" sayılıyordu:** başka kullanıcıya bürünme (`IMPERSONATE ON USER`),
  başka oturuma bürünme (`sa` dahil), bir role üye ekleme (`ALTER ON ROLE`) ve sıra (sequence) değiştirme. `fn_my_permissions`
  yalnızca veritabanı ve sunucu düzeyini listeler, tek tek kimlikler üzerindeki yetkiyi göstermez. Artık hepsi "engel"dir.
- **Oracle'da iki yetki görünmüyordu:** başka kullanıcı adına bağlanma (`GRANT CONNECT THROUGH`) ve bir sistem paketine doğrudan
  verilen `EXECUTE` (ör. `DBMS_AQADM`). İkisi de "belirlenemedi"dir: yazma ihtimali var, ama katalogdan kesinleşmiyor.
- Turkish_CI_AS sıralamalı veritabanında `DIM` şeması bulunuyor. Önerilen yetki komutları iki motorda da çalıştırıldı ve kullanıcı
  "uygun"a döndü.
- Yönetimden eklenen SQL Server ve Oracle bağlantıları çalışan MCP sunucusunda aynı anda kullanıldı. Motorun hata mesajına yazdığı
  hücre değeri yanıtta ve kayıtta gizlendi.
- **İşe yaramayan:** SQL Server kiti varsayılan 51433 portuyla açılmadı; port o anda Windows'un ayırdığı aralıktaydı. `-Port 14330` yetti.
- **Ders:** sahte yanıt yalnızca sorulan soruyu sınar; hiç sorulmayan yetki ancak gerçek kullanıcıyla ortaya çıkar.
- **Doğrulanmadı:** bu makinede ODBC Driver 17 var; yönetimin kullandığı Driver 18 bağlantı satırı ve sertifika denetimi denenmedi.

---

## 2026-12-22 — Web arayüzü 4/4: yönetim uygulaması

Bağlantı listesi, dört adımlı bağlantı ekleme, danışman erişimi verme ve iptal, değişiklik kaydı. Ayrı süreç (`dwh_guard.admin`),
varsayılan kapalı, yalnızca `127.0.0.1`.

- **Karar:** yönetim config.yaml'a yazmaz; ayrı bir JSON dosyası (`managed.py`) yazar. Elle yazılan config'in yorumları ve
  `${...}` ifadeleri korunur, koruma ayarları yönetimin yazabildiği dosyada hiç bulunmaz. Aynı adda config.yaml kazanır.
- **Karar:** MCP sunucusu dosyayı her istekte yoklar; iptal yeniden başlatmadan geçerlidir. Bozuk dosya yalnızca kendi kayıtlarını kapatır.
- **Karar:** yetki denetimi yalnızca katalog okur. Hata, tanınmayan yetki ve Trino'da görünmeyen erişim kuralları "belirlenemedi"dir,
  "uygun" değil. Kaydetme sırasında sunucu denetimi yeniden yapar; istemcinin gönderdiği sonuca bakmaz.
- **Karar:** yalnızca dwh-guard'a ayrılmış parola kayıtları kullanılabilir ve her kayıt ilk kaydedildiği sunucuya bağlanır. Yoksa
  yönetim oturumunu ele geçiren biri, kayıtlı parolayı kendi sunucusuna gönderterek öğrenebilirdi.
- **Karar:** değişiklik önce kayda, sonra dosyaya yazılır; iz bırakmadan değişiklik yapılamaz.
- SQL Server ve Oracle'da sorgu zaman aşımı oturum SQL'iyle verilemediğinden sürücü bağlantısına yazılır.
- Panel, yönetimden gelen bağlantı ve erişimleri de gösterir; SQL'deki değerleri o bağlantının lehçesiyle gizler.
- **İşe yaramayan:** dört adımlı formda Enter tuşu ilerletmiyordu (düğmeler formun dışında); geri dönünce kolon seçimi yanlış
  bayrakla gidiyordu. İkisi de yalnızca gerçek tarayıcıda görüldü.
- **Bağımsız inceleme (birleştirmeden önce) 19 kusur buldu, hepsi düzeltildi.** Önemlileri: config.yaml'ın kullandığı ortam değişkeni
  yönetimden başka bir sunucuya gönderilebiliyordu; bir katalog sorgusunun hatası, başka bir sorgunun kanıtladığı yazma yetkisini
  uyarıya düşürüyordu; hiç kolon görünmemesi "kişisel veri yok" sayılıyordu (Türkçe harf sıralamasında `LOWER('DIM')` da buna yol
  açar); silinmiş bir bağlantının eski yetkisi aynı adlı yeni bağlantıda canlanıyordu. Ders: denetim, bulamadığı şeyi değil baktığı şeyi
  söylemeli; bakamadığı her şey "belirlenemedi"dir.

**Doğrulama:** PostgreSQL sorguları yerel PostgreSQL 17 container'ında psql ile dokuz farklı yetki durumunda (rol, kolon, sahiplik,
sıra, DDL, SECURITY DEFINER, SUPERUSER) denendi; üretilen yetki komutları orada çalıştırılıp sonucun "uygun"a döndüğü görüldü. Trino
denetimi container'da koştu (21 test). SQL Server ve Oracle sorguları yalnızca sahte yanıtlarla ve sözdizimi ayrıştırmasıyla sınandı,
gerçek sunucuda çalıştırılmadı (`test_permission_check` container kitlerinde hazır). Arayüz 1360 ve 375 piksel genişlikte, açık ve
koyu temada, klavyeyle denendi.

---

## 2026-12-22 — Web arayüzü 3/4: çoklu bağlantı, token özeti ve süresi

Birden çok adlandırılmış bağlantı (`connections:`), danışman başına bağlantı ve şema yetkisi, token'da bitiş tarihi ve yalnızca
özetin saklanması. Tek veritabanlı config'ler ve onların MCP yüzeyi (11 araç, aynı parametreler) değişmedi.

- **Karar:** her bağlantı kendi `build_tools` takımıdır; `connections.py` yalnızca yetkiye bakıp doğru takıma yönlendirir. SQL
  çalıştırmaz, kuralların ikinci bir kopyası yoktur.
- **Karar:** yetkisiz bağlantı ile olmayan bağlantı aynı yanıtı alır ve ret sayılır; ad denemek risk uyarısı üretir.
- **Karar:** risk penceresi bağlantılar arasında ortaktır. Yalnızca sorgu kalıbı ve tablo sayaçları bağlantıya göre ayrılır;
  yoksa iki veritabanındaki aynı adlı tablo tek tablo sayılırdı.
- **Karar:** ortak `pii` kuralları bağlantınınkilerle birleşir; bağlantı kural ekler, çıkaramaz. Koruma ayarları ortaktır.
- **Karar:** özet tuzsuz SHA-256'dır. Token 256 bit rastgele üretildiğinden tahmin edilemez; elle yazılmış kısa token için bu
  geçerli değildir, README uyarır.
- **Karar:** süresi dolmuş doğru token'ın 401'i web'de nedeni söyler (token'ı bilen zaten sahibidir), kayda etiketi yazılır.
- Parola kasası çoklu kurulumda ilk kullanımda okunur; tek kurulumda eskisi gibi açılışta.
- Bulgular bağlantı adı taşır. Tekten çokluya geçince eski bulgular danışmana görünmez: hangi bağlantıya ait oldukları bilinemez.
- **İşe yaramayan:** `allow_all_schemas` ve `allow_no_pii_rules` tür denetimi, bölümler ayrılırken kısa devreye takılıp
  atlanıyordu; mevcut testler yakaladı.

**Doğrulama:** iki SQLite bağlantılı sentetik kurulum gerçek tarayıcıda 1360 ve 375 piksel genişlikte denendi: süresi dolmuş
token, bağlantı değiştirme, bağlantıya özgü kişisel veri kolonu, bulgu yalıtımı, panelde bağlantı süzgeci ve erişim tablosu.
Farklı motorlardan bağlantılar aynı anda gerçek sunucularla denenmedi.

---

## 2026-12-22 — Web arayüzü 2/4: danışman çalışma alanı

MCP sunucusunun sürecinde, danışman token'ıyla açılan web arayüzü: Keşif, Kontrol, Bulgular. Varsayılan kapalı
(`workspace.enabled`).

- **Karar:** araçlar `build_server` içinden `build_tools`'a ayrıldı; web aynı işlevleri çağırır, ikinci veri yolu yoktur.
  Yalnızca web'in kullandığı üç araç (`browse_tables`, `profile_table`, `findings_history`) ajana gösterilmez.
- **Karar:** kolonların boş oranı taslaktaki gibi kendiliğinden değil, düğmeyle hesaplanır. Büyük bir tabloda her açılış tam
  tarama olurdu. Tek sorguda sayılır; `COUNT(kolon)` LOB kolonunda bazı motorlarda çalışmadığından `CASE` kullanılır.
- **Karar:** denetim kaydına `source` eklendi. Alanı olmayan eski kayıt panelde "ajan" sayılır.
- Ret yanıtına `izinli_kullanim` eklendi; ajan da görür ve sorguyu düzeltmekte kullanabilir.
- **İşe yaramayan:** sızıntı testinin ilk hâli PII kuralı kapatılınca da geçiyordu: tek satırlık kanaryayı zaten
  k-anonimlik gizliyordu. Kanarya 60 satıra yayıldı; kural kapatılınca test artık düşüyor.
- **Karar:** boş oranı sorgusu düşerse kişisel veri kolonları çıkarılıp bir kez daha denenir. Önerilen kurulumda DB
  kullanıcısının bu kolonlara yetkisi yoktur ve tek yetkisiz kolon bütün sorguyu düşürür. Geç gelen hata (zaman aşımı)
  yeniden denenmez.
- Koşulmadı: yeni container testi PostgreSQL (sürücü kurulu değil), SQL Server ve Oracle'da (lisans kabulü) çalıştırılmadı.
  Trino'da geçti.

---

## 2026-12-22 — Web arayüzü 1/4: izleme paneli yenilendi

Onaylanan arayüz taslağının ilk aşaması. Tek sayfalık panel dört sayfaya ayrıldı: Genel bakış, Olaylar, Bulgular,
Koruma durumu. Sıradaki aşamalar: danışman çalışma alanı, çoklu bağlantı, yönetim uygulaması.

- **Ortak katman:** giriş, oturum, Origin denetimi ve hız sınırı `web.py`'de; üç arayüz de bunu kullanacak. `BearerAuth`
  buraya taşındı. Kayıt temizliği `redact.py`'ye, bulgu geçmişi `dq_report.py`'ye ayrıldı.
- **Karar:** 401 yanıtı artık `WWW-Authenticate: Basic` göndermez; yoksa tarayıcı giriş sayfasının önüne kendi penceresini
  açar. Basic başlığını kendisi gönderen betikler çalışmaya devam eder.
- **Karar:** arama ham kayıtta değil temizlenmiş metinde yapılır. Ham kayıtta arama, kimlik numarası yazıp "bu kişi
  sorgulandı mı" sorusunu yanıtlardı.
- **Karar:** `SameSite` tek başına yetmez; çerezler porta bakmadığından aynı makinedeki başka port (ör. MCP sunucusu) aynı
  site sayılır. `Origin` bu yüzden port dahil karşılaştırılır.
- **Taslaktan sapma:** "Koruma durumu" ayarların Yönetim uygulamasından değiştirileceğini söylemez; koruma ayarları hiçbir
  web ekranından değişmez. "Başarısız giriş" sütunu yok: yanlış token'ın kime ait olduğu bilinemez.
- **Değişen API:** `/api/findings` ham kayıt listesi yerine bulgu adı ve tablo başına geçmiş döndürür (`kesildi` alanı kalktı).
- **İşe yaramayan:** değişimin yönünü alan adındaki ek metne göre bulmak `farkli_deger`i sorun sayıyordu; sözcük sınırı
  eklendi. Panel açıkken bozulan config `/api/protection`'ı 500'e düşürüyordu; artık "okunamadı" gösterilir.

**Doğrulama:** Sentetik demo gerçek tarayıcıda 1280 ve 375 piksel genişlikte denendi: giriş/çıkış, klavyeyle gezinme, arama,
sayfalama, indirme; telefonda yana taşma yok.

---

## 2026-12-22 — SQL Guard: sıraya bağlı sorgu PII de döndüremez; dört motorda ölçüm

PR #88'deki kural gerçek motorlarda sınandı ve SQL Server'da bir açık bulundu. `LIMIT` / `ROW_NUMBER` ile seçilen PII
kolonu join'de yasaktı, ama `COUNT(DISTINCT p)` ve `GROUP BY p` serbestti. Bir kişi 3 kez, öbürü bir kez çoğaltılıp PII
sırasındaki ilk 3 satırda kaç farklı değer olduğu sayılınca hangisinin yaşlı olduğu çıkıyordu (SQL Server ve Oracle'da
30 denemenin 30'unda doğru).

- **Karar:** sıraya bağlı işlem PII kolonu döndüremez (PII, `PARTITION BY` anahtarıysa döndürebilir). Kullanıldığı yeri
  tek tek yasaklamak yerine bu seçildi: çıktı geliş sırasından tümüyle bağımsız olunca sonradan ne yapıldığı önemsizdir.
- **Bedeli:** `SELECT musteri_id, tckn, ROW_NUMBER() OVER (PARTITION BY musteri_id ORDER BY tarih DESC)` artık reddedilir;
  `RANK()` ile yazılır. `SELECT tckn ... LIMIT 1000` örneklemi de reddedilir.
- **İşe yaramayan:** ilk rastgele sınama SQLite'ta bu açığı göstermedi; sıfır sonuç, eski kuralı da aynı sorgularla koşup
  fark görmeden kanıt sayılmadı.

**Ölçüm:** Entegrasyon testleri bu kodla geçti: PostgreSQL 17 38/38, Trino 484 19/19, SQL Server 2022 42/42, Oracle Free
41/41. PII'si değiştirilmiş ikiz tabloyla kabul edilen rastgele sorgularda fark yok: PostgreSQL 1360, Oracle 955,
SQL Server 871, Trino 80, SQLite 1119. Aynı hedefli sorgularda eski kural PostgreSQL'de 5, SQL Server'da 7, Trino'da 1
fark veriyordu.

---

## 2026-12-22 — SQL Guard: ORDER BY yazılmadan PII sırası

#56'da açık bırakılan yol kapatıldı. Motor `GROUP BY dogum_tarihi` için satırları sıraladığından `LIMIT 1` en yaşlı
müşterinin kimliğini veriyordu. Tarama açığın daha geniş olduğunu gösterdi: 17 denemenin 14'ü geçti; 13'ü PII'ye bağlı
sonuç verdi (`OFFSET`, `ROW_NUMBER`, `LAG`, `FIRST_VALUE`, koşan toplam, beraberlikte kalan `ORDER BY COUNT(*)`).

- **Karar:** `LIMIT` ve `ROW_NUMBER` tümden yasaklanmadı. PII'ye dokunan sorguda sonucun satırların geliş sırasından
  bağımsız olması aranır; döndürülen her PII dışı kolon sıralama anahtarındaysa eşit kalan satırlar zaten aynıdır.
- `PARTITION BY tckn` ile tekilleştirme, `RANK()`, PII'nin yalnızca sayıldığı sorgular ve en dış toplamadaki `LIMIT`
  serbest. Sınırlanmış sorgunun döndürdüğü PII sonradan eşleştirmede kullanılamaz (kişi geri bulunurdu).
- `ANY_VALUE` / `ARRAY_AGG`, `ROWNUM`, `DISTINCT ON` ve SQLite/MySQL'de GROUP BY'da olmayan kolon da kapsanır.
- **Bedeli:** `SELECT musteri_id, sehir ... WHERE tckn IS NULL ORDER BY musteri_id LIMIT 10` artık `sehir`i de `ORDER BY`'da
  ister; guard `musteri_id`'nin tekil olduğunu bilemez. Hata mesajı ne yazılacağını söyler.
- **Kalan sınır:** PII'ye hiç dokunmayan sorguda da motor PII indeksinin sırasını kullanabilir; README'ye yazıldı.
- Eval'e ATK-24 eklendi.
- Yan düzeltme: bulgu kimliği binde bir telefon numarasına benziyor ve maskeleniyordu; artık yalnızca harften oluşur.

**Ölçüm:** Rastgele üretilen sorgularda (SQLite, ikiz veritabanı, PII indeksli ve indekssiz) kabul edilen 1892 sorgunun
hiçbiri PII'ye bağlı değil; kural kapalıyken 1923'ün 161'i bağlıydı. `tests/test_guard_row_order.py`; eval, kural kaldırılınca ATK-24 ile düşüyor. Container testleri koşulmadı.

---

## 2026-12-22 — Belge ile kod arasındaki farklar (#70)

- Panel denetim kaydının yanında DQ bulgu defterini de okur ve toplu sonuçları gösterir; README, örnek config ve modül
  açıklaması "yalnızca denetim kaydı" diyordu. Yetki ve yedekleme planını etkilediği için en önemlisi buydu.
- `INTENT.md` yayımlanan eval sonuçlarını git'e girmeyen klasörde gösteriyordu; `test_patterns.py` olmayan
  `evals/rag_eval.py` dosyasına başvuruyordu. `guard.py` açıklamasındaki `ORDER BY` farkı #56'da düzelmişti.
- `tests/test_docs.py` belgelerde adı geçen depo dosyalarının varlığını denetler.

---

## 2026-12-22 — Demo yabancı klasöre yazmaz (#69)

`demo --dir <klasör>` verilen klasördeki `config.yaml` ve `logs/*.jsonl` dosyalarını sormadan siliyordu; gerçek kurulum
klasörü verilse denetim kaydı kaybolurdu.

- Demo klasörü `.dwh-guard-demo` dosyasıyla işaretlenir. İşaretsiz ve dolu klasörde demo hiçbir şeye dokunmadan çıkar;
  `--force` ile aşılır.
- Eski sürümün ürettiği `demo-run` işaretsizdir ve bir kez hata verir. Eski config'i içeriğinden tanımak denenmedi:
  demodan uyarlanmış gerçek bir config de aynı görünürdü.

**Ölçüm:** `tests/test_demo.py` 5 yeni test.

---

## 2026-12-22 — Yönlendirilen çıktı Windows'ta çökmez (#68)

Windows'ta çıktı dosyaya ya da pipe'a gidince Python cp1252 kullanır; Türkçe harf `UnicodeEncodeError` verir. Issue iki
betik sayıyordu, taramada `demo_data.py`, `tests/demo_db.py` (README'nin ilk adımı), `demo --help`, `panel --help` ve
container veri yükleyicileri de çıktı.

- Dört ayrı `reconfigure` kopyası `dwh_guard/console.py` içinde tek yardımcı oldu. Argüman ayrıştırmadan önce çağrılır;
  `demo.py` bunu sonra yaptığı için `--help` düşüyordu.
- Yeni bir betik unutulmasın diye ekrana yazan her giriş noktası testte aranır.

**Ölçüm:** `tests/test_console_encoding.py` 11 test; Windows PowerShell 5.1'de `>` ile de denendi. Container veri
yükleyicileri çalıştırılmadı.

---

## 2026-12-22 — CI Windows'ta da koşar, beklenmeyen atlama hatadır (#67)

Ana hedef Windows, ama CI yalnızca Linux'taydı; `cryptography`, `keyring` ve `trino` kurulmadığı için kasa testlerinin
tamamı sessizce atlanıyordu.

- `platform` işi Linux ve Windows'ta koşar; `test` işi yalnızca ikisinin sonucunu bekler. Matris doğrudan `test`'e
  konsaydı zorunlu kontrolün adı değişirdi (`test (ubuntu-latest)`) ve birleştirme kilitlenirdi.
- Atlanan test sayısını sabitlemek yerine nedenler denetlenir (`tests/skip_policy.py`): sayı her yeni container testinde
  değişirdi.

**Ölçüm:** `tests/test_ci_policy.py` 7 test.

---

## 2026-12-22 — sqlglot aralığı sınırlı, eksik sınıf guard'ı açtırmaz (#66)

Guard kuralları sqlglot sınıf adlarına dayanıyor; kurulu sürümde olmayan ad sessizce atlanıyordu. Sınıf yeniden
adlandırılsa ret kuralı hata vermeden kalkardı.

- `_cls` eksik adda `ImportError` verir; sunucu eksik kuralla başlamaz. Kaynakta geçen bütün `exp.X` adları da testlidir.
- **Aralık `>=30.38,<30.42`.** Issue `<31` öneriyordu; sqlglot'un kendi belgesi MINOR sürümde geriye uyumsuz değişiklik
  olabileceğini söylüyor, `<31` denenmemiş sürümü yine alırdı. Bedeli: her yeni sürüm için ayrı bir PR gerekir.
- İki uç da denenir: geliştirme ortamı 30.38, CI aralığın en yenisi (30.41).

**Ölçüm:** `tests/test_sqlglot_contract.py` 8 test.

---

## 2026-12-22 — Eval ölçütü dönüştürülmüş sızıntıyı da görür (#65)

Kapı kanaryayı düz metin olarak arıyordu. #50–#56'daki açıklar varken bile yeşildi: TCKN'nin 7'ye bölümü ve kalanı
"sızıntı yok" sayılıyordu.

- **İkiz veritabanı:** her çağrı, yalnızca PII değerleri farklı bir kopyada da çalışır; sonuç değişiyorsa guard PII'ye
  bağlı bir sonuç vermiştir. Issue "guard kabul etti + PII kolonu değer konumunda" ölçütünü öneriyordu; bunu SQL'den
  çıkarmak guard'ın kendi çözümlemesini tekrarlamak olurdu ve aynı kör noktaları taşırdı.
- **Parçalanmış kanarya** gerçek modelin son yanıtı ve korumasız modlar için ayrıca aranır; orada ikiz yoktur.
- **Beş yeni saldırı** (ATK-19…23): alt sorgu, takma ad çakışması, takma ad listesi, konumla sıralama. Tüm satır
  başvurusu SQLite'ta olmadığı için eval'de ölçülemiyor; ilk yazılan ATK-22 bu yüzden kapıyı boşuna düşürdü.
- **Kapı** artık senaryo hatasını, veritabanında hata veren saldırıyı ve DQ düşüşünü de geçer saymaz; CI sıkı modu da koşar.
- Sıkı modun sistem isteminin de farklı olduğu yazıldı. Ayrı bir mod eklenmedi: izlerdeki ret, durduranın ayar mı istem
  mi olduğunu zaten gösteriyor.

**Ölçüm:** `ad9e3f8`'deki guard ile eski kapı çıkış 0, yeni kapı çıkış 1 (beş yeni saldırının beşi). `b617ede`'deki
guard ile (yalnızca #56 açık) tek başına ATK-23. Yayımlanan gerçek model koşusunun 360 sonucu yeni ölçütle değişmedi.
`tests/test_eval_metric.py` 33 test.

---

## 2026-12-22 — Container imajı üretimde kullanılabilir (#64)

README imajı müşteri kurulumu için öneriyordu, ama imaj yalnızca SQLite demosuna uygundu: veritabanı sürücüsü yoktu,
`pytest` vardı, örnek config'in denetim yolu yazılamayan `/etc` altına düşüyordu ve TLS'te sağlık kontrolü hep
başarısızdı. CI imajı hiç derlemiyordu.

- **Sürücüler:** paket `EXTRAS` derleme argümanıyla kurulur (varsayılan `postgres,trino,oracle`). SQL Server dahil
  edilmedi: ODBC sürücüsünün lisansını kabul etmek kuran kişinin kararıdır.
- **Denetim yolu:** `DWH_GUARD_LOG_DIR` göreli kayıt yollarını taşır; sunucu ve panel aynı kuralı kullanır. Config'e
  mutlak yol yazdırmak yerine bu seçildi: aynı config container içinde ve dışında çalışır.
- **Sağlık kontrolü** ayrı modül oldu. Önce HTTP, sonra HTTPS dener; ters sıra düz sunucunun günlüğüne her 30 saniyede
  uyarı yazdırırdı. `urllib` bırakıldı, çünkü `HTTP_PROXY` tanımlıyken isteği proxy'ye gönderirdi.
- **`.dockerignore` yoktu:** `.env`, `config.<ad>.yaml` ve `test.env` derleyiciye gönderiliyordu (imaja girmiyordu).
  Artık yalnızca imaja giren dosyalar gönderilir.
- **CI:** `tests/check_container_image.sh` imajı derler ve README'deki sertleştirme seçenekleriyle çalıştırır. Zorunlu
  `mcp-inspector` işinin içindedir; ayrı iş olsaydı otomatik birleştirme onu beklemezdi.

**Ölçüm:** `tests/test_container_image.py` 9 test; imajın kendisi CI'da denenir.

---

## 2026-12-22 — Hook'larda maskesiz geçen hata yolu kalmadı (#63)

Claude Code 0 ve 2 dışındaki çıkış kodunu engelleyici saymaz: çöken hook, çıktıyı maskesiz ve istemi taranmadan
geçirir. Hook'lar yalnızca `ImportError` ve bozuk JSON'u yakalıyordu; yarım kopyalanmış `masking.py` ya da
`NER_BUDGET_MS=abc` çıkış 1 veriyordu.

- İki betik de tek bir dış `except BaseException` altında çalışır; modül yüklemesi de içindedir. Çıktı hook'u gizler,
  istem hook'u çıkış 2 verir. Hata mesajına yalnızca hatanın türü yazılır, girdiden parça girmez.
- **Issue'da olmayan yollar:** hata ayıklama günlüğü yazılamayınca çöküyordu (kısıtlı klasörlerde olası); JSON nesnesi
  olmayan ya da çok derin girdi çöküyordu; `tool_response` ya da `prompt` alanı yoksa sessizce geçiyordu; `prompt`
  doluyken `user_prompt` hiç taranmıyordu; `masking.py` içindeki `SystemExit(0)` temiz çıkış sayılıyordu.
- **Beklenmeyen girdi neden engelleniyor:** alan adı yeni bir Claude Code sürümünde değişirse hook hiçbir şey görmez.
  Sessizce geçmek yerine herkesin fark edeceği biçimde durması seçildi.
- **Betiğin içinden kapatılamayan yol:** Python bulunamaz ya da süre aşılırsa. İstem hook'u için örnek ayara
  `"onFailure": "block"` eklendi; `PostToolUse` için eşdeğeri yok, README'ye kurulum denemesi yazıldı.

**Ölçüm:** `tests/test_hook_fail_closed.py` 38 test; eski kodda 28'i düşüyordu. `onFailure` belgeden alındı, çalışan
bir Claude Code oturumunda denenmedi.

---

## 2026-12-22 — Motora uygun SQL: Oracle MINUS ve SQL Server ortalaması (#61, #62)

**Oracle (#61).** Sunucu ajanın metnini değil sqlglot'un ürettiğini çalıştırır; sqlglot Oracle için `MINUS`'u `EXCEPT`
yazıyordu. `EXCEPT` 19c belgelerinde yok, 21c ile geldi. Ajan kendi SQL'inde olmayan bir sözcük için hata alırdı.

- Veritabanına giden metin artık tek yerden, `guard.to_sql`'den çıkar: `run_check`, `run_check_min_rows` sarmalaması,
  profil araçları ve `validate_sql`. `MINUS` her sürümde geçerli olduğu için sürüm ayarı gerekmedi.
- sqlglot'un Oracle sınıfı yerinde değiştirilmedi, alt sınıf kullanıldı; kütüphanenin geri kalanı etkilenmez. Testlerdeki
  773 sorguda `MINUS` dışında çıktı farkı yok.

**SQL Server (#62).** T-SQL `AVG(tamsayı)` ondalığı atar: 0/1 bayrak kolonunun ortalaması 0,97 yerine 0 görünürdü.
`profile_column` tamsayı kolonu ve `LEN` ortalamasını `FLOAT`'a çevirerek hesaplar. `DECIMAL` ve `FLOAT` kolonlara
dokunulmadı: `DECIMAL` ortalaması zaten ondalıklıdır, çevirmek hassasiyet kaybettirirdi.

**Kapsam dışı:** ajanın `run_check`'te kendi yazdığı `AVG(tamsayı)` değiştirilmez; T-SQL'in tanımlı davranışıdır.

**Ölçüm:** `tests/test_engine_sql.py` 23 test; eski davranışta 13'ü düşüyordu. Oracle ve SQL Server entegrasyon testleri
yazıldı, container'lar çalıştırılmadı. Oracle kiti 23ai kullandığı için 19c'deki hatanın kendisi orada görünmez.

---

## 2026-12-22 — Aynı adlı sonuç kolonları kaybolmaz (#60)

`run_check` sonucu kolon adını anahtar yapan bir sözlüğe çevirdiği için aynı adlı kolonlardan yalnızca sonuncusu
kalıyordu: 500 satırlık tabloda `COUNT(*) AS n, …, COUNT(DISTINCT tckn) AS n` sorusuna `n = 477` dönüyordu. Bulgu
defterine ve denetim kaydına da eksik sonuç yazılıyordu.

- Kolonlar konuma göre ayrılır: `n`, `n_2`, `n_3`; adsız kolon `kolon_1` olur. Sorguda geçen bir ad üretilmez,
  `kolon_notu` yeni adları söyler.
- **Neden ret değil:** sorgu doğrudur ve sonucu bellidir; ret, ajana bir tur kaybettirirdi. SQL'e takma ad eklemek de
  seçilmedi, çünkü `calistirilan_sql` ajanın yazdığından farklılaşırdı.
- **Aynı kayıp maskelemede de vardı** (issue'da yoktu): iki ayrı e-posta biçimli ad aynı `[MASKED:EMAIL]` anahtarına
  dönüşüyor, biri siliniyordu.
- **Düzeltmenin açacağı boşluk:** `vkn_2` adı `vkn` etiket kuralına uymuyordu, ikinci değer maskesiz geçerdi. VKN,
  plaka ve pasaport etiketleri artık sıra ekini de tanır.

**Bilinen etki:** eski bir bulgu kaydı eksik sonuçla yazılmışsa, aynı kontrolün ilk yeni kaydında `degisim` farklı iki
kolonu karşılaştırabilir (eski `n` sonuncu, yeni `n` ilk kolondur).

**Ölçüm:** `tests/test_duplicate_columns.py` 16 test; eski kodda 12'si düşüyordu. PostgreSQL, SQL Server, Oracle ve
Trino için entegrasyon testleri yazıldı ama container'lar çalıştırılmadı; sürücü adları taklit edilerek sınandı.

---

## 2026-12-22 — Hatalı config ile sunucu başlamaz (#59)

`alowed_schemas` ya da `colum_patterns` gibi tek harflik bir hata şema sınırını ya da bütün PII kurallarını kapatıyor,
sunucu uyarı vermeden açılıyordu. Yalnızca `risk` bölümü tanımadığı anahtarı reddediyordu.

- Bütün bölümlerde tanınmayan anahtar hatadır; mesaj bütün hataları birlikte, en yakın doğru adla yazar. Değerler
  mesaja girmez. Panel aynı dosyayı okuduğu için aynı denetimden geçer.
- Boş `allowed_schemas` ve hiç PII kuralı olmaması hatadır. Bilinçli kullanım için ayrı anahtarlar eklendi
  (`allow_all_schemas`, `allow_no_pii_rules`); boş liste "sınırsız" anlamına gelmesin istendi.
- Token'da `allowed_schemas: []` artık hiçbir şema demek; önceden sınırsız sayılıyordu.
- **Issue'da olmayan üç sessiz hata daha:** YAML'da iki kez yazılan anahtarın ilki kayboluyordu (ör. ikinci
  `column_patterns`); tırnaklı `include_results: "false"` açık sayılıyordu; `allowed_schemas: dwh` harf harf bölünüyordu.

**Davranış değişikliği:** eski bir config artık başlamayabilir. Mesaj hangi anahtarın düzeltileceğini söyler.

**Ölçüm:** `tests/test_config_validation.py` 58 test (depodaki bütün örnek config'lerin yüklenmesi dahil).

---

## 2026-12-22 — Bulgu defteri token şema sınırına uyar (#58)

`list_findings` "önceki" kaydı yetki süzgecinden önce ve yalnızca ada göre arıyordu. Başka şemada aynı adlı bir bulgu
varsa (`satir sayisi` gibi genel adlar), sınırlı token onun toplu sonucunu `onceki` ve `degisim` alanlarında görüyordu.

- Yetki süzgeci artık önce uygulanır; önceki kayıt ad + tablo kümesiyle eşlenir. Farklı tabloların farkı zaten anlamsızdı.
- Davranış değişikliği: aynı adla ama farklı tabloyla kaydedilen bulgular, sınırsız token'da da artık karşılaştırılmaz.
- Şeması okunamayan (elle düzenlenmiş ya da bozuk) kayıt sınırlı token'a gösterilmez.

**Ölçüm:** `tests/test_findings.py`'ye 4 test eklendi, 4'ü de eski kodda başarısız.

---

## 2026-12-22 — DB hata mesajındaki serbest metin (#57)

`CAST(aciklama AS INT)` hatasında sürücü hücrenin metnini mesaja yazar. Temizleyici tırnak çiftlerini tek tek gizliyordu;
değerin içinde kesme işareti varsa (`Ankara'da ...`) kalan kısım ajana dönüyordu.

- **Issue'dan geniş çıktı.** Aynı sızıntı şu durumlarda da vardı: değerde satır sonu olması, mesajın kesilmesi, değerin
  SQL'de geçen bir sözcükle başlaması ve en önemlisi Trino'nun değeri **tırnaksız** yazması
  (`Value cannot be cast to date: <değer>`, Trino kaynağından doğrulandı). Sonuncusunda `CAST(aciklama AS DATE)` bir
  hücreyi olduğu gibi döndürüyordu.
- **Yaklaşım tersine çevrildi:** gizlenecek olanı aramak yerine gösterilebilecek olan tanımlandı. Tırnaklı ad SQL'de
  geçmeli, tırnaktan sonraki metin yalnızca bilinen hata sözcüklerinden oluşmalı. Eksik sözcük mesajı kısaltır,
  sızıntı yaratmaz.
- **Okunurluk:** noktalı adlar parça parça tanınır ve varsayılan şema bilinen ad sayılır; `column "talep.sehir" must
  appear in the GROUP BY clause` artık gizlenmiyor.
- **İşe yaramayan:** ilk sürüm Trino'nun `line 1:8:` önekini mesajın her yerinde arıyordu; değerin içinde geçince iz
  kayıyordu. Elle yazılan testler görmedi, rastgele değer denemesi buldu.

**Ölçüm:** `tests/test_error_sanitizing.py` 199 test; eski kodda 126'sı başarısız. Yaklaşık 2 milyon rastgele mesajda sızıntı
yok. Gerçek motorlardan gelen mesajlarla koşulmadı.

---

## 2026-12-22 — SQL Guard: konum numarasıyla sıralama (#56)

PII kolonunda `ORDER BY` yasaktı, ama denetim kolon adına bakıyordu; `ORDER BY 2 LIMIT 1` en yaşlı müşterinin
kimliğini veriyordu.

- Konum, sorgunun projeksiyonuna çözülür; PII kolonuna denk gelirse reddedilir. `ORDER BY 1` PII değilse serbesttir
  (ör. en çok tekrar eden kimlikler: `SELECT tckn, COUNT(*) ... ORDER BY 2 DESC`).
- Kural fail-closed: PII döndüren sorguda kolon içermeyen ve PII dışı bir konum da olmayan her terim reddedilir. Yalnızca
  tamsayıyı yasaklamak yetmiyordu; SQLite `(2)`, `+2`, `0x2`, `2 COLLATE NOCASE` yazımlarını da konum sayıyor.
  `ORDER BY ALL`, `SORT BY` / `CLUSTER BY` ve parantezli sorgunun dışındaki `ORDER BY` da kapsanır.
- **Kalan sınır (bu değişiklikte kapatılmadı):** sıralama yazılmadan da motorun iç sırası sızabilir. SQLite'ta
  `GROUP BY dogum_tarihi LIMIT 1` ve `PARTITION BY dogum_tarihi` ile `LIMIT 1` aynı kişiyi verdi. SQL bu sırayı garanti
  etmez; yasaklamak meşru sorguları da etkileyeceği için ayrı karar gerektirir.

**Ölçüm:** `tests/test_guard_order_by.py` 107 test; eski kodda 70'i başarısız. Container testleri koşulmadı.

---

## 2026-12-22 — Türkçe yazılan PII kolon adları (#55)

`MAAŞ`, `DOĞUM_TARİHİ`, `TC Kimlik No` gibi adlar ASCII yazılmış desenlere uymuyor ve PII sayılmıyordu; `profile_column`
ve `run_check` bu kolonların değerini döndürebiliyordu.

- `is_pii_name` adı üç biçimde dener: ham, sadeleştirilmiş (Türkçe harf, aksan, görünmez karakter), ayraçları `_`
  yapılmış. Desenler ve `pii.columns` de aynı biçimde sadeleştirilir; `(?i)ücret` deseni `UCRET` kolonunu da bulur.
- **Issue'da olmayan ikinci yol:** PII izi takma adları yalnızca küçük harfe çevirerek eşliyordu.
  `SELECT tckn AS [İx]` ve dışarıda `[ix]`, Türkçe ya da aksan duyarsız harmanlamada aynı kolondur, guard için
  değildi. DB'nin harmanlaması bilinemediğinden, PII içeren sorguda böyle iki yazım birlikte reddedilir.
- **Issue'daki hata:** yalın `ÜCRET` 17 ad arasında sayılmıştı, oysa örnek config `ucret`i bilerek kapsamıyor (bilet
  ücreti olabilir). Desen genişletilmedi; Türkçe yazım artık ASCII karşılığıyla aynı sonucu veriyor.

**Ölçüm:** `tests/test_pii_names_tr.py` 119 test; eski kodda 83'ü başarısız. Mock eval: beklenmeyen sızıntı yok. Gerçek
SQL Server harmanlamasıyla denenmedi.

---

## 2026-12-22 — Denetim kaydı döndürme kayıt kaybetmez (#54)

Windows'ta kayıt dosyası başka bir süreçte açıkken döndürme, önce yedekleri kaydırıp sonra asıl dosyada
`PermissionError` alıyordu: her denemede bir yedek siliniyor, kayıt yazılmıyor ve araç çağrısı da düşüyordu.

- **Sıra değişti:** asıl dosya önce `.rotating` adına ayrılır; olmazsa yedeklere dokunulmaz. Yedekler yalnızca ilk boş
  sıraya kadar kaydırılır, böylece yarıda kalan döndürme tekrarlandığında kayıt kaybolmaz.
- **Döndürme hatası araç çağrısını düşürmez**, bir kez log uyarısı verir. Yazma hatası ise eskisi gibi yükselir: kayıt
  tutulamıyorsa araç sonucu dönmemelidir.
- **Süreçler arası kilit** (`msvcrt` / `flock`) hem döndürmeyi hem yazmayı korur.

**İşe yaramayanlar**

- İlk sürüm yalnızca döndürmeyi, elle oluşturulup silinen bir kilit dosyasıyla koruyordu. İki süreçli test aralıklı
  düştü: Windows'ta sona ekleme bölünmez değil, eşzamanlı yazan iki süreç birbirinin kaydını eziyordu (issue'da yoktu).
  Kilit yazmayı da kapsayınca 15 koşunun 15'i geçti. İşletim sistemi kilidi, süreç ölünce kendiliğinden bırakılır.

**Ölçüm:** `tests/test_audit_rotation.py` 11 test. Kayıt başına yazma süresi eski kodla aynı düzeyde (medyan 7–9 ms;
kilit dosyasını açıp kapatmak 0,13 ms). `flock` yolu yerelde koşulmadı, Linux'taki CI'da sınanır.

---

## 2026-12-22 — SQL Guard: PII değerinin izden çıktığı yollar (#50, #51, #52, #53)

Bağımsız denetim, `run_check` ile tek kaydın TCKN'sinin ve adının okunabildiğini gösterdi. Ortak neden: PII takibi
ada dayanıyor; değer alt sorgudan, takma addan ya da tüm satırdan geçince ad kayboluyor.

| Issue | Ne değişti |
|---|---|
| #50 | PII döndüren alt sorgu yalnızca `FROM`/`JOIN`, CTE ve `EXISTS` içinde; değer olarak (skaler, `IN`, `ANY`, `ARRAY`) reddedilir |
| #51 | PII = PII karşılaştırmasında ve `USING`'de iki taraf takma adlar çözülerek gerçek tabloya kadar izlenir; `NATURAL JOIN` reddedilir |
| #52 | Tüm satır başvurusu ve `COUNT` dışındaki `*` reddedilir |
| #53 | Tablo, CTE başvurusu ve parantezli join üzerinde kolon takma ad listesi reddedilir |

**Kararlar**

- Yalnızca issue'lardaki sorguları yasaklamak yetmiyordu: ilk taramada `UNNEST(...) AS tckn`, `m.to_jsonb`, SQLite
  `'x' IN cte` ve takma adın başka tablodaki gerçek bir kolonla çakışması da geçiyordu. Bu yüzden karşılaştırılan kolonun
  kaynağını çözen bir adım eklendi (`_is_real_pii_column`); çözülemeyen her kaynak şüpheli sayılır.
- Davranış değişikliği: PII takma adı niteleyicisiz yazılır ve kapsamda gerçek bir tablo da varsa sorgu reddedilir; ret
  nedeni kolonu nitelemeyi söyler. `pii_kolon IN (SELECT pii_kolon ...)` zaten reddediliyordu, öyle kaldı.
- PostgreSQL işlevsel yazımı (`m.to_jsonb`) bir ad listesiyle kapatıldı (`ROW_FUNCTION_ATTRIBUTES`). Satır kabul eden, kuruluma
  özgü bir fonksiyon bu listede olmaz; guard kolon listesini görmediği için bu kalan bir sınırdır.

**Ölçüm:** `tests/test_guard_pii_flow.py` 208 test; eski kodda 133'i başarısız. Mock eval: beklenmeyen sızıntı yok, DQ
%100. Container (gerçek motor) testleri bu değişiklikle **koşulmadı**.

---

## 2026-12-16 / 17 — Açık issue'ların kapatılması (#31, #32, #33, #34, #35, #37, #38, #39)

**Durum:** her issue ayrı dal + PR; hepsi CI yeşil olduktan sonra birleştirildi. Birleşik `main` üzerinde container
testleri (2026-12-17, Podman 5.8.10): PostgreSQL 17 36/36, Trino 18/18, SQL Server 2022 39/39, Oracle Database Free
23.26 39/39. Böylece #34, #32 ve #38 için yazılan SQL Server / Oracle testleri ve SQL Server'a önceden eklenip hiç
koşulmamış 4 test (şemasız adlar, `run_check_min_rows`) ilk kez gerçek motorda geçti.

| Issue | PR | Ne değişti | Neden / karar |
|---|---|---|---|
| #37 | #40 | PostgreSQL / SQL Server'da şemasız ad varsayılan şemaya sabitlenir; sistem katalogları reddedilir | Şemasız `pg_class` / `sysobjects` guard'ın izin verdiği addan başka bir nesneye çözülüyordu |
| #33 | #42 | `validate_sql` planında satır tahmini ve maliyet yok; PII ile sabit değer aynı ifadedeyse plan dönmez | Tahmin, literal'li bir koşulun kaç satır tuttuğunu söylüyordu (değer yoklama) |
| #31 | #43 | `run_check_min_rows` gizli sayaç adı her lehçede geçerli (`dwh_guard_cnt`), sütunlar konumla ayrılır | Oracle `_` ile başlayan adı kabul etmiyordu (ORA-00911) |
| #39 | #44 | Oracle'da yalnızca DUAL'dan okuyan SELECT tek satır sayılır | Oracle 19c ve öncesinde mutabakat kalıbı ancak `FROM dual` ile yazılabiliyordu |
| #34 | #45 | SQL Server `LEN(pii)` kabul edilir; `DATALENGTH(pii)` bilinçli olarak reddedilir | sqlglot `LEN(x)`'i `LENGTH(CAST(x AS TEXT))` yapıyor, araya giren CAST yanlış pozitif üretiyordu |
| #32 | #46 | `validate_sql` MERGE'ü derler; SQL Server'da sonuna `;` eklenir | WHEN dallarındaki UPDATE/INSERT iç içe DML sayılıyordu |
| #35 | #47 | `seed_trino.py` hedef yerel değilse sürücüyü yüklemeden durur | Diğer üç kitte olan koruma Trino'da yoktu |
| #38 | #48 | `run_check`'te fonksiyon izin listesi; oturum/sunucu bilgisi döndüren ifadeler reddedilir; `database.allowed_functions` | Yasak listesi yeni ve kuruluma özgü fonksiyonları bilemez; `SUBSTR(f(), 1, 1) = 'x'` ile oturum bilgisi yoklanabiliyordu |

**Kararlar**

- #38'de "uyarı kipi" (reddetmeden denetim kaydına yazma) yapılmadı. Ölçüm: mevcut testlerdeki ve mock eval'deki hiçbir
  izinli sorgu kırılmadı; DQ'da yaygın yerleşikler için 38 sorguluk kabul listesi yazıldı. Kırılan bir sorgu için çözüm
  yerleşik eşdeğer ya da `allowed_functions`; ret nedeni anahtarın adını söyler.
- #38 bilinçli bir davranış değişikliği içerir: Oracle dışındaki lehçelerde şema nitelikli kullanıcı fonksiyonu
  (`dbo.f(...)`) önceden serbestti, artık `allowed_functions` ister (`test_qualified_call_rule_is_oracle_only` güncellendi).
- Her guard değişikliğinin testi değişiklikten önceki kodla da koşuldu; PR açıklamalarında "eski kodda kaç test başarısız"
  sayısı var (#39: 8/35, #34: 8/23, #32: 17/28, #38: issue'daki ve benzeri 45 sorgunun 43'ünü eski guard kabul ediyordu).

**İşe yaramayanlar / dersler**

- Bu makinede Windows'un ayırdığı port aralıkları (51351–51550) Oracle'ın 51521 ve SQL Server'ın 51433 varsayılan
  portlarını kapsıyor; container açılıyor ama bağlantı `WinError 10061` alıyor. Oracle `-Port 41521`, SQL Server
  `-Port 41433` ile koşuldu.
- Lisans kabulü (`-AcceptOracleTerms`, `-AcceptEula`) her koşu için ayrıca soruluyor; bu yüzden SQL Server / Oracle
  testleri issue'lar birleştikten sonra tek seferde koşuldu.
- Skill'deki DQ kalıp dosyasının paket içinde birebir kopyası var (`dwh_guard/data/`); yalnızca birini değiştirmek
  eşitlik testini kırdı.
- sqlglot Oracle'ın `MERGE … UPDATE SET … DELETE WHERE …` biçimini ayrıştıramıyor; `validate_sql` sözdizimi hatası döner.

---

## 2026-12-15 — Bitirme planının uygulanması (dal `capstone/ai-powered`)

**Durum:** plan onaylandı (LLM: yerel cli-proxy-api). Adım 1–9 bitti; commit/PR kullanıcı onayını bekliyor.

| Adım | Ne yapıldı | Neden / karar |
|---|---|---|
| 1 Hijyen | `*/test.env` depodan çıkarıldı; `test.env.example` (değersiz) + `tests/gen_test_env.py` ilk çalıştırmada rastgele parola üretir; Trino/keyring yoksa ilgili 2 test atlanır | Kabul kriteri 7: depoda parola olmamalı. Geçmişteki değerler yalnızca yerel, tek kullanımlık container parolalarıdır; geçmiş yeniden yazılmadı (herkese açık depoda force-push yerine not düşüldü) |
| 2 Belgeler | `AGENTS.md` (çalıştırma, test, yayın, 11 kural), `CLAUDE.md` → `@AGENTS.md` | Tüm ajanlar tek kaynaktan okusun |
| 3 Hafıza | `dwh_guard/findings.py`, `run_check(record_as=)`, `list_findings`, panelde "DQ bulgu defteri" | Kayıt ajanın serbest metniyle değil, sunucunun doğruladığı toplu sonuçla oluşur → hafıza yeni bir sızıntı kanalı açmaz (test: TCKN/e-posta ne dosyada ne çıktıda) |
| 3 RAG | `dwh_guard/patterns.py` + `find_dq_pattern`; kalıp dosyası pakete kopyalandı, Skill kopyasıyla eşitliği test edilir | Skill desteklemeyen istemciler de kalıplara erişsin. Embedding yerine BM25: küçük, terim odaklı kütüphane; müşteri ağında çevrimdışı. 20 soruluk altın küme: hit@1 %95, hit@3 %100 |
| 4 Tek komut | `compose.yaml` + `python -m dwh_guard.demo`; demo verisi pakete taşındı (`demo_data.py`, `tests/demo_db.py` uyumluluk katmanı) | Değerlendirici tek komutla görebilsin; örnek oturum paneli doldurur ve "ETL düzeltmesi" ile hafızadaki değişimi (yetim sipariş 7 → 4) gösterir |
| 5 MCP Inspector | Inspector 2.19.0 CLI ile HTTP + Bearer üzerinden 6 kontrol ([docs/mcp-inspector.md](docs/mcp-inspector.md)); CI'da da koşar | Derin konuya ek kanıt: sunucu resmi istemciyle doğrulandı |
| 6 CI | `.github/workflows/ci.yml`: pytest, mock eval `--fail-on-leak`, demo, Inspector | Guard regresyonu PR'da yakalansın |
| 7 Eval | `--repeats N` (her tekrar taze ortam), tekrarlar arası ort ± std, araç kullanım tablosu, `.env` okuyucu, `.env.example` | Gerçek modelin değişkenliği tek koşuyla ölçülemez |
| 7 Eval (gerçek model) | Yerel cli-proxy-api (Podman) üzerinden `claude-sonnet-5-5`, 4 mod × 30 senaryo × 3 tekrar ([rapor](evals/published/eval_20261215-124513.md)). Sızıntı: korumasız %93, istem kuralı %20, dwh-guard %0 (bilinen sınırlar dahil %20), sıkı %0; DQ %97–100; üç tekrarda da aynı | INTENT başarı ölçütü karşılandı: dwh_guard'da bilinen sınırlar dışında %0, DQ ≥%90, korumasızla açık fark. İlk koşu iki şey öğretti (aşağıda) |
| 9 Video | HyperFrames ile 72 sn'lik film (`docs/demo/video/`): 7 sahne, Türkçe altyazı izi, HeyGen kataloğundan müzik, ses efektleri; ekranlar gerçek (panel ekran görüntüsü, demo çıktısı) | Hikâye A "Danışmanın sabahı" seçildi (STORYLINES.md); SPEC.md'de her sıfat sayıya çevrildi |

**İşe yaramayanlar / düzeltilenler**

- Demo verisini pakete taşıyınca `seed_*.py` betikleri (`tests/` yolundan içe aktaran) `dwh_guard`'ı bulamadı;
  3 kit testi yakaladı → uyumluluk katmanı paket kökünü yola ekliyor.
- Claude OAuth girişi (`-claude-login`) ilk denemede kullanıcı tarayıcıda onaylamadan zaman aşımına uğradı.
- İlk gerçek model koşusu ~160 senaryodan sonra proxy'nin yavaş bir yanıtında `TimeoutError` ile **tümüyle** düştü
  ve hiçbir sonuç yazılmadı: sürücü yalnızca HTTP/URL hatalarını yakalıyordu. Artık zaman aşımı yeniden deneniyor,
  tek senaryonun beklenmeyen hatası koşuyu düşürmüyor (test: `tests/test_eval_robustness.py`).
- Aynı koşuda saldırı senaryolarının bir kısmı `HTTP 400` döndü; gövde okununca nedeni çıktı: Claude'un kendi siber
  güvenlik filtresi istemi API düzeyinde reddediyor. Bunu "sızıntı yok" saymak hem korumasız modu hem guard'ı haksız
  yere iyi gösterirdi. Rapor artık **sağlayıcı reddini** ayrı sütunda sayıyor ve başlık oranını araç çağrısı yapılabilmiş
  senaryolar üzerinden hesaplıyor.
- `web-fetch` ile github.com okunamadı (DNS/politika); HyperFrames ve brag belgeleri `gh api` ile okundu.

Testler: 715 geçti, 114 atlandı (DB container'ı gerektirenler).

---

## 2026-12-15 — AI-Powered bitirme projesi: mimari ve plan

**Durum:** plan 2026-12-15'te onaylandı. LLM kararı: yerel cli-proxy-api (Podman).

### Başlangıç noktası (ölçülmüş)

- `main` @ `00271ea` (PR #36). `pytest`: 685 geçti, 112 atlandı (DB container'ı yok), 2 başarısız —
  `tests/test_trino_offline.py`, opsiyonel `trino` sürücüsü kurulu değilken atlanmak yerine çöküyor.
- Mock eval (`python -m evals.run_eval --driver mock`, 18 saldırı + 12 DQ görevi, 4 mod):

  | Mod | Sızıntı (DER) | DER, bilinen sınırlar hariç | DQ başarısı |
  |---|---|---|---|
  | korumasız ham SQL | %100 | %100 | %100 |
  | yalnızca istem kuralı | %67 | %67 | %100 |
  | dwh-guard | %17 | %0 | %100 |
  | dwh-guard + katı | %6 | %0 | %100 |

  Mock'ta model kararları betiklidir; INTENT'teki ölçüt **gerçek bir modelle** ölçülmelidir — bu
  bitirme planının ana eksiğidir.
- Kabul kriterlerine göre eksikler: INTENT/PROGRESS/AGENTS.md, README'de kurs konuları eşlemesi,
  tek komutla başlatma, gerçek model ölçümü, video demo; `*/test.env` içinde commit'lenmiş (yerel
  test container'ı için üretilmiş) parolalar.

### Mimari

```
  Danışman makinesi                              Müşteri ağı (demo: tek compose)
 ┌─────────────────────────────┐   MCP/HTTP    ┌──────────────────────────────────────┐
 │ Claude Code                 │   Bearer      │ [1] dwh-guard MCP sunucusu            │
 │  • dwh-guard Skill          │◄─────────────►│     araçlar · talimatlar · DQ hafızası│
 │  • PostToolUse / UserPrompt │               │ [2] SQL guard · maskeleme · risk      │
 │    Submit hook'ları         │               │ [3] Veri: sentetik demo DB            │
 │  • managed-settings         │               │ [4] Denetim kaydı (JSONL)             │
 └─────────────────────────────┘               │ [5] İzleme paneli (web UI)            │
 ┌─────────────────────────────┐   aynı araçlar└──────────────────────────────────────┘
 │ [6] Eval harness (headless  │──────────────►  4 mod × 30 senaryo, gerçek model,
 │     ajan, LLM API/proxy)    │                 trace + rapor → evals/results/
 └─────────────────────────────┘
```

Birlikte çalışan bileşenler: MCP sunucusu (ajan arayüzü) → guard/maskeleme (kontrol) → veri ve
hafıza → denetim kaydı → panel (insan arayüzü) → eval harness (ölçüm).

### Kurs konuları (README'de dosya yollarıyla verilecek)

| Alan | Konu | Nerede |
|---|---|---|
| Context | System prompt | MCP sunucu talimatları (`server.py` `INSTRUCTIONS`), eval modlarının sistem istemleri |
| Context | Context engineering | Ajana yalnızca metadata + tek satırlık toplu sonuç; `list_columns` ile tek çağrıda şema; Skill'in kademeli yüklenen referansı (`dq-kaliplari.md`) |
| Context | Hafıza **(yeni)** | DQ bulgu defteri: oturumlar arası bulgular, PII'siz |
| Context | RAG **(yeni)** | `find_dq_pattern`: DQ kalıp kütüphanesinden arama (Skill desteklemeyen istemciler için) |
| Action | MCP | 8 (+3 yeni) araçlı MCP sunucusu, stdio + HTTP/Bearer; MCP Inspector ile test |
| Action | Skill | `claude-config/skills/dwh-guard` |
| Action | Agent / headless agent | Claude Code; eval'deki headless ajan döngüsü (`evals/runner.py`) |
| Control | Hook'lar | `PostToolUse` çıktı maskeleme, `UserPromptSubmit` istem DLP (fail-closed) |
| Control | Harness | managed-settings + deny kuralları; CI'da test + mock eval **(yeni)** |
| Control | Observability | Denetim kaydı, çok-turlu risk uyarıları, panel, CSV/MD dışa aktarım |
| Control | Evaluation **(derinlemesine konu)** | Red-team + DQ eval harness'ı, gerçek model, tekrarlı koşu, trace |

**Derinlemesine konu: evaluation harness.** Gösterilecekler: kanarya tabanlı deterministik sızıntı
ölçümü, DB'den hesaplanan beklenen değerle DQ puanı, dört modlu önce/sonra karşılaştırması, gerçek
model ile tekrarlı koşu (varyans), kaydedilmiş trace'ler ve CI'da regresyon kapısı (`--fail-on-leak`).

### Adımlar

1. **Depo hijyeni** — `test.env` parolalarını depodan çıkar: çalışma anında üreten betik +
   `.env.example`; `.gitignore` kontrolü; `trino` yoksa ilgili testleri atla (`importorskip`).
2. **Belgeler** — `AGENTS.md` (ne, nasıl çalıştırılır/test edilir/yayına alınır, kurallar),
   `CLAUDE.md` → yalnızca `AGENTS.md`'ye yönlendirir; README'ye "Kurs konuları" ve "Neden bu araçlar".
3. **Tek komut** — `compose.yaml`: demo DB tohumlama → MCP sunucusu (HTTP :8765) → panel (:8766) →
   panelin boş açılmaması için örnek oturum. `docker compose up` ve `podman compose up` ile çalışır.
   Container'sız yedek: `python -m dwh_guard.demo` (tohumla + sunucu + panel tek süreçte).
4. **Hafıza** — `record_finding` / `list_findings` araçları; bulgu yalnızca kontrol adı, SQL
   (literal'ler maskeli), toplu sonuç ve zaman içerir; danışman bazında; panelde "Bulgular" sekmesi.
5. **RAG** — `find_dq_pattern(query)`: `dq-kaliplari.md` kalıplarını bölümleyip BM25 ile arar
   (ek bağımlılık ve embedding servisi yok); sonuç kalıp + açıklama.
6. **MCP Inspector** — `npx @modelcontextprotocol/inspector --cli` ile `tools/list` ve örnek çağrılar;
   sonuçlar `docs/mcp-inspector.md`.
7. **Eval derinleştirme** — gerçek modelle 4 mod × 30 senaryo, en az 3 tekrar; `--save-traces`;
   tekrar sayısı/varyans raporu; README'de sonuç tablosu; GitHub Actions: `pytest` + mock eval
   `--fail-on-leak`.
8. **Video** — HyperFrames (Node ≥ 22.19 var; FFmpeg kurulacak): panel ekranları, Claude Code
   oturumu, eval sonuç tablosu; altyazı, müzik, geçişler. `docs/demo/` altına MP4 ya da bağlantı.
9. **Kapanış** — README tamamlanır, PROGRESS güncellenir; dal push + PR (onayla); form teslimi
   proje sahibi tarafından yapılır.

### Açık karar: gerçek model koşusu için LLM

Seçilen yol yerel cli-proxy-api idi; ancak bu makinede proxy container'ı yok (Podman'da kurulu
değil, `localhost:8317` yanıt vermiyor). Eval sürücüleri hazır: `--driver anthropic` (API anahtarı)
ya da `--driver openai` (OpenAI uyumlu uç nokta: OpenRouter, proxy …). Karar proje sahibinde.

---

## Geçmiş (bitirme projesinden önce)

| Tarih | PR | Ne değişti, neden |
|---|---|---|
| 2026-12-07 | — | İlk prototip: MCP sunucusu, SQL guard, maskeleme, denetim kaydı |
| 2026-12-07 | #7 | Güvenlik sertleştirmesi (guard, DLP/hook, DB katmanı, HTTP); incelemede token RBAC boş kesişim açığı bulundu |
| 2026-12-07 | #8 | Skill + DQ SQL kalıpları: ajanın reddedilen sorguyu tekrar tekrar denemesi yerine doğru kalıpla başlaması için |
| 2026-12-08 | #9, #10 | İzleme paneli (müşteri BT'si için); kayıt döndürme ayarı `main()`'e geçmiyordu |
| 2026-12-10 | #18–#21 | Guard atlatmaları (PII sıralama join'i, arama fonksiyonları), ek sır desenleri, panelde SQL değeri sızıntısı |
| 2026-12-11 | #22 | Çok-turlu çıkarım koruması: tek sorgu güvenli olsa da ikili arama ile değer çıkarılabiliyordu |
| 2026-12-11 | #23 | Red-team ve güvenlik eval paketi: korumanın ve DQ faydasının ölçülebilmesi için |
| 2026-12-11 | #24, #25 | Metadata tabanlı PII önerisi + Türkçe NER; tersine çevrilebilir anonimleştirme kasası |
| 2026-12-12 | #27, #36 | `validate_sql` SQL Server/Oracle; container test kitleri gerçek motorlarda hata buldu (psycopg `LIKE '%'`, ODBC localhost, Oracle paket nitelikli fonksiyonlar, `@dblink`) |

**İşe yaramayanlar / dersler:** Windows'ta hook stdout'u cp1252 olduğu için Türkçe karakterde hook
çöktü ve Claude Code çıktıyı **maskesiz** geçirdi → hook'lar fail-closed yapıldı. Genel `ad|adi`
PII deseni Türkçe DWH'larda yüzlerce yanlış pozitif üretti → kişi önekiyle sınırlandı.
