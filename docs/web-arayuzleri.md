# Web arayüzleri ve erişimler

Danışman erişimleri, yönetim uygulaması, danışman çalışma alanı ve müşteri BT'sinin izleme paneli. Kısa tanıtım: [README](../README.md).

- [Birden çok veritabanı ve danışman erişimleri](#birden-çok-veritabanı-ve-danışman-erişimleri)
- [Yönetim uygulaması (web)](#yönetim-uygulaması-web)
- [Danışman çalışma alanı (web)](#danışman-çalışma-alanı-web)
- [İzleme paneli (denetim kaydı)](#izleme-paneli-denetim-kaydı)

## Birden çok veritabanı ve danışman erişimleri

Tek veritabanlı config'ler (`database:`) değişmeden çalışır. Birden çok veritabanı için onun yerine `connections:` yazılır:

```yaml
connections:
  - name: satis_dwh
    database: {url: "postgresql+psycopg://dwh-db:5432/dwh", allowed_schemas: [dwh], default_schema: dwh,
               credentials: {keyring_service: dwh-guard-satis, username: ai_readonly}}
  - name: finans
    database: {url: "${FINANS_DB_URL}", allowed_schemas: [fin]}
    pii: {columns: [fin.cari.unvan]}        # ortak pii kurallarına EKLENİR
http:
  tokens:
    - label: danisman-1
      token_sha256: "<özet>"                # python -m dwh_guard.access
      expires: 2027-03-31                   # son geçerli gün
      connections: {satis_dwh: [dwh]}       # finans'ı görmez
    - label: danisman-2
      token: ${DWH_GUARD_TOKEN_2}
      connections: {satis_dwh: hepsi, finans: [fin]}
```

- **Araçlar:** ajan `list_connections` ile yetkili olduğu bağlantıları görür, araçlara `connection="ad"` verir. Tek bağlantısı
  olan danışman adı boş bırakabilir. Bir sorgu iki bağlantıya birden dokunamaz.
- **Yalıtım:** her bağlantının şemaları, kişisel veri kuralları, önbelleği ve bulgu geçmişi ayrıdır. Danışman, yetkisi olmayan
  bağlantının adını görmez: "yetkiniz yok" ile "böyle bir bağlantı yok" aynı yanıttır. `connections` yazılmamış token
  çoklu kurulumda hatadır.
- **Ortak olan:** maskeleme, k-anonimlik, sınırlar ve risk ayarları. Risk penceresi de danışman başına tektir; bağlantı
  değiştirmek sınırı katlamaz.
- **Bozuk bağlantı** (ör. parola kaydı yok) ilk kullanımda hata verir ve `connection_error` olarak kaydedilir; diğerleri çalışır.
- **Token özeti ve süresi** tek veritabanlı kurulumda da kullanılabilir. `python -m dwh_guard.access` yeni token'ı bir kez
  yazar, config'e yalnızca özetini koyarsınız. Süresi dolan token MCP'de ve web'de reddedilir, açık oturumu da kapanır.
  Elle uydurulmuş kısa bir token'ın özeti tahmin edilebilir; bu yüzden token'ı komuta ürettirin.
- **Tekten çokluya geçerken** eski bulgular bağlantı adı taşımadığından danışmana görünmez, izleme panelinde görünmeye devam eder.

## Yönetim uygulaması (web)

Bağlantı eklemeyi ve danışman erişimi vermeyi/iptal etmeyi config dosyasını elle düzenlemeden yapar. **Varsayılan kapalıdır**, ayrı
süreçtir, ayrı girişi vardır ve yalnızca çalıştığı makineden (`127.0.0.1`) açılır; dinlenen adres değiştirilemez.

```yaml
admin:                         # çoklu kurulum ister: database: yerine connections: (boş da olabilir)
  enabled: true
  tokens:
    - {label: yonetici-1, token_sha256: "<özet>"}      # python -m dwh_guard.access; danışman ve panel token'larından farklı
  file: connections.json       # yönetimin yazdığı dosya; göreli yol config'in klasörüne göredir
```

```powershell
python -m dwh_guard.admin --config config.yaml
```

Uzaktan kullanmak için SSH tüneli açın, sonra kendi tarayıcınızda `http://127.0.0.1:8767/` adresine gidin:

```powershell
ssh -L 8767:127.0.0.1:8767 kullanici@dwh-guard-sunucusu
```

| Sayfa | İçerik |
|---|---|
| Bağlantılar | Bağlantıların durumu, şemaları, son güvenlik denetimi ve danışman sayısı; "Denetle", "Tümünü denetle"; son 20 değişiklik |
| Yeni bağlantı | Dört adım: bağlantı bilgileri, şemalar, kişisel veri kolonları, yetki denetimi. Düzenleme ve kaldırma da buradadır |
| Danışman erişimleri | Kim, hangi bağlantının hangi şemalarına, ne zamana kadar erişir; yeni token (bir kez gösterilir), iptal |

- **Değiştirebildikleri:** bağlantılar, şemalar, EK kişisel veri kolonları ve erişimler. Maskeleme, k-anonimlik, sınırlar, risk
  eşikleri ve ortak `pii` kuralları burada yoktur; kolon adına göre işaretlenen kolonun koruması kaldırılamaz. config.yaml'daki
  bağlantı ve erişimler listede görünür ama yalnızca dosyadan değişir; aynı adda config.yaml geçerlidir.
- **Parola hiçbir ekrana yazılmaz.** Ekran kayıt adını ve sunucuda çalıştırılacak komutu gösterir:
  `python -m keyring set dwh-guard-crm ai_readonly`. Yalnızca `dwh-guard-` ile başlayan kasa kayıtları ve `DWH_DB_PASSWORD_` ile
  başlayan, config.yaml'da geçmeyen ortam değişkenleri kullanılabilir. Bir kayıt, bağlantının ilk kaydedildiği sunucuya bağlanır; başka bir sunucu adresiyle
  kullanılamaz, bağlantı silinse de bu eşleme kalır. Sunucunun adresi değiştiyse yeni kayıt açın.
- **Yetki denetimi** yalnızca katalog okur, veritabanına deneme amaçlı bir şey yazmaz. Yazma yetkisi (doğrudan, rolden ya da
  PUBLIC'ten) bulunursa bağlantı **kaydedilmez**. Okunabilen kişisel veri kolonu, fazladan şema, şifresiz bağlantı ve
  belirlenemeyen maddeler uyarıdır; "Uyarıyla kaydet" bunu değişiklik kaydına yazar. Sunucu kaydederken denetimi yeniden yapar.

  | Motor | Yazma yetkisi | Kişisel veri kolonunu okuma |
  |---|---|---|
  | PostgreSQL | kesin; sahibinin yetkisiyle çalışan fonksiyon çağrılabiliyorsa ya da bir sistem fonksiyonuna ayrıca yetki verilmişse "belirlenemedi" | kolon düzeyinde kesin; sunucu dosyalarını okuyabilen rolde (`pg_read_server_files`) "belirlenemedi" |
  | SQL Server | kesin (başka kullanıcıya bürünme ve role üye ekleme yetkisi de yazma sayılır); çalıştırılabilir yordam, tanınmayan yetki ya da aynı sunucuda başka bir veritabanına erişim varsa "belirlenemedi" | kolon düzeyinde kesin |
  | Oracle | kesin; çalıştırılabilir paket, etkin olmayan rol ya da başka kullanıcı adına bağlanma (proxy) yetkisi varsa "belirlenemedi" | tablo düzeyinde (Oracle'da kolon SELECT yetkisi yoktur) |
  | Trino | "belirlenemedi": erişim kuralları katalogda görünmez, Trino yöneticisiyle doğrulayın | "belirlenemedi" |

  SQL Server bağlantısı yönetimden eklenirken ODBC Driver 18 gerekir (şifreleme varsayılan olarak açıktır). Driver 17 yalnızca
  config.yaml'daki bağlantılarda kullanılabilir.

- **Buradan eklenemeyenler:** özel sertifika otoritesi, HTTPS'siz Trino, birden çok katalog gibi sürücü ayarları isteyen bağlantılar
  config.yaml'a yazılır.
- **Yeniden başlatma gerekmez:** MCP sunucusu dosyayı izler. İptal edilen erişim bir sonraki istekte geçmez, açık oturumu kapanır.
  Dosya bozulursa yalnızca ondan gelen bağlantı ve erişimler kapanır (`managed_config_error`); config.yaml'dakiler çalışır. Parola
  değişirse MCP sunucusunu yeniden başlatın.
- **Kayıt:** her değişiklik dosyadan önce `admin_audit.jsonl`'ye (denetim kaydının klasörü) yazılır; yazılamıyorsa değişiklik
  yapılmaz. Token yalnızca oluşturulduğu yanıtta bulunur, dosyada SHA-256 özeti durur. Dosyada sunucu adları vardır; depoya koymayın.
- **Kurulum:** yönetimi MCP sunucusuyla aynı işletim sistemi kullanıcısıyla çalıştırın (parola kasası kullanıcıya özeldir) ve
  config'in istediği ortam değişkenlerini ona da verin. Container içinde açılan yönetim dışarıdan görünmez; container kurulumunda
  onu makinenin kendisinde çalıştırın, config klasörünü (dosyayı değil) container'a bağlayın ve parola için ortam değişkeni kullanın.

## Danışman çalışma alanı (web)

Danışman, yapay zekâ ajanı kullanmadan da tarayıcıdan keşif ve veri kalitesi kontrolü yapabilir. Varsayılan **kapalıdır**;
config'e eklenince MCP sunucusunun adresinde açılır (`/mcp` dışındaki yollar), ayrı süreç gerekmez:

```yaml
workspace:
  enabled: true        # yalnızca --transport http ile; danışman http.tokens'taki kendi token'ıyla girer
```

| Sayfa | İçerik |
|---|---|
| Keşif | Tablo ve kolon araması, kolonların tipi ve kişisel veri işareti, view tanımı; istenince bütün kolonların boş oranı (DB kullanıcısının kişisel veri kolonuna yetkisi yoksa o kolonlar atlanır), seçilen kolonun profili ve değer dağılımı |
| Kontrol | `run_check` ile tek satırlık toplu sonuç ya da "Yalnızca denetle" ile çalıştırmadan derleme. Reddedilen sorguda neden ve o kolonla yapılabilecekler. Bulgu adı verilirse önceki ölçümle fark. Hazır SQL kalıpları |
| Bulgular | İzinli şemalardaki bulguların geçmişi, CSV ve rapor. "Kontrolde aç" sorguyu editöre koyar; defter değerleri `?` olarak sakladığından danışman onları doldurur |

- **Aynı hat:** arayüzün kendi SQL'i yoktur; her istek ajanın kullandığı araç işlevinden geçer. Risk kısıtlaması, SQL Guard,
  maskeleme, k-anonimlik, şema yetkisi ve denetim kaydı aynıdır. Risk penceresi danışman etiketine göredir: web ve ajan
  kullanımı aynı sınırı tüketir.
- **Bağlantı seçimi:** birden çok bağlantıya yetkili danışman sol menüden seçer; keşif, kontrol ve bulgular seçilene göredir.
- **Kayıt:** çağrılar `audit.jsonl`'de `"source": "web"` (ajan: `"ajan"`) taşır; panelde "Kaynak" filtresiyle ayrılır.
  Tablo ve bulgu listelerinin kendisi kayda yazılmaz, yalnızca sayısı yazılır.
- **Oturum ve güvenlik başlıkları** izleme paneliyle aynıdır ([Güvenlik sınırları](#izleme-paneli-denetim-kaydı)); oturumlar
  birbirinin yerine geçmez. Sunucu ağa açıksa TLS kullanın, `http.allowed_hosts`'u doldurun.
- Sunucu tek süreçtir: tarayıcı oturumları bellektedir ve yeniden başlatınca kapanır.

## İzleme paneli (denetim kaydı)

Müşteri BT'si ya da proje yöneticisi, danışmanların dwh-guard'ı nasıl kullandığını bir web panelinden
izleyebilir. Panel ayrı bir süreçtir, **yalnızca denetim kaydını ve DQ bulgu defterini okur** ve yeni bir platform (Grafana, Loki,
veritabanı vb.) gerektirmez.

Dört sayfası vardır; telefonda da kullanılabilir:

| Sayfa | İçerik |
|---|---|
| Genel bakış | "İlgilenmeniz gerekenler" (risk uyarısı, bir adresten 3 ya da daha çok başarısız giriş, zayıf koruma ayarı, okunamayan kayıt), çağrı/ret/hata/maskelenen sayıları, zaman grafiği, danışmanlar; açılır bölümlerde araç dağılımı ile ret ve hata nedenleri. 30 saniyede bir yenilenebilir. |
| Olaylar | Her çağrı, ret, risk uyarısı ve başarısız giriş. Metin araması; danışman, kaynak (ajan / web), bağlantı (çoklu kurulumda), araç, durum ve zaman filtresi; sayfalama; seçilen olayın ayrıntısı. |
| Bulgular | Danışmanların kaydettiği toplu kontrol sonuçları: son ölçüm, önceki ölçüme göre değişim, ölçüm grafiği. "Kötüleşen / iyileşen" filtresi alan adına bakar: hata, boş, tekrar, yetim gibi sayıların artması kötüleşmedir; yönü adından anlaşılmayan alan renksiz kalır. |
| Koruma durumu | Config'teki ve yönetim uygulamasından gelen koruma ayarlarının ve danışman erişimlerinin (bağlantı, şema, bitiş tarihi) salt okunur özeti. Token değerleri hiçbir biçimde gösterilmez; ayarlar buradan değiştirilemez. |

Döndürülmüş kayıt dosyaları (`audit.jsonl.1`, `.2`, …) da okunur.

Seçili filtrenin sonucu **CSV** (Excel'in formül olarak çalıştırmaması için `=`, `+`, `-`, `@` ile başlayan hücrelerin
başına `'` eklenir) ya da müşteri güvenlik/KVKK ekibine verilebilecek bir **Markdown raporu** olarak indirilebilir.
İndirilen içerik panelde görünenle aynı temizlenmiş veridir. Her dışa aktarım `panel_audit.jsonl`'ye `panel_export`
olarak yazılır; arama metni yazılmaz.

**Açma**

1. Config'e ayrı bir admin token'ı ekleyin (danışman token'larından farklı olmalı, en az 16 karakter):
   ```yaml
   panel:
     tokens:
       - label: musteri-bt
         token_sha256: "<özet>"        # python -m dwh_guard.access; ya da token: ${DWH_GUARD_PANEL_TOKEN}
   ```
2. Paneli dwh-guard'ın çalıştığı makinede başlatın. Panel varsayılan olarak yalnızca `127.0.0.1:8766` adresini dinler:
   ```
   python -m dwh_guard.panel --config config.yaml
   ```
3. Tarayıcıda `http://127.0.0.1:8766/` adresini açıp giriş sayfasına admin token'ını yazın. Oturum bir saat
   kullanılmazsa, en geç 8 saat sonra ya da "Çıkış yap" ile kapanır.

Betikler giriş yapmadan `Authorization: Bearer <token>` (ya da Basic, parola = token) başlığıyla okuyabilir:

| İstek | Parametreler |
|---|---|
| `GET /api/summary` | `range` (`1h`, `24h`, `7d`, `30d`, `all`), `since`, `until`, `client`, `tool`, `source` (`ajan`, `web`), `status` (`ok`, `rejected`, `error`, `auth`, `risk`), `q` |
| `GET /api/events` | aynı filtreler; `page`, `limit` (en çok 200) |
| `GET /api/export` | aynı filtreler; `format=csv` ya da `md` |
| `GET /api/findings`, `GET /api/findings/export` | `q`, `trend` (`kotulesen`, `iyilesen`); dışa aktarımda `format=csv` ya da `md` |
| `GET /api/protection` | yok |

Paneli başka bir makineden açmak gerekiyorsa `--host 0.0.0.0 --ssl-certfile … --ssl-keyfile …` ile TLS açın ve
`panel.allowed_hosts` listesini doldurun. Panel portunu firewall'da yalnızca yönetim segmentine açın,
**danışman VPN segmentine açmayın**. Container ile çalıştırmak için aynı imajı
`--entrypoint python … -m dwh_guard.panel --config /etc/dwh-guard/config.yaml --host 0.0.0.0` ile başlatın ve
denetim kaydı klasörünü iki container'a da bağlayın (panele salt-okunur). Bu durumda panelin kendi kaydı için
`panel.audit_path`'i yazılabilir ayrı bir volume'a verin; verilmezse panel çalışır ama girişleri ve başarısız
denemeleri kaydedemez (stderr'e bir kez uyarı yazar). İmajın sağlık kontrolü 8765'e bakar; panel container'ına
`--health-cmd "python -m dwh_guard.healthcheck 8766"` ekleyin.

**Güvenlik sınırları**

| Konu | Davranış |
|---|---|
| Veri kaynağı | Yalnızca `audit.path`, döndürülmüş kopyaları ve bulgu defteri (`findings.path`, varsayılan: denetim kaydının klasöründe `findings.jsonl`) okunur. Bulgu defteri başka bir klasördeyse panele o klasör için de okuma yetkisi verin; ikisini birlikte yedekleyin. Panel veritabanına bağlanmaz; `database` bölümünden yalnızca SQL lehçesini okur (`sqlglot_dialect` ya da URL şeması, URL genişletilmeden). DB parolası ya da keyring gerekmez. |
| Yetki | `/health` ile giriş sayfasının veri içermeyen dosyaları dışındaki her yol oturum ya da admin token'ı ister. `http.tokens` ve `admin.tokens` içindeki token'lar reddedilir; iki listede aynı token varsa panel başlamaz. |
| Oturum | Token tarayıcıda saklanmaz. Giriş, tahmin edilemez bir oturum numarasını `HttpOnly`, `SameSite=Strict` (TLS'de ayrıca `Secure`, `__Host-`) çereziyle verir; sunucu bellekte yalnızca özetini tutar, yeniden başlatınca bütün oturumlar kapanır. Durum değiştiren istekler `Origin` başlığı panelin kendi adresi değilse reddedilir. TLS'i önündeki bir ters vekil sonlandırıyorsa vekil `X-Forwarded-Proto` göndermelidir (yalnızca aynı makinedeki vekile güvenilir). |
| Kaba kuvvet | IP başına başarısız deneme sınırı uygulanır (`panel.auth_rate_limit`, varsayılan 5 / 300 sn); açık oturumlar etkilenmez. Girişler, başarısız denemeler ve her sayfa açılışı (`panel_view`) ayrı bir kayıt dosyasına, `panel_audit.jsonl`'ye yazılır. |
| Gösterilen içerik | Denetim kaydındaki `result` alanı **hiç gösterilmez**. Bulgu defterinden, danışmanın `record_as` ile kaydettiği tek satırlık toplu sonuçlar gösterilir. SQL metnindeki tüm literal'ler `?` ile, yorumlar `/*…*/` ile değiştirilir; ardından `masking.py` uygulanır. Böylece reddedilmiş bir `WHERE tckn = '…'` sorgusu panelde `tckn = ?` olarak görünür. Red/hata nedenleri, `purpose` alanı ve client etiketleri `masking.py` ile maskelenir; tırnak içindeki tanımlayıcı olmayan değerler ve 4 haneden uzun sayılar gizlenir. Aynı kaydın SQL'indeki değerler, red/hata nedeninde ve `purpose`'ta geçse de `?` olur (DB hata mesajları ve bazı guard mesajları değeri geri yazar, ör. `Cannot cast 'Ayse'`). SQL, config'teki lehçeyle ayrıştırılır (MySQL/BigQuery'de çift tırnak metin değeridir); boşluk gibi tanımlayıcıda olmayan karakter içeren tırnaklı adlar da gizlenir. Yalnızca bilinen alanlar gösterilir (beyaz liste). Arama da bu temizlenmiş metinde yapılır: ekranda görünmeyen bir değer aranarak kayıtta geçip geçmediği öğrenilemez. |
| Tarayıcı | Sayfa tüm metni `textContent` ile yazar (kayıttaki HTML çalışmaz). Harici kaynak ya da CDN kullanılmaz. Sıkı CSP, `X-Frame-Options: DENY` ve `Cache-Control: no-store` başlıkları gönderilir. |

Sınırlar: SQL'de geçmeyen, tırnak içindeki düz bir kelime (ör. bir DB hata mesajındaki `'Ahmet'`) tanımlayıcıdan
ayırt edilemez ve görünür kalabilir; `sanitize_error` SQL'de olmayan tırnaklı değerleri zaten gizler. Lehçe
belirlenemezse (URL `${...}` ve `sqlglot_dialect` yoksa) çift tırnaklı tek kelime tanımlayıcı sayılır; panel için
`database.sqlglot_dialect` vermeniz önerilir. Başarısız girişte token tanınmadığı için kimin denediği
bilinemez; panel yalnızca adresi gösterir. Süresi dolmuş doğru token bunun dışındadır: danışmanın etiketi yazılır.
