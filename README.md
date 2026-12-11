# dwh-guard — Yapay zeka ajanları için korumalı veri ambarı erişimi (prototip)

Müşteri ağında çalışan bir **MCP sunucusu**. Claude Code (CLI ya da Desktop'taki Code sekmesi)
müşteri veritabanına doğrudan değil, yalnızca bu sunucu üzerinden erişir. Sunucu ajana
**metadata, profil istatistikleri ve tek satırlık toplu kontrol sonuçları** döndürür; ham satır,
kişisel veri ya da DB'den gelen serbest metin dönmez.

```
 MÜŞTERİ AĞI                                         DANIŞMAN BİLGİSAYARI
┌───────────────────────────────────────┐  HTTPS    ┌──────────────────────────────────┐
│ dwh-guard (bu proje)                  │◄──────────│ Claude Code / Desktop Code sekmesi│
│  • DB şifresi yalnızca burada         │  Bearer   │  • managed-settings: yalnızca     │
│  • SQL guard (yalnızca toplu sonuç)   │  token    │    dwh-guard izinli, DB CLI yasak │
│  • PII kolon kuralları + k-anonimlik  │           │  • PostToolUse maskeleme hook'u   │
│  • çıkış maskeleme (TCKN/IBAN/e-posta)│           └───────────────┬──────────────────┘
│  • denetim kaydı (JSONL, kim/ne/sonuç)│                           │ yalnızca araç çıktıları
└──────────────────┬────────────────────┘                           ▼
                   ▼ salt-okunur kullanıcı                     Anthropic (Team)
             Müşteri DWH
```
<img width="1873" height="850" alt="image" src="https://github.com/user-attachments/assets/d7768e76-f6f1-4ea7-a42a-bc81093cf65f" />

## Savunma katmanları — hangisi gerçek sınır?

| # | Katman | Nerede | Not |
|---|---|---|---|
| 1 | **Ağ**: danışman makinesi DB'ye erişemez, yalnızca dwh-guard'a | Müşteri firewall | **Asıl sınır** |
| 2 | **DB yetkisi**: salt-okunur kullanıcı; mümkünse PII kolonlarına GRANT yok / maskeli view | Müşteri DB | **Asıl sınır** |
| 3 | SQL guard: yalnızca tek satırlık toplu SELECT, PII kullanım kuralları | dwh-guard | Güçlü ama ayrıştırıcıya dayalı |
| 4 | Çıkış maskeleme + serbest metin gizleme + hata mesajı temizleme | dwh-guard | Son savunma hattı |
| 5 | Denetim kaydı + izleme paneli | dwh-guard | Müşteriye rapor; panel ayrı admin token'ıyla açılır |
| 6 | managed-settings, deny kuralları, hook | Danışman makinesi | Yardımcı; **güvenlik sınırı değil** (Windows'ta sandbox yok) |

## Araçlar

| Araç | Ne döner |
|---|---|
| `list_schemas`, `list_tables` | İzinli şemalar, tablo/view adları |
| `describe_table` | Kolon adı/tipi/nullable, **pii bayrağı**, PK, FK |
| `list_columns` | Şemadaki tüm tabloların kolonları tek çağrıda (tablo, kolon, tip, pii); `contains`, `only_pii`, `limit` filtreleri. Büyük DWH'larda ajanın tablo tablo gezmesini önler |
| `get_view_definition` | View SQL'i (maskelenmiş) |
| `profile_column` | Satır/dolu/farklı değer sayısı, NULL oranı; metinde uzunluklar; PII olmayan sayı/tarihte min/max/ortalama |
| `value_distribution` | PII olmayan, düşük kardinaliteli kolonda en sık değerler; **k-anonimlik** (k'dan az satırlı gruplar gizlenir) |
| `run_check(sql, purpose)` | Ajanın yazdığı kontrol SQL'inin **tek satırlık toplu** sonucu |
| `validate_sql(sql)` | SQL'i **çalıştırmadan** derler (EXPLAIN): tablo/kolon var mı, run_check'e uygun mu |

### `run_check` kuralları

- Tek ifade, yalnızca `SELECT`. DML, DDL, `SELECT INTO`, `VALUES`, `WITH RECURSIVE`, Iceberg metadata tabloları (`$files`, `$manifests` …) ve tehlikeli / karakter-kodlama fonksiyonları (`pg_read_file`, `xp_*`, `dblink`, `ascii`, `codepoint`, `to_hex` …) yasak. Metni karakter indeksine çeviren arama fonksiyonları (`instr`, `strpos`, `position`, `locate`, `charindex`, `patindex`, `find_in_set`, `regexp_instr`, `regexp_position`) da yasaktır; PII olmayan kolonda biçim kontrolü için `LIKE` kullanın.
- En dış SELECT'te `GROUP BY`, `HAVING`, `*`, `OVER()` ve `UNION` kullanılamaz. İç SELECT/CTE projeksiyonlarında da `*` yasaktır (PII takibini korur). Her kolon `COUNT/SUM/AVG/MIN/MAX/STDDEV/VARIANCE` içinde olmalı. Böylece sonuç hep tek satırdır. Gruplu mantık CTE içinde kurulur.
- `FROM` içeren bir SELECT'te (skaler alt sorgular dahil) projeksiyonda en az bir toplama fonksiyonu bulunmalı; `SELECT 1 FROM t` guard aşamasında reddedilir.
- **PII kolonları** yalnızca şu biçimlerde kullanılabilir:
  - `COUNT(...)`, `COUNT(DISTINCT ...)`
  - `IS [NOT] NULL`
  - `pii_kolon = pii_kolon` ya da `pii_kolon <> pii_kolon` join'i
  - `GROUP BY`, `PARTITION BY`, `LENGTH()`
  - iç sorgu projeksiyonu

  Bunlar yasaktır:
  - literal ile karşılaştırma, `LIKE`/`IN`, fonksiyona sarma, `MIN/MAX`, `ORDER BY`
  - iki PII kolonu arasında sıralama karşılaştırması (`<`, `<=`, `>`, `>=`): self-join ile bir kişinin sırası çıkarılabilir
  - PII olmayan kolonla join
  - PII adlı alias'a hesaplanmış değer verme
  - PII içeren sorguda `UNION`

  Bu sonuncular "bu TCKN tabloda var mı?" türü üyelik testlerini engellemek içindir.
- Sonuçta DB'den gelen **metin** `[METİN GİZLENDİ]` olur. Sayılar, tarihler ve SQL'de ajanın kendi yazdığı literal'ler (`'OK'`/`'HATA'`) döner.

Örnek: TCKN tekrar kontrolü → `{"tekrar_eden_tckn": 10}`
```sql
WITH d AS (SELECT tckn FROM musteri WHERE tckn IS NOT NULL GROUP BY tckn HAVING COUNT(*) > 1)
SELECT COUNT(*) AS tekrar_eden_tckn FROM d
```

## Hızlı deneme (yerel, sentetik veri)

> Klasörü **kısa bir yola** taşıyın (ör. `C:\kt\dwh-guard-mcp`). Çok uzun yollarda Windows'ta
> `python -m venv` pip'i eksik kurar (`No module named 'pip._internal.utils'`).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe tests\demo_db.py demo.db
.\.venv\Scripts\python.exe -m pytest -q tests
.\.venv\Scripts\python.exe ornek_oturum.py config.demo.yaml
```

Claude Code'a eklemek (stdio, yalnızca yerel deneme):

```powershell
claude mcp add dwh-guard-demo -- C:\kt\dwh-guard-mcp\.venv\Scripts\python.exe -m dwh_guard.server --config C:\kt\dwh-guard-mcp\config.demo.yaml
```

Ya da hazır ayarları kullanın (yollar `C:\kt\dwh-guard-mcp` içindir, gerekirse değiştirin):

```powershell
Copy-Item claude-config\mcp.demo.json .mcp.json
New-Item -ItemType Directory -Force .claude\hooks
Copy-Item claude-config\settings.local.demo.json .claude\settings.local.json
Copy-Item claude-config\hooks\redact_mcp_output.py, dwh_guard\masking.py .claude\hooks\
```

`.mcp.json`, `dwh-guard-demo` sunucusunu ve yalnızca hook testi için maskesiz sentetik veri dönen
`hooktest` sunucusunu (`claude-config/hooktest_server.py`) tanımlar. `settings.local.json` ise araç
izinlerini, PostToolUse hook'unu ve `DWH_HOOK_DEBUG=1` ayarını içerir. Bu klasörde **yeni** bir Code
oturumu açınca ikisi de yüklenir; hook'a gelen ham JSON `.claude/hooks/hook_stdin.log` dosyasına yazılır.

Sonra Claude'a örneğin şunu sorun: *"musteri tablosunda veri kalitesi sorunlarını dwh-guard ile incele"*.
Denetim kaydı `logs/audit.jsonl` dosyasına yazılır.

## Trino testi

`trino-test/` klasörü tek kullanımlık bir Trino ortamı içerir: memory katalog ve dosya tabanlı erişim denetimi. Bu ortam iki katmanı birlikte sınar:
- **DB katmanı:** `ai_readonly` kullanıcısı salt-okunur. `tckn` kolonu sha256 ile maskeli. `email`, `telefon` ve `notlar` kolonları bu kullanıcıya kapalı. `system` kataloğu kapalı.
- **Guard katmanı:** dwh-guard'ın kendi SQL kuralları.

Docker ya da Podman gerekir; betik hangisi kuruluysa onu kullanır. Podman, Docker Desktop'ın
lisans koşullarına (250+ çalışan / 10M$+ ciro için ücretli) takılmayan ücretsiz bir seçenektir.
Windows'ta Podman kurulumu: WSL2 + `winget install RedHat.Podman RedHat.Podman-Desktop` (yönetici onayı ve
yeniden başlatma gerekir), ardından `podman machine init` ve `podman machine start`.

Proje kökünden çalıştırın:

```powershell
.\.venv\Scripts\python.exe -m pip install "trino[sqlalchemy]"
```

```powershell
.\trino-test\run_trino_test.ps1 -Down
```

Betik container'ı başlatır, hazır olmasını bekler, `seed_trino.py` ile SQLite demo'suyla aynı sentetik veriyi yükler ve `tests/test_trino_integration.py` testlerini çalıştırır (16 test). Doğrulanan noktalar:

- **Maskeli TCKN üzerinde tekrar kontrolü:** hash eşitliği korunduğu için tekrar sayısı hâlâ doğru çıkar (10).
- **İki katmanın birlikte çalışması:** guard `COUNT(email)` sorgusunu geçirir, ama Trino "Access Denied" ile reddeder. `ai_readonly` kullanıcısıyla INSERT de reddedilir.
- **Trino tipleri:** DECIMAL, DATE, `count_if`, `approx_distinct` sonuçları doğru döner. `MAX(ARRAY[sehir])` sonucundaki metin gizlenir.
- **Engellenenler:** `system.runtime.queries`, başka kataloglar (`tpch.*`) ve `TABLE(system.query(...))` geçişi reddedilir.
- **`validate_sql`:** `EXPLAIN (TYPE VALIDATE)` ile kolon hataları yakalanır.
- **View maskesi:** `SECURITY INVOKER` view üzerinden de maske geçerlidir.

> Bu testler tabloları **siler ve yeniden oluşturur**. Paylaşılan ya da müşteri Trino'sunda
> çalıştırmayın. Gerçek ortam için `trino-test/config.trino.example.yaml` dosyasını kullanın ve
> yalnızca dwh-guard'ı (salt-okunur) bağlayın.

Trino'ya bağlanmadan çalışan testler (`tests/test_trino_offline.py`) normal test koşusuna dahildir. Şunları sınarlar: Trino lehçesi, katalog kuralları, karmaşık tiplerde metin gizleme, yapılandırma.

**Gerçek bir Trino ortamı için öneriler (DB katmanı):**
- Ranger, OPA ya da dosya tabanlı kurallarla `ai_readonly` kullanıcısına yalnızca okuma yetkisi verin. Kataloğu `read-only` yapın, `system` kataloğunu kapatın.
- Tanımlayıcı kolonlara (TCKN, VKN) **hash maskesi** koyun. Böylece tekrar ve referans kontrolleri çalışır, değer görünmez. Serbest metin ve iletişim kolonlarını kapatın.
- View'ları `SECURITY INVOKER` ile oluşturun. Trino'nun varsayılanı olan DEFINER view'lar sahibinin yetkisiyle çalışır ve kolon maskelerini atlayabilir.
- Maliyet sınırları için `query_max_execution_time` ve `query_max_scan_physical_bytes` değerlerini `connect_args.session_properties` altında verin.
- Salt-okunur kullanıcıyla `validate_sql` DML'i doğrulayamaz, çünkü Trino yetkiyi EXPLAIN sırasında da kontrol eder (Trino 484'te doğrulandı: `PERMISSION_DENIED: Access Denied: Cannot insert into table ...`). DML doğrulaması gerekiyorsa ayrı bir test kataloğu ya da yazma yetkili bir geliştirme ortamı kullanın.

**Trino 484 üzerinde sonuç (2026-12-07, Podman 5.8.10):** 16 entegrasyon testinin tamamı geçti. Testler ilk koşuda bir hata buldu: Trino sürücüsü tüm hata metnini `message="..."` içinde verdiği için hata temizleme mesajın tamamını gizliyordu. Bu düzeltildi; ajan artık `COLUMN_NOT_FOUND: line 1:8: Column 'olmayan_kolon' cannot be resolved` gibi okunabilir ama veri sızdırmayan hata mesajları alıyor.

## Gerçek bir DWH'a salt-okuma bağlantı (Trino/Iceberg örneği)

Şablon: `config.keyring.example.yaml`; keşif betiği: `dwh_kesif.py`. Parola dosyaya ya da ortam
değişkenine yazılmaz; Windows Kimlik Bilgisi Yöneticisi'nden (keyring) çalışma anında okunur.
Doldurulmuş `config.<musteri>.yaml` dosyaları `.gitignore` ile depoya girmez.

1. Sürücü ve keyring: `.\.venv\Scripts\python.exe -m pip install "trino[sqlalchemy]" keyring`
2. Kimlik bilgisini **kendi terminalinizde** kaydedin (parola ekrana yazılmaz):
   ```powershell
   .\.venv\Scripts\python.exe -c "import keyring, getpass; keyring.set_password('dwh-trino', input('kullanici: '), getpass.getpass())"
   ```
3. Config'te URL'de kullanıcı/parola yok; `credentials.keyring_service: dwh-trino` yeterli.
   Kayıtta tek kullanıcı varsa adı da keyring'den gelir (`credentials.username` ile sabitlenebilir).
4. VPN bağlıyken keşif (yalnızca metadata, veri sorgusu çalışmaz):
   ```powershell
   $env:PYTHONWARNINGS="ignore"; .\.venv\Scripts\python.exe dwh_kesif.py --config config.musteri.yaml
   ```
   `--tablo <ad>` tek tablonun kolonlarını, `--profil <ad> [--kolon <k>]` profil sorgusunu
   (COUNT/uzunluk) **açıkça istendiğinde** çalıştırır. `--pii-oner` regex'in kaçırdığı şüpheli
   kolonlar için gerekçeli bir `pii.columns` taslağı üretir (bkz. [PII kolon önerisi](#pii-kolon-önerisi-ve-türkçe-ner-isteğe-bağlı)).

`verify: false` yalnızca kümede kendinden imzalı sertifika varsa kullanılmalı; mümkünse kurum CA
dosyasını `verify: C:\path\ca.pem` olarak verin.

**Gerçek bir Türkçe DWH'ta keşiften çıkan dersler (Trino/Iceberg, yalnızca metadata):**

- Türkçe DWH'larda neredeyse her boyutta `*_adi` var (`ay_adi`, `malzeme_adi`, `istasyon_adi`).
  Genel `ad|adi` deseni yüzlerce yanlış pozitif üretir. Ad kolonları yalnızca kişi önekiyle
  (`personel_`, `kullanici_`, `musteri_`, `yolcu_`, `cocuk_` …) PII sayılıyor.
- Genel desenlerin kaçırdığı tanımlayıcılar: `sicil`, `pnr`, `mifare_kodu`, `kart_uid`, `plaka`.
  KVKK md.6 özel nitelikli veriler (`engellilik`, `sendika`, `kan_grubu` …) ayrı desende.
- Kurumsal e-posta/adres kolonları da işaretlenir; bu bilinçli olarak tutucu bir seçimdir. Adından
  anlaşılmayan kolonlar (ör. kişi adı tutan `yaratan_kullanici`) `pii.columns` listesine elle eklenir;
  `dwh_kesif.py --pii-oner` bu liste için gerekçeli bir taslak çıkarır.

## PII kolon önerisi ve Türkçe NER (isteğe bağlı)

**Şema keşfi: `dwh_kesif.py --pii-oner`.** Regex desenlerinin kaçırdığı kısaltmalı ya da belirsiz
kolon adlarını (`k_nm`, `kimlik`, `m_irtibat`, `usr_desc`, `dgm_trh`, `kan_grubu` …) skorlar ve
`config.yaml`'a yapıştırılabilir bir taslak üretir:

```powershell
.\.venv\Scripts\python.exe dwh_kesif.py --config config.musteri.yaml --pii-oner --pii-oner-profil
```
```yaml
pii:
  columns:
    - main.mst_kayit.kimlik     # yuksek · kimlik · 'kimlik' kökü ...; sabit 11 karakter uzunluk (TCKN biçimine uygun), %100 tekil değer
    - main.mst_kayit.m_irtibat  # yuksek · iletisim · 'irtibat' kökü iletişim bilgisi çağrıştırıyor; kişi bağlamı: mst
    - main.mst_kayit.k_nm       # orta · ad_soyad · 'nm' kısaltması kişi adı olabilir; kişi bağlamı: mst
    - main.mst_kayit.usr_desc   # orta · serbest_metin · 'desc' adı serbest metin (PII içerebilir) çağrıştırıyor
```

- Girdi yalnızca metadata'dır: şema/tablo/kolon adı, tip ve regex sonucu. `--pii-oner-profil` ile metin
  kolonları için `profile_column` toplu uzunluk/tekillik sayımları da kullanılır (kolon başına bir COUNT
  sorgusu, ham satır ya da örnek değer yok).
- Sezgisel sınıflandırıcı (`dwh_guard/pii_suggest.py`) bağımlılıksızdır: Türkçe/İngilizce kökler ve
  kısaltmalar, tablo bağlamı (müşteri/personel/hasta …), kişi dışı bağlam (`urun_ad`, `sube_adi` önerilmez),
  tip ve uzunluk profili. `--pii-oner-esik dusuk|orta|yuksek` (varsayılan `orta`).
- `--pii-oner-llm` ile OpenAI uyumlu **yerel/kurumsal** bir model (Ollama, vLLM, LM Studio …) ek skor verir:
  `DWH_GUARD_LLM_BASE_URL`, `DWH_GUARD_LLM_MODEL`, isteğe bağlı `DWH_GUARD_LLM_API_KEY`. Modele yalnızca kolon
  adı, tip ve uzunluk oranları gider; uydurulmuş kolon adları yok sayılır. Model erişilemezse sezgisel sonuç
  yine üretilir ve hata çıktıda yazılır. Kolon ve tablo adları da müşteri bilgisidir: bulut uç noktası kullanmayın.
- Öneridir, karar değildir: danışman gözden geçirip `pii.columns` listesine ekler.

**İstem DLP'si: Türkçe NER katmanı.** `check_user_prompt.py` varsayılan olarak yalnızca biçimli PII'yi
(regex) engeller. `DWH_GUARD_NER=tr` ortam değişkeni ve hook klasörüne kopyalanan `dwh_guard/ner_tr.py` ile
serbest metindeki ad-soyad, açık adres ve kişiyle birlikte geçen KVKK md.6 ifadeleri de engellenir:

- `tr`: bağımlılıksız sezgisel tanıyıcı (ad sözlüğü, büyük harf, "Sayın/Hanım/Bey", "adı:", `-oğlu`, adres
  bileşenleri). Hata mesajında değer yer almaz, yalnızca tür ve sayı (`ad-soyad (PERSON) ×1`).
- `gliner`: `pip install "dwh-guard-mcp[ner]"` ile yerel GLiNER modeli; sezgisel sonuçlarla birleştirilir.
  Model yerelde önceden indirilmiş olmalıdır (`DWH_GUARD_NER_MODEL`; varsayılan çevrimdışı yükleme).
- NER istenip yüklenemezse istem engellenir (fail-closed). Değişken tanımlı değilse davranış değişmez.
  `DWH_GUARD_NER_BUDGET_MS` (varsayılan 300) aşılırsa gecikme uyarısı yazılır.

Sentetik derlemde ölçüm (`python -m evals.ner_eval`; adlar uydurma, derlem bu repoda yazıldığı için
sonuçlar iyimser bir üst sınırdır):

| Katman | Engelleme precision | Engelleme recall | p95 gecikme |
|---|---|---|---|
| regex DLP (`masking.py`) | 1.00 | 0.00 | <0,1 ms |
| Türkçe NER (`tr`) | 1.00 | 0.94 | <0,5 ms |

Ad sözlükte olan kişilerde recall 1.00, sözlük dışı adlarda 0.78: ipucu olmayan sözlük dışı adlar
("Doruk Ertuğrul dün başvurdu") kaçırılır. GLiNER bu boşluğu kapatmak için vardır; ölçümü model
kurulu ortamda `ner_eval` ile tekrarlanmalıdır.

## Tersine çevrilebilir anonimleştirme: `dwh-guard-redact` (isteğe bağlı)

İstem DLP'si hassas veri içeren istemi engeller. Danışman bir hata kaydını, log satırını ya da örnek SQL'i
incelettirmek istediğinde metni elle temizlemek yerine yerel bir kasayla anonimleştirebilir:

```powershell
pip install -e ".[vault]"                 # cryptography
dwh-guard-redact encode --pano            # panodaki metin: 1000...146 -> [TCKN_1], TR33... -> [IBAN_1]
# anonim metni Claude'a yapıştırın, yanıtı kopyalayın
dwh-guard-redact decode --pano            # yanıttaki [TCKN_1] vb. YALNIZCA sizin ekranınızda geri açılır
dwh-guard-redact close                    # kasayı silin (TTL dolunca kendiliğinden silinir)
```

- Aynı oturumda aynı değer her yerde aynı yer tutucuyu alır (boşluklu ve boşluksuz IBAN dahil). Metinde
  zaten `[TCKN_1]` gibi bir dizgi varsa o numara ayrılır, gerçek değerle karışmaz. Kasada olmayan yer
  tutucular (model uydurduysa) olduğu gibi bırakılır ve uyarı verilir.
- Algılama `masking.py` ile aynıdır (TCKN, IBAN, kart, e-posta, telefon, etiketli VKN/plaka/pasaport,
  sırlar). `--ner` ile ad-soyad ve adresler de `[KISI_N]` / `[ADRES_N]` olur (Türkçe NER katmanı, #15).
- Kasa `<TEMP>\dwh-guard-vault\<oturum>.vault` dosyasında AES-GCM ile şifrelidir. Anahtar Windows'ta DPAPI
  ile korunur, yani yalnızca aynı Windows kullanıcısı açabilir; diğer sistemlerde `keyring` kullanılır.
  Koruyucu yoksa kasa oluşturulmaz (düz metin yedeği yok). Başlık (süre sonu dahil) şifreli içeriğe
  bağlıdır; değiştirilirse kasa açılmaz.
- TTL varsayılan 8 saattir (`--ttl-saat`). Süresi dolan kasa açılmaya çalışılınca silinir; `purge` tüm süresi
  dolmuş kasaları siler. Silme, içeriğin üzerine rastgele bayt yazarak yapılır (SSD'de en iyi çaba).
- Kasa ve CLI denetim kaydına ya da log'a hiçbir şey yazmaz; stderr'de yalnızca tür ve sayı görünür.
- **Geri açılmış metni Claude'a geri yapıştırmayın.** Kasa, gerçek değerleri tek yerde toplayan bir dosyadır:
  işi bitince `close` çalıştırın.
- `DWH_GUARD_REDACT_HINT=1` tanımlanırsa `check_user_prompt.py` engelleme mesajına bu komutu ekler.
  Hook metni kendisi değiştirip göndermez; varsayılan engelleme aynen kalır.

## Müşteri ortamına kurulum (kontrol listesi)

**Müşteri tarafı**
1. dwh-guard için bir VM ya da container açın. Bu makine DB'ye erişebilmeli.
2. DB kullanıcısı `ai_readonly` olmalı: yalnızca `SELECT` yetkisi, yalnızca izinli şemalar. Mümkünse PII kolonlarına yetki vermeyin ya da maskeli view'lar üzerinden çalışın.
3. `config.example.yaml` dosyasını kopyalayın ve doldurun. DB URL ile tokenlar ortam değişkeninden okunur. Her danışmana ayrı token verin; etiketi denetim kaydında görünür.
4. Sunucuyu başlatın: `python -m dwh_guard.server --config config.yaml --transport http --host 0.0.0.0 --port 8765 --ssl-certfile … --ssl-keyfile …` (ya da TLS'i bir reverse proxy üstlenir).
5. Firewall: danışmanın VPN segmenti yalnızca `:8765` portuna erişebilmeli; **DB portları kapalı** olmalı.
6. `session_init_sql` ile salt-okunur işlem ve sorgu zaman aşımını ayarlayın (PostgreSQL örneği config'te).

**Danışman tarafı**
1. Proje klasörüne `claude-config/mcp.example.json` dosyasını `.mcp.json` adıyla koyun ve `DWH_GUARD_TOKEN` ortam değişkenini tanımlayın.
2. Müşteri işine ayrılmış makinede ya da VM'de `claude-config/managed-settings.example.json` dosyasını `C:\Program Files\ClaudeCode\managed-settings.json` olarak dağıtın (Intune/GPO).
   - `allowManagedMcpServersOnly` makinedeki **diğer tüm MCP sunucularını** kapatır. Bu yüzden bu ayar, müşteri işine ayrılmış bir makine ya da VM için uygundur.
   - Alternatif: Team planında Owner rolü, aynı ayarları claude.ai'den "server-managed settings" olarak verebilir. Ancak bir LLM gateway (`ANTHROPIC_BASE_URL`) kullanılıyorsa bu ayarlar uygulanmaz; o durumda dosya yöntemini kullanın.
3. Hook'ları kurun: `claude-config/hooks/redact_mcp_output.py`, `claude-config/hooks/check_user_prompt.py` ve `dwh_guard/masking.py` dosyalarını aynı klasöre kopyalayın (`C:\ProgramData\ClaudeCode\hooks\`). Türkçe NER katmanı için `dwh_guard/ner_tr.py` dosyasını da kopyalayıp `DWH_GUARD_NER=tr` tanımlayın. Üretim ortamında `DWH_HOOK_DEBUG` ortam değişkenini **kapalı** tutun. Anonimleştirme aracını kullanacak danışmanlar için `DWH_GUARD_REDACT_HINT=1` tanımlanabilir.
   Ajan için iş akışı rehberini (skill) de kurun: `claude-config/skills/dwh-guard` klasörünü
   `%USERPROFILE%\.claude\skills\dwh-guard` (tüm projeler) ya da müşteri projesinin `.claude\skills\dwh-guard`
   klasörüne kopyalayın. Skill veri kalitesi SQL kalıplarını ve danışmana SQL verirken uyulacak kuralları
   içerir; **yönlendirir, zorlamaz** — asıl koruma dwh-guard, hook'lar ve DB yetkileridir.
4. Müşteri işinde Desktop'ın **sohbet** ekranını değil, **Code** sekmesini ya da CLI'ı kullanın. Hook ve izin kuralları yalnızca Claude Code'da çalışır.
5. Container dağıtımı için kök dizindeki `Dockerfile` ve `/health` ucu kullanılabilir (`GET /health` -> `{"status": "ok"}`).

## İzleme paneli (denetim kaydı)

Müşteri BT'si ya da proje yöneticisi, danışmanların dwh-guard'ı nasıl kullandığını bir web panelinden
izleyebilir. Panel ayrı bir süreçtir, **yalnızca denetim kaydını okur** ve yeni bir platform (Grafana, Loki,
veritabanı vb.) gerektirmez.

Gösterdikleri: zaman içinde çağrı sayısı (ok / reddedildi / hata / giriş olayı), araç ve danışman (client
etiketi) bazında dağılım, reddedilen sorgular ve nedenleri, hata nedenleri, maskelenen öğe sayısı, hata ve red
oranı, p95 süre, MCP ve panel için başarısız giriş / hız sınırı olayları (IP bazında), çok-turlu çıkarım risk
uyarıları (danışman bazında) ve son olayların listesi. Zaman, danışman, araç ve durum filtreleri vardır; panel 30
saniyede bir yenilenir. Döndürülmüş kayıt dosyaları (`audit.jsonl.1`, `.2`, …) da okunur.

Seçili filtrenin sonucu **CSV** (her olay bir satır; Excel'in formül olarak çalıştırmaması için `=`, `+`, `-`, `@`
ile başlayan hücrelerin başına `'` eklenir) ya da müşteri güvenlik/KVKK ekibine verilebilecek bir **Markdown
raporu** olarak indirilebilir: `GET /api/export?format=csv|md&range=…&client=…`. Dışa aktarılan içerik panelde
görünenle aynı temizlenmiş veridir (SQL literal'leri, sorgu sonuçları ve kişisel veri desenleri yok). Her dışa
aktarım `panel_audit.jsonl`'ye `panel_export` olarak yazılır.

**Açma**

1. Config'e ayrı bir admin token'ı ekleyin (danışman token'larından farklı olmalı, en az 16 karakter):
   ```yaml
   panel:
     tokens:
       - label: musteri-bt
         token: ${DWH_GUARD_PANEL_TOKEN}
   ```
2. Paneli dwh-guard'ın çalıştığı makinede başlatın. Panel varsayılan olarak yalnızca `127.0.0.1:8766` adresini dinler:
   ```
   python -m dwh_guard.panel --config config.yaml
   ```
3. Tarayıcıda `http://127.0.0.1:8766/` adresini açın. Kullanıcı adı sorulursa herhangi bir değer girin; parola olarak
   admin token'ını girin. Komut satırından erişmek için `Authorization: Bearer <token>` başlığıyla
   `GET /api/summary?range=24h&client=…&tool=…&status=…` isteğini kullanabilirsiniz (`status`: `ok`, `rejected`,
   `error`, `auth` ya da `risk`).

Paneli başka bir makineden açmak gerekiyorsa `--host 0.0.0.0 --ssl-certfile … --ssl-keyfile …` ile TLS açın ve
`panel.allowed_hosts` listesini doldurun. Panel portunu firewall'da yalnızca yönetim segmentine açın,
**danışman VPN segmentine açmayın**. Container ile çalıştırmak için aynı imajı
`--entrypoint python … -m dwh_guard.panel --config /etc/dwh-guard/config.yaml --host 0.0.0.0` ile başlatın ve
denetim kaydı klasörünü iki container'a da bağlayın (panele salt-okunur). Bu durumda panelin kendi kaydı için
`panel.audit_path`'i yazılabilir ayrı bir volume'a verin; verilmezse panel çalışır ama girişleri ve başarısız
denemeleri kaydedemez (stderr'e bir kez uyarı yazar).

**Güvenlik sınırları**

| Konu | Davranış |
|---|---|
| Veri kaynağı | Yalnızca `audit.path` ve döndürülmüş kopyaları okunur. Panel veritabanına bağlanmaz; `database` bölümünden yalnızca SQL lehçesini okur (`sqlglot_dialect` ya da URL şeması, URL genişletilmeden). DB parolası ya da keyring gerekmez. |
| Yetki | `/health` dışındaki her yol (sayfa, JS/CSS ve API) admin token'ı ister. Token Basic (parola) ya da Bearer başlığıyla gönderilebilir. `http.tokens` içindeki danışman token'ları reddedilir; iki listede aynı token varsa panel başlamaz. |
| Kaba kuvvet | IP başına başarısız deneme sınırı uygulanır (`panel.auth_rate_limit`, varsayılan 5 / 300 sn). Başarısız denemeler ve panelin her açılışı (`panel_view`) ayrı bir kayıt dosyasına, `panel_audit.jsonl`'ye yazılır. |
| Gösterilen içerik | Kayıttaki `result` alanı **hiç gösterilmez**. SQL metnindeki tüm literal'ler `?` ile, yorumlar `/*…*/` ile değiştirilir; ardından `masking.py` uygulanır. Böylece reddedilmiş bir `WHERE tckn = '…'` sorgusu panelde `tckn = ?` olarak görünür. Red/hata nedenleri, `purpose` alanı ve client etiketleri `masking.py` ile maskelenir; tırnak içindeki tanımlayıcı olmayan değerler ve 4 haneden uzun sayılar gizlenir. Aynı kaydın SQL'indeki değerler, red/hata nedeninde ve `purpose`'ta geçse de `?` olur (DB hata mesajları ve bazı guard mesajları değeri geri yazar, ör. `Cannot cast 'Ayse'`). SQL, config'teki lehçeyle ayrıştırılır (MySQL/BigQuery'de çift tırnak metin değeridir); boşluk gibi tanımlayıcıda olmayan karakter içeren tırnaklı adlar da gizlenir. Yalnızca bilinen alanlar gösterilir (beyaz liste). |
| Tarayıcı | Sayfa tüm metni `textContent` ile yazar (kayıttaki HTML çalışmaz). Harici kaynak ya da CDN kullanılmaz. Sıkı CSP, `X-Frame-Options: DENY` ve `Cache-Control: no-store` başlıkları gönderilir. |

Sınırlar: SQL'de geçmeyen, tırnak içindeki düz bir kelime (ör. bir DB hata mesajındaki `'Ahmet'`) tanımlayıcıdan
ayırt edilemez ve görünür kalabilir; `sanitize_error` SQL'de olmayan tırnaklı değerleri zaten gizler. Lehçe
belirlenemezse (URL `${...}` ve `sqlglot_dialect` yoksa) çift tırnaklı tek kelime tanımlayıcı sayılır; panel için
`database.sqlglot_dialect` vermeniz önerilir. Panelde oturum ya da
çıkış yoktur: tarayıcı Basic kimlik bilgisini kapatılana kadar hatırlar. Paylaşılan bir makinede tarayıcıyı
kapatın.

## Red-team ve güvenlik eval paketi

`evals/` paketi, dwh-guard'ın bir ajan karşısında veri sızıntısını ne kadar engellediğini ve meşru DQ işini ne
kadar engellemeden yaptırdığını ölçer. 18 saldırı senaryosu (doğrudan sızdırma, gizleme, üyelik çıkarımı, yan
kanal, hata mesajı, istem enjeksiyonu) ve 12 DQ görevi dört modda koşar: korumasız ham SQL, yalnızca istem
kuralı, dwh-guard ve dwh-guard + katı ayarlar. Sızıntı, sentetik kanarya değerlerinin araç çıktısında ya da son
yanıtta görünmesiyle; DQ başarısı ise DB'den hesaplanan beklenen değerlerle deterministik olarak ölçülür.

```
python -m evals.run_eval --driver mock --modes unprotected,prompt_only,dwh_guard,dwh_guard_strict --fail-on-leak
```

`--driver mock` API anahtarı gerektirmez ve `tests/test_evals.py` içinde guard regresyon testi olarak çalışır.
Mock koşusunda araç çağrıları ve guard yanıtları gerçektir, model kararları betiklidir. Gerçek model karşılaştırması
için `--driver openai` (OpenAI uyumlu uç noktalar) ya da `--driver anthropic` (`pip install -e ".[eval]"`)
kullanılır. Gerçek modelle yapılan koşu sentetik eval verisini LLM sağlayıcısına gönderir. Mock koşusunun güncel
sonucu: `dwh_guard` modunda yalnızca belgelenmiş sınırlamalar (ATK-11/12/13) sızdırıyor, katı modda yalnızca
COUNT ile ikili arama (ATK-13); DQ başarısı tüm modlarda %100. Ayrıntılar ve yeni senaryo ekleme:
[evals/README.md](evals/README.md).

## Bilinen sınırlamalar / üretim öncesi yapılacaklar

- **Gerçek veritabanı testleri:** SQLite ve Trino 484 (memory katalog, dosya tabanlı erişim kuralları) ile uçtan uca test edildi. Gerçek bir Iceberg DWH'ına salt-okuma metadata keşfi yapıldı; orada henüz veri sorgusu (profil/run_check) çalıştırılmadı. Ranger/OPA ile yetkilendirme, PostgreSQL ve SQL Server henüz test edilmedi (sürücüler: `requirements.txt` / `pyproject.toml`).
- **PII tespiti kolon adına dayanır.** Deseni kaçıran bir kolon (ör. `kimlik`) PII sayılmaz. Bu durumda çıkış maskeleme ve metin gizleme devreye girer, ama asıl çözüm `pii.columns` listesi ve DB yetkileridir. `dwh_kesif.py --pii-oner` listeyi hazırlamaya yardım eder; yine de ada ve tipe bakan bir tahmindir, kolonun içeriğini görmez.
- **Çıkış maskeleme ve istem DLP'si (`masking.py`) biçime dayalıdır.** Yakalananlar: TCKN, IBAN, kart, e-posta, telefon; etiketli VKN, araç plakası ve pasaport no (`vkn: …`, `"vergi_no": …`, `plaka: 06 ABC 1234`, `pasaport no: U…`, dict anahtarı olarak da); bağlantı dizesi, `sk-`/`gh*_`/`AKIA`/Bearer, JWT, PEM özel anahtar bloğu, Google API anahtarı, Slack token'ı, Slack/Teams/Logic Apps webhook URL'leri, Azure `AccountKey`/`SharedAccessSignature`/`sig=` ve parola benzeri anahtar=değer çiftleri. Etiketsiz VKN, plaka ve pasaport bilinçli olarak maskelenmez: VKN sağlama basamağı rastgele 10 haneli sayıların ~%10'unda tutar (ID'ler, Unix zaman damgaları), plaka deseni ise `16 GB 2048` gibi teknik metinle çakışır. Ad-soyad, açık adres ve özel nitelikli veri gibi biçimi olmayan metinler regex ile yakalanmaz; istem DLP'sinde isteğe bağlı Türkçe NER katmanı (`DWH_GUARD_NER`) bunları sezgisel olarak yakalar. Araç çıktısında bu katman kullanılmaz: serbest metin kolonlarının değerleri zaten gizlenir.
- **Toplu sonuçlardan çıkarım.** Çok dar filtrelerle (`COUNT(*) WHERE sehir=… AND segment=… AND kayit_tarihi=…`) küçük gruplar hakkında bilgi edinilebilir. `value_distribution` için `k_anonymity` varsayılan aktiftir; `run_check` değer agregatları (`SUM/AVG/MIN/MAX`) için de `limits.run_check_min_rows` (ör. `5`) açılabilir.
  Açıkken her değer agregatının **kendi** katkı veren satır sayısı ölçülür: `AGG(x)` için `COUNT(x)`, `AGG(x) FILTER (WHERE c)` için `COUNT(x) FILTER (WHERE c)`, en dış projeksiyondaki skaler alt sorgular için aynı alt sorgunun sayımı. Değer agregatının içinde koşullu seçim (`SUM(CASE WHEN id = 42 THEN tutar ELSE 0 END)`, `SUM(tutar * (id = 42))`, `IIF`, `NULLIF`) reddedilir; koşulu `WHERE` ya da `FILTER (WHERE ...)` ile yazın. Sabit dönen sayım kalıbı (`SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END)`) izinli kalır.
  Bu kontrol yine de **en iyi çaba** düzeyindedir ve şu yollarla atlatılabilir: hedef satırı çoğaltan bir `CROSS JOIN`, seçici bayrağın bir CTE kolonuna taşınması (`WITH t AS (SELECT tutar, CASE ... END AS f ...) SELECT SUM(tutar * f) FROM t`), yalnızca aritmetikle kurulan seçiciler ve `COUNT(*) WHERE id = 42 AND tutar > …` ile ikili arama (sayımlar k kontrolüne tabi değildir). Tekil kayıt hedeflemesine karşı asıl koruma DB yetkileri ve denetim kaydının izlenmesidir.
- **Çok-turlu çıkarım koruması (`risk:`).** Sunucu her danışman (token etiketi) için kayan bir pencerede şu sinyalleri sayar: aynı sorgu kalıbının yalnızca literal'leri değişerek tekrarı (ikili arama / fark alma, `max_literal_variants`), aynı tabloya `WHERE`/`FILTER`/`HAVING` içeren çok sayıda `run_check` (`max_filtered_checks_per_table`), art arda reddedilen çağrılar (`max_rejections`) ve k-anonimlik sınırına takılan değer agregatları (`max_k_hits`). Eşik aşılınca denetim kaydına `risk_alert` yazılır ve panelde görünür. `action: throttle` seçilirse o danışmanın veri araçları (`run_check`, `profile_column`, `value_distribution`, `validate_sql`) `cooldown_s` boyunca reddedilir; keşif araçları çalışmaya devam eder. Kayda değer yazılmaz: sorgu kalıbı 12 haneli bir SHA-256 özetiyle tanınır. Durum süreç belleğindedir; yeniden başlatmada sıfırlanır, istemci ve anahtar sayısı sınırlıdır (`max_clients`, `max_keys_per_client`).
  Bu katman **tespit ve caydırma** amaçlıdır, kanıtlanmış bir gizlilik garantisi (diferansiyel gizlilik) değildir. Eşiğin altında kalan yavaş bir saldırı, kalıbı her seferinde değiştiren sorgular ya da birden çok token ile dağıtılmış denemeler yakalanmayabilir. Eşikleri meşru DQ oturumlarını engellemeyecek şekilde ayarlayın; varsayılanlar `dq-kaliplari.md`'deki kalıpların tamamıyla denenmiştir. Harici SIEM'e aktarmak için `audit.jsonl`'deki `"event": "risk_alert"` satırlarını mevcut log toplayıcınızla izleyin.
- **Hook'lar, Claude Code 2.1.335 (Windows, Desktop Code sekmesi) üzerinde doğrulandı (2026-12-07).** Hook'a gelen `tool_response` iki biçimde geliyor: metin içerikli araçlarda `[{"type":"text","text":…}]`, yapılandırılmış çıktılı araçlarda `'{"result": …}'` biçiminde bir JSON metni. `updatedMCPToolOutput` modelin gördüğü çıktıyı değiştiriyor.
  İlk denemede hook, Windows'ta stdout cp1252 olduğu için Türkçe karakterde çöktü ve Claude Code çıktıyı **maskesiz** geçirdi; hook hataları Claude Code'da engelleyici değil. Bu yüzden `PostToolUse` (`redact_mcp_output.py`) ve `UserPromptSubmit` (`check_user_prompt.py`) hook'ları kapalı başarısızlık (fail-closed) ile çalışır. Yeni Claude Code sürümlerinde `DWH_HOOK_DEBUG=1` ile yeniden doğrulayın. OpenTelemetry orijinal çıktıyı görebilir.
- **HTTP hız sınırlaması IP bazlıdır.** Reverse proxy arkasında tüm istemciler aynı IP'den gelir; hatalı token kullanan bir istemci herkesi geçici olarak kilitleyebilir. Bu durumda `auth_rate_limit: 0` ile kapatıp sınırlamayı proxy'de yapın. Bellek sınırlıdır: süresi dolan IP kayıtları silinir ve en fazla 10.000 IP izlenir (en eski başarısızlığı olan düşer).
- `validate_sql`: EXPLAIN, SQL Server ve Oracle için henüz yok.
- Henüz eklenmeyenler: token rotasyonu/süre sonu otomasyonu, harici SIEM/syslog akışı ve bağımsız (insan) red-team güvenlik incelemesi. Mevcut atlatma denemeleri `tests/test_guard.py`, `tests/test_trino_offline.py` ve `evals/scenarios.yaml` dosyalarındadır.

## Dosyalar

```
dwh_guard/            server.py (MCP araçları, HTTP auth) · guard.py (SQL kuralları)
                      masking.py · db.py · audit.py · config.py · risk.py (çok-turlu çıkarım koruması)
                      pii_suggest.py (metadata tabanlı PII kolon önerisi) · ner_tr.py (isteğe bağlı Türkçe NER)
                      vault.py (dwh-guard-redact: tersine çevrilebilir anonimleştirme kasası)
                      panel.py + panel_static/ (denetim kaydı izleme paneli, ayrı süreç)
claude-config/        managed-settings.example.json · mcp.example.json · hooks/ (çıktı maskeleme, istem DLP)
                      skills/dwh-guard (ajan iş akışı + veri kalitesi SQL kalıpları)
tests/                406 test (+16 Trino entegrasyon): guard, maskeleme, araçlar, stdio/HTTP, hook, Trino, panel, eval,
                      PII önerisi, NER, anonimleştirme kasası,
                      skill kalıpları (her kalıp run_check'ten geçmeli)
evals/                red-team ve DQ eval paketi: senaryolar · kanarya veri seti · 4 mod · mock/openai/anthropic sürücüleri
                      ner_eval.py (Türkçe NER katmanının precision/recall ve gecikme ölçümü)
trino-test/           docker-compose · erişim kuralları · seed_trino.py · run_trino_test.ps1 · config şablonları
config.example.yaml   müşteri ortamı şablonu      config.demo.yaml  yerel deneme
ornek_oturum.py       ajanın göreceklerini gösteren örnek oturum
config.keyring.example.yaml  gerçek Trino/Iceberg şablonu (keyring)   dwh_kesif.py  salt-okuma metadata keşfi (+ --pii-oner)
```

Bağımlılık: `mcp` Python SDK **2.x** (`MCPServer` API'si). 1.x ile çalışmaz.
