# Geliştirme

Demo, yerel deneme, container testleri, dosya haritası ve tanıtım videosunun üretimi. Kısa tanıtım: [README](../README.md).

- [Tek komutla başlat](#tek-komutla-başlat)
- [Hızlı deneme (yerel, sentetik veri)](#hızlı-deneme-yerel-sentetik-veri)
- [PostgreSQL, SQL Server ve Oracle container testleri](#postgresql-sql-server-ve-oracle-container-testleri)
- [Trino testi](#trino-testi)
- [Dosyalar](#dosyalar)
- [Video demo](#video-demo)

## Tek komutla başlat

```bash
docker compose up --build        # ya da: podman compose up --build
```

Container yoksa (Python 3.11+):

```bash
pip install -e . && python -m dwh_guard.demo
```

Dosyalar `demo-run/` klasörüne yazılır (`--dir` ile değişir) ve her çalıştırmada yeniden üretilir. Demo, kendisinin
oluşturmadığı dolu bir klasöre dokunmaz. Eski sürümden kalan `demo-run/` için de bir kez hata verir: klasörü silin ya da
`--force` ekleyin.

İkisi de aynı şeyi yapar: **yalnızca sentetik** bir veritabanı (500 müşteri, kasıtlı kalite sorunlarıyla)
üretir, panelin boş açılmaması için örnek bir ajan oturumu çalıştırır, sonra şunları açar:

| Bileşen | Adres | Giriş |
|---|---|---|
| MCP sunucusu (Streamable HTTP) | `http://localhost:8765/mcp` | `Authorization: Bearer <danışman token'ı>` |
| Danışman çalışma alanı | `http://localhost:8765/` | giriş sayfasına danışman token'ı |
| İzleme paneli | `http://localhost:8766/` | giriş sayfasına panel token'ı |

Yönetim uygulamasını da denemek için: `python -m dwh_guard.demo --admin` (`http://127.0.0.1:8767/`, varsayılan kapalı).

Token'lar açılışta konsola yazılır; arka planda (`docker compose up -d`) çalıştırdıysanız
`docker compose logs dwh-guard-demo` ile görebilirsiniz. Her açılışta değişmemeleri için `.env` içinde
`DWH_GUARD_DEMO_TOKEN` / `DWH_GUARD_DEMO_PANEL_TOKEN` ile sabitleyin (şablon: `.env.example`). Claude Code'a bağlamak için konsoldaki
`claude mcp add --transport http dwh-guard-demo …` komutunu çalıştırıp Claude'a
*"musteri ve siparis tablolarında veri kalitesi sorunlarını dwh-guard ile incele"* deyin.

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
Denetim kaydı `logs/audit.jsonl` dosyasına yazılır. Dosya `audit.max_bytes` sınırını aşınca `.1`, `.2`, … olarak
döndürülür ve en eskisi (`audit.backup_count`) silinir. Dosya o anda başka bir süreçte açıksa (Windows'ta panel, log
toplayıcı, yedekleme) hiçbir yedek silinmez; kayıt mevcut dosyaya yazılmaya devam eder ve döndürme sonraki yazmada
yeniden denenir. Aynı kaydı kullanan süreçler `audit.jsonl.lock` dosyasıyla sıraya girer; bu boş dosya kalıcıdır.

## PostgreSQL, SQL Server ve Oracle container testleri

`postgres-test/`, `mssql-test/` ve `oracle-test/` klasörleri Trino testindeki düzenle tek kullanımlık birer test ortamı içerir: compose dosyası, tohum betiği, dwh-guard yapılandırması ve çalıştırma betiği. Veri SQLite demosuyla aynıdır (500 müşteri, 10 tekrar eden TCKN, 13 eksik TCKN, 7 yetim sipariş).

> **Durum (2026-12-17, Podman 5.8.10):** PostgreSQL 17 (`postgres:17-alpine`) üzerinde 36, SQL Server 2022 (`mssql/server:2022-latest`) üzerinde 39, Oracle Database Free 23.26 (`free:latest-lite`) üzerinde 39 entegrasyon testinin tamamı geçti. 2026-12-23'te sonradan eklenen testler ve yetki durumlarıyla birlikte PostgreSQL'de 59, SQL Server'da 64, Oracle'da 60 test geçti.

```powershell
.\.venv\Scripts\python.exe -m pip install "psycopg[binary]" pyodbc oracledb
```

```powershell
.\postgres-test\run_postgres_test.ps1 -Down
```

```powershell
.\mssql-test\run_mssql_test.ps1 -AcceptEula -Down
```

```powershell
.\oracle-test\run_oracle_test.ps1 -AcceptOracleTerms -Down
```

- **Lisans:** SQL Server imajı (`mcr.microsoft.com/mssql/server`) Microsoft lisans koşullarının kabulünü ister; Oracle Database Free imajı (`container-registry.oracle.com/database/free`) Oracle Free Use Terms and Conditions kapsamındadır. Kabul depoda yapılmaz: betikler `-AcceptEula` / `-AcceptOracleTerms` verilmeden container başlatmaz, compose dosyası `ACCEPT_EULA` değişkenini sizden bekler.
- **Yalnızca yerel:** Container portları yalnızca `127.0.0.1`'e açılır (55432, 51433, 51521). Tohum betikleri şemaları, tabloları ve test kullanıcılarını **siler ve yeniden oluşturur**; hedef host `localhost` / `127.0.0.1` değilse çalışmayı reddeder. Paylaşılan ya da müşteri veritabanında çalıştırmayın.
- **Windows'ta ayrılmış portlar:** Hyper-V/WSL bazı port aralıklarını ayırır; varsayılan port bu aralıktaysa Podman portu açamaz, container sağlıklı görünür ama bağlantı reddedilir (`WinError 10061`, Oracle'da `DPY-6005`) ve betik "zamanında açılmadı" der. Aralıkları `netsh interface ipv4 show excludedportrange protocol=tcp` ile görün, betiğe başka bir port verin: `.\oracle-test\run_oracle_test.ps1 -AcceptOracleTerms -Port 41521 -Down`.
- **Parolalar:** Depoda parola yoktur. Her kitin `test.env` dosyası ilk çalıştırmada `tests/gen_test_env.py` tarafından `test.env.example` şablonundan rastgele parolalarla üretilir ve git'e eklenmez (`.gitignore`). Bu parolalar yalnızca o yerel container içindir; başka hiçbir yerde kullanmayın.
- **Varsayılan olarak atlanır:** `POSTGRES_TEST_HOST`, `MSSQL_TEST_HOST`, `ORACLE_TEST_HOST` tanımlı değilse entegrasyon testleri atlanır; normal `pytest` koşusunda ve CI'da çalışmazlar.

Testlerin kapsamı (`tests/container_common.py` içindeki ortak sözleşme + veritabanına özgü testler):
- Keşif ve profil: `list_schemas`, `list_tables`, `describe_table`, `list_columns` (büyük/küçük harfli şema dahil), `get_view_definition`, `profile_column`, `value_distribution` (k-anonimlik).
- `run_check` kabul ve ret örnekleri; lehçeye özgü sorgular gerçek motorda: `TOP`, `ROWNUM`, `FETCH FIRST`, `ILIKE`, `CONVERT`/`TRY_CAST`, `NVL`.
- İki katman: `ai_readonly` yazamaz; PostgreSQL'de kolon düzeyinde yetkisi olmayan `email` kolonu veritabanında reddedilir.
- `validate_sql`: olmayan tablo ve kolon yakalanır; **yazma yetkili** kullanıcıyla bile `DELETE`/`UPDATE`/`INSERT` derlenir ama satır sayıları değişmez; `CREATE TABLE … AS SELECT` tablo oluşturmaz.
- SQL Server: SHOWPLAN ayarının tek bağlantılı havuzda sonraki sorguya sızmadığı (kontrol testiyle birlikte). Oracle: `PLAN_TABLE`'a satır yazılmadığı ve korumasız `DBMS_SQL.PARSE`'ın DDL'i gerçekten çalıştırdığı (kontrol testi).

İlk koşuların bulduğu sorunlar:
- **`LIKE 'a%'` PostgreSQL'de çöküyordu.** SQLAlchemy parametresiz SQL'i sürücüye boş bir parametre listesiyle veriyor; psycopg bu durumda `%` işaretini yer tutucu sayıyor. Ham SQL artık parametre listesi olmadan gönderiliyor (`no_parameters`).
- **SQL Server ODBC sürücüsü `localhost`'u `::1`'e çözüyor ve IPv4'e dönmüyor.** Container portu yalnızca `127.0.0.1`'de açık olduğu için kit bağlantıları `127.0.0.1` kullanır. Kendi ortamınızda da SQL Server'a `localhost` yerine adresle bağlanmanız gerekebilir.
- **pyodbc hata mesajları tümüyle gizleniyordu** (`('<gizli>', "<gizli>")`). Artık okunur: `Invalid column name 'olmayan_kolon'`, `Invalid object name 'dwh.olmayan_tablo'`.
- **`profile_column` ve `value_distribution` Oracle'da hiç çalışmıyordu.** Araçlar nesne adlarını tırnaklı ve küçük harfli üretiyordu (`"dwh"."musteri"`); Oracle tırnaksız oluşturulan adları büyük harfle saklar ve tırnaklı küçük harfli adı bulamaz (`ORA-00942`, `ORA-00904`). Adlar artık veritabanının kendi yazımına çevriliyor (`Database.denormalize`); diğer veritabanlarında değişiklik yok.
- **Oracle'da `SYSTEM`/`SYSAUX` tablespace'indeki tablolar keşif araçlarında görünmez.** SQLAlchemy bunları tablo listesinden bilerek çıkarır. Oracle Free "lite" imajında `USERS` tablespace'i olmadığı için tohum betiği ayrı bir test tablespace'i (`DWH_TEST`) oluşturur. Gerçek ambarlarda tablolar zaten kendi tablespace'lerindedir.
- Salt-okunur kullanıcıyla DML doğrulaması üç veritabanında da yetki hatası verir (`permission denied for table siparis`, `The DELETE permission was denied …`, `ORA-41900: missing DELETE privilege …`); Trino'daki davranışla aynı.

Veritabanı gerektirmeyen karşılıkları normal test koşusundadır: `tests/test_validate_compile.py` (gönderilen ifadelerin sırası, ayarın geri alınması, DDL'in reddi), `tests/test_dialects_offline.py` (lehçe kararları) ve `tests/test_container_kits_offline.py` (yerel olmayan hedefin reddi, lisans kabulünün kullanıcıya bırakılması).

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

Betik container'ı başlatır, hazır olmasını bekler, `seed_trino.py` ile SQLite demo'suyla aynı sentetik veriyi yükler ve `tests/test_trino_integration.py` testlerini çalıştırır (21 test). `seed_trino.py` `memory.dwh` tablolarını siler; diğer tohum betikleri gibi hedef `localhost` / `127.0.0.1` değilse sürücüyü yüklemeden durur, test fixture'ı da tohumlamadan önce aynı denetimi yapar. Doğrulanan noktalar:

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

## Dosyalar

```
dwh_guard/            server.py (MCP araçları, HTTP auth) · guard.py (SQL kuralları)
                      masking.py · db.py · audit.py · config.py · risk.py (çok-turlu çıkarım koruması)
                      pii_suggest.py (metadata tabanlı PII kolon önerisi) · ner_tr.py (isteğe bağlı Türkçe NER)
                      vault.py (dwh-guard-redact: tersine çevrilebilir anonimleştirme kasası)
                      findings.py (DQ bulgu defteri / hafıza) · patterns.py + data/ (DQ kalıp araması / RAG)
                      demo.py + demo_data.py (tek komutluk demo, sentetik veri)
                      panel.py + panel_status.py + panel_static/ (izleme paneli, ayrı süreç)
                      workspace.py + workspace_static/ (danışman çalışma alanı, MCP sunucusunun sürecinde)
                      admin.py + admin_static/ (yönetim uygulaması, ayrı süreç) · managed.py (yönetimin yazdığı bağlantı dosyası)
                      db_check.py (bağlantının yetki denetimi, yalnızca katalog okur)
                      connections.py (çoklu bağlantı yönlendirmesi), access.py (token özeti, bitiş, yetki)
                      web.py + web_static/ (web arayüzlerinin ortak girişi, oturumu, görünümü; Atkinson Hyperlegible yazı tipi, OFL 1.1)
                      redact.py (kayıttaki SQL ve metnin temizlenmesi) · dq_report.py (bulgu geçmişi, CSV/Markdown)
claude-config/        managed-settings.example.json · mcp.example.json · hooks/ (çıktı maskeleme, istem DLP)
                      skills/dwh-guard (ajan iş akışı + veri kalitesi SQL kalıpları)
tests/                2454 test (+21 Trino, +183 PostgreSQL/SQL Server/Oracle entegrasyon; ortam yoksa atlanır):
                      guard, maskeleme, araçlar, stdio/HTTP, hook, Trino, panel, çalışma alanı, yönetim, eval,
                      PII önerisi, NER, anonimleştirme kasası, validate_sql derleme yolları ve plan süzmesi, lehçe kararları,
                      Oracle guard kuralları (paket fonksiyonu, dblink, genel eş anlamlı),
                      şemasız adlar (PostgreSQL, SQL Server, SQLite),
                      skill kalıpları (her kalıp run_check'ten geçmeli), bulgu defteri, kalıp araması (isabet kapısı), demo
evals/fuzz.py         guard fuzz testi: rastgele sorgu üretir, iki kopyada karşılaştırır (başlangıç sorguları: evals/fuzz_korpus.sql)
evals/                red-team ve DQ eval paketi: senaryolar · kanarya veri seti · 4 mod · mock/openai/anthropic sürücüleri · --repeats
                      published/ (gerçek modelle resmi koşu raporları ve trace'ler)
                      ner_eval.py (Türkçe NER katmanının precision/recall ve gecikme ölçümü)
trino-test/           docker-compose · erişim kuralları · seed_trino.py · run_trino_test.ps1 · config şablonları
postgres-test/ mssql-test/ oracle-test/
                      docker-compose · seed_*.py · run_*_test.ps1 · config.*-test.yaml · test.env.example (parolalar ilk çalıştırmada üretilir)
compose.yaml          tek komutluk demo           .env.example  gizli bilgi şablonu (değersiz)
config.example.yaml   müşteri ortamı şablonu      config.demo.yaml  yerel deneme
ornek_oturum.py       ajanın göreceklerini gösteren örnek oturum
config.keyring.example.yaml  gerçek Trino/Iceberg şablonu (keyring)   dwh_kesif.py  salt-okuma metadata keşfi (+ --pii-oner)
```

Bağımlılık: `mcp` Python SDK **2.x** (`MCPServer` API'si). 1.x ile çalışmaz.

## Video demo

72 saniyelik demo videosu, [HyperFrames](https://hyperframes.heygen.com) ile HTML'den üretildi:
[docs/demo/dwh-guard-demo.mp4](demo/dwh-guard-demo.mp4).
Türkçe altyazılı, arka planda müzik var, sahneler geçişlerle bağlanıyor. Demo çıktısı, izleme panelinin ekranları
ve [eval sonuçları](olcum.md) gerçek; paneldeki çağrılar uydurma bir denetim kaydından gelir.
Kaynak dosyalar [docs/demo/video/](demo/video/) altında: hikâye seçenekleri `STORYLINES.md`, çekim planı `SPEC.md`.
Yeniden üretmek için Node.js 22+ ve FFmpeg (ffprobe dahil) gerekir; o klasörde:

```bash
npx hyperframes render
```

README'nin üstündeki sessiz GIF aynı videodan üretilir (`docs/demo/` içinde):

```bash
ffmpeg -y -i dwh-guard-demo.mp4 -an -filter_complex "fps=12.5,scale=1200:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=64:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" dwh-guard-demo.gif
```

Yalnızca önizlemek için `npx hyperframes preview` yeterlidir (FFmpeg gerekmez).
