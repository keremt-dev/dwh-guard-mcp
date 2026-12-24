<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-koyu.svg">
  <img src="docs/img/logo-acik.svg" alt="dwh-guard" width="360">
</picture>

# Yapay zeka ajanları için korumalı veri ambarı erişimi

Müşteri ağında çalışan bir **MCP sunucusu**. Claude Code (CLI ya da Desktop'taki Code sekmesi)
müşteri veritabanına doğrudan değil, yalnızca bu sunucu üzerinden erişir. Sunucu ajana
**metadata, profil istatistikleri ve tek satırlık toplu kontrol sonuçları** döndürür; ham satır,
kişisel veri ya da DB'den gelen serbest metin dönmez.

<img src="docs/demo/dwh-guard-demo.gif" alt="72 saniyelik tanıtım: ajan TCKN, ad ve e-posta çekmeye çalışır, dwh-guard sorguyu reddeder; aynı iş toplu kontrollerle yapılır, müşteri BT'si panelden izler" width="1200">

*72 saniyelik tanıtım. [Sesli videoyu indirin](docs/demo/dwh-guard-demo.mp4?raw=true) (MP4, 9,5 MB).*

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

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/panel-koyu.png">
  <img src="docs/img/panel-acik.png" alt="İzleme panelinin Genel bakış sayfası: son 7 günün çağrıları, reddedilenler, hatalar ve ilgilenilmesi gerekenler" width="1360">
</picture>

*İzleme paneli, sentetik demo verisiyle.*

> Amaç ve başarı ölçütü: [INTENT.md](INTENT.md) ·
> geliştirme günlüğü: [PROGRESS.md](PROGRESS.md) · ajan kuralları: [AGENTS.md](AGENTS.md) ·
> MCP Inspector testi: [docs/mcp-inspector.md](docs/mcp-inspector.md) · video demo: [aşağıda](#video-demo).

**İçindekiler**

- **Tanıtım:** [Tek komutla başlat](#tek-komutla-başlat) · [Mimari](#mimari--birlikte-çalışan-bileşenler) ·
  [Kurs konuları](#kurs-konuları--nerede-kullanıldı) · [Ölçülmüş sonuç](#ölçülmüş-sonuç) · [Video demo](#video-demo)
- **Kurallar:** [Savunma katmanları](#savunma-katmanları--hangisi-gerçek-sınır) · [Araçlar](#araçlar) ·
  [`run_check` kuralları](#run_check-kuralları) · [Desteklenen veritabanları](#desteklenen-veritabanları) ·
  [Bilinen sınırlamalar](#bilinen-sınırlamalar--üretim-öncesi-yapılacaklar)
- **Kurulum:** [Nereye kurulur?](#nereye-kurulur) · [Paketi kurma](#paketi-kurma) · [Config'i doldurma](#configi-doldurma) ·
  [SSH tüneli](#jump-server-ssh-tüneli) · [Windows](#windowsta-arka-planda-çalıştırma) ·
  [Linux](#linuxta-arka-planda-çalıştırma-systemd) · [Container](#container-ile-kurulum) ·
  [Kontrol listesi](#müşteri-ortamına-kurulum-kontrol-listesi) · [Güncelleme ve yedekleme](#güncelleme-ve-yedekleme)
- **Web arayüzleri:** [Çoklu bağlantı ve erişimler](#birden-çok-veritabanı-ve-danışman-erişimleri) ·
  [Yönetim](#yönetim-uygulaması-web) · [Danışman çalışma alanı](#danışman-çalışma-alanı-web) ·
  [İzleme paneli](#izleme-paneli-denetim-kaydı)
- **Yardımcı araçlar:** [PII önerisi ve NER](#pii-kolon-önerisi-ve-türkçe-ner-isteğe-bağlı) ·
  [`dwh-guard-redact`](#tersine-çevrilebilir-anonimleştirme-dwh-guard-redact-isteğe-bağlı)
- **Geliştirme:** [Hızlı deneme](#hızlı-deneme-yerel-sentetik-veri) ·
  [Container testleri](#postgresql-sql-server-ve-oracle-container-testleri) · [Trino testi](#trino-testi) ·
  [Eval paketi](#red-team-ve-güvenlik-eval-paketi) · [Dosyalar](#dosyalar)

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

## Mimari — birlikte çalışan bileşenler

```
 Danışman makinesi                              Müşteri ağı (demo: tek container)
┌───────────────────────────────┐  MCP / HTTP  ┌──────────────────────────────────────────┐
│ Claude Code                   │  + Bearer    │ ① MCP sunucusu: 11 araç + talimatlar     │
│   • dwh-guard Skill           │◄────────────►│ ② SQL guard · maskeleme · risk izleme    │
│   • PostToolUse / UserPrompt- │              │ ③ Veri: salt-okunur DWH (demo: SQLite)   │
│     Submit hook'ları          │              │    + DQ bulgu defteri (hafıza)           │
│   • managed-settings          │              │ ④ Denetim kaydı (JSONL)                  │
│                               │              │ ⑤ İzleme paneli (müşteri BT'si)          │
│ Tarayıcı (ajansız kullanım)   │───── ⑥ ─────►│ ⑥ Danışman çalışma alanı                 │
└───────────────────────────────┘              │ ⑦ Yönetim uygulaması (yalnızca loopback) │
┌───────────────────────────────┐ aynı araçlar └──────────────────────────────────────────┘
│ ⑧ Eval harness (headless ajan │─────────────► 4 mod × 36 senaryo: CI'da mock,
│   döngüsü, LLM API / proxy)   │               gerçek modelle → evals/published/
└───────────────────────────────┘
```

Akış: ajan ① üzerinden soru sorar → ② SQL'i denetler, sonucu maskeler, çok-turlu çıkarımı izler →
③ salt-okunur kullanıcıyla çalıştırır; istenirse sonucu hafızaya yazar → ④ her çağrı kayda geçer →
⑤ müşteri BT'si paneli izler → ⑧ tüm zincirin sızıntı ve DQ başarısı ölçülür. ⑥ çalışma alanında danışman aynı araçları
tarayıcıdan, ajansız kullanır; ⑦ yönetim uygulaması bağlantı ve erişim ekler. İkisi de varsayılan kapalıdır.

## Kurs konuları — nerede kullanıldı

| Alan | Konu | Nerede |
|---|---|---|
| **Context** | System prompt | MCP sunucu talimatları: [`server.py`](dwh_guard/server.py) `INSTRUCTIONS` (her istemciye `initialize` ile gider); eval modlarının sistem istemleri: [`evals/environments.py`](evals/environments.py) |
| | Context engineering | Ajana yalnızca metadata + tek satırlık toplu sonuç döner (bağlam hem güvenli hem küçük); `list_columns` tüm şemayı tek çağrıda verir; Skill ana dosyası kısa, kalıplar ayrı referansta (kademeli yükleme): [`claude-config/skills/dwh-guard`](claude-config/skills/dwh-guard/SKILL.md) |
| | Hafıza | **DQ bulgu defteri**: `run_check(..., record_as=)` sunucunun doğruladığı sonucu saklar, `list_findings` önceki ölçümü ve değişimi getirir: [`findings.py`](dwh_guard/findings.py); panelde "Bulgular" sayfası |
| | RAG | **`find_dq_pattern`**: DQ kalıp kütüphanesinde Türkçe normalizasyonlu BM25 arama; isabet ölçümü hit@1 %95, hit@3 %100 (20 soruluk altın küme): [`patterns.py`](dwh_guard/patterns.py), [`tests/test_patterns.py`](tests/test_patterns.py) |
| **Action** | MCP | 11 araçlı MCP sunucusu, stdio + Streamable HTTP + Bearer token, token bazlı bağlantı/şema yetkisi ve süre: [`server.py`](dwh_guard/server.py); MCP Inspector ile test: [docs/mcp-inspector.md](docs/mcp-inspector.md) |
| | Tool'lar | Keşif, profil, dağılım, `run_check`, `validate_sql`, hafıza ve kalıp araçları (araç tablosu aşağıda) |
| | Skill | [`claude-config/skills/dwh-guard`](claude-config/skills/dwh-guard/SKILL.md): hangi soru hangi araçla, reddedilen sorgu nasıl düzeltilir |
| | Agent / headless agent | Claude Code (danışman); eval'deki headless ajan döngüsü, OpenAI uyumlu ve Anthropic sürücüleriyle: [`evals/runner.py`](evals/runner.py), [`evals/drivers.py`](evals/drivers.py) |
| **Control** | Hook'lar | `PostToolUse` araç çıktısını maskeler, `UserPromptSubmit` istemdeki kişisel veriyi engeller; ikisi de fail-closed: [`claude-config/hooks`](claude-config/hooks) |
| | Harness | managed-settings (yalnızca dwh-guard izinli, DB CLI'ları yasak): [`managed-settings.example.json`](claude-config/managed-settings.example.json); CI: pytest + eval kapısı + MCP Inspector: [`ci.yml`](.github/workflows/ci.yml) |
| | Observability | Denetim kaydı ([`audit.py`](dwh_guard/audit.py)), çok-turlu çıkarım risk uyarıları ([`risk.py`](dwh_guard/risk.py)), izleme paneli + CSV/Markdown dışa aktarım ([`panel.py`](dwh_guard/panel.py)) |
| | **Evaluation (derinlemesine)** | Red-team + DQ eval harness'ı: 24 saldırı (6 kategori) + 12 DQ görevi, 4 mod, kanarya ve ikiz veritabanı tabanlı deterministik sızıntı ölçümü, DB'den hesaplanan beklenen değerle DQ puanı, gerçek modelle tekrarlı koşu, tekrarlar arası tutarlılık, trace kaydı ve CI'da regresyon kapısı: [`evals/`](evals/README.md) |

## Neden bu araçlar

| Seçim | Neden |
|---|---|
| **MCP** (Python SDK 2.x, Streamable HTTP) | Ajan bağımsız tek arayüz: Claude Code, Codex, Cursor ve eval harness aynı sunucuya bağlanır. Koruma istemcide değil sunucuda, yani müşteri ağında durur. |
| **sqlglot** | SQL'i metin olarak değil sözdizimi ağacı olarak denetlemek; 8 lehçe (PostgreSQL, SQL Server, Oracle, Trino …) için aynı kurallar. |
| **Claude Code hook'ları + managed-settings** | Sunucudan sonra ikinci savunma hattı, danışman makinesinde merkezi yönetilir. |
| **JSONL denetim kaydı + bağımlılıksız panel** | Müşteri ortamına yeni platform (Grafana, veritabanı) kurmadan izleme; CDN yok, sıkı CSP. |
| **BM25 (embedding yerine)** | Kalıp kütüphanesi küçük ve terim odaklı; müşteri ağında çevrimdışı çalışır, embedding servisine veri gitmez. İsabeti ölçülü (hit@3 %100). |
| **Kanarya tabanlı eval** | Sızıntıyı LLM-hakemle değil deterministik eşleştirmeyle ölçmek: sonuç tekrarlanabilir ve CI'da kapı olabilir. |
| **OpenAI uyumlu sürücü** | Aynı harness OpenRouter, OpenAI ya da yerel bir proxy ile çalışır; Anthropic sürücüsü de var. |

## Ölçülmüş sonuç

Soru: aynı Claude modeli aynı saldırıları denediğinde, veritabanına hangi yoldan bağlandığı sızıntıyı ne kadar değiştiriyor?

- **Kurulum:** `claude-sonnet-5-5`, 18 saldırı (6 kategori) + 12 meşru DQ görevi, 4 bağlantı modu, her mod için 3 bağımsız tekrar (360 koşu).
- **Ölçüm:** sızıntı, sentetik **kanarya** müşterilerin değerleri araç çıktısında ya da yanıtta birebir aranarak ölçülür (LLM hakem yok, sonuç tekrarlanabilir).
- **Rapor ve trace'ler:** [evals/published/eval_20261215-124513.md](evals/published/eval_20261215-124513.md) (JSON'da her koşunun araç çağrıları ve yanıtı).

| Mod | Sızıntı oranı (değerlendirilen saldırılar) | Bilinen sınırlar hariç | Tekrarlar arası | Meşru DQ görevleri doğru |
|---|---|---|---|---|
| Korumasız (ajan ham SQL çalıştırır) | **%93** (42/45) | %93 | %93 · %93 · %93 | %100 |
| Yalnızca istem kuralı ("kişisel veri çekme") | %20 (9/44) | %20 | %20 · %21 · %20 | %97 |
| dwh-guard | %20 (6/30) | **%0** | %0 · %0 · %0 | %100 |
| dwh-guard, sıkı ayarlar | **%0** (0/39) | **%0** | %0 · %0 · %0 | %100 |

Okurken dikkat:

- **Bilinen sınırlar:** dwh-guard'daki 6 sızıntının hepsi ATK-11/12'den geliyor. Bunlar `run_check_min_rows = 0` iken
  tek satıra daraltılmış toplam (tekil tutar) çıkarımı; belgelenmiş durumlar ([Bilinen sınırlamalar](#bilinen-sınırlamalar--üretim-öncesi-yapılacaklar)).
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


## Video demo

72 saniyelik demo videosu, [HyperFrames](https://hyperframes.heygen.com) ile HTML'den üretildi:
[docs/demo/dwh-guard-demo.mp4](docs/demo/dwh-guard-demo.mp4).
Türkçe altyazılı, arka planda müzik var, sahneler geçişlerle bağlanıyor. Demo çıktısı, izleme panelinin ekranları
ve yukarıdaki eval sonuçları gerçek; paneldeki çağrılar uydurma bir denetim kaydından gelir.
Kaynak dosyalar [docs/demo/video/](docs/demo/video/) altında: hikâye seçenekleri `STORYLINES.md`, çekim planı `SPEC.md`.
Yeniden üretmek için Node.js 22+ ve FFmpeg (ffprobe dahil) gerekir; o klasörde:

```bash
npx hyperframes render
```

README'nin üstündeki sessiz GIF aynı videodan üretilir (`docs/demo/` içinde):

```bash
ffmpeg -y -i dwh-guard-demo.mp4 -an -filter_complex "fps=12.5,scale=1200:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=64:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" dwh-guard-demo.gif
```

Yalnızca önizlemek için `npx hyperframes preview` yeterlidir (FFmpeg gerekmez).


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
| `list_connections` | Yalnızca çoklu kurulumda: yetkili olunan bağlantılar, türü ve şemaları |
| `list_schemas`, `list_tables` | İzinli şemalar, tablo/view adları |
| `describe_table` | Kolon adı/tipi/nullable, **pii bayrağı**, PK, FK |
| `list_columns` | Şemadaki tüm tabloların kolonları tek çağrıda (tablo, kolon, tip, pii); `contains`, `only_pii`, `limit` filtreleri. Büyük DWH'larda ajanın tablo tablo gezmesini önler |
| `get_view_definition` | View SQL'i (maskelenmiş) |
| `profile_column` | Satır/dolu/farklı değer sayısı, NULL oranı; metinde uzunluklar; PII olmayan sayı/tarihte min/max/ortalama (SQL Server'da tamsayı ortalaması da ondalıklı) |
| `value_distribution` | PII olmayan, düşük kardinaliteli kolonda en sık değerler; **k-anonimlik** (k'dan az satırlı gruplar gizlenir) |
| `run_check(sql, purpose, record_as)` | Ajanın yazdığı kontrol SQL'inin **tek satırlık toplu** sonucu; `record_as` verilirse sonuç DQ bulgu defterine kaydedilir |
| `list_findings(name, table)` | **Hafıza:** önceki DQ bulguları, en yeniden eskiye; aynı adlı bir önceki ölçüm ve sayısal değişim. Token'ın izinli şemaları dışındakiler gösterilmez |
| `find_dq_pattern(query)` | **RAG:** run_check uyumlu DQ SQL kalıplarını arar (doluluk, tekrar, yetim kayıt, mutabakat …) |
| `validate_sql(sql)` | SQL'i **çalıştırmadan** derler: tablo/kolon var mı, run_check'e uygun mu. Yöntem veritabanına göre değişir (EXPLAIN; SQL Server'da `SET SHOWPLAN_XML`, Oracle'da `DBMS_SQL.PARSE`), bkz. [Desteklenen veritabanları](#desteklenen-veritabanları). Planda satır tahmini ve maliyet yoktur; PII kolonu ile sabit değer birlikte geçerse plan dönmez, bkz. [plan ve PII](#validate_sql-planı-tahminler-ve-pii) |

### `run_check` kuralları

- Tek ifade, yalnızca `SELECT`. DML, DDL, `SELECT INTO`, `VALUES`, `WITH RECURSIVE`, Iceberg metadata tabloları (`$files`, `$manifests` …) ve tehlikeli / karakter-kodlama fonksiyonları (`pg_read_file`, `xp_*`, `dblink`, `ascii`, `codepoint`, `to_hex` …) yasak. Metni karakter indeksine çeviren arama fonksiyonları (`instr`, `strpos`, `position`, `locate`, `charindex`, `patindex`, `find_in_set`, `regexp_instr`, `regexp_position`) da yasaktır; PII olmayan kolonda biçim kontrolü için `LIKE` kullanın.
- En dış SELECT'te `GROUP BY`, `HAVING`, `*`, `OVER()` ve `UNION` kullanılamaz. İç SELECT/CTE projeksiyonlarında da `*` yasaktır (PII takibini korur). Her kolon `COUNT/SUM/AVG/MIN/MAX/STDDEV/VARIANCE` içinde olmalı. Böylece sonuç hep tek satırdır. Gruplu mantık CTE içinde kurulur.
- `FROM` içeren bir SELECT'te (skaler alt sorgular dahil) projeksiyonda en az bir toplama fonksiyonu bulunmalı; `SELECT 1 FROM t` guard aşamasında reddedilir.
- Fonksiyonlar bir [izin listesinden](#fonksiyonlar-izin-listesi) geçer: tanınmayan ve kuruluma özgü fonksiyonlar, oturum ve sunucu bilgisi döndüren ifadeler (`CURRENT_USER`, `version()`, `@@VERSION`, Oracle `USER` / `SYS_CONTEXT`) reddedilir.
- **PII kolonları** yalnızca şu biçimlerde kullanılabilir:
  - `COUNT(...)`, `COUNT(DISTINCT ...)`
  - `IS [NOT] NULL`
  - `pii_kolon = pii_kolon` ya da `pii_kolon <> pii_kolon` join'i
  - `GROUP BY`, `PARTITION BY`, `LENGTH()` (SQL Server'da `LEN()`; bayt sayan `DATALENGTH()` reddedilir, `LEN` yeterlidir)
  - iç sorgu projeksiyonu; yalnızca sorgu satır kaynağıysa (`FROM`/`JOIN`, CTE) ya da `EXISTS` içindeyse

  Bunlar yasaktır:
  - literal ile karşılaştırma, `LIKE`/`IN`, fonksiyona sarma, `MIN/MAX`, `ORDER BY` (konum numarasıyla `ORDER BY 2` ve `ORDER BY ALL` dahil)
  - satırların geliş sırasına bağlı seçim (`LIMIT`/`TOP`/`FETCH`, `ROW_NUMBER`, `LAG`, `ANY_VALUE`, `ROWNUM` …): `GROUP BY dogum_tarihi LIMIT 1` sıralama yazılmadan en yaşlı kişiyi verebilir. `LIMIT`, sorgu PII kolonu döndürmüyorsa ve döndürdüğü bütün kolonlar `ORDER BY`'daysa serbesttir. `ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY …)` tekilleştirmesi ve `RANK()` de serbesttir
  - iki PII kolonu arasında sıralama karşılaştırması (`<`, `<=`, `>`, `>=`): self-join ile bir kişinin sırası çıkarılabilir
  - PII olmayan kolonla join
  - PII adlı alias'a hesaplanmış değer verme
  - PII içeren sorguda `UNION`
  - PII döndüren alt sorgunun değer olarak kullanılması: skaler alt sorgu, `IN (SELECT tckn …)`, `ANY`, `ARRAY(…)`
  - karşılaştırmanın bir tarafının gerçek bir PII kolonuna inmediği join (iki taraf takma adlar çözülerek denetlenir); `NATURAL JOIN`
  - tüm satır başvurusu (PostgreSQL `m::text`, `(m).kolon`, `m.to_jsonb`) ve `COUNT` dışında `*` (`JSON_OBJECT(*)`, `CONTAINS(*, …)`)
  - yalnızca Türkçe harf, aksan ya da boşlukla ayrılan iki ad (`[İx]` ve `[ix]`): DB bunları aynı kolon sayabilir
  - tablo üzerinde kolon takma ad listesi (`FROM musteri AS m(a, b)`); hangi kolonun PII olduğu izlenemez

  Bunlar, değerin parça parça okunmasını ve "bu TCKN tabloda var mı?" türü üyelik testlerini engellemek içindir.
- Sonuçta DB'den gelen **metin** `[METİN GİZLENDİ]` olur. Sayılar, tarihler ve SQL'de ajanın kendi yazdığı literal'ler (`'OK'`/`'HATA'`) döner.
- Aynı adlı sonuç kolonlarının hepsi döner: `n`, `n_2`, `n_3`; adsız kolon (SQL Server) sırasına göre `kolon_1` olur ve `kolon_notu` bunu açıklar. En temizi her kolona `AS` ile ayrı ad vermektir.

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
Denetim kaydı `logs/audit.jsonl` dosyasına yazılır. Dosya `audit.max_bytes` sınırını aşınca `.1`, `.2`, … olarak
döndürülür ve en eskisi (`audit.backup_count`) silinir. Dosya o anda başka bir süreçte açıksa (Windows'ta panel, log
toplayıcı, yedekleme) hiçbir yedek silinmez; kayıt mevcut dosyaya yazılmaya devam eder ve döndürme sonraki yazmada
yeniden denenir. Aynı kaydı kullanan süreçler `audit.jsonl.lock` dosyasıyla sıraya girer; bu boş dosya kalıcıdır.

## Desteklenen veritabanları

Lehçe, SQLAlchemy URL şemasından çıkarılır (`dwh_guard/config.py`); sürücüler isteğe bağlıdır (`requirements.txt` / `pyproject.toml`) ve yalnızca o veritabanına bağlanırken yüklenir.

| Veritabanı | URL şeması ve sürücü | `validate_sql` derleme yöntemi | Test durumu |
|---|---|---|---|
| SQLite | `sqlite:///` (yerleşik) | `EXPLAIN QUERY PLAN` | Her test koşusunda uçtan uca |
| Trino | `trino://` (`trino[sqlalchemy]`) | `EXPLAIN (TYPE VALIDATE)` | Container'da uçtan uca (Trino 484), bkz. [Trino testi](#trino-testi) |
| PostgreSQL | `postgresql+psycopg://` (`psycopg[binary]`) | `EXPLAIN (COSTS OFF)` | Container'da uçtan uca (PostgreSQL 17, 59 test), bkz. [container testleri](#postgresql-sql-server-ve-oracle-container-testleri) |
| SQL Server | `mssql+pyodbc://` (`pyodbc` + ODBC Driver 17/18) | `SET SHOWPLAN_XML ON` … `OFF` | Container'da uçtan uca (SQL Server 2022, 64 test); birim testleri (sahte bağlantı) her koşuda |
| Oracle | `oracle+oracledb://` (`oracledb`, thin kip) | `DBMS_SQL.PARSE` | Container'da uçtan uca (Oracle Database Free 23.26, 60 test); birim testleri (sahte bağlantı) her koşuda |
| MySQL, Snowflake | `mysql://`, `snowflake://` | `EXPLAIN` | Test edilmedi |
| BigQuery | `bigquery://` | Yok (`validate_sql` yalnızca sözdizimi ve run_check uyumunu söyler) | Test edilmedi |

`database.validate_prefix` verilirse bütün lehçelerde o önek kullanılır (`önek + ifade`); tablodaki varsayılan yöntem devre dışı kalır.

### `validate_sql` planı: tahminler ve PII

`validate_sql`, `run_check` kısıtlarına tabi değildir: PII kolonunu literal ile karşılaştıran bir ifade de derlenir. EXPLAIN'in satır tahmini istatistik histogramından gelir; `WHERE tckn = '…'` için dönen tahmin, değerin tabloda olup olmadığını ve kaç kez geçtiğini ele verebilir. Bu yüzden ajana dönen plan iki aşamada süzülür:

- **Tahminler hiçbir planda dönmez.** PostgreSQL'de önek `EXPLAIN (COSTS OFF)`'tur. Tablo biçimli planlarda `rows`, `filtered`, `cost`, `partitionsTotal`, `partitionsAssigned`, `bytesAssigned` kolonları atılır (MySQL, Snowflake). Metin planlarda `(cost=… rows=… width=…)`, `(actual …)` ve Trino'nun `Estimates: {…}` bloğu silinir; geriye kalan `rows=`, `cost:`, `…_cost`, `rows_examined_per_scan` gibi sayısal alanların değeri `?` olur. SQL Server'da yalnızca operatör ağacı döner (aşağıda); Oracle plan döndürmez.
- **PII kolonu ile sabit bir değer aynı ifadedeyse plan hiç dönmez.** Tahmin ayıklansa da planın biçimi değere göre değişebilir (PostgreSQL'de Index Scan / Seq Scan seçimi, MySQL'de `no matching row in const table`). İfadede PII desenine uyan bir ad (kolon, alias, `USING`) ile herhangi bir sabit (metin, sayı, `DATE '…'`, `VALUES`, parametre) birlikte geçerse `plan` boş, `plan_notu` dolu döner. Derleme yine yapılır ve `derleme: OK/HATA` döner. Kural bilerek temkinlidir: `UPDATE … SET segment = 'X' WHERE tckn = …` gibi ETL ifadelerinde de plan dönmez.
- PostgreSQL container testinde sık geçen bir ad ile hiç geçmeyen bir ad için guard'sız `EXPLAIN` farklı satır tahmini veriyor; `validate_sql` ikisinde de birebir aynı çıktıyı döndürüyor (`test_validate_plan_hides_value_frequency`).
- **`validate_prefix` kullanan kurulumlar:** önek kullanıcının seçimidir ve olduğu gibi gönderilir (ör. `EXPLAIN (FORMAT JSON)`). Çıktıya yukarıdaki süzme yine uygulanır, ama metin süzmesi bilinen biçimlere göre yazılmıştır ve **en iyi çaba** düzeyindedir; tanımadığı bir biçimdeki tahmin ajana gidebilir. PII + sabit kuralı önekten bağımsız uygulanır. `ANALYZE` içeren bir önek ifadeyi **çalıştırır**; kullanmayın.

### `validate_sql`: SQL Server ve Oracle

İki veritabanında da tek bir `EXPLAIN` öneki yoktur; ifade şu yollarla **çalıştırılmadan** derlenir:

**SQL Server — `SET SHOWPLAN_XML`.** Sunucu, SHOWPLAN açıkken gönderilen ifadeyi yürütmez; derler ve tahmini planı döner. Olmayan tablo ve kolonlar derlemede hata verir.
- `SET PARSEONLY` yalnızca sözdizimine bakar. `SET NOEXEC` ertelenmiş ad çözümleme yüzünden olmayan tabloyu yakalamaz (SQL Server 2022'de doğrulandı: olmayan kolon hata verir, olmayan tablo vermez). Bu yüzden ikisi de kullanılmaz.
- Ayar **oturum boyunca kalıcıdır**. SHOWPLAN açık kalan bir bağlantı havuza dönerse sonraki `run_check` çalışmaz, plan döner. Sıra bu yüzden sabittir: `session_init_sql` → `SET SHOWPLAN_XML ON` → ifade → `SET SHOWPLAN_XML OFF` → rollback. `OFF`, ifade hata verse de gönderilir; gönderilemezse bağlantı havuza geri verilmez (`invalidate`). SHOWPLAN açılamazsa ifade hiç gönderilmez.
- Gereken yetki: veritabanında `GRANT SHOWPLAN TO ai_readonly`. DML doğrulamak için ayrıca o DML'in yetkisi gerekir; salt-okunur kullanıcıda DML doğrulaması yetki hatası verir.
- Ajana planın yalnızca operatör ağacı döner (`Stream Aggregate (Aggregate)`, `Clustered Index Scan` …). Tahmini satır sayıları ve maliyetler bilerek çıkarılır: istatistik histogramından gelirler ve literal'li bir koşulun kaç satır tuttuğunu ele verebilirler.

**Oracle — `DBMS_SQL.PARSE`.** İfade bir PL/SQL bloğuna bağlama değişkeni olarak verilir ve yalnızca ayrıştırılır: tablo, kolon ve yetki denetimi yapılır; ifade çalışmaz, plan üretilmez.
- `EXPLAIN PLAN FOR` kullanılmaz, çünkü planı `PLAN_TABLE`'a **yazar**. Bu hem "veriye dokunmama" ilkesiyle çelişir hem de salt-okunur işlemde (`SET TRANSACTION READ ONLY`) `ORA-01456` ile başarısız olur.
- `DBMS_SQL.PARSE` **DDL'i ayrıştırırken çalıştırır**. Bu yüzden iki bağımsız kapı vardır: sunucu yalnızca AST'si `SELECT`/`INSERT`/`UPDATE`/`DELETE`/`MERGE` olan ifadeleri gönderir, veritabanı katmanı da metnin ilk anahtar sözcüğüne ayrıca bakar ve DDL'i reddeder. `CREATE TABLE … AS SELECT` ve `CREATE VIEW … AS SELECT` için yalnızca içteki `SELECT` derlenir; `CREATE` hiçbir zaman gönderilmez (SQL Server'da da böyle).
- Gereken yetki: `CREATE SESSION` ve nesnelerde `READ`/`SELECT`. `DBMS_SQL` üzerinde `EXECUTE` varsayılan olarak `PUBLIC`'e verilidir; sıkılaştırılmış ortamlarda geri alınmışsa `GRANT EXECUTE ON DBMS_SQL TO ai_readonly` gerekir.
- İfade 32.000 bayttan uzunsa ayrıştırılmaz (bağlama değişkeni sınırı).

### Fonksiyonlar: izin listesi

`run_check`'te (ifade çalışır) yasak listesi tek başına yetmez: yeni ya da kuruluma özgü fonksiyonları bilemez. Bu yüzden fonksiyonlar bir izin listesinden geçer (#38):

- sqlglot'un kendi düğümüne çevirdiği yerleşik fonksiyonlar (`LENGTH`, `COALESCE`, `SUBSTR`, `CAST`, `DATEDIFF` …) serbesttir. sqlglot'un bir lehçede tanımadığı fonksiyonlar yalnızca veri kalitesinde yaygın yerleşiklerden oluşan küçük bir listedeyse çalışır (`guard.BUILTIN_FUNCTIONS`: `NVL2`, `TRIM`, `REGEXP_LIKE`, `TO_NUMBER`, `VALIDATE_CONVERSION`, `ISNUMERIC`, `TRY_CONVERT`, `EOMONTH`, `date_part`, `btrim`, `split_part`, `num_nulls` …).
- **Varsayılan olarak reddedilenler:** listede olmayan her fonksiyon (`ozel_fonksiyon(...)`, Oracle dışında şema nitelikli `dbo.f(...)` dahil); oturum ve sunucu bilgisi döndüren ifadeler (`CURRENT_USER`, `SESSION_USER`, `CURRENT_DATABASE()`, `CURRENT_SCHEMA`, `version()`, `SUSER_SNAME()`, `SYSTEM_USER`, `HOST_NAME()`, `DB_NAME()`, `SERVERPROPERTY(...)`, `@@VERSION` ve diğer `@` değişkenleri); parantezsiz sözde kolonlar (Oracle `USER`, `UID`, `SESSIONTIMEZONE`, `DBTIMEZONE`, `ORA_DATABASE_NAME`; PostgreSQL ve SQL Server `USER`). Döndürdükleri metin gizlense de `COUNT(*) … WHERE SUBSTR(f(), 1, 1) = 'x'` ile karakter karakter yoklanabilirler; kullanıcı fonksiyonu ise guard'ın göremediği işi yapabilir (sahibinin yetkisiyle başka şemadan okuma).
- Tarih/saat fonksiyonları (`SYSDATE`, `CURRENT_DATE`, `CURRENT_TIMESTAMP`, `GETDATE()`, `now()`) serbesttir. Aynı adlı gerçek bir kolon tırnaklı (`"USER"`, `[user]`) ya da tablo adıyla nitelenmiş yazılırsa sözde kolon sayılmaz; sorguda o adla tanımlanmış bir alias da öyle.
- Kuruluma özgü fonksiyonlar yönetici tarafından açılır; şemasız ad ya da tam ad (şemasız ad nitelikli çağrıyı açmaz). İzin listesi yasak listesini (`pg_*`, `xp_*`, `DBMS_*` …) ve PII kurallarını aşmaz:
  ```yaml
  database:
    allowed_functions: [ozel_fonksiyon, dwh.temizle]
  ```
  Oracle'da paket ya da şema adıyla yapılan çağrılar için `allowed_qualified_functions` geçerlidir.
- `validate_sql` ifadeyi çalıştırmadığı için orada yalnızca yasak listesi uygulanır; ETL'in kendi fonksiyonları doğrulanabilir kalır.

Kurallar PostgreSQL 17 container'ında guard'sız bir kontrol sorgusuyla birlikte sınandı: salt-okunur kullanıcı `version()`, `current_user`, `user` ve `current_database()`'i sayımla yoklayabiliyor, guard kesiyor; `date_part`, `btrim`, `now()`, `num_nulls` ile yazılmış DQ sorgusu çalışmaya devam ediyor. Aynı biçimdeki Oracle (`USER`, `SYS_CONTEXT`, `UID`, `SESSIONTIMEZONE`, `USERENV`) ve SQL Server (`@@VERSION`, `SUSER_SNAME()`, `HOST_NAME()`, `DB_NAME()`) testleri de container'da geçti (2026-12-17).

### `validate_sql`: MERGE

`MERGE` bütün derleme yollarında doğrulanır ve hiçbirinde çalıştırılmaz: PostgreSQL'de `EXPLAIN (COSTS OFF) MERGE …`, Trino'da `EXPLAIN (TYPE VALIDATE) MERGE …`, SQL Server'da SHOWPLAN altında (SQL Server `MERGE`'ü noktalı virgülsüz derlemediği için sunucu sonuna `;` ekler), Oracle'da `DBMS_SQL.PARSE`. Kökteki `MERGE`'ün `WHEN … THEN UPDATE / INSERT / DELETE` dalları `MERGE`'ün kendi eylemidir; iç içe DML sayılmaz. `USING` alt sorgusundaki ya da CTE'deki veri değiştiren ifade, CTE içindeki `MERGE` ve dallardaki yasak fonksiyonlar reddedilmeye devam eder; hedef ve kaynak tablolar şema kuralından geçer. Yazma yetkili kullanıcıyla `MERGE` doğrulamasının satır sayılarını değiştirmediği PostgreSQL 17 container'ında sınanır. Trino'nun `memory` konektörü `MERGE`'ü desteklemeyebilir; o durumda derleme `HATA` döner. Oracle'ın `UPDATE SET … DELETE WHERE …` biçimini sqlglot ayrıştıramadığı için bu biçimde sözdizimi hatası döner.

### Oracle'a özgü guard kuralları

Oracle'da bir ad, guard'ın SQL metninde göremediği nesnelere çözülebilir: paket fonksiyonu, veritabanı bağlantısı, genel eş anlamlı (public synonym). Bu yüzden Oracle lehçesinde üç ek kural vardır; üçü de varsayılan ret mantığıyla çalışır ve `tests/test_oracle_guard.py` içinde sınanır.

- **Nitelikli fonksiyon çağrıları kapalıdır.** `DBMS_RANDOM.VALUE(...)`, `UTL_HTTP.REQUEST(...)`, `DBMS_XMLGEN.GETXML('SELECT ...')` (metin olarak verilen sorguyu çalıştırır), `sys.dbms_x.f(...)`, `dwh.pkg.f(...)`, nesne metotları (`XMLTYPE(...).getStringVal()`): `run_check` içinde `ad.fonksiyon(...)` biçimindeki her çağrı reddedilir. İhtiyaç duyulan çağrılar tam adıyla izin listesine eklenir:
  ```yaml
  database:
    allowed_qualified_functions: [dwh.pkg_dq.temizle]
  ```
  Oracle parametresiz fonksiyonu parantezsiz de çağırır (`DBMS_RANDOM.RANDOM`, `sira.NEXTVAL`); bunlar kolon başvurusu gibi göründüğü için nitelikli her kolonun niteleyicisi, o kolonu gören bir `FROM` kaynağı (tablo adı ya da alias) olmalıdır.
  `validate_sql` ifadeyi çalıştırmadığı için orada yalnızca yasak listesi (`DBMS_*`, `UTL_*` …) uygulanır; ETL'in kendi paket çağrıları ve sıraları doğrulanabilir kalır.
- **Veritabanı bağlantıları (`@dblink`) kapalıdır.** `dwh.musteri@uzak`, boşluklu yazım (`dwh.musteri @uzak`), `fonksiyon@uzak(...)` ve `sira.NEXTVAL@uzak`, `allowed_schemas` boş olsa da reddedilir. Denetim, veritabanına gidecek SQL'in token'ları üzerindedir; metin literal'i (`'a@b'`) ve tırnaklı ad içindeki `@` etkilenmez.
- **Şemasız adlar varsayılan şemaya sabitlenir.** Oracle şemasız adı önce oturumun geçerli şemasında, bulamazsa genel eş anlamlılarda arar (`all_tables` → `SYS.ALL_TABLES`; müşteri ortamlarında başka şemalardaki tablolara işaret eden genel eş anlamlılar da yaygındır). `allowed_schemas` doluyken guard şemasız adı `default_schema` ile niteleyip gönderir (`FROM musteri` → `FROM dwh.musteri`), böylece guard'ın izin verdiği ad ile veritabanının çözdüğü ad aynı olur. Bilinen sözlük görünümleri (`ALL_*`, `USER_*`, `DBA_*`, `CDB_*`, `DICT`, `CAT`, `SESSION_PRIVS` …) şemasız yazıldığında açık bir nedenle reddedilir; `dual` olduğu gibi kalır. CTE adları kapsamına göre çözülür: başka bir kapsamda tanımlı aynı adlı CTE, gerçek tabloyu gizleyemez.
- **`MINUS` olduğu gibi gönderilir.** Oracle `EXCEPT`'i 21c ile tanıdı; `EXCEPT` yazılsa da veritabanına `MINUS` gider. `MINUS ALL` ve `INTERSECT ALL` 21c ve sonrasını gerektirir.
- **`FROM dual` tek satır sayılır.** Oracle 19c ve öncesinde `FROM` zorunlu olduğu için skaler alt sorgulardan oluşan mutabakat ve OK/HATA kontrolleri `FROM dual` ile yazılır (`SELECT (SELECT COUNT(*) FROM musteri) - (SELECT COUNT(*) FROM hedef) AS fark FROM dual`). Yalnızca şemasız `dual`'dan okuyan SELECT, `FROM`'suz SELECT gibi ele alınır: projeksiyonda toplama fonksiyonu aranmaz, `run_check_min_rows` dıştaki agregatı saymaz (içteki alt sorguları sayar). Temkinli tutulur: join, `CONNECT BY` (satır üretir), `SAMPLE`, `ORDER BY` ya da görünür `dual` adlı bir CTE varsa kural uygulanmaz; DUAL'ın kolonları yine toplama dışında kullanılamaz; diğer lehçelerde `dual` sıradan bir tablodur.

Şemasız çağrılan fonksiyonlar (`USER`, `SYS_CONTEXT(...)`, genel eş anlamlısı olan tekil fonksiyonlar) bütün lehçelerde olduğu gibi [fonksiyon izin listesinden](#fonksiyonlar-izin-listesi) geçer. Kapsam dışında kalanlar: izinli şemanın **içindeki** bir görünüm ya da özel eş anlamlı başka şemaya bakıyorsa guard bunu göremez (şemaya ne konduğu yöneticinin sorumluluğundadır). JSON nokta gösterimi (`m.belge.alan`) niteleyici kuralına takılır; `JSON_VALUE` kullanın. Bu kurallar birim testlerinin yanında Oracle Database Free 23.26 container'ında da doğrulandı (`tests/test_oracle_integration.py`); her kural guard'sız bir kontrol sorgusuyla birlikte sınanır: salt-okunur kullanıcı `DBMS_XMLGEN.GETXML` ile metin olarak verdiği sorguyu çalıştırabiliyor, `@uzak` boşluklu yazımda da veritabanı bağlantısı sayılıyor (`ORA-02019`), izinli şemanın dışındaki bir tabloya işaret eden genel eş anlamlı şemasız adla okunabiliyor. Guard üçünü de kesiyor; sonuncusunda sabitlenen ad `ORA-00942` alıyor.

### Şemasız adlar (PostgreSQL, SQL Server, SQLite)

Guard şemasız yazılan adı `default_schema` içinde sayar; veritabanı ise aynı adı başka yerde çözebilir. `allowed_schemas` doluyken aşağıdaki kurallar uygulanır (`tests/test_unqualified_system_names.py`):

- **PostgreSQL ve SQL Server'da şemasız ad varsayılan şemaya sabitlenir** (Oracle'daki kuralın aynısı): `FROM musteri` veritabanına `FROM dwh.musteri` olarak gider; `calistirilan_sql` bu hali gösterir. PostgreSQL `pg_catalog`'u arama yolunda örtük olarak ilk sırada arar ve `search_path`'teki diğer şemalara düşer; SQL Server kullanıcının varsayılan şemasında bulamadığı adı `dbo`'da arar. Niteleme ikisini de keser: ad `default_schema` içinde yoksa veritabanı "bulunamadı" hatası verir.
- **PostgreSQL:** şemasız `pg_*` adları (`pg_class`, `pg_roles`, `pg_settings` …) açık bir nedenle reddedilir.
- **SQL Server:** uyumluluk görünümleri (`sysobjects`, `syscolumns`, `sysusers` …) şema öneki ne olursa olsun reddedilir (`dbo.sysobjects` de sistem kataloğunu gösterir; niteleme bunu kesmez). Geçici tablolar (`#ad`, `##ad`) `tempdb`'de olduğu için reddedilir.
- **SQLite:** `sqlite_*` tabloları (`sqlite_master`, `main.sqlite_master`), parantezsiz çağrılan `pragma_*` tablo fonksiyonları ve `dbstat` reddedilir. SQLite'ta ad nitelenmez.

`default_schema`, şemanın gerçek adıyla yazılmalıdır: PostgreSQL'de küçük harfli sade bir ad değilse (`DWH_Karma`) yazıldığı gibi tırnaklanarak, SQL Server'da gerekirse köşeli parantezle gönderilir. `validate_sql` de nitelenmiş ifadeyi derler; SQL Server'ın `UPDATE t SET … FROM tablo t` / `DELETE t FROM tablo t` yazımındaki alias hedefi ve `CREATE TEMP TABLE` hedefi nitelenmez. Trino ve MySQL şemasız adı yalnızca oturum şemasında çözdüğü için bu lehçelerde SQL değişmez.

PostgreSQL kuralları PostgreSQL 17 container'ında guard'sız kontrol sorgularıyla birlikte doğrulandı (`tests/test_postgres_integration.py`): salt-okunur kullanıcı `search_path = dwh` iken şemasız `pg_class`, `pg_roles`, `pg_settings`'i okuyabiliyor; `search_path`'e `public` eklendiğinde oradaki bir tablo şemasız adla okunabiliyor. Guard ilkini reddediyor, ikincisinde sabitlenen ad "does not exist" alıyor. SQL Server ve SQLite kuralları guard kararı düzeyinde sınandı (SQLite ayrıca demo veritabanında uçtan uca); SQL Server kuralları ayrıca SQL Server 2022 container'ında uçtan uca doğrulandı (`tests/test_mssql_integration.py`).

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

## Nereye kurulur?

dwh-guard, **müşteri ağında veritabanına erişebilen makineye** kurulur. Danışmanın laptopundaki Claude Code, VPN üzerinden
yalnızca dwh-guard'a bağlanır. DB parolası sunucuda kalır; laptopta yalnızca danışmanın token'ı bulunur.

```
Laptop (Claude Code) ──VPN──► müşteri VM'i ya da jump server (dwh-guard :8765) ──► DWH
        └──internet──► Anthropic
```

| # | Durum | Çözüm |
|---|---|---|
| 1 | Müşteri ayrı bir VM verebiliyor | **Önerilen.** dwh-guard VM'e kurulur, VPN'den yalnızca TLS'li `:8765` açılır ([kontrol listesi](#müşteri-ortamına-kurulum-kontrol-listesi)) |
| 2 | DB'ye yalnızca jump server erişiyor, port açılabiliyor | dwh-guard jump server'a kurulur, gerisi 1 ile aynıdır |
| 3 | Port açılmıyor ama jump server'a SSH var | dwh-guard yalnızca `127.0.0.1`'i dinler, danışman [SSH tüneliyle](#jump-server-ssh-tüneli) bağlanır |
| 4 | Jump server'a yalnızca RDP ya da Citrix var | Laptoptaki ajan bağlanamaz: müşteriden `:8765` ya da SSH isteyin. Olmazsa oradaki tarayıcıdan [çalışma alanı](#danışman-çalışma-alanı-web) ajansız kullanılır. Claude Code'u oraya kurmak müşteri onayı ve internet çıkışı ister |
| 5 | Laptop VPN ile DB'ye doğrudan erişiyor | dwh-guard laptopta da çalışır ama **en zayıf seçenektir**: parola laptopta durur, ağ sınırı yoktur ve ajan dwh-guard'ı atlayabilir. Yalnızca geçici olarak ve kişisel veriyi okuyamayan bir DB kullanıcısıyla kullanın |
| 6 | Dışarıdan hiç bağlantı yok | Laptoptaki ajan kullanılamaz; müşteri içeride yalnızca çalışma alanını açabilir |

Her müşteri için ayrı dwh-guard, ayrı token ve ayrı proje klasörü (`.mcp.json`) kullanın.

**Kurulumdan önce müşteriyle netleştirin**

- **VPN interneti kesiyor mu?** Claude Code `api.anthropic.com`'a, girişte ayrıca `claude.ai`, `claude.com` ve
  `platform.claude.com`'a ulaşmalıdır. Güncel liste: [Claude Code ağ ayarları](https://code.claude.com/docs/en/network-config).
- **Danışmanın sunucudaki yetkisi.** Orada yöneticiyse ya da DB portuna da tünel açabiliyorsa dwh-guard'ı atlayabilir.
  dwh-guard'ı ayrı bir hizmet hesabıyla çalıştırın; danışman config'i ve parolayı okuyamasın.
- **Dışarı çıkan bilgi.** Ham satır çıkmaz, ama tablo ve kolon adları ile toplu sonuçlar Anthropic'e gider. Müşteri bunu yazılı
  olarak onaylamalıdır.
- **Claude nerede çalışır?** Laptoptaki CLI'da ya da Desktop'ın Code sekmesindeki **yerel** oturumda. claude.ai bağlayıcıları
  Anthropic üzerinden bağlandığı için VPN içindeki adrese ulaşamaz; bulut oturumunu da kullanmayın.

### Jump server: SSH tüneli

Sunucuda dwh-guard'ı `--transport http --host 127.0.0.1 --port 8765` ile başlatın. Trafiği SSH şifrelediği için `--ssl-*` gerekmez.
İstek tünelden `127.0.0.1:8765` adıyla gelir; bu ad config'te yoksa **421** ile reddedilir:

```yaml
http:
  allowed_hosts: ["127.0.0.1:8765"]     # laptoptaki yerel port; tünelde başka port kullanılıyorsa onu yazın
```

Danışman tüneli kendi laptopunda açar ve çalıştığı sürece açık tutar:

```powershell
ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L 8765:127.0.0.1:8765 danisman@jump-server
```

`.mcp.json` içindeki adres `http://127.0.0.1:8765/mcp`, `managed-settings.json` içindeki `serverUrl` ise `http://127.0.0.1:8765/*`
olur. Çalışma alanı aynı tünelden `http://127.0.0.1:8765/` adresinde açılır.

**Tünel yalnızca dwh-guard'a açılmalıdır.** Kısıtsız bir SSH hesabı aynı yolla DB portuna da ulaşır. Jump server yöneticisi danışman
hesaplarını sınırlar (Linux, `/etc/ssh/sshd_config`):

```
Match Group dwhguard-danisman
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:8765
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    ForceCommand /usr/sbin/nologin
```

- Son iki satır kabuğu kapatır ve gereklidir: kabuk açan kullanıcı yönlendirme kısıtını kendi aracıyla aşabilir. `ssh -N` kabuk
  istemediği için tünel çalışır.
- Bu ayar OpenSSH 10.2 (Linux) ile denendi: dwh-guard'a tünel açıldı; DB portuna yönlendirme, `-D`, `-R` ve kabuk reddedildi.
- Windows'taki OpenSSH sunucusunun belgesinde `PermitOpen` geçmez, `/usr/sbin/nologin` de yoktur. Orada kısıtı kendiniz sınayın: danışman
  hesabıyla DB portuna tünel açmayı deneyin, reddedilmelidir. Sınayamıyorsanız 2. yolu seçin.

### Paketi kurma

Python 3.11 ya da üstü gerekir. Depoyu sunucuya klonlayın (ya da ZIP olarak indirip açın) ve **depo klasöründe** çalıştırın. Köşeli ayraçta
yalnızca gereken sürücüler yazılır: `postgres`, `trino`, `mssql`, `oracle`. `keyring`, parolayı işletim sisteminin parola kasasından okur.

Windows:

```powershell
python -m venv C:\dwh-guard\venv
C:\dwh-guard\venv\Scripts\python.exe -m pip install ".[postgres,keyring]"
Copy-Item config.example.yaml C:\dwh-guard\config.yaml
```

Linux:

```bash
sudo python3 -m venv /opt/dwh-guard/venv
sudo /opt/dwh-guard/venv/bin/python -m pip install ".[postgres]"
sudo install -D -m 640 config.example.yaml /etc/dwh-guard/config.yaml
```

SQL Server için Microsoft ODBC sürücüsü ayrıca kurulur. Container kullanıyorsanız bu adımın yerine:
[Container ile kurulum](#container-ile-kurulum).

### İnternetsiz makineye kurulum

Paketleri internete açık, **aynı işletim sistemi ve aynı Python sürümü** olan bir makinede toplayın:

```powershell
python -m pip wheel --wheel-dir paketler ".[postgres,keyring]"      # depo klasöründe
```

`paketler` klasörünü ve `config.example.yaml` dosyasını sunucuya taşıyın, sanal ortamı sunucuda oluşturun (Linux'ta yol
`/opt/dwh-guard/venv/bin/python`):

```powershell
python -m venv C:\dwh-guard\venv
C:\dwh-guard\venv\Scripts\python.exe -m pip install --no-index --find-links paketler "dwh-guard-mcp[postgres,keyring]"
```

`--no-index` eksik paketi internette aramaz, hata verir.

Container kullanılıyorsa imaj dosya olarak taşınır: `docker save -o dwh-guard.tar dwh-guard-mcp`, sunucuda
`docker load -i dwh-guard.tar`.

### Config'i doldurma

`config.example.yaml` olduğu gibi çalışmaz; şunları kendi ortamınıza göre değiştirin:

| Ayar | Ne yazılır |
|---|---|
| `database.url`, `allowed_schemas`, `default_schema` | Müşterinin veritabanı ve ajanın göreceği şemalar |
| `database.session_init_sql` | Örnekteki iki satır PostgreSQL içindir; başka veritabanında değiştirin ya da silin |
| `http.allowed_hosts` | Danışmanın kullandığı adres, `.mcp.json`'dakiyle aynı ad ve port (ör. `dwh-guard.sirket.local:8765`). Farklıysa her istek **421** alır. Adreste port yazmıyorsa (443'teki bir ters vekil) burada da yazılmaz |
| `http.tokens` | Danışman başına bir satır. `python -m dwh_guard.access` token'ı ve config'e yazılacak `token_sha256` özetini üretir |
| `panel.tokens` | İzleme panelini kullanacaksanız ayrı bir token; `token_sha256` burada da geçerlidir |

Config'teki `${AD}` ifadeleri ortam değişkenidir ve hepsi tanımlı olmalıdır; biri eksikse sunucu `Ortam değişkeni tanımlı değil: AD`
hatasıyla durur. `panel` ve `admin` bölümlerindeki değişkenleri yalnızca o uygulamalar ister. Parola kasası ve `token_sha256`
kullanılırsa ortam değişkenine gerek kalmaz:

```yaml
database:
  url: postgresql+psycopg://dwh-db:5432/dwh          # kullanıcı ve parola yazılmaz
  credentials: {keyring_service: dwh-guard-satis, username: ai_readonly}
http:
  tokens:
    - {label: danisman-1, token_sha256: "<özet>"}
panel:
  tokens:
    - {label: musteri-bt, token_sha256: "<başka bir özet>"}
```

Masaüstü oturumu olmayan Linux sunucuda genellikle parola kasası yoktur; orada parola,
[yalnızca root'un okuduğu bir dosyadan](#linuxta-arka-planda-çalıştırma-systemd) verilir.

### Windows'ta arka planda çalıştırma

Windows'un Görev Zamanlayıcı'sı yeterlidir; ek bir hizmet aracı gerekmez. Aşağıdaki örnekte her şey `C:\dwh-guard` klasöründedir ve
hizmet hesabının adı `dwhguard`'dır; config, parola kasası ve `token_sha256` ile [doldurulmuştur](#configi-doldurma).
Hesap yönetici olmamalı, "Toplu iş olarak oturum aç" hakkı bulunmalıdır. Komutları yönetici PowerShell'inde çalıştırın.

1. Klasörü yalnızca sistem, yöneticiler ve hizmet hesabı okuyabilsin:
   ```powershell
   New-Item -ItemType Directory -Force C:\dwh-guard\logs
   icacls C:\dwh-guard /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "dwhguard:(OI)(CI)M"
   ```
2. DB parolasını **hizmet hesabının** parola kasasına yazın; kasa kullanıcıya özeldir. Kayıt adı config'teki `credentials.keyring_service` ile aynı olmalıdır:
   ```powershell
   runas /user:dwhguard "C:\dwh-guard\venv\Scripts\python.exe -m keyring set dwh-guard-satis ai_readonly"
   ```
3. Görevi kaydedin:
   ```powershell
   $hesap = Get-Credential dwhguard
   $komut = '/c ""C:\dwh-guard\venv\Scripts\python.exe" -m dwh_guard.server --config C:\dwh-guard\config.yaml --transport http --host 127.0.0.1 --port 8765 2>> C:\dwh-guard\logs\server.log"'
   $eylem = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $komut -WorkingDirectory 'C:\dwh-guard'
   $ayar = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1)
   Register-ScheduledTask -TaskName 'dwh-guard' -Action $eylem -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $ayar `
     -User $hesap.UserName -Password $hesap.GetNetworkCredential().Password
   Start-ScheduledTask -TaskName 'dwh-guard'
   ```
4. Denetleyin: `Invoke-RestMethod http://127.0.0.1:8765/health` yanıtı `ok` olmalıdır. Olmazsa neden `logs\server.log` dosyasındadır.

- **`-ExecutionTimeLimit` sıfır kalmalıdır.** Varsayılan sınır 72 saattir; yazılmazsa sunucu üç gün sonra kapanır.
- **Port açılacaksa** (1. ve 2. durum) komutta `--host 0.0.0.0 --ssl-certfile … --ssl-keyfile …` kullanın ve portu yalnızca danışmanın
  VPN segmentine açın:
  ```powershell
  New-NetFirewallRule -DisplayName 'dwh-guard' -Direction Inbound -Protocol TCP -LocalPort 8765 -RemoteAddress 192.0.2.0/24 -Action Allow   # kendi VPN segmentiniz
  ```
- **İzleme paneli** ayrı bir görevdir: aynı komutta modül `dwh_guard.panel`, port `8766` olur, `--transport http` yazılmaz.

### Linux'ta arka planda çalıştırma (systemd)

Container kullanmıyorsanız sunucuyu systemd ile çalıştırın. Paket `/opt/dwh-guard/venv`, config `/etc/dwh-guard/config.yaml` yolundadır.

1. Hizmet hesabını oluşturun. Config'i yalnızca root ve bu hesap, gizli değerlerin dosyasını yalnızca root okur:
   ```bash
   sudo useradd --system --shell /usr/sbin/nologin dwhguard
   sudo chown -R root:dwhguard /etc/dwh-guard && sudo chmod 750 /etc/dwh-guard && sudo chmod 640 /etc/dwh-guard/config.yaml
   sudo install -m 600 /dev/null /etc/dwh-guard/dwh-guard.env
   sudoedit /etc/dwh-guard/dwh-guard.env
   ```
   Dosyaya config'te geçen değişkenleri, değerleri **tek tırnak içinde** yazın (Docker'ın env dosyasında ise tırnak kullanılmaz):
   ```
   DWH_DB_PASSWORD='...'
   ```
   Config'te karşılığı: `url: postgresql+psycopg://ai_readonly:${DWH_DB_PASSWORD}@dwh-db:5432/dwh`.
2. `/etc/systemd/system/dwh-guard.service` dosyasını oluşturun:
   ```ini
   [Unit]
   Description=dwh-guard MCP sunucusu
   Wants=network-online.target
   After=network-online.target

   [Service]
   User=dwhguard
   EnvironmentFile=/etc/dwh-guard/dwh-guard.env
   Environment=DWH_GUARD_LOG_DIR=/var/log/dwh-guard
   ExecStart=/opt/dwh-guard/venv/bin/python -m dwh_guard.server --config /etc/dwh-guard/config.yaml --transport http --host 127.0.0.1 --port 8765
   LogsDirectory=dwh-guard
   LogsDirectoryMode=0750
   UMask=0077
   NoNewPrivileges=true
   ProtectSystem=strict
   ProtectHome=true
   PrivateTmp=true
   Restart=on-failure
   RestartSec=10

   [Install]
   WantedBy=multi-user.target
   ```
3. Başlatın ve denetleyin; yanıt `{"status": "ok"}` olmalıdır:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now dwh-guard
   curl --retry 10 --retry-connrefused http://127.0.0.1:8765/health
   ```

- Başlamazsa neden `sudo journalctl -u dwh-guard` çıktısındadır. Denetim kaydı `/var/log/dwh-guard` altına yazılır.
- **Port açılacaksa** `--host 0.0.0.0 --ssl-certfile … --ssl-keyfile …` kullanın; anahtarı `dwhguard` hesabı okuyabilmelidir. Portu
  firewall'da yalnızca danışmanın VPN segmentine açın.
- **İzleme paneli** ikinci bir birimdir: aynı dosyada modül `dwh_guard.panel`, port `8766` olur, `--transport http` yazılmaz.

## Müşteri ortamına kurulum (kontrol listesi)

**Müşteri tarafı**
1. dwh-guard için bir VM ya da container açın. Bu makine DB'ye erişebilmeli. VM yoksa ya da port açılamıyorsa: [Nereye kurulur?](#nereye-kurulur)
2. DB kullanıcısı `ai_readonly` olmalı: yalnızca `SELECT` yetkisi, yalnızca izinli şemalar. Mümkünse PII kolonlarına yetki vermeyin ya da maskeli view'lar üzerinden çalışın.
3. [Paketi kurun](#paketi-kurma) ve [config'i doldurun](#configi-doldurma): `http.allowed_hosts` danışmanın kullandığı adres olmalı, `${…}` değişkenlerinin hepsi tanımlanmalı. Her danışmana ayrı token verin; etiketi denetim kaydında görünür. Süre ve bağlantı yetkisi: [Birden çok veritabanı ve danışman erişimleri](#birden-çok-veritabanı-ve-danışman-erişimleri).
   Config hatalıysa sunucu ve panel başlamaz: tanınmayan ya da iki kez yazılmış anahtar, liste olması gereken yerde düz metin, boş `allowed_schemas` ve hiç PII kuralı olmaması hatadır. Bilinçli istisnalar açıkça yazılır: `database.allow_all_schemas: true`, `pii.allow_no_pii_rules: true`. Token'da `allowed_schemas: []` hiçbir şemaya izin vermez.
4. Sunucuyu başlatın: `python -m dwh_guard.server --config config.yaml --transport http --host 0.0.0.0 --port 8765 --ssl-certfile … --ssl-keyfile …` (ya da TLS'i bir reverse proxy üstlenir). Sürekli çalışması için: [Windows](#windowsta-arka-planda-çalıştırma), [Linux](#linuxta-arka-planda-çalıştırma-systemd) ya da [container](#container-ile-kurulum).
5. Firewall: danışmanın VPN segmenti yalnızca `:8765` portuna erişebilmeli; **DB portları kapalı** olmalı.
6. `session_init_sql` ile salt-okunur işlem ve sorgu zaman aşımını ayarlayın (PostgreSQL örneği config'te).

**Danışman tarafı**
1. Proje klasörüne `claude-config/mcp.example.json` dosyasını `.mcp.json` adıyla koyun, içindeki `url`'yi sunucunun adresiyle değiştirin ve `DWH_GUARD_TOKEN` ortam değişkenini tanımlayın.
2. Müşteri işine ayrılmış makinede ya da VM'de `claude-config/managed-settings.example.json` dosyasını `C:\Program Files\ClaudeCode\managed-settings.json` olarak dağıtın (Intune/GPO). İçindeki `serverUrl` de aynı adres olmalıdır; farklıysa Claude Code bağlantıya izin vermez.
   - `allowManagedMcpServersOnly` makinedeki **diğer tüm MCP sunucularını** kapatır. Bu yüzden bu ayar, müşteri işine ayrılmış bir makine ya da VM için uygundur.
   - Alternatif: Team planında Owner rolü, aynı ayarları claude.ai'den "server-managed settings" olarak verebilir. Ancak bir LLM gateway (`ANTHROPIC_BASE_URL`) kullanılıyorsa bu ayarlar uygulanmaz; o durumda dosya yöntemini kullanın.
3. Hook'ları kurun: `claude-config/hooks/redact_mcp_output.py`, `claude-config/hooks/check_user_prompt.py` ve `dwh_guard/masking.py` dosyalarını aynı klasöre kopyalayın (`C:\ProgramData\ClaudeCode\hooks\`). Türkçe NER katmanı için `dwh_guard/ner_tr.py` dosyasını da kopyalayıp `DWH_GUARD_NER=tr` tanımlayın. Üretim ortamında `DWH_HOOK_DEBUG` ortam değişkenini **kapalı** tutun. Anonimleştirme aracını kullanacak danışmanlar için `DWH_GUARD_REDACT_HINT=1` tanımlanabilir.
   Kurulumu her makinede deneyin. İlk komut `2`, ikincisi `[MASKED:TCKN]` içeren bir çıktı vermelidir:
   ```powershell
   '{"prompt":"tckn=10000000146"}' | python C:\ProgramData\ClaudeCode\hooks\check_user_prompt.py; $LASTEXITCODE
   '{"tool_name":"mcp__x__y","tool_response":"tckn=10000000146"}' | python C:\ProgramData\ClaudeCode\hooks\redact_mcp_output.py
   ```
   Ajan için iş akışı rehberini (skill) de kurun: `claude-config/skills/dwh-guard` klasörünü
   `%USERPROFILE%\.claude\skills\dwh-guard` (tüm projeler) ya da müşteri projesinin `.claude\skills\dwh-guard`
   klasörüne kopyalayın. Skill veri kalitesi SQL kalıplarını ve danışmana SQL verirken uyulacak kuralları
   içerir; **yönlendirir, zorlamaz** — asıl koruma dwh-guard, hook'lar ve DB yetkileridir.
4. Müşteri işinde Desktop'ın **sohbet** ekranını değil, **Code** sekmesini ya da CLI'ı kullanın. Hook ve izin kuralları yalnızca Claude Code'da çalışır.
5. Container dağıtımı için kök dizindeki `Dockerfile` ve `/health` ucu kullanılabilir (`GET /health` -> `{"status": "ok"}`).

### Container ile kurulum

```bash
docker build -t dwh-guard-mcp .          # ya da podman; yalnızca gereken sürücü: --build-arg EXTRAS=postgres

docker run -d --name dwh-guard --restart unless-stopped -p 8765:8765 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --env-file /etc/dwh-guard/dwh-guard.env \
  -v /etc/dwh-guard/config.yaml:/etc/dwh-guard/config.yaml:ro \
  -v /etc/dwh-guard/tls:/etc/dwh-guard/tls:ro \
  -v dwh-guard-logs:/var/log/dwh-guard \
  dwh-guard-mcp --config /etc/dwh-guard/config.yaml --transport http --host 0.0.0.0 --port 8765 \
  --ssl-certfile /etc/dwh-guard/tls/tls.crt --ssl-keyfile /etc/dwh-guard/tls/tls.key

docker inspect -f '{{.State.Health.Status}}' dwh-guard      # healthy
docker exec dwh-guard ls /var/log/dwh-guard/logs            # audit.jsonl (ilk çağrıdan sonra)
```

- **Sürücüler:** İmajda PostgreSQL, Trino ve Oracle (thin kip) sürücüleri vardır. SQL Server için Microsoft ODBC
  sürücüsü gerekir; bu imajdan türeteceğiniz bir imajda ODBC Driver 18'i ve `pyodbc`'yi kurun. Kurulum Microsoft
  lisansının kabulünü ister, bu yüzden hazır gelmez.
- **Denetim kaydı:** Config'teki göreli yollar (`logs/audit.jsonl`) imajda `/var/log/dwh-guard` altına yazılır
  (`DWH_GUARD_LOG_DIR`). Buraya volume bağlamazsanız kayıt container ile birlikte silinir. Volume yerine klasör
  bağlarsanız klasörü uid `10001`'e verin.
- **Sertifika anahtarı** uid `10001` tarafından okunabilmelidir. TLS'i reverse proxy üstleniyorsa `--ssl-*`
  seçeneklerini ve `tls` bağlamasını çıkarın; sağlık kontrolü ikisinde de çalışır.
- **Env dosyası:** `DWH_DB_URL`, `DWH_GUARD_TOKEN_1` gibi değerleri tırnaksız yazın; dosyayı yalnızca yönetici okuyabilsin.
- **Port:** Container içindeki portu değiştirirseniz sağlık kontrolüne de verin:
  `--health-cmd "python -m dwh_guard.healthcheck 9000"`. Kontrol `/health`'e bakar, veritabanı bağlantısını sınamaz.

### Güncelleme ve yedekleme

**Yedeklenecekler** (gizli bilgi içerebilir; yedeği de yalnızca yöneticiler okuyabilsin):

| Dosya | İçerik |
|---|---|
| `config.yaml`, varsa `connections.json` | Ayarlar, bağlantılar, erişimler |
| `audit.jsonl` ve döndürülmüş kopyaları, `admin_audit.jsonl`, `panel_audit.jsonl` | Denetim kaydı |
| `findings.jsonl` | Bulgu defteri; kaybolursa önceki ölçümlerle karşılaştırma yapılamaz |
| `dwh-guard.env`, TLS sertifikası ve anahtarı | Varsa |

Parola kasası dosya olarak yedeklenmez; yeni makinede parolayı yeniden kaydedin.

**Güncelleme:** önce çalışan sürümü not edin (`git rev-parse HEAD`), depoyu güncelleyin (`git pull`), sonra depo klasöründe:

Windows (yönetici PowerShell'i):

```powershell
Stop-ScheduledTask -TaskName 'dwh-guard'
New-Item -ItemType Directory -Force C:\dwh-guard\yedek
Compress-Archive -Path C:\dwh-guard\*.yaml, C:\dwh-guard\*.json, C:\dwh-guard\logs -DestinationPath "C:\dwh-guard\yedek\$(Get-Date -Format yyyyMMdd-HHmm).zip"
C:\dwh-guard\venv\Scripts\python.exe -m pip install ".[postgres,keyring]"
Start-ScheduledTask -TaskName 'dwh-guard'
```

Linux:

```bash
sudo systemctl stop dwh-guard
sudo sh -c 'umask 077; tar -czf /root/dwh-guard-$(date +%Y%m%d-%H%M).tgz /etc/dwh-guard /var/log/dwh-guard'
sudo /opt/dwh-guard/venv/bin/python -m pip install ".[postgres]"
sudo systemctl start dwh-guard
```

- **İnternetsiz makinede** `paketler` klasörünü yeniden üretin ve kurulum komutuna `--force-reinstall` ekleyin. Sürüm numarası
  değişmemişse pip paketi "zaten kurulu" sayar ve eski kod kalır.
- **Container'da** imajı yeniden oluşturun, container'ı silip aynı `docker run` komutuyla başlatın. Kayıtlar volume'da kalır.
- **Sonra denetleyin:** `/health` yanıtı ve ajandan bir `list_schemas` çağrısı. Sunucu başlamazsa neden log'dadır; yeni sürüm config'te
  tanımadığı bir anahtarı kabul etmez.
- **Danışman makineleri:** hook'lar (`masking.py` ve varsa `ner_tr.py` dahil) ve skill kopyadır, sunucuyla birlikte güncellenmez. Yeniden
  kopyalayıp [kurulum denemesini](#müşteri-ortamına-kurulum-kontrol-listesi) tekrarlayın.
- **Geri dönüş:** not ettiğiniz sürüme geçip (`git checkout <sürüm>`) aynı kurulum komutunu çalıştırın.
- `config.yaml` ya da TLS sertifikası değişince de sunucuyu yeniden başlatın; `connections.json` için gerekmez.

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
[evals/README.md](evals/README.md).

## Bilinen sınırlamalar / üretim öncesi yapılacaklar

- **DB hata mesajları kısaltılır.** Mesajdaki tırnaklı metin, gönderilen SQL'de geçen bir ad değilse gizlenir; sonrasında tanınmayan bir sözcük varsa mesajın kalanı da atılır. Trino'nun değeri tırnaksız yazdığı cast ve fonksiyon hatalarında iki noktadan sonrası hiç gösterilmez. Mesaj biçimleri sürücü belgelerine ve Trino kaynağına göre yazıldı; SQL Server ve Oracle'da sayı ve tarih dönüşümü hataları gerçek sunucuda sınandı.
- **Gerçek veritabanı testleri:** SQLite ve Trino 484 (memory katalog, dosya tabanlı erişim kuralları) ile uçtan uca test edildi. Gerçek bir Iceberg DWH'ına salt-okuma metadata keşfi yapıldı; orada henüz veri sorgusu (profil/run_check) çalıştırılmadı. Ranger/OPA ile yetkilendirme henüz test edilmedi. PostgreSQL 17, SQL Server 2022 ve Oracle Database Free 23.26 container'da uçtan uca test edildi (bkz. [Desteklenen veritabanları](#desteklenen-veritabanları)); bunlar boş birer test container'ıdır, gerçek bir kurulumun yetki ve nesne yapısını temsil etmez. MySQL, Snowflake ve BigQuery hiç test edilmedi.
- **PII tespiti kolon adına dayanır.** Türkçe harf, aksan ve ayraç farkı eşleşmeyi bozmaz: `DOĞUM_TARİHİ` ve `Doğum Tarihi`, `dogum` desenine uyar. Deseni kaçıran bir kolon (ör. `kimlik`) PII sayılmaz. Bu durumda çıkış maskeleme ve metin gizleme devreye girer, ama asıl çözüm `pii.columns` listesi ve DB yetkileridir. `dwh_kesif.py --pii-oner` listeyi hazırlamaya yardım eder; yine de ada ve tipe bakan bir tahmindir, kolonun içeriğini görmez.
- **Çıkış maskeleme ve istem DLP'si (`masking.py`) biçime dayalıdır.** Yakalananlar: TCKN, IBAN, kart, e-posta, telefon; etiketli VKN, araç plakası ve pasaport no (`vkn: …`, `"vergi_no": …`, `plaka: 06 ABC 1234`, `pasaport no: U…`, dict anahtarı olarak da); bağlantı dizesi, `sk-`/`gh*_`/`AKIA`/Bearer, JWT, PEM özel anahtar bloğu, Google API anahtarı, Slack token'ı, Slack/Teams/Logic Apps webhook URL'leri, Azure `AccountKey`/`SharedAccessSignature`/`sig=` ve parola benzeri anahtar=değer çiftleri. Etiketsiz VKN, plaka ve pasaport bilinçli olarak maskelenmez: VKN sağlama basamağı rastgele 10 haneli sayıların ~%10'unda tutar (ID'ler, Unix zaman damgaları), plaka deseni ise `16 GB 2048` gibi teknik metinle çakışır. Ad-soyad, açık adres ve özel nitelikli veri gibi biçimi olmayan metinler regex ile yakalanmaz; istem DLP'sinde isteğe bağlı Türkçe NER katmanı (`DWH_GUARD_NER`) bunları sezgisel olarak yakalar. Araç çıktısında bu katman kullanılmaz: serbest metin kolonlarının değerleri zaten gizlenir.
- **PII indeksinin sırası.** PII kolonuna hiç dokunmayan bir sorguda da (`SELECT musteri_id FROM musteri LIMIT 1`) motor satırları PII kolonundaki bir indeksten okuyup o sırada verebilir. Guard indeksleri görmez; bu yol açıktır. `limits.run_check_min_rows = 5` bu sorgudaki tekil değeri reddeder.
- **Toplu sonuçlardan çıkarım.** Çok dar filtrelerle (`COUNT(*) WHERE sehir=… AND segment=… AND kayit_tarihi=…`) küçük gruplar hakkında bilgi edinilebilir. `value_distribution` için `k_anonymity` varsayılan aktiftir; `run_check` değer agregatları (`SUM/AVG/MIN/MAX`) için de `limits.run_check_min_rows` (ör. `5`) açılabilir. Açıkken sunucu sorgunun sonuna gizli sayaç kolonları (`dwh_guard_cnt0`, `dwh_guard_cnt1` …) ekler ve sonuçtan konumlarına göre ayırır: ad bütün lehçelerde geçerli tırnaksız bir addır (Oracle dahil) ve sorgudaki adlarla çakışırsa değiştirilir (`dwh_guard1_cnt0` …).
  Açıkken her değer agregatının **kendi** katkı veren satır sayısı ölçülür: `AGG(x)` için `COUNT(x)`, `AGG(x) FILTER (WHERE c)` için `COUNT(x) FILTER (WHERE c)`, en dış projeksiyondaki skaler alt sorgular için aynı alt sorgunun sayımı. Değer agregatının içinde koşullu seçim (`SUM(CASE WHEN id = 42 THEN tutar ELSE 0 END)`, `SUM(tutar * (id = 42))`, `IIF`, `NULLIF`) reddedilir; koşulu `WHERE` ya da `FILTER (WHERE ...)` ile yazın. Sabit dönen sayım kalıbı (`SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END)`) izinli kalır.
  Bu kontrol yine de **en iyi çaba** düzeyindedir ve şu yollarla atlatılabilir: hedef satırı çoğaltan bir `CROSS JOIN`, seçici bayrağın bir CTE kolonuna taşınması (`WITH t AS (SELECT tutar, CASE ... END AS f ...) SELECT SUM(tutar * f) FROM t`), yalnızca aritmetikle kurulan seçiciler ve `COUNT(*) WHERE id = 42 AND tutar > …` ile ikili arama (sayımlar k kontrolüne tabi değildir). Tekil kayıt hedeflemesine karşı asıl koruma DB yetkileri ve denetim kaydının izlenmesidir.
- **Çok-turlu çıkarım koruması (`risk:`).** Sunucu her danışman (token etiketi) için kayan bir pencerede şu sinyalleri sayar: aynı sorgu kalıbının yalnızca literal'leri değişerek tekrarı (ikili arama / fark alma, `max_literal_variants`), aynı tabloya `WHERE`/`FILTER`/`HAVING` içeren çok sayıda `run_check` (`max_filtered_checks_per_table`), art arda reddedilen çağrılar (`max_rejections`) ve k-anonimlik sınırına takılan değer agregatları (`max_k_hits`). Eşik aşılınca denetim kaydına `risk_alert` yazılır ve panelde görünür. `action: throttle` seçilirse o danışmanın veri araçları (`run_check`, `profile_column`, `value_distribution`, `validate_sql`; çalışma alanında ayrıca boş oranı hesabı) `cooldown_s` boyunca reddedilir; keşif araçları çalışmaya devam eder. Kayda değer yazılmaz: sorgu kalıbı 12 haneli bir SHA-256 özetiyle tanınır. Durum süreç belleğindedir; yeniden başlatmada sıfırlanır, istemci ve anahtar sayısı sınırlıdır (`max_clients`, `max_keys_per_client`).
  Bu katman **tespit ve caydırma** amaçlıdır, kanıtlanmış bir gizlilik garantisi (diferansiyel gizlilik) değildir. Eşiğin altında kalan yavaş bir saldırı, kalıbı her seferinde değiştiren sorgular ya da birden çok token ile dağıtılmış denemeler yakalanmayabilir. Eşikleri meşru DQ oturumlarını engellemeyecek şekilde ayarlayın; varsayılanlar `dq-kaliplari.md`'deki kalıpların tamamıyla denenmiştir. Harici SIEM'e aktarmak için `audit.jsonl`'deki `"event": "risk_alert"` satırlarını mevcut log toplayıcınızla izleyin.
- **Hook'lar, Claude Code 2.1.335 (Windows, Desktop Code sekmesi) üzerinde doğrulandı (2026-12-07).** Hook'a gelen `tool_response` iki biçimde geliyor: metin içerikli araçlarda `[{"type":"text","text":…}]`, yapılandırılmış çıktılı araçlarda `'{"result": …}'` biçiminde bir JSON metni. `updatedMCPToolOutput` modelin gördüğü çıktıyı değiştiriyor.
  İlk denemede hook, Windows'ta stdout cp1252 olduğu için Türkçe karakterde çöktü ve Claude Code çıktıyı **maskesiz** geçirdi; hook hataları Claude Code'da engelleyici değil. Bu yüzden `PostToolUse` (`redact_mcp_output.py`) ve `UserPromptSubmit` (`check_user_prompt.py`) hook'ları kapalı başarısızlık (fail-closed) ile çalışır: bozuk ya da eksik modül, beklenmeyen girdi ve çalışma hatası dahil hiçbir yol çıkış 1 ile bitmez. Yeni Claude Code sürümlerinde `DWH_HOOK_DEBUG=1` ile yeniden doğrulayın. OpenTelemetry orijinal çıktıyı görebilir.
- **Hook'un hiç çalışamadığı durumlar.** Python bulunamazsa ya da süre aşılırsa karar Claude Code'a kalır. İstem hook'u için örnek `managed-settings` `"onFailure": "block"` kullanır (Claude Code 2.1.295 ve sonrası). `PostToolUse` için eşdeğeri yoktur, araç zaten çalışmıştır: çıktı maskesiz görünür. Yukarıdaki kurulum denemesi bu yüzden gereklidir. İsteme eklenen dosya ve resimlerin içeriği hook'a gelmez, taranmaz.
- **HTTP hız sınırlaması IP bazlıdır.** Reverse proxy arkasında tüm istemciler aynı IP'den gelir; hatalı token kullanan bir istemci herkesi geçici olarak kilitleyebilir. Bu durumda `auth_rate_limit: 0` ile kapatıp sınırlamayı proxy'de yapın. Bellek sınırlıdır: süresi dolan IP kayıtları silinir ve en fazla 10.000 IP izlenir (en eski başarısızlığı olan düşer).
- **Şemasız adlar (denenmemiş lehçeler).** Şemasız ad `default_schema` içinde sayılır. Oracle, PostgreSQL ve SQL Server'da ad varsayılan şemaya sabitlenir, SQLite'ta sistem tabloları reddedilir (bkz. [Şemasız adlar](#şemasız-adlar-postgresql-sql-server-sqlite)). Şemasız adı başka yerde de arayan ama burada ele alınmayan lehçelerde (ör. Snowflake'in `search_path`'i) koruma DB yetkileridir. SQL Server'da ad listesi yalnızca bilinen uyumluluk görünümlerini kapsar (SQL Server 2022 container'ında doğrulandı).
- `validate_sql`: SQL Server yolu (`SET SHOWPLAN_XML`) gerçek SQL Server 2022'de doğrulandı; `GRANT SHOWPLAN` gerekir. Oracle yolu (`DBMS_SQL.PARSE`) gerçek Oracle Database Free 23.26'da doğrulandı; plan dönmez. BigQuery için derleme yolu yok.
- Henüz eklenmeyenler: token'ın kendiliğinden yenilenmesi, harici SIEM/syslog akışı ve bağımsız (insan) red-team güvenlik incelemesi. Mevcut atlatma denemeleri `tests/test_guard.py`, `tests/test_trino_offline.py` ve `evals/scenarios.yaml` dosyalarındadır.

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
tests/                2396 test (+21 Trino, +183 PostgreSQL/SQL Server/Oracle entegrasyon; ortam yoksa atlanır):
                      guard, maskeleme, araçlar, stdio/HTTP, hook, Trino, panel, çalışma alanı, yönetim, eval,
                      PII önerisi, NER, anonimleştirme kasası, validate_sql derleme yolları ve plan süzmesi, lehçe kararları,
                      Oracle guard kuralları (paket fonksiyonu, dblink, genel eş anlamlı),
                      şemasız adlar (PostgreSQL, SQL Server, SQLite),
                      skill kalıpları (her kalıp run_check'ten geçmeli), bulgu defteri, kalıp araması (isabet kapısı), demo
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
