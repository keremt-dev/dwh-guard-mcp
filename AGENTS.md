# AGENTS.md — dwh-guard üzerinde çalışan ajanlar için

Bu dosya, bu depoda çalışan her kodlama ajanının (Claude Code, Codex, Copilot, Cursor …) okuması
gereken tek kaynaktır. `CLAUDE.md` yalnızca buraya yönlendirir.

## Proje nedir

dwh-guard, yapay zekâ ajanlarının bir veri ambarına **doğrudan değil, korumalı bir MCP sunucusu
üzerinden** erişmesini sağlar. Ajana metadata, profil istatistikleri ve tek satırlık toplu kontrol
sonuçları döner; ham satır, kişisel veri (PII) ve DB'den gelen serbest metin dönmez. Amaç ve başarı
ölçütü: [INTENT.md](INTENT.md). Geliştirme günlüğü ve plan: [PROGRESS.md](PROGRESS.md).

| Klasör | İçerik |
|---|---|
| `dwh_guard/` | `server.py` (MCP araçları, HTTP/Bearer), `guard.py` (SQL kuralları), `masking.py`, `risk.py`, `audit.py`, `findings.py` (DQ bulgu hafızası), `patterns.py` (DQ kalıp araması), `panel.py` + `panel_static/` (izleme paneli), `workspace.py` + `workspace_static/` (danışman çalışma alanı), `admin.py` + `admin_static/` (yönetim uygulaması), `managed.py` (onun yazdığı dosya), `db_check.py` (yetki denetimi), `connections.py` (çoklu bağlantı), `access.py` (danışman token'ı, süre, yetki), `web.py` + `web_static/` (web girişi, oturum, ortak ön yüz), `demo.py` (tek komutluk demo) |
| `claude-config/` | Claude Code hook'ları, Skill, managed-settings ve MCP örnekleri |
| `evals/` | Red-team + DQ eval harness'ı; resmi sonuçlar `evals/published/` |
| `tests/` | pytest; DB container'ı gerektirenler ortam yoksa atlanır |
| `*-test/` | PostgreSQL / SQL Server / Oracle / Trino container test kitleri |

## Hangi bilgi nerede

`README.md` GitHub ziyaretçisi içindir: kısa kalır, ayrıntı eklenmez. Ayrıntı ilgili belgeye yazılır; işe başlamadan önce o belgeyi okuyun.

| Konu | Belge |
|---|---|
| Araç davranışı, `run_check` kuralları, lehçe farkları | [docs/guard-kurallari.md](docs/guard-kurallari.md) |
| Koruma katmanları, bilinen sınırlamalar | [docs/guvenlik.md](docs/guvenlik.md) |
| Panel, çalışma alanı, yönetim, erişimler | [docs/web-arayuzleri.md](docs/web-arayuzleri.md) |
| Kurulum, güncelleme, yedekleme | [docs/kurulum.md](docs/kurulum.md) |
| Eval yöntemi ve sonuçları | [docs/olcum.md](docs/olcum.md), [evals/README.md](evals/README.md) |
| PII kolon önerisi, NER, `dwh-guard-redact` | [docs/yardimci-araclar.md](docs/yardimci-araclar.md) |
| Bileşenler, seçimlerin nedenleri | [docs/mimari.md](docs/mimari.md) |
| Yerel deneme, container testleri, dosya haritası, test sayısı | [docs/gelistirme.md](docs/gelistirme.md) |

## Nasıl çalıştırılır

```powershell
# Kurulum (Windows; kısa bir yolda çalışın, ör. C:\kt\dwh-guard-mcp)
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,eval]"

# Tek komutluk demo: sentetik DB + MCP sunucusu (:8765) + panel (:8766)
docker compose up --build          # ya da: podman compose up --build
.\.venv\Scripts\python.exe -m dwh_guard.demo   # container'sız eşdeğeri
```

## Nasıl test edilir

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests
.\.venv\Scripts\python.exe -m evals.run_eval --driver mock --fail-on-leak
.\.venv\Scripts\python.exe -m evals.fuzz --start 1 --seeds 1000 --fail-on-finding      # guard değiştiyse
```

Gerçek modelle eval (anahtar yalnızca `.env` içinde; bkz. `.env.example`):

```powershell
.\.venv\Scripts\python.exe -m evals.run_eval --driver openai --model <model> --repeats 3 --save-traces --out-dir evals/published
```

CI `DWH_GUARD_STRICT_SKIPS=1` ile koşar: beklenmeyen bir atlama (ör. kurulmamış paket) hatadır. Bilerek atlanan yeni bir
test türünün nedenini `tests/skip_policy.py` listesine ekleyin.

Container entegrasyon testleri: `.\postgres-test\run_postgres_test.ps1` (benzerleri `mssql-test/`,
`oracle-test/`, `trino-test/`). `test.env` parolaları ilk çalıştırmada üretilir.

## Nasıl yayına alınır

- `main` dalına doğrudan push yok: dal aç → PR → CI (Linux ve Windows'ta pytest + mock eval `--fail-on-leak`) yeşil → merge.
- Container imajı: `Dockerfile`; müşteri kurulumu [docs/kurulum.md](docs/kurulum.md)'deki kontrol listesine göre yapılır.

## Fuzz döngüsü

Üç skill, `.claude/skills/` altında; her biri ayrı oturumda çalışabilir:

1. `guard-fuzz`: rastgele sorgularla tarar, bulguyu yerel deftere yazar (`logs/fuzz/BULGULAR.md`, git'e girmez).
2. `guard-dogrula`: tek bulguyu güncel kodda yeniden dener ve karar verir.
3. `guard-duzelt`: doğrulanmış tek bulgu için önce başarısız testi, sonra düzeltmeyi yazar ve kanıtlı PR hazırlar.

Düzeltilmemiş açık herkese açık bir yere yazılmaz (issue, PR, commit). Düzeltme dalı kullanıcı onayıyla gönderilir; PR'ı kullanıcı birleştirir.

## Kurallar

**Güvenlik değişmezleri — bozulursa iş bitmemiş sayılır**

1. Hiçbir araç ham satır, PII değeri ya da DB'den gelen serbest metin döndürmez. Yeni bir MCP aracı
   `server.py` içindeki `call()` üzerinden geçmelidir (maskeleme + denetim kaydı + risk gözlemi). Web arayüzü için ikinci
   bir veri yolu yazılmaz: yalnızca web'in kullandığı araç da `build_tools` içinde `@web_tool` ile tanımlanır.
   Yanıt, danışmanın yetkisi olmayan bağlantının adını ya da varlığını belli etmez.
2. Yeni araç ya da yeni çıktı alanı için **sızıntı testi** yazılır: sentetik kanarya değerleri
   (`tests/demo_db.py`, `evals/`) çıktıda görünmemelidir.
3. Hook'lar kapalı başarısızlıkla (fail-closed) çalışır; hata durumunda çıktı maskesiz geçmemelidir.
4. Hafızaya (`findings.py`) yalnızca toplu sonuç ve literal'leri maskelenmiş SQL yazılır.
- Web arayüzleri `web.py`'deki `WebAuth` + `SecurityHeaders` arkasında çalışır; metin DOM'a yalnızca `textContent` ile
   yazılır, CDN ve satır içi betik/stil kullanılmaz (`tests/test_web_auth.py` denetler).
   Görünüm `ortak.css`'tedir ve tek kuralı vardır: siyah blok kapalı ya da reddedilen, beyaz açıklık dışarı çıkan bilgi, kırmızı yalnızca
   dikkat gereken. Durum yalnızca renkle anlatılmaz, yanında sözcük durur.

- Yönetim uygulaması yalnızca bağlantı, şema, EK PII kolonu ve erişim değiştirir; koruma ayarı ekleyen bir uç yazılmaz. Yalnızca
   loopback'i dinler, parola alanı içermez, veritabanında yalnızca `db_check.py`'deki katalog sorgularını çalıştırır. Belirlenemeyen yetki
   "uygun" gösterilmez.

**Veri ve gizli bilgi**

5. Depo herkese açıktır: yalnızca sentetik veri. Müşteri adı, host adı, şema/tablo adı ya da gerçek
   kayıt yazılmaz.
6. Parola, token ve API anahtarı yalnızca commit edilmeyen `.env` / `config.<ad>.yaml` / `test.env`
   dosyalarında durur; depoya yalnızca değersiz şablonlar (`.env.example`, `test.env.example`) girer.

**Çalışma biçimi**

7. Bir kütüphaneyi kullanmadan önce güncel belgesini okuyun ve yeni sürümünü kullanın (ör. MCP Python
   SDK 2.x `MCPServer` API'si eski `FastMCP` örneklerinden farklıdır); hafızaya güvenmeyin.
8. sqlglot sürüm aralığını (`pyproject.toml`, `requirements.txt`) yalnızca ayrı bir PR'da, testler yeni sürümle geçince
   yükseltin; guard kuralları sqlglot sınıflarına dayanır.
9. Her değişiklikten sonra `pytest` ve mock eval geçmelidir; `docs/gelistirme.md`'deki test sayısını güncelleyin.
10. `PROGRESS.md`'ye ne değiştiğini, neden karar verildiğini ve neyin işe yaramadığını yazın; kurallar
   değişince bu dosyayı güncelleyin.
11. Belgeler, araç açıklamaları ve kullanıcı mesajları Türkçedir; mevcut adlandırmayı koruyun.
12. Zaman: gün/hafta cinsinden tahmin yapmayın, zaman gerekçesiyle kapsamı küçültmeyin; planın
    tamamını adım adım bitirin.
