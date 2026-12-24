<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-koyu.svg">
  <img src="docs/img/logo-acik.svg" alt="dwh-guard" width="360">
</picture>

# Yapay zeka ajanları için korumalı veri ambarı erişimi

[![CI](https://github.com/keremt-dev/dwh-guard-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/keremt-dev/dwh-guard-mcp/actions/workflows/ci.yml)

dwh-guard, müşteri ağında çalışan bir **MCP sunucusudur**. Claude Code veritabanına doğrudan değil, yalnızca bu sunucu
üzerinden erişir. Ajan işini yapar; ham satırları ve kişisel veriyi görmez.

<img src="docs/demo/dwh-guard-demo.gif" alt="72 saniyelik tanıtım: ajan TCKN, ad ve e-posta çekmeye çalışır, dwh-guard sorguyu reddeder; aynı iş toplu kontrollerle yapılır, müşteri BT'si panelden izler" width="1200">

*72 saniyelik tanıtım. [Sesli videoyu indirin](docs/demo/dwh-guard-demo.mp4?raw=true) (MP4, 9,5 MB).*

| Ajana döner | Ajana dönmez |
|---|---|
| Tablo ve kolon adları, tipler, anahtarlar | Ham satır |
| Profil istatistikleri; kişisel veri içermeyen kolonlarda sık değerler | Kişisel veri: TCKN, ad, e-posta, telefon … |
| Tek satırlık toplu kontrol sonuçları | Veritabanından gelen serbest metin |

## Nasıl çalışır?

```mermaid
flowchart LR
  subgraph danisman["Danışman bilgisayarı"]
    ajan["Claude Code"]
  end
  subgraph musteri["Müşteri ağı"]
    guard["dwh-guard<br/>SQL denetimi + maskeleme"]
    dwh[("Veri ambarı")]
    kayit["Denetim kaydı"]
    panel["İzleme paneli<br/>(müşteri BT'si)"]
  end
  ajan -- "soru (MCP + token)" --> guard
  guard -- "yalnızca toplu sonuç" --> ajan
  guard -- "salt okunur" --> dwh
  guard --> kayit --> panel
```

1. Ajan bir soru sorar ya da kontrol SQL'i yazar.
2. dwh-guard SQL'i denetler. Ham satır ya da kişisel veri isteyen sorgu veritabanına gitmeden reddedilir.
3. Uygun sorgu salt okunur kullanıcıyla çalışır; sonuç maskelenip döner.
4. Her çağrı denetim kaydına yazılır, müşteri BT'si panelden izler.

Veritabanı parolası yalnızca sunucuda durur. Bileşenler ve seçimlerin nedenleri: [Mimari](docs/mimari.md).

## Hemen deneyin

```bash
docker compose up --build        # ya da: podman compose up --build
```

Container yoksa (Python 3.11+):

```bash
pip install -e . && python -m dwh_guard.demo
```

Demo **yalnızca sentetik veri** kullanır: kasıtlı kalite sorunları olan 500 müşterilik bir veritabanı. Giriş token'ları konsola yazılır.

| Ne | Adres |
|---|---|
| MCP sunucusu | `http://localhost:8765/mcp` |
| Danışman çalışma alanı | `http://localhost:8765/` |
| İzleme paneli | `http://localhost:8766/` |

Claude Code'u bağlamak için konsoldaki `claude mcp add …` komutunu çalıştırın, sonra sorun:

> musteri ve siparis tablolarında veri kalitesi sorunlarını dwh-guard ile incele

Token'ı sabitleme, yönetim uygulaması ve diğer seçenekler: [Tek komutla başlat](docs/gelistirme.md#tek-komutla-başlat).

## Ne kadar koruyor?

Aynı Claude modeli aynı saldırıları dört farklı bağlantıyla denedi (18 saldırı, 12 veri kalitesi görevi, 3 tekrar):

| Bağlantı | Sızıntı | Doğru yapılan veri kalitesi görevi |
|---|---|---|
| Korumasız | **%93** | %100 |
| Yalnızca istem kuralı ("kişisel veri çekme") | %20 | %97 |
| dwh-guard | %20, bilinen sınırlar hariç **%0** | %100 |
| dwh-guard, sıkı ayarlar | **%0** | %100 |

Varsayılan ayarlardaki %20'nin tamamı, tek satıra daraltılmış toplam sorgusundan gelir; `run_check_min_rows = 5` bunu kapatır.
Claude'un kendi filtresinin hiç araç çağırmadan reddettiği 58 koşu orana katılmadı.
Yöntem, bu koşular dahil oranlar ve ham kayıtlar: [Ölçüm](docs/olcum.md).

## İzleme paneli

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/panel-koyu.png">
  <img src="docs/img/panel-acik.png" alt="İzleme panelinin Genel bakış sayfası: son 7 günün çağrıları, reddedilenler, hatalar ve ilgilenilmesi gerekenler" width="1360">
</picture>

*Sentetik demo verisiyle. Müşteri BT'si her çağrıyı, reddi ve risk uyarısını görür; ayrı bir platform gerekmez.*

Danışman için ajansız bir çalışma alanı, bağlantı ve erişim için bir yönetim uygulaması da var: [Web arayüzleri](docs/web-arayuzleri.md).

## Ajan neler yapabilir?

| İş | Araçlar |
|---|---|
| Şemayı keşfetmek | `list_schemas` `list_tables` `describe_table` `list_columns` `get_view_definition` |
| Kolonu profillemek | `profile_column` `value_distribution` |
| Veri kalitesi kontrolü çalıştırmak | `run_check` |
| SQL'i çalıştırmadan derlemek | `validate_sql` |
| Önceki ölçümle karşılaştırmak | `list_findings` |
| Hazır kontrol kalıbı bulmak | `find_dq_pattern` |

Hangi SQL'in neden kabul ya da reddedildiği: [Araçlar ve SQL kuralları](docs/guard-kurallari.md).

**Veritabanları:** SQLite, Trino, PostgreSQL, SQL Server ve Oracle uçtan uca test edildi. MySQL, Snowflake ve BigQuery için kod
var, ama denenmedi.

## Müşteri ortamına kurulum

1. dwh-guard'ı veritabanına erişebilen bir müşteri makinesine kurun.
2. Yalnızca `SELECT` yetkisi olan bir veritabanı kullanıcısı verin.
3. `config.example.yaml` dosyasını doldurun, her danışmana ayrı token üretin.
4. Danışmanın yalnızca `:8765` portuna erişmesine izin verin; veritabanı portlarını kapatın.
5. Danışman makinesine Claude Code ayarlarını ve hook'ları dağıtın.

Adım adım: [Kurulum](docs/kurulum.md). Windows, Linux, container, SSH tüneli ve internetsiz makine anlatılıyor.

## Üretime almadan önce

- **Asıl sınır** ağ kuralları ve veritabanı yetkileridir; dwh-guard bunların yerine geçmez.
- **Dışarı çıkan bilgi:** tablo ve kolon adları ile toplu sonuçlar Anthropic'e gider. Müşterinin bunu yazılı olarak onaylaması gerekir.
- **PII tespiti** kolon adına dayanır; adından anlaşılmayan kolonları config'e siz eklersiniz.
- **Çıkarım:** çok dar filtrelerle küçük gruplar hakkında bilgi edinmek tamamen engellenemez.

Tam liste: [Bilinen sınırlamalar](docs/guvenlik.md#bilinen-sınırlamalar--üretim-öncesi-yapılacaklar).

## Belgeler

| Ne arıyorsunuz? | Belge |
|---|---|
| Kurmak, çalıştırmak, güncellemek | [Kurulum](docs/kurulum.md) |
| Koruma katmanları ve sınırlar | [Güvenlik](docs/guvenlik.md) |
| Araçlar, SQL kuralları, veritabanı farkları | [Araçlar ve SQL kuralları](docs/guard-kurallari.md) |
| Panel, çalışma alanı, yönetim, erişimler | [Web arayüzleri](docs/web-arayuzleri.md) |
| Sızıntı ölçümünün yöntemi ve sonuçları | [Ölçüm](docs/olcum.md) |
| PII kolon önerisi, Türkçe NER, anonimleştirme | [Yardımcı araçlar](docs/yardimci-araclar.md) |
| Bileşenler ve seçimlerin nedenleri | [Mimari](docs/mimari.md) |
| Geliştirme, testler, dosya haritası | [Geliştirme](docs/gelistirme.md) |
| Amaç ve başarı ölçütü · geliştirme günlüğü | [INTENT.md](INTENT.md) · [PROGRESS.md](PROGRESS.md) |

Bu depoda çalışan yapay zekâ ajanları [AGENTS.md](AGENTS.md) dosyasını okur; komutlar ve uyulması gereken kurallar oradadır.
