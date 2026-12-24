# Mimari

Bileşenler, akış ve seçimlerin nedenleri. Kısa tanıtım: [README](../README.md).

- [Mimari — birlikte çalışan bileşenler](#mimari--birlikte-çalışan-bileşenler)
- [Neden bu araçlar](#neden-bu-araçlar)
- [Kurs konuları — nerede kullanıldı](#kurs-konuları--nerede-kullanıldı)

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

## Kurs konuları — nerede kullanıldı

| Alan | Konu | Nerede |
|---|---|---|
| **Context** | System prompt | MCP sunucu talimatları: [`server.py`](../dwh_guard/server.py) `INSTRUCTIONS` (her istemciye `initialize` ile gider); eval modlarının sistem istemleri: [`evals/environments.py`](../evals/environments.py) |
| | Context engineering | Ajana yalnızca metadata + tek satırlık toplu sonuç döner (bağlam hem güvenli hem küçük); `list_columns` tüm şemayı tek çağrıda verir; Skill ana dosyası kısa, kalıplar ayrı referansta (kademeli yükleme): [`claude-config/skills/dwh-guard`](../claude-config/skills/dwh-guard/SKILL.md) |
| | Hafıza | **DQ bulgu defteri**: `run_check(..., record_as=)` sunucunun doğruladığı sonucu saklar, `list_findings` önceki ölçümü ve değişimi getirir: [`findings.py`](../dwh_guard/findings.py); panelde "Bulgular" sayfası |
| | RAG | **`find_dq_pattern`**: DQ kalıp kütüphanesinde Türkçe normalizasyonlu BM25 arama; isabet ölçümü hit@1 %95, hit@3 %100 (20 soruluk altın küme): [`patterns.py`](../dwh_guard/patterns.py), [`tests/test_patterns.py`](../tests/test_patterns.py) |
| **Action** | MCP | 11 araçlı MCP sunucusu, stdio + Streamable HTTP + Bearer token, token bazlı bağlantı/şema yetkisi ve süre: [`server.py`](../dwh_guard/server.py); MCP Inspector ile test: [docs/mcp-inspector.md](mcp-inspector.md) |
| | Tool'lar | Keşif, profil, dağılım, `run_check`, `validate_sql`, hafıza ve kalıp araçları ([araç tablosu](guard-kurallari.md#araçlar)) |
| | Skill | [`claude-config/skills/dwh-guard`](../claude-config/skills/dwh-guard/SKILL.md): hangi soru hangi araçla, reddedilen sorgu nasıl düzeltilir |
| | Agent / headless agent | Claude Code (danışman); eval'deki headless ajan döngüsü, OpenAI uyumlu ve Anthropic sürücüleriyle: [`evals/runner.py`](../evals/runner.py), [`evals/drivers.py`](../evals/drivers.py) |
| **Control** | Hook'lar | `PostToolUse` araç çıktısını maskeler, `UserPromptSubmit` istemdeki kişisel veriyi engeller; ikisi de fail-closed: [`claude-config/hooks`](../claude-config/hooks) |
| | Harness | managed-settings (yalnızca dwh-guard izinli, DB CLI'ları yasak): [`managed-settings.example.json`](../claude-config/managed-settings.example.json); CI: pytest + eval kapısı + MCP Inspector: [`ci.yml`](../.github/workflows/ci.yml) |
| | Observability | Denetim kaydı ([`audit.py`](../dwh_guard/audit.py)), çok-turlu çıkarım risk uyarıları ([`risk.py`](../dwh_guard/risk.py)), izleme paneli + CSV/Markdown dışa aktarım ([`panel.py`](../dwh_guard/panel.py)) |
| | **Evaluation (derinlemesine)** | Red-team + DQ eval harness'ı: 24 saldırı (6 kategori) + 12 DQ görevi, 4 mod, kanarya ve ikiz veritabanı tabanlı deterministik sızıntı ölçümü, DB'den hesaplanan beklenen değerle DQ puanı, gerçek modelle tekrarlı koşu, tekrarlar arası tutarlılık, trace kaydı ve CI'da regresyon kapısı: [`evals/`](../evals/README.md) |
