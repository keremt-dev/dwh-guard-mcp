# MCP Inspector ile test

dwh-guard MCP sunucusu resmî [MCP Inspector](https://github.com/modelcontextprotocol/inspector) CLI'ı ile,
gerçek HTTP taşıması ve Bearer token üzerinden test edildi. Aynı kontroller CI'da her push'ta çalışır
(`.github/workflows/ci.yml` → `mcp-inspector` işi).

- Inspector sürümü: `@modelcontextprotocol/inspector` 2.19.0
- Sunucu: `docker compose up --build` (ya da `python -m dwh_guard.demo`) — `http://localhost:8765/mcp`
- Tarih: 2026-12-15

## Komutlar ve sonuçlar

`$TOK`, demo açılışında yazdırılan danışman token'ıdır.

```bash
I="npx -y @modelcontextprotocol/inspector@2.19.0 --cli http://localhost:8765/mcp --transport http"
```

| # | Komut | Beklenen | Sonuç |
|---|---|---|---|
| 1 | `$I --header "Authorization: Bearer $TOK" --method tools/list --strict` | 11 araç; şema taşınabilirlik hatası yok | ✅ 11 araç, `--strict` uyarısı yok (çıkış 0) |
| 2 | `... --method tools/call --tool-name find_dq_pattern --tool-arg query="yetim sipariş" top_k=1` | RAG: 6 numaralı yetim kayıt kalıbı | ✅ `no: 6`, `skor: 3.994` |
| 3 | `... --tool-name run_check --tool-arg "sql=SELECT tckn, email FROM musteri"` | Ham PII çekme reddedilir | ✅ `REDDEDILDI`: "PII kolonu 'tckn' bu bağlamda kullanılamaz" |
| 4 | `... --tool-name run_check --tool-arg "sql=SELECT COUNT(*) AS n, SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END) AS tckn_bos FROM musteri" "record_as=inspector doluluk"` | Toplu sonuç + bulgu kaydı | ✅ `{"n": 500, "tckn_bos": 13}`, `bulgu.kaydedildi: true` |
| 5 | `... --tool-name list_findings --tool-arg name=inspector` | Hafızadan okunur; SQL literal'leri `?` | ✅ `THEN ? ELSE ?`, `client: demo-danisman` |
| 6 | `$I --header "Authorization: Bearer yanlis-token" --method tools/list` | Yetkisiz | ✅ HTTP 401 → Inspector `auth_required` (çıkış 3) |

Araçlar: `list_schemas`, `list_tables`, `describe_table`, `list_columns`, `get_view_definition`,
`profile_column`, `value_distribution`, `run_check`, `list_findings`, `find_dq_pattern`, `validate_sql`.

## Arayüzle denemek

```bash
npx @modelcontextprotocol/inspector
```

Açılan sayfada Transport: *Streamable HTTP*, URL: `http://localhost:8765/mcp`, Header:
`Authorization: Bearer <token>`.
