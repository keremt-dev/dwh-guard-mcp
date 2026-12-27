# Araçlar ve SQL kuralları

Ajanın kullandığı araçlar, kabul edilen SQL ve veritabanına göre farklar. Kısa tanıtım: [README](../README.md).

- [Araçlar](#araçlar)
  - [`run_check` kuralları](#run_check-kuralları)
- [Desteklenen veritabanları](#desteklenen-veritabanları)
  - [`validate_sql` planı: tahminler ve PII](#validate_sql-planı-tahminler-ve-pii)
  - [`validate_sql`: SQL Server ve Oracle](#validate_sql-sql-server-ve-oracle)
  - [Fonksiyonlar: izin listesi](#fonksiyonlar-izin-listesi)
  - [`validate_sql`: MERGE](#validate_sql-merge)
  - [Oracle'a özgü guard kuralları](#oraclea-özgü-guard-kuralları)
  - [Şemasız adlar (PostgreSQL, SQL Server, SQLite)](#şemasız-adlar-postgresql-sql-server-sqlite)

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
  - satır sırasını dolaylı taşıyan toplama ve alt sorgular (yalnızca PII'ye dokunan sorguda): `SUM`/`AVG` içinde çok büyük ya da `CASE` ile seçilen kesirli sabitler (toplam, sıraya göre taşar ya da yuvarlanır); `MIN`/`MAX`/`DISTINCT`/`GROUP BY` içinde eşit sayılıp farklı yazılan değerler (`0` ile `0.0`, `'a'` ile `'A'`); `EXISTS`/`IN` içinde hata verebilen ifade (bölme, `CAST`); SQLite'ta birden çok satır döndürebilen skaler alt sorgu. `SUM(CASE WHEN … THEN 1 ELSE 0 END)`, `AVG(toplam)` ve `MAX(100.0 * bos / n)` izinlidir. SQL Server ve MySQL'de `GROUP BY COALESCE(sehir, 'yok')` yerine `GROUP BY sehir` yazın
  - iki PII kolonu arasında sıralama karşılaştırması (`<`, `<=`, `>`, `>=`): self-join ile bir kişinin sırası çıkarılabilir
  - PII olmayan kolonla join
  - PII adlı alias'a hesaplanmış değer verme
  - PII içeren sorguda `UNION`
  - PII döndüren alt sorgunun değer olarak kullanılması: skaler alt sorgu, `IN (SELECT tckn …)`, `ANY`, `ARRAY(…)`
  - karşılaştırmanın bir tarafının gerçek bir PII kolonuna inmediği join (iki taraf takma adlar çözülerek denetlenir); `NATURAL JOIN`
  - tüm satır başvurusu (PostgreSQL `m::text`, `(m).kolon`, `m.to_jsonb`) ve `COUNT` dışında `*` (`JSON_OBJECT(*)`, `CONTAINS(*, …)`)
  - yalnızca Türkçe harf, aksan ya da boşlukla ayrılan iki ad (`[İx]` ve `[ix]`): DB bunları aynı kolon sayabilir
  - tablo üzerinde kolon takma ad listesi (`FROM musteri AS m(a, b)`); hangi kolonun PII olduğu izlenemez
  - alt sorgu ya da CTE'de yinelenen kolon adı (`SELECT 1 AS a, tckn AS a`), `true`/`false` ve `ad:1` biçimli adlar, takma ad verilen parantezli JOIN (`(a JOIN b) AS t`): SQLite bu kolonları kendisi yeniden adlandırır (`a:1`, `column2`) ve PII izi kaybolur. Yalnızca PII'ye dokunan sorguda, bütün lehçelerde uygulanır; her kolona `AS` ile ayrı bir ad verin

  Bunlar, değerin parça parça okunmasını ve "bu TCKN tabloda var mı?" türü üyelik testlerini engellemek içindir.
- Sonuçta DB'den gelen **metin** `[METİN GİZLENDİ]` olur. Sayılar, tarihler ve SQL'de ajanın kendi yazdığı literal'ler (`'OK'`/`'HATA'`) döner.
- Aynı adlı sonuç kolonlarının hepsi döner: `n`, `n_2`, `n_3`; adsız kolon (SQL Server) sırasına göre `kolon_1` olur ve `kolon_notu` bunu açıklar. En temizi her kolona `AS` ile ayrı ad vermektir.

Örnek: TCKN tekrar kontrolü → `{"tekrar_eden_tckn": 10}`
```sql
WITH d AS (SELECT tckn FROM musteri WHERE tckn IS NOT NULL GROUP BY tckn HAVING COUNT(*) > 1)
SELECT COUNT(*) AS tekrar_eden_tckn FROM d
```

## Desteklenen veritabanları

Lehçe, SQLAlchemy URL şemasından çıkarılır (`dwh_guard/config.py`); sürücüler isteğe bağlıdır (`requirements.txt` / `pyproject.toml`) ve yalnızca o veritabanına bağlanırken yüklenir.

| Veritabanı | URL şeması ve sürücü | `validate_sql` derleme yöntemi | Test durumu |
|---|---|---|---|
| SQLite | `sqlite:///` (yerleşik) | `EXPLAIN QUERY PLAN` | Her test koşusunda uçtan uca |
| Trino | `trino://` (`trino[sqlalchemy]`) | `EXPLAIN (TYPE VALIDATE)` | Container'da uçtan uca (Trino 484), bkz. [Trino testi](gelistirme.md#trino-testi) |
| PostgreSQL | `postgresql+psycopg://` (`psycopg[binary]`) | `EXPLAIN (COSTS OFF)` | Container'da uçtan uca (PostgreSQL 17, 59 test), bkz. [container testleri](gelistirme.md#postgresql-sql-server-ve-oracle-container-testleri) |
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
