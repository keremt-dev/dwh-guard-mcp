# Yardımcı araçlar

İsteğe bağlı araçlar: PII kolon önerisi, Türkçe NER ve tersine çevrilebilir anonimleştirme. Kısa tanıtım: [README](../README.md).

- [PII kolon önerisi ve Türkçe NER (isteğe bağlı)](#pii-kolon-önerisi-ve-türkçe-ner-isteğe-bağlı)
- [Tersine çevrilebilir anonimleştirme: `dwh-guard-redact` (isteğe bağlı)](#tersine-çevrilebilir-anonimleştirme-dwh-guard-redact-isteğe-bağlı)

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
