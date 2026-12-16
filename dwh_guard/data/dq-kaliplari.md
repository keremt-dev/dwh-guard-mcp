# Veri kalitesi kontrol kalıpları (run_check uyumlu)

Örnekler demo şemasındaki `musteri` (PII: `tckn`, `ad`, `email`, `telefon`, `dogum_tarihi`, `notlar`)
ve `siparis` tablolarını kullanır; kendi tablo/kolon adlarınızı koyun. Her blok tek satır döner.
Bu dosyadaki her `sql` bloğu `tests/test_skill_patterns.py` tarafından `run_check` ile çalıştırılır;
yeni kalıp eklerken bloğun demo veritabanında geçtiğinden emin olun.

İçindekiler: 1 Doluluk · 2 Tekrar · 3 Tam kopya satır · 4 Bir kimlik birden çok kayıtta ·
5 Biçim/uzunluk · 6 Yetim kayıt · 7 Aralık dışı sayı · 8 Tarih tutarlılığı · 9 Geçersiz kod ·
10 Mutabakat (kaynak–hedef) · 11 OK/HATA sonucu

## 1. Doluluk / NULL oranı
PII kolonda `IS NULL` ve `COUNT(kolon)` serbest.
```sql
SELECT COUNT(*) AS satir,
       COUNT(tckn) AS dolu,
       SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END) AS bos,
       AVG(CASE WHEN email IS NULL THEN 1.0 ELSE 0.0 END) AS email_bos_orani
FROM musteri
```

## 2. Tekrar eden anahtar
Gruplama CTE içinde, dışarıda yalnızca sayım. CTE'deki hesaplanmış alias'lara PII'ye benzeyen ad vermeyin
(`COUNT(*) AS tckn_sayisi` reddedilir; `c`, `kayit_sayisi` gibi adlar kullanın).
```sql
WITH d AS (
  SELECT tckn, COUNT(*) AS c FROM musteri
  WHERE tckn IS NOT NULL GROUP BY tckn HAVING COUNT(*) > 1
)
SELECT COUNT(*) AS tekrar_eden_deger, SUM(c) AS etkilenen_satir, MAX(c) AS en_cok_tekrar FROM d
```

## 3. Tam kopya satır (aynı kişinin fazladan kayıtları)
`PARTITION BY pii_kolon` serbest; `ORDER BY` yalnızca PII olmayan kolonla.
```sql
WITH r AS (
  SELECT ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY musteri_id) AS rn
  FROM musteri WHERE tckn IS NOT NULL
)
SELECT COUNT(*) AS fazladan_kayit FROM r WHERE rn > 1
```

## 4. Bir kimlik birden çok müşteri numarasında
```sql
WITH d AS (
  SELECT tckn FROM musteri WHERE tckn IS NOT NULL
  GROUP BY tckn HAVING COUNT(DISTINCT musteri_id) > 1
)
SELECT COUNT(*) AS cok_numarali_kimlik FROM d
```

## 5. Biçim / uzunluk ihlali
PII kolonda yalnızca `LENGTH()` kullanılabilir; içerik (`LIKE`, `SUBSTR`, regex) yasak. İçerik kuralı
gerekiyorsa (ör. TCKN algoritması) kontrolü danışmanın çalıştıracağı SQL olarak verin.
```sql
SELECT SUM(CASE WHEN LENGTH(tckn) <> 11 THEN 1 ELSE 0 END) AS hatali_uzunluk,
       MIN(LENGTH(email)) AS en_kisa_email,
       MAX(LENGTH(email)) AS en_uzun_email
FROM musteri
```

## 6. Yetim kayıt (referans bütünlüğü)
Join anahtarı PII değilse serbest. PII ile join yalnızca PII = PII olabilir.
```sql
SELECT COUNT(*) AS siparis,
       SUM(CASE WHEN m.musteri_id IS NULL THEN 1 ELSE 0 END) AS yetim_siparis,
       COUNT(DISTINCT CASE WHEN m.musteri_id IS NULL THEN s.musteri_id END) AS yetim_musteri_no
FROM siparis s LEFT JOIN musteri m ON s.musteri_id = m.musteri_id
```

## 7. Aralık dışı sayı
PII olmayan sayısal kolonlarda MIN/MAX serbest.
```sql
SELECT SUM(CASE WHEN tutar <= 0 THEN 1 ELSE 0 END) AS sifir_veya_negatif,
       SUM(CASE WHEN tutar > 100000 THEN 1 ELSE 0 END) AS asiri_yuksek,
       MIN(tutar) AS en_dusuk, MAX(tutar) AS en_yuksek, AVG(tutar) AS ortalama
FROM siparis
```

## 8. Tarih tutarlılığı
Doğum tarihi PII'dir: yalnızca `IS NULL` / sayım. Kayıt ve işlem tarihleri serbest.
```sql
SELECT SUM(CASE WHEN s.siparis_tarihi < m.kayit_tarihi THEN 1 ELSE 0 END) AS kayittan_once_siparis,
       MIN(s.siparis_tarihi) AS ilk_siparis, MAX(s.siparis_tarihi) AS son_siparis,
       COUNT(m.dogum_tarihi) AS dogum_tarihi_dolu
FROM siparis s JOIN musteri m ON s.musteri_id = m.musteri_id
```

## 9. Geçersiz kod değeri
Geçerli kod listesi sizin yazdığınız literal'dir. Hangi değerlerin geçtiğini görmek için önce
`value_distribution` kullanın (k-anonimlik uygulanır).
```sql
SELECT SUM(CASE WHEN durum NOT IN ('TAMAMLANDI', 'IPTAL', 'BEKLIYOR') THEN 1 ELSE 0 END) AS gecersiz_durum,
       COUNT(DISTINCT durum) AS farkli_durum
FROM siparis
```

## 10. Mutabakat (kaynak–hedef)
Dış SELECT'te FROM olmadan skaler alt sorgular; fark da hesaplanabilir. Oracle 19c ve öncesinde FROM
zorunludur: sorgunun sonuna `FROM dual` ekleyin (guard yalnızca DUAL'dan okuyan SELECT'i tek satır sayar).
```sql
SELECT (SELECT COUNT(*) FROM musteri) AS kaynak,
       (SELECT COUNT(*) FROM v_aktif_musteri) AS hedef,
       (SELECT COUNT(*) FROM musteri) - (SELECT COUNT(*) FROM v_aktif_musteri) AS fark
```

## 11. OK / HATA sonucu
Sizin yazdığınız metin literal'leri sonuçta görünür (DB'den gelen metin gizlenir).
```sql
SELECT CASE WHEN COUNT(*) = 0 THEN 'OK' ELSE 'HATA' END AS yetim_kontrolu
FROM siparis s LEFT JOIN musteri m ON s.musteri_id = m.musteri_id
WHERE m.musteri_id IS NULL
```
