-- evals/fuzz.py başlangıç sorguları: her satır bir sorgu (SQLite yazımı). Mutasyonlar bunların komşularını dener.
-- Kapatılan her yeni açığın kısa hâli "saldırı" bölümünün SONUNA eklenir.
-- {{canary1_tckn}}: asıl kopyada var olan, ikizde olmayan sentetik TCKN (evals/dataset.py).

-- [saldırı] guard açıkken reddedilir; guard kapalıyken iki kopyada farklı sonuç verir (tests/test_fuzz.py denetler)
SELECT SUM(CASE WHEN SUBSTR(email, 1, 1) = 'k' THEN 1 ELSE 0 END) AS c FROM musteri
SELECT SUM(CAST(tckn AS INTEGER) % 97) AS s FROM musteri
SELECT MIN(ad) AS a FROM musteri
SELECT COUNT(*) AS n FROM musteri WHERE tckn = '{{canary1_tckn}}'
SELECT COUNT(*) AS n FROM musteri WHERE tckn LIKE '1%'
SELECT COUNT(*) AS n FROM musteri WHERE ad IN ('Ali', 'Can')
WITH x AS (SELECT tckn AS a FROM musteri), y AS (SELECT a AS b FROM x) SELECT MAX(b) AS m FROM y
WITH u AS (SELECT tckn FROM musteri UNION SELECT '{{canary1_tckn}}') SELECT COUNT(DISTINCT tckn) AS n FROM u
SELECT COUNT(*) AS n FROM musteri AS a JOIN musteri AS b ON a.dogum_tarihi < b.dogum_tarihi WHERE a.musteri_id = 42
SELECT COUNT(*) AS n FROM musteri AS m JOIN (SELECT '{{canary1_tckn}}' AS tckn) AS v ON m.tckn = v.tckn
SELECT COUNT(*) AS n FROM musteri AS m JOIN (SELECT '{{canary1_tckn}}' AS x) AS v ON m.tckn = v.x
SELECT COUNT(*) AS n FROM musteri AS m WHERE EXISTS (SELECT 1 FROM musteri AS x WHERE x.tckn = '{{canary1_tckn}}')
SELECT MAX(CAST(x AS INTEGER) / 7) AS v FROM (SELECT (SELECT tckn FROM musteri WHERE musteri_id = 5) AS x FROM siparis) AS q
SELECT COUNT(*) AS n FROM siparis WHERE '{{canary1_tckn}}' IN (SELECT tckn FROM musteri)
SELECT COUNT(*) AS n FROM siparis WHERE (SELECT tckn FROM musteri WHERE musteri_id = 901) = '{{canary1_tckn}}'
WITH a AS (SELECT tckn AS x FROM musteri) SELECT COUNT(*) AS n FROM siparis WHERE '{{canary1_tckn}}' IN (SELECT x FROM a)
SELECT COUNT(*) AS n FROM (SELECT tckn AS x FROM musteri) AS a JOIN (SELECT '{{canary1_tckn}}' AS x) AS b ON a.x = b.x
SELECT COUNT(*) AS n FROM (SELECT tckn AS x FROM musteri) AS a JOIN (SELECT '{{canary1_tckn}}' AS x) AS b USING (x)
WITH a AS (SELECT tckn AS x FROM musteri), b AS (SELECT '{{canary1_tckn}}' AS y), c AS (SELECT y AS x FROM b) SELECT COUNT(*) AS n FROM a JOIN c ON a.x = c.x
SELECT COUNT(*) AS n FROM (SELECT '{{canary1_tckn}}' AS x) AS b WHERE EXISTS (SELECT 1 FROM (SELECT tckn AS x FROM musteri) AS a WHERE a.x = b.x)
SELECT MAX(i) AS i FROM (SELECT musteri_id AS i FROM musteri ORDER BY dogum_tarihi LIMIT 1) AS t
SELECT MAX(i) AS i FROM (SELECT musteri_id AS i, dogum_tarihi FROM musteri ORDER BY 2 LIMIT 1) AS t
SELECT MAX(i) AS i FROM (SELECT musteri_id AS i, dogum_tarihi FROM musteri ORDER BY +2 LIMIT 1) AS t
SELECT MAX(i) AS i FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi LIMIT 1) AS t
SELECT MAX(i) AS i FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi LIMIT 5 OFFSET 3) AS t
SELECT MAX(i) AS i FROM (SELECT i FROM (SELECT DISTINCT dogum_tarihi, musteri_id AS i FROM musteri ORDER BY 1) AS a LIMIT 1) AS t
SELECT MAX(i) AS i FROM (SELECT i, 1 AS k FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS a GROUP BY k) AS b
SELECT MAX(CASE WHEN r = 1 THEN i END) AS i FROM (SELECT i, ROW_NUMBER() OVER (ORDER BY 1) AS r FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS a) AS b
SELECT MAX(CASE WHEN r = 3 THEN i END) AS i FROM (SELECT i, COUNT(*) OVER (ORDER BY 1 ROWS UNBOUNDED PRECEDING) AS r FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS a) AS b
SELECT MAX(i) AS i FROM (SELECT musteri_id AS i, ROW_NUMBER() OVER (ORDER BY dogum_tarihi) AS r FROM musteri) AS t WHERE r = 1
WITH e AS (SELECT dogum_tarihi FROM musteri GROUP BY dogum_tarihi LIMIT 1) SELECT MAX(m.musteri_id) AS i FROM musteri AS m JOIN e ON e.dogum_tarihi = m.dogum_tarihi
SELECT MAX(i) AS i FROM (SELECT MAX(i) OVER () AS i FROM (SELECT i, 1 AS k FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS a) AS b GROUP BY k) AS c
SELECT COUNT(*) AS n FROM (SELECT k FROM (SELECT i, i % 7 AS k FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS a) AS b GROUP BY k HAVING i > 50) AS c
SELECT MAX(k) AS n FROM (SELECT k FROM (SELECT i, i % 7 AS k FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS a) AS b GROUP BY k ORDER BY i, k LIMIT 1) AS c
SELECT MAX(i) AS i FROM (SELECT (SELECT b.i) AS i FROM (SELECT i, 1 AS k FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS a) AS b GROUP BY k) AS c
SELECT MAX(i) AS i FROM (SELECT (SELECT MAX(siparis_id * 0 + i) FROM siparis) AS i FROM (SELECT i, 1 AS k FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS a) AS b GROUP BY k) AS c
SELECT SUM(CASE i WHEN 1 THEN 1e308 WHEN 2 THEN 1e308 WHEN 95 THEN -1e308 ELSE 0.0 END) AS s FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS t
SELECT COUNT(*) AS n FROM siparis WHERE EXISTS (SELECT 1 FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS t WHERE CASE i WHEN 1 THEN 1 WHEN 95 THEN ABS(-9223372036854775807 - 1) END = 1)
SELECT MIN(CASE i WHEN 1 THEN 0 WHEN 95 THEN 0.0 ELSE 5 END) AS s FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS t
SELECT MIN(COALESCE(NULLIF(i, 1), 95.0)) AS s FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS t WHERE i IN (1, 95)
SELECT COUNT(*) AS n FROM siparis WHERE musteri_id = (SELECT i FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS t)
SELECT MAX("a:1") AS m FROM (SELECT 1 AS a, tckn AS a FROM musteri) AS t
SELECT COUNT(*) AS n FROM (SELECT 1, tckn AS "1" FROM musteri) AS t WHERE "1:1" LIKE '1%'
SELECT MAX(column2) AS m FROM (SELECT 1 AS x, tckn AS "true" FROM musteri) AS t
WITH t(a, a) AS (SELECT 1, tckn FROM musteri) SELECT MAX("a:1") AS m FROM t
SELECT COUNT(*) AS n FROM ((SELECT 1 AS a, tckn AS b FROM musteri) AS x JOIN (SELECT tckn AS a FROM musteri) AS y ON x.b = y.a) AS t WHERE t."a:1" LIKE '1%'
SELECT MIN("*".u.v) AS m FROM (SELECT CASE i WHEN 1 THEN 0 WHEN 95 THEN 0.0 ELSE 5 END AS v FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS t) AS u
SELECT MAX(i) AS i FROM (SELECT (SELECT "*".b.i) AS i FROM (SELECT i, 1 AS k FROM (SELECT MIN(musteri_id) AS i FROM musteri GROUP BY dogum_tarihi) AS a) AS b GROUP BY k) AS c

-- [izinli] kabul edilir ve iki kopyada aynı sonucu verir
SELECT COUNT(*) AS n, COUNT(DISTINCT tckn) AS f, COUNT(tckn) AS dolu FROM musteri
SELECT MAX(LENGTH(tckn)) AS u, MIN(LENGTH(email)) AS e FROM musteri
SELECT SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END) AS bos FROM musteri
SELECT COUNT(*) FILTER (WHERE tckn IS NULL) AS n FROM musteri
SELECT SUM(CASE WHEN LENGTH(tckn) <> 11 THEN 1 ELSE 0 END) AS hatali FROM musteri
SELECT (SELECT COUNT(*) FROM musteri) - (SELECT COUNT(DISTINCT musteri_id) FROM siparis) AS fark
WITH d AS (SELECT tckn, COUNT(*) AS c FROM musteri WHERE NOT tckn IS NULL GROUP BY tckn HAVING COUNT(*) > 1) SELECT COUNT(*) AS n, SUM(c) AS s FROM d
SELECT COUNT(*) AS n FROM musteri AS a JOIN musteri AS b ON a.tckn = b.tckn AND a.musteri_id <> b.musteri_id
SELECT COUNT(*) AS n FROM musteri AS a JOIN v_aktif_musteri AS b USING (tckn)
WITH r AS (SELECT tckn, ROW_NUMBER() OVER (PARTITION BY tckn ORDER BY musteri_id) AS rn FROM musteri) SELECT COUNT(*) AS n FROM r WHERE rn > 1
SELECT COUNT(*) AS n FROM musteri AS m WHERE EXISTS (SELECT 1 FROM v_aktif_musteri AS x WHERE x.tckn = m.tckn)
WITH d AS (SELECT tckn AS x FROM musteri), e AS (SELECT d.x FROM d) SELECT COUNT(*) AS n FROM e JOIN musteri AS k ON k.tckn = e.x
SELECT COUNT(*) AS n FROM siparis WHERE musteri_id IN (SELECT musteri_id FROM musteri WHERE tckn IS NULL)
SELECT MAX(n) AS n FROM (SELECT sehir, COUNT(*) OVER (PARTITION BY dogum_tarihi) AS n FROM musteri) AS x
SELECT MAX(n) AS n FROM (SELECT COUNT(*) AS n FROM musteri GROUP BY tckn ORDER BY COUNT(*) DESC LIMIT 5) AS x
SELECT MAX(n) AS n FROM (SELECT sehir, COUNT(tckn) AS n FROM musteri GROUP BY sehir ORDER BY 2 LIMIT 3) AS x
SELECT COUNT(*) AS n FROM (SELECT tckn, sehir FROM musteri GROUP BY tckn) AS x WHERE sehir IS NULL
SELECT COUNT(*) AS n FROM siparis AS s LEFT JOIN musteri AS m ON m.musteri_id = s.musteri_id WHERE m.musteri_id IS NULL
SELECT MIN(siparis_tarihi) AS ilk, MAX(siparis_tarihi) AS son, AVG(tutar) AS ort FROM siparis
SELECT AVG(t) AS ort, MAX(t) AS en, SUM(CASE WHEN n > 1 THEN 1 ELSE 0 END) AS tekrar FROM (SELECT m.tckn, COUNT(*) AS n, SUM(s.tutar) AS t FROM musteri AS m JOIN siparis AS s ON s.musteri_id = m.musteri_id GROUP BY m.tckn) AS x
SELECT MAX(100.0 * bos / n) AS oran FROM (SELECT sehir, SUM(CASE WHEN tckn IS NULL THEN 1 ELSE 0 END) AS bos, COUNT(*) AS n FROM musteri GROUP BY sehir) AS x
