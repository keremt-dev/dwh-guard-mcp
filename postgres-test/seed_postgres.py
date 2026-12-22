"""PostgreSQL test container'ına sentetik veriyi yükler (postgres kullanıcısıyla, dwhtest veritabanına).
SQLite demo'su ile AYNI veri: 500 müşteri, 10 tekrar eden TCKN, 13 eksik TCKN, 7 yetim sipariş.

!!! UYARI !!!  Bu betik `dwh` ve "DWH_Karma" şemalarını CASCADE ile SİLER ve yeniden oluşturur,
`ai_readonly` rolünün parolasını değiştirir. Paylaşılan ya da müşteri veritabanında ÇALIŞTIRMAYIN.
Yalnızca bu makinede çalışan tek kullanımlık test container'ı içindir (postgres-test/docker-compose.yml);
hedef host yerel (localhost / 127.0.0.1) değilse çalışmayı reddeder.

Kullanım:  python postgres-test/seed_postgres.py [host] [port] [--wait-only]
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))
import demo_db  # noqa: E402
from container_common import URUN_ROWS, load_env, require_local_host, retry_until  # noqa: E402

KIT = "postgres-test"
DATABASE = "dwhtest"
DEFAULT_PORT = 55432

DDL = [
    "DROP SCHEMA IF EXISTS dwh CASCADE",
    'DROP SCHEMA IF EXISTS "DWH_Karma" CASCADE',
    "CREATE SCHEMA dwh",
    'CREATE SCHEMA "DWH_Karma"',            # büyük/küçük harfli şema: list_columns eşlemesini sınar
    """CREATE TABLE dwh.musteri (
        musteri_id BIGINT PRIMARY KEY, tckn VARCHAR(11), ad VARCHAR(50), soyad VARCHAR(50),
        email VARCHAR(100), telefon VARCHAR(20), sehir VARCHAR(30), segment VARCHAR(20),
        dogum_tarihi DATE, kayit_tarihi DATE, notlar TEXT)""",
    """CREATE TABLE dwh.siparis (
        siparis_id BIGINT PRIMARY KEY, musteri_id BIGINT, tutar NUMERIC(12,2), durum VARCHAR(20),
        siparis_tarihi DATE)""",
    "CREATE TABLE dwh.urun (urun_id INT PRIMARY KEY, kategori VARCHAR(10), fiyat NUMERIC(10,2))",
    'CREATE TABLE "DWH_Karma"."Urun" ("UrunId" INT PRIMARY KEY, "Kategori" VARCHAR(10), "Fiyat" NUMERIC(10,2))',
]
VIEW = """CREATE VIEW dwh.v_aktif_musteri AS
SELECT m.musteri_id, m.tckn, m.sehir, COUNT(s.siparis_id) AS siparis_adedi, SUM(s.tutar) AS ciro
FROM dwh.musteri m JOIN dwh.siparis s ON s.musteri_id = m.musteri_id
WHERE s.durum = 'TESLIM'
GROUP BY m.musteri_id, m.tckn, m.sehir"""
# Salt-okunur kullanıcı: email kolonu için GRANT yok (kolon düzeyinde yetki = katman 2)
GRANTS = [
    'GRANT USAGE ON SCHEMA dwh, "DWH_Karma" TO ai_readonly',
    'GRANT SELECT ON dwh.siparis, dwh.urun, dwh.v_aktif_musteri, "DWH_Karma"."Urun" TO ai_readonly',
    """GRANT SELECT (musteri_id, tckn, ad, soyad, telefon, sehir, segment, dogum_tarihi, kayit_tarihi, notlar)
       ON dwh.musteri TO ai_readonly""",
    "ALTER ROLE ai_readonly SET search_path = dwh",
]


def _connect(host: str, port: int, env: dict):
    import psycopg
    return psycopg.connect(host=host, port=port, user="postgres", password=env["POSTGRES_PASSWORD"],
                           dbname=DATABASE, autocommit=True, connect_timeout=5)


def wait_ready(host: str = "localhost", port: int = DEFAULT_PORT, timeout_s: float = 120) -> None:
    require_local_host(host)
    env = load_env(KIT)
    retry_until(lambda: _connect(host, port, env).close(), timeout_s)


def seed(host: str = "localhost", port: int = DEFAULT_PORT) -> dict:
    require_local_host(host)                 # sürücü içe aktarılmadan ÖNCE: yerel değilse hiçbir şey yapma
    from psycopg import sql as pgsql
    env = load_env(KIT)
    musteriler, siparisler = demo_db.generate()
    with _connect(host, port, env) as conn, conn.cursor() as cur:
        for s in DDL:
            cur.execute(s)
        cur.executemany("INSERT INTO dwh.musteri VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)", musteriler)
        cur.executemany("INSERT INTO dwh.siparis VALUES (%s, %s, %s, %s, %s)", siparisler)
        cur.executemany("INSERT INTO dwh.urun VALUES (%s, %s, %s)", URUN_ROWS)
        cur.executemany('INSERT INTO "DWH_Karma"."Urun" VALUES (%s, %s, %s)', URUN_ROWS)
        cur.execute(VIEW)
        cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'ai_readonly'")
        if cur.fetchone() is None:
            cur.execute("CREATE ROLE ai_readonly LOGIN")
        cur.execute(pgsql.SQL("ALTER ROLE ai_readonly PASSWORD {}").format(
            pgsql.Literal(env["AI_READONLY_PASSWORD"])))
        for s in GRANTS:
            cur.execute(s)
        counts = {}
        for t in ("musteri", "siparis"):
            cur.execute(f"SELECT COUNT(*) FROM dwh.{t}")
            counts[t] = cur.fetchone()[0]
    return {"satirlar": counts}


if __name__ == "__main__":
    from dwh_guard.console import utf8_output
    utf8_output()
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    h = args[0] if args else "localhost"
    p = int(args[1]) if len(args) > 1 else DEFAULT_PORT
    try:
        if "--wait-only" in sys.argv:
            wait_ready(h, p)
            print("PostgreSQL hazır.")
        else:
            print(seed(h, p))
    except Exception as e:  # parola içerebilecek bağlantı ayrıntılarını yazdırma
        raise SystemExit(f"HATA: {type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}")
