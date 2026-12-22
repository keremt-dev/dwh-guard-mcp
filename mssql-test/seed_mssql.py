"""SQL Server test container'ına sentetik veriyi yükler (sa kullanıcısıyla, dwhtest veritabanına).
SQLite demo'su ile AYNI veri: 500 müşteri, 10 tekrar eden TCKN, 13 eksik TCKN, 7 yetim sipariş.

!!! UYARI !!!  Bu betik `dwhtest` veritabanındaki dwh / DWH_Karma tablolarını ve view'ını SİLER ve
yeniden oluşturur, `ai_readonly` oturumunun parolasını değiştirir. Paylaşılan ya da müşteri
veritabanında ÇALIŞTIRMAYIN. Yalnızca bu makinede çalışan tek kullanımlık test container'ı içindir
(mssql-test/docker-compose.yml); hedef host yerel (localhost / 127.0.0.1) değilse çalışmayı reddeder.

Gerekenler: `pip install pyodbc` ve "ODBC Driver 17/18 for SQL Server".
Kullanım:  python mssql-test/seed_mssql.py [host] [port] [--wait-only]
"""
from __future__ import annotations

import datetime as dt
import decimal
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))
import demo_db  # noqa: E402
from container_common import URUN_ROWS, ipv4_loopback, load_env, require_local_host, retry_until  # noqa: E402

KIT = "mssql-test"
DATABASE = "dwhtest"
DEFAULT_PORT = 51433

BATCHES = [
    "IF SCHEMA_ID('dwh') IS NULL EXEC('CREATE SCHEMA dwh')",
    "IF SCHEMA_ID('DWH_Karma') IS NULL EXEC('CREATE SCHEMA DWH_Karma')",   # büyük/küçük harfli şema
    "DROP VIEW IF EXISTS dwh.v_aktif_musteri",
    "DROP TABLE IF EXISTS dwh.ddl_kanit",
    "DROP TABLE IF EXISTS dwh.ddl_kanit2",
    "DROP TABLE IF EXISTS dwh.siparis",
    "DROP TABLE IF EXISTS dwh.musteri",
    "DROP TABLE IF EXISTS dwh.urun",
    "DROP TABLE IF EXISTS DWH_Karma.Urun",
    """CREATE TABLE dwh.musteri (
        musteri_id BIGINT NOT NULL PRIMARY KEY, tckn VARCHAR(11) NULL, ad NVARCHAR(50) NULL,
        soyad NVARCHAR(50) NULL, email VARCHAR(100) NULL, telefon VARCHAR(20) NULL, sehir NVARCHAR(30) NULL,
        segment NVARCHAR(20) NULL, dogum_tarihi DATE NULL, kayit_tarihi DATE NULL, notlar NVARCHAR(400) NULL)""",
    """CREATE TABLE dwh.siparis (
        siparis_id BIGINT NOT NULL PRIMARY KEY, musteri_id BIGINT NULL, tutar DECIMAL(12,2) NULL,
        durum VARCHAR(20) NULL, siparis_tarihi DATE NULL)""",
    "CREATE TABLE dwh.urun (urun_id INT NOT NULL PRIMARY KEY, kategori VARCHAR(10) NULL, fiyat DECIMAL(10,2) NULL)",
    "CREATE TABLE DWH_Karma.Urun (UrunId INT NOT NULL PRIMARY KEY, Kategori VARCHAR(10) NULL, Fiyat DECIMAL(10,2) NULL)",
]
VIEW = """CREATE VIEW dwh.v_aktif_musteri AS
SELECT m.musteri_id, m.tckn, m.sehir, COUNT(s.siparis_id) AS siparis_adedi, SUM(s.tutar) AS ciro
FROM dwh.musteri m JOIN dwh.siparis s ON s.musteri_id = m.musteri_id
WHERE s.durum = 'TESLIM'
GROUP BY m.musteri_id, m.tckn, m.sehir"""
# SHOWPLAN: validate_sql'in tahmini plan alabilmesi için gereken tek ek yetki
GRANTS = [
    "IF USER_ID('ai_readonly') IS NULL CREATE USER ai_readonly FOR LOGIN ai_readonly WITH DEFAULT_SCHEMA = dwh",
    "ALTER USER ai_readonly WITH DEFAULT_SCHEMA = dwh",
    "GRANT SELECT ON SCHEMA::dwh TO ai_readonly",
    "GRANT SELECT ON SCHEMA::DWH_Karma TO ai_readonly",
    "GRANT VIEW DEFINITION ON SCHEMA::dwh TO ai_readonly",
    "GRANT SHOWPLAN TO ai_readonly",
]


def odbc_driver() -> str:
    """Kurulu en yeni "ODBC Driver NN for SQL Server"; MSSQL_TEST_ODBC_DRIVER ile değiştirilebilir."""
    import pyodbc
    forced = os.environ.get("MSSQL_TEST_ODBC_DRIVER")
    if forced:
        return forced
    found = [d for d in pyodbc.drivers() if re.fullmatch(r"ODBC Driver \d+ for SQL Server", d)]
    if not found:
        raise RuntimeError('"ODBC Driver 17/18 for SQL Server" kurulu değil.')
    return max(found, key=lambda d: int(d.split()[2]))


def _connect(host: str, port: int, env: dict, database: str = "master"):
    import pyodbc
    return pyodbc.connect(
        f"DRIVER={{{odbc_driver()}}};SERVER={ipv4_loopback(host)},{port};DATABASE={database};UID=sa;"
        f"PWD={{{env['MSSQL_SA_PASSWORD']}}};Encrypt=yes;TrustServerCertificate=yes",
        autocommit=True, timeout=5)


def wait_ready(host: str = "localhost", port: int = DEFAULT_PORT, timeout_s: float = 180) -> None:
    require_local_host(host)
    env = load_env(KIT)
    retry_until(lambda: _connect(host, port, env).close(), timeout_s)


def _date(v):
    return dt.date.fromisoformat(v) if v else None


def seed(host: str = "localhost", port: int = DEFAULT_PORT) -> dict:
    require_local_host(host)                 # sürücü içe aktarılmadan ÖNCE: yerel değilse hiçbir şey yapma
    env = load_env(KIT)
    ro_pw = env["AI_READONLY_PASSWORD"].replace("'", "''")
    musteriler, siparisler = demo_db.generate()
    musteriler = [(*m[:8], _date(m[8]), _date(m[9]), m[10]) for m in musteriler]
    siparisler = [(s[0], s[1], decimal.Decimal(f"{s[2]:.2f}"), s[3], _date(s[4])) for s in siparisler]
    urunler = [(i, k, decimal.Decimal(f)) for i, k, f in URUN_ROWS]

    with _connect(host, port, env) as master:
        cur = master.cursor()
        cur.execute(f"IF DB_ID('{DATABASE}') IS NULL CREATE DATABASE {DATABASE}")
        # CREATE LOGIN parolayı parametre olarak almaz; değer test.env'de üretilmiş alfasayısal metindir
        cur.execute(f"IF SUSER_ID('ai_readonly') IS NULL CREATE LOGIN ai_readonly WITH PASSWORD = '{ro_pw}', "
                    f"CHECK_POLICY = OFF, DEFAULT_DATABASE = {DATABASE} "
                    f"ELSE ALTER LOGIN ai_readonly WITH PASSWORD = '{ro_pw}', DEFAULT_DATABASE = {DATABASE}")
    with _connect(host, port, env, DATABASE) as conn:
        cur = conn.cursor()
        for b in BATCHES:
            cur.execute(b)
        cur.executemany("INSERT INTO dwh.musteri VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", musteriler)
        cur.executemany("INSERT INTO dwh.siparis VALUES (?, ?, ?, ?, ?)", siparisler)
        cur.executemany("INSERT INTO dwh.urun VALUES (?, ?, ?)", urunler)
        cur.executemany("INSERT INTO DWH_Karma.Urun VALUES (?, ?, ?)", urunler)
        cur.execute(VIEW)
        for g in GRANTS:
            cur.execute(g)
        counts = {t: cur.execute(f"SELECT COUNT(*) FROM dwh.{t}").fetchone()[0] for t in ("musteri", "siparis")}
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
            print("SQL Server hazır.")
        else:
            print(seed(h, p))
    except Exception as e:  # parola içerebilecek bağlantı ayrıntılarını yazdırma
        raise SystemExit(f"HATA: {type(e).__name__}: {str(e).splitlines()[0][:300] if str(e) else ''}")
