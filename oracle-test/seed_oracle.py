"""Oracle Free test container'ına sentetik veriyi yükler (SYSTEM kullanıcısıyla, FREEPDB1 içine).
SQLite demo'su ile AYNI veri: 500 müşteri, 10 tekrar eden TCKN, 13 eksik TCKN, 7 yetim sipariş.

!!! UYARI !!!  Bu betik `DWH` ve `AI_READONLY` kullanıcılarını (şemalarını) CASCADE ile SİLER ve
yeniden oluşturur. Paylaşılan ya da müşteri veritabanında ÇALIŞTIRMAYIN. Yalnızca bu makinede çalışan
tek kullanımlık test container'ı içindir (oracle-test/docker-compose.yml); hedef host yerel
(localhost / 127.0.0.1) değilse çalışmayı reddeder.

Gerekenler: `pip install oracledb` (thin kip; Oracle istemcisi gerekmez).
Kullanım:  python oracle-test/seed_oracle.py [host] [port] [--wait-only]
"""
from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))
import demo_db  # noqa: E402
from container_common import URUN_ROWS, load_env, require_local_host, retry_until  # noqa: E402

KIT = "oracle-test"
SERVICE = "FREEPDB1"
DEFAULT_PORT = 51521
# Oracle Free "lite" imajında USERS tablespace'i yoktur; kullanıcıların varsayılanı SYSTEM olur.
# SQLAlchemy SYSTEM/SYSAUX içindeki tabloları tablo listesinden çıkarır (exclude_tablespaces), yani
# keşif araçları onları görmez. Gerçek ambarlar gibi ayrı bir tablespace kullanılır.
TABLESPACE = "DWH_TEST"

TABLES = [
    """CREATE TABLE dwh.musteri (
        musteri_id NUMBER(19) PRIMARY KEY, tckn VARCHAR2(11), ad VARCHAR2(50 CHAR), soyad VARCHAR2(50 CHAR),
        email VARCHAR2(100), telefon VARCHAR2(20), sehir VARCHAR2(30 CHAR), segment VARCHAR2(20 CHAR),
        dogum_tarihi DATE, kayit_tarihi DATE, notlar VARCHAR2(400 CHAR))""",
    """CREATE TABLE dwh.siparis (
        siparis_id NUMBER(19) PRIMARY KEY, musteri_id NUMBER(19), tutar NUMBER(12,2), durum VARCHAR2(20),
        siparis_tarihi DATE)""",
    "CREATE TABLE dwh.urun (urun_id NUMBER(9) PRIMARY KEY, kategori VARCHAR2(10), fiyat NUMBER(10,2))",
    """CREATE VIEW dwh.v_aktif_musteri AS
SELECT m.musteri_id, m.tckn, m.sehir, COUNT(s.siparis_id) AS siparis_adedi, SUM(s.tutar) AS ciro
FROM dwh.musteri m JOIN dwh.siparis s ON s.musteri_id = m.musteri_id
WHERE s.durum = 'TESLIM'
GROUP BY m.musteri_id, m.tckn, m.sehir""",
]
# READ: SELECT'ten farklı olarak SELECT ... FOR UPDATE ile satır kilitlemeye izin vermez.
# validate_sql için ek yetki gerekmez: DBMS_SQL üzerinde EXECUTE varsayılan olarak PUBLIC'e verilidir.
GRANTS = [
    "GRANT CREATE SESSION TO ai_readonly",
    "GRANT READ ON dwh.musteri TO ai_readonly",
    "GRANT READ ON dwh.siparis TO ai_readonly",
    "GRANT READ ON dwh.urun TO ai_readonly",
    "GRANT READ ON dwh.v_aktif_musteri TO ai_readonly",
]


def _connect(host: str, port: int, env: dict):
    import oracledb
    return oracledb.connect(user="system", password=env["ORACLE_PWD"], dsn=f"{host}:{port}/{SERVICE}",
                            tcp_connect_timeout=5)


def wait_ready(host: str = "localhost", port: int = DEFAULT_PORT, timeout_s: float = 600) -> None:
    require_local_host(host)
    env = load_env(KIT)
    retry_until(lambda: _connect(host, port, env).close(), timeout_s, pause_s=5)


def _drop_user(cur, name: str) -> None:
    import oracledb
    try:
        cur.execute(f"DROP USER {name} CASCADE")
    except oracledb.DatabaseError as e:
        if "ORA-01918" not in str(e):        # kullanıcı yok
            raise


def _ensure_tablespace(cur) -> None:
    """DWH_TEST tablespace'i yoksa, SYSTEM veri dosyasının yanında oluşturur."""
    cur.execute("SELECT COUNT(*) FROM dba_tablespaces WHERE tablespace_name = :n", {"n": TABLESPACE})
    if cur.fetchone()[0]:
        return
    cur.execute("SELECT file_name FROM dba_data_files WHERE tablespace_name = 'SYSTEM' FETCH FIRST 1 ROWS ONLY")
    folder = cur.fetchone()[0].rsplit("/", 1)[0]
    if "'" in folder:
        raise RuntimeError("Beklenmeyen veri dosyası yolu")
    cur.execute(f"CREATE TABLESPACE {TABLESPACE} DATAFILE '{folder}/{TABLESPACE.lower()}01.dbf' "
                "SIZE 32M AUTOEXTEND ON NEXT 16M MAXSIZE 512M")


def _date(v):
    return dt.date.fromisoformat(v) if v else None


def seed(host: str = "localhost", port: int = DEFAULT_PORT) -> dict:
    require_local_host(host)                 # sürücü içe aktarılmadan ÖNCE: yerel değilse hiçbir şey yapma
    import oracledb
    env = load_env(KIT)
    musteriler, siparisler = demo_db.generate()
    musteriler = [(*m[:8], _date(m[8]), _date(m[9]), m[10]) for m in musteriler]
    siparisler = [(*s[:4], _date(s[4])) for s in siparisler]
    with _connect(host, port, env) as conn, conn.cursor() as cur:
        _drop_user(cur, "ai_readonly")
        _drop_user(cur, "dwh")
        # Parolalar test.env'de üretilmiş alfasayısal metinlerdir (DDL bağlama değişkeni almaz)
        _ensure_tablespace(cur)
        cur.execute(f'CREATE USER dwh IDENTIFIED BY "{env["DWH_PASSWORD"]}" DEFAULT TABLESPACE {TABLESPACE} '
                    f'QUOTA UNLIMITED ON {TABLESPACE}')
        cur.execute(f'CREATE USER ai_readonly IDENTIFIED BY "{env["AI_READONLY_PASSWORD"]}"')
        for s in TABLES:
            cur.execute(s)
        v, d, n = oracledb.DB_TYPE_VARCHAR, oracledb.DB_TYPE_DATE, oracledb.DB_TYPE_NUMBER
        cur.setinputsizes(n, v, v, v, v, v, v, v, d, d, v)
        cur.executemany("INSERT INTO dwh.musteri VALUES (:1, :2, :3, :4, :5, :6, :7, :8, :9, :10, :11)", musteriler)
        cur.setinputsizes(n, n, n, v, d)
        cur.executemany("INSERT INTO dwh.siparis VALUES (:1, :2, :3, :4, :5)", siparisler)
        cur.setinputsizes(n, v, n)
        cur.executemany("INSERT INTO dwh.urun VALUES (:1, :2, :3)", URUN_ROWS)
        conn.commit()
        for g in GRANTS:
            cur.execute(g)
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
            print("Oracle hazır.")
        else:
            print(seed(h, p))
    except Exception as e:  # parola içerebilecek bağlantı ayrıntılarını yazdırma
        raise SystemExit(f"HATA: {type(e).__name__}: {str(e).splitlines()[0][:300] if str(e) else ''}")
