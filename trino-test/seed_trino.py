"""Trino test ortamına sentetik veriyi yükler (admin kullanıcısıyla, memory.dwh şemasına).
SQLite demo'su ile AYNI veri: 500 müşteri, 10 tekrar eden TCKN, 13 eksik TCKN, 7 yetim sipariş.

!!! UYARI !!!  Bu betik memory.dwh şemasındaki tabloları ve view'ı SİLER ve yeniden oluşturur.
Paylaşılan ya da müşteri Trino'sunda ÇALIŞTIRMAYIN. Yalnızca bu makinede çalışan tek kullanımlık test
container'ı içindir (trino-test/docker-compose.yml); hedef host yerel (localhost / 127.0.0.1) değilse
sürücüyü yüklemeden çalışmayı reddeder.

Kullanım:  python trino-test/seed_trino.py [host] [port]
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))
import demo_db  # noqa: E402
from container_common import require_local_host  # noqa: E402

DDL = [
    "CREATE SCHEMA IF NOT EXISTS memory.dwh",
    "DROP VIEW IF EXISTS memory.dwh.v_aktif_musteri",
    "DROP TABLE IF EXISTS memory.dwh.siparis",
    "DROP TABLE IF EXISTS memory.dwh.musteri",
    """CREATE TABLE memory.dwh.musteri (
        musteri_id BIGINT, tckn VARCHAR, ad VARCHAR, soyad VARCHAR, email VARCHAR, telefon VARCHAR,
        sehir VARCHAR, segment VARCHAR, dogum_tarihi DATE, kayit_tarihi DATE, notlar VARCHAR)""",
    """CREATE TABLE memory.dwh.siparis (
        siparis_id BIGINT, musteri_id BIGINT, tutar DECIMAL(12,2), durum VARCHAR, siparis_tarihi DATE)""",
]
# SECURITY INVOKER: view, sorgulayanın yetkileriyle çalışır -> tckn maskesi view üzerinden de geçerli.
# (Trino'da varsayılan DEFINER view'lar, sahibinin yetkisiyle çalışıp maskeleri atlayabilir.)
VIEW = """CREATE VIEW memory.dwh.v_aktif_musteri SECURITY INVOKER AS
SELECT m.musteri_id, m.tckn, m.sehir, COUNT(s.siparis_id) AS siparis_adedi, SUM(s.tutar) AS ciro
FROM memory.dwh.musteri m JOIN memory.dwh.siparis s ON s.musteri_id = m.musteri_id
WHERE s.durum = 'TESLIM'
GROUP BY m.musteri_id, m.tckn, m.sehir"""


def _lit(v, kind: str) -> str:
    if v is None:
        return "NULL"
    if kind == "date":
        return f"DATE '{v}'"
    if kind == "num":
        return str(v)
    if kind == "dec":
        return f"DECIMAL '{v:.2f}'"
    return "'" + str(v).replace("'", "''") + "'"


M_KINDS = ["num", "str", "str", "str", "str", "str", "str", "str", "date", "date", "str"]
S_KINDS = ["num", "num", "dec", "str", "date"]


def _run(cur, sql: str):
    cur.execute(sql)
    return cur.fetchall()


def seed(host: str = "localhost", port: int = 8080, batch: int = 100) -> dict:
    require_local_host(host)                 # sürücü içe aktarılmadan ÖNCE: yerel değilse hiçbir şey yapma
    import trino
    musteriler, siparisler = demo_db.generate()
    conn = trino.dbapi.connect(host=host, port=port, user="admin", catalog="memory", schema="dwh")
    cur = conn.cursor()
    for s in DDL:
        _run(cur, s)
    for table, rows, kinds in (("musteri", musteriler, M_KINDS), ("siparis", siparisler, S_KINDS)):
        for i in range(0, len(rows), batch):
            values = ",\n".join("(" + ", ".join(_lit(v, k) for v, k in zip(r, kinds)) + ")"
                                for r in rows[i:i + batch])
            _run(cur, f"INSERT INTO memory.dwh.{table} VALUES {values}")
    view_ok = True
    try:
        _run(cur, VIEW)
    except Exception as e:  # memory konektörü sürümüne göre view desteği değişebilir
        print(f"UYARI: view oluşturulamadı: {e}")
        view_ok = False
    counts = {t: _run(cur, f"SELECT COUNT(*) FROM memory.dwh.{t}")[0][0] for t in ("musteri", "siparis")}
    return {"satirlar": counts, "view": view_ok}


if __name__ == "__main__":
    from dwh_guard.console import utf8_output
    utf8_output()
    h = sys.argv[1] if len(sys.argv) > 1 else "localhost"
    p = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    try:
        print(seed(h, p))
    except Exception as e:  # bağlantı ayrıntılarını yazdırma; diğer kitlerle aynı biçim
        raise SystemExit(f"HATA: {type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}")
