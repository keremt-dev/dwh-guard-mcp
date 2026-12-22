"""Sentetik demo veritabanı (SQLite): kişisel veri içeren müşteri ve sipariş tabloları.
Tüm değerler rastgele üretilir; TCKN'ler checksum açısından geçerlidir ki maskeleme test edilebilsin."""
from __future__ import annotations

import random
import sqlite3
import sys
from pathlib import Path

ADLAR = ["Ahmet", "Ayşe", "Mehmet", "Fatma", "Ali", "Zeynep", "Mustafa", "Elif", "Can", "Deniz"]
SOYADLAR = ["Yılmaz", "Kaya", "Demir", "Şahin", "Çelik", "Yıldız", "Aydın", "Öztürk"]
SEHIRLER = ["İstanbul"] * 8 + ["Ankara"] * 4 + ["İzmir"] * 3 + ["Bursa"] * 2 + ["Hakkari"]
SEGMENTLER = ["Bireysel", "Bireysel", "Bireysel", "KOBİ", "Kurumsal"]
DURUMLAR = ["TESLIM", "TESLIM", "TESLIM", "IPTAL", "IADE", "BEKLIYOR"]


def make_tckn(rng: random.Random) -> str:
    d = [rng.randint(1, 9)] + [rng.randint(0, 9) for _ in range(8)]
    d10 = ((sum(d[0:9:2]) * 7) - sum(d[1:8:2])) % 10
    d.append(d10)
    d.append(sum(d) % 10)
    return "".join(map(str, d))


def generate(n_musteri: int = 500, seed: int = 42) -> tuple[list[tuple], list[tuple]]:
    """(musteriler, siparisler) satırlarını üretir; SQLite ve Trino tohumlaması aynı veriyi kullanır.
    Kasıtlı kalite sorunları: 10 tekrar eden TCKN, 13 eksik TCKN, 7 yetim sipariş."""
    rng = random.Random(seed)
    musteriler = []
    for i in range(1, n_musteri + 1):
        tckn = make_tckn(rng)
        if i % 50 == 0:            # kasıtlı tekrar eden TCKN (veri kalitesi sorunu)
            tckn = musteriler[i - 10][1]
        if i % 37 == 0:            # kasıtlı eksik TCKN
            tckn = None
        ad, soyad = rng.choice(ADLAR), rng.choice(SOYADLAR)
        musteriler.append((
            i, tckn, ad, soyad,
            f"{ad.lower()}.{soyad.lower()}{i}@ornek.com.tr".replace("ı", "i").replace("ş", "s")
            .replace("ç", "c").replace("ö", "o").replace("ü", "u").replace("ğ", "g"),
            f"05{rng.randint(30, 59)} {rng.randint(100, 999)} {rng.randint(10, 99)} {rng.randint(10, 99)}",
            rng.choice(SEHIRLER), rng.choice(SEGMENTLER),
            f"{rng.randint(1950, 2004)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
            f"{rng.randint(2018, 2025)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
            # serbest metin içine gömülü kişisel veri: maskeleme son savunma hattını test eder
            f"Müşteri aradı, iletişim: {ad.lower()}@mail.com, TCKN {tckn}" if i % 25 == 0 else None,
        ))
    siparisler = []
    sid = 1
    for m in musteriler:
        for _ in range(rng.randint(0, 6)):
            siparisler.append((sid, m[0], round(rng.uniform(50, 25000), 2), rng.choice(DURUMLAR),
                               f"2025-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"))
            sid += 1
    # kasıtlı yetim siparişler (referans bütünlüğü sorunu)
    for j in range(7):
        siparisler.append((sid, 900000 + j, 100.0, "TESLIM", "2025-06-01"))
        sid += 1
    return musteriler, siparisler


def build(path: str | Path, n_musteri: int = 500, seed: int = 42) -> Path:
    path = Path(path)
    if path.exists():
        path.unlink()
    musteriler, siparisler = generate(n_musteri, seed)
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE musteri (
            musteri_id INTEGER PRIMARY KEY,
            tckn VARCHAR(11),
            ad VARCHAR(50),
            soyad VARCHAR(50),
            email VARCHAR(100),
            telefon VARCHAR(20),
            sehir VARCHAR(30),
            segment VARCHAR(20),
            dogum_tarihi DATE,
            kayit_tarihi DATE,
            notlar TEXT
        );
        CREATE TABLE siparis (
            siparis_id INTEGER PRIMARY KEY,
            musteri_id INTEGER REFERENCES musteri(musteri_id),
            tutar NUMERIC(12,2),
            durum VARCHAR(20),
            siparis_tarihi DATE
        );
    """)
    con.executemany("INSERT INTO musteri VALUES (?,?,?,?,?,?,?,?,?,?,?)", musteriler)
    con.executemany("INSERT INTO siparis VALUES (?,?,?,?,?)", siparisler)
    con.executescript("""
        CREATE VIEW v_aktif_musteri AS
        SELECT m.musteri_id, m.tckn, m.sehir, COUNT(s.siparis_id) AS siparis_adedi, SUM(s.tutar) AS ciro
        FROM musteri m JOIN siparis s ON s.musteri_id = m.musteri_id
        WHERE s.durum = 'TESLIM'
        GROUP BY m.musteri_id, m.tckn, m.sehir;
    """)
    con.commit()
    con.close()
    return path


if __name__ == "__main__":
    from dwh_guard.console import utf8_output
    utf8_output()
    out = build(sys.argv[1] if len(sys.argv) > 1 else "demo.db")
    print(f"Demo veritabanı oluşturuldu: {out}")
