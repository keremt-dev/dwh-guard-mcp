"""Geriye dönük uyumluluk: sentetik demo verisi artık paket içinde (dwh_guard/demo_data.py),
böylece container imajı ve `python -m dwh_guard.demo` da aynı veriyi üretir."""
import sys
from pathlib import Path

# Kit betikleri (seed_*.py) bu dosyayı tests/ yolundan içe aktarır; paket kökü yolda olmayabilir
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dwh_guard.demo_data import ADLAR, DURUMLAR, SEGMENTLER, SEHIRLER, SOYADLAR, build, generate, make_tckn  # noqa: E402,F401

if __name__ == "__main__":
    from dwh_guard.console import utf8_output
    utf8_output()
    out = build(sys.argv[1] if len(sys.argv) > 1 else "demo.db")
    print(f"Demo veritabanı oluşturuldu: {out}")
