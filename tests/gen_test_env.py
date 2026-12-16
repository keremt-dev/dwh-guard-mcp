"""Yerel test container'ı için <kit>/test.env dosyasını üretir (yoksa).

Parolalar depoya girmez: şablon <kit>/test.env.example yalnızca anahtar adlarını taşır; bu betik her
anahtar için rastgele, SQL Server karmaşıklık kuralına uyan ve tırnak gerektirmeyen bir değer üretir.

    python tests/gen_test_env.py postgres-test
"""
from __future__ import annotations

import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

HEADER = ("# YALNIZCA yerel, tek kullanımlık test container'ı için ÜRETİLMİŞ değerler.\n"
          "# Container yalnızca 127.0.0.1'e bağlanır. Gerçek, paylaşılan ya da müşteri ortamında KULLANMAYIN.\n")


def generate_password() -> str:
    """Harfle başlar; küçük harf, büyük harf ve rakam içerir (SQL Server kuralı), yalnızca alfasayısal."""
    return "Tk" + secrets.token_hex(10) + "Z7"


def ensure_env(kit: str) -> Path:
    """<kit>/test.env yoksa test.env.example'daki anahtarlarla üretir; dosya yolunu döndürür."""
    target = ROOT / kit / "test.env"
    if target.exists():
        return target
    keys = []
    for line in (ROOT / kit / "test.env.example").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            keys.append(line.split("=", 1)[0].strip())
    body = "".join(f"{k}={generate_password()}\n" for k in keys)
    target.write_text(HEADER + body, encoding="utf-8")
    return target


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("kullanım: python tests/gen_test_env.py <kit klasörü>")
    print(ensure_env(sys.argv[1]))
