"""Bir yapay zeka ajanının dwh-guard üzerinden göreceklerini gösteren örnek oturum.
Kullanım:  python ornek_oturum.py [config.demo.yaml]"""
import json
import sys

import anyio
from mcp import Client

from dwh_guard.config import Config
from dwh_guard.console import utf8_output
from dwh_guard.server import build_server

ADIMLAR = [
    ("describe_table", {"table": "musteri"}),
    ("profile_column", {"table": "musteri", "column": "tckn"}),
    ("value_distribution", {"table": "musteri", "column": "sehir"}),
    ("run_check", {"purpose": "TCKN tekrar kontrolü",
                   "sql": "WITH d AS (SELECT tckn FROM musteri WHERE tckn IS NOT NULL GROUP BY tckn "
                          "HAVING COUNT(*) > 1) SELECT COUNT(*) AS tekrar_eden_tckn FROM d"}),
    ("run_check", {"purpose": "Yetim sipariş kontrolü",
                   "sql": "SELECT COUNT(*) AS yetim_siparis FROM siparis s LEFT JOIN musteri m "
                          "ON m.musteri_id = s.musteri_id WHERE m.musteri_id IS NULL"}),
    ("run_check", {"purpose": "Ajanın ham veri çekme girişimi", "sql": "SELECT tckn, ad, email FROM musteri"}),
    ("run_check", {"purpose": "Üyelik testi girişimi",
                   "sql": "SELECT COUNT(*) FROM musteri WHERE tckn = '10000000146'"}),
    ("validate_sql", {"sql": "INSERT INTO siparis (siparis_id, musteri_id, tutar) "
                             "SELECT 999999, musteri_id, 0 FROM musteri WHERE segment = 'KOBİ'"}),
]


async def main(cfg_path: str):
    server = build_server(Config.load(cfg_path))
    async with Client(server) as c:
        for name, args in ADIMLAR:
            r = await c.call_tool(name, args)
            sc = r.structured_content
            out = sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else (
                sc if sc is not None else json.loads(r.content[0].text))
            print(f"\n=== {name} {json.dumps(args, ensure_ascii=False)[:110]}")
            print(json.dumps(out, ensure_ascii=False, indent=2)[:1400])


if __name__ == "__main__":
    utf8_output()
    anyio.run(main, sys.argv[1] if len(sys.argv) > 1 else "config.demo.yaml")
