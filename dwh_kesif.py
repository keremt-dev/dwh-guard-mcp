"""Bir DWH'a dwh-guard üzerinden SALT-OKUMA keşif.

Varsayılan: yalnızca metadata (şema, tablo, kolon, PII bayrağı) — veri üzerinde sorgu çalışmaz.
  python dwh_kesif.py --config <config.yaml>                       # özet
  python dwh_kesif.py --config <config.yaml> --tablo <ad>          # bir tablonun kolonları
  python dwh_kesif.py --config <config.yaml> --profil <ad> [--kolon <k>]   # tek tablo için profil (COUNT/uzunluk vb.)

TRINO_USER / TRINO_PASSWORD bu süreçte yoksa Windows kullanıcı ortamından (HKCU\\Environment)
okunur; değerler ekrana yazılmaz.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import anyio
from mcp import Client

from dwh_guard.config import Config
from dwh_guard.server import build_server


def load_user_env(names: list[str]) -> list[str]:
    missing = []
    for n in names:
        if os.environ.get(n):
            continue
        val = None
        if sys.platform == "win32":
            import winreg
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
                    val, _ = winreg.QueryValueEx(k, n)
            except OSError:
                val = None
        if val:
            os.environ[n] = val
        else:
            missing.append(n)
    return missing


async def call(c: Client, name: str, args: dict) -> dict:
    r = await c.call_tool(name, args)
    sc = r.structured_content
    if sc is not None:
        return sc.get("result", sc) if set(sc) == {"result"} else sc
    return json.loads(r.content[0].text)


async def main(a) -> int:
    cfg = Config.load(a.config)
    server = build_server(cfg)
    async with Client(server) as c:
        if a.profil:
            d = await call(c, "describe_table", {"table": a.profil})
            if d.get("durum"):
                print(json.dumps(d, ensure_ascii=False, indent=2))
                return 1
            cols = [a.kolon] if a.kolon else [k["ad"] for k in d["kolonlar"]][: a.max_kolon]
            for col in cols:
                p = await call(c, "profile_column", {"table": a.profil, "column": col})
                print(json.dumps(p, ensure_ascii=False))
            return 0
        if a.tablo:
            print(json.dumps(await call(c, "describe_table", {"table": a.tablo}), ensure_ascii=False, indent=2))
            return 0
        s = await call(c, "list_schemas", {})
        print("Şemalar:", s)
        t = await call(c, "list_tables", {})
        if t.get("durum"):
            print(json.dumps(t, ensure_ascii=False, indent=2))
            return 1
        tablolar, viewler = t["tablolar"], t["viewler"]
        print(f"dwh: {len(tablolar)} tablo, {len(viewler)} view")
        lc = await call(c, "list_columns", {"limit": 10000})
        if lc.get("durum"):
            print(json.dumps(lc, ensure_ascii=False, indent=2))
            return 1
        kolonlar = lc["kolonlar"]
        pii = [k for k in kolonlar if k["pii"]]
        tablolar_pii: dict[str, list[str]] = {}
        for k in pii:
            tablolar_pii.setdefault(k["tablo"], []).append(k["kolon"])
        print(f"Toplam {len(kolonlar)} kolon; {len(pii)} kolon PII olarak işaretli "
              f"({len(tablolar_pii)} tabloda):")
        for name, cols in sorted(tablolar_pii.items()):
            print(f"  {name:40s} {', '.join(cols)}")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--tablo")
    ap.add_argument("--profil")
    ap.add_argument("--kolon")
    ap.add_argument("--max-tablo", type=int, default=40)
    ap.add_argument("--max-kolon", type=int, default=8)
    args = ap.parse_args()
    uses_env = "${TRINO_" in open(args.config, encoding="utf-8").read()
    eksik = load_user_env(["TRINO_USER", "TRINO_PASSWORD"]) if uses_env else []
    if eksik:
        print("Eksik ortam değişkeni: " + ", ".join(eksik) +
              "\nKendi terminalinizde kalıcı olarak tanımlayın:\n"
              "  [Environment]::SetEnvironmentVariable('TRINO_USER', '<kullanıcı>', 'User')\n"
              "  [Environment]::SetEnvironmentVariable('TRINO_PASSWORD', '<parola>', 'User')")
        sys.exit(2)
    sys.exit(anyio.run(main, args))
