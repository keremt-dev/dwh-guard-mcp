"""Bir DWH'a dwh-guard üzerinden SALT-OKUMA keşif.

Varsayılan: yalnızca metadata (şema, tablo, kolon, PII bayrağı) — veri üzerinde sorgu çalışmaz.
  python dwh_kesif.py --config <config.yaml>                       # özet
  python dwh_kesif.py --config <config.yaml> --tablo <ad>          # bir tablonun kolonları
  python dwh_kesif.py --config <config.yaml> --profil <ad> [--kolon <k>]   # tek tablo için profil (COUNT/uzunluk vb.)
  python dwh_kesif.py --config <config.yaml> --pii-oner [--pii-oner-profil] [--pii-oner-llm]
      # regex'in kaçırdığı şüpheli kolonlar için gerekçeli pii.columns YAML taslağı (ham satır okunmaz)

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
from dwh_guard.pii_suggest import ColumnMeta, LLMScorer, suggest, to_yaml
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


_STRING = ("char", "text", "string", "clob")


async def pii_oner(c: Client, a) -> int:
    """Yalnızca metadata (list_columns) ve isteğe bağlı toplu uzunluk profili (profile_column)."""
    lc = await call(c, "list_columns", {"limit": 10000})
    if lc.get("durum"):
        print(json.dumps(lc, ensure_ascii=False, indent=2))
        return 1
    sema = lc.get("sema")
    metas = []
    profiled = 0
    max_prof = getattr(a, "pii_oner_max_profil", 300)
    for k in lc["kolonlar"]:
        prof = None
        if (getattr(a, "pii_oner_profil", False) and not k["pii"] and profiled < max_prof
                and any(x in k["tip"].lower() for x in _STRING)):
            r = await call(c, "profile_column", {"table": k["tablo"], "column": k["kolon"]})
            prof = r.get("profil") if not r.get("durum") else None
            profiled += 1
        metas.append(ColumnMeta(sema, k["tablo"], k["kolon"], k["tip"], k["pii"], prof))
    llm = None
    if getattr(a, "pii_oner_llm", False):
        try:
            llm = LLMScorer.from_env()
        except ValueError as e:
            print(f"LLM: {e}", file=sys.stderr)
            return 2
    sug = suggest(metas, llm=llm, min_risk=getattr(a, "pii_oner_esik", "orta"))
    regex_n = sum(1 for m in metas if m.regex_pii)
    print(f"# {len(metas)} kolon incelendi: {regex_n} kolon regex ile zaten PII; {len(sug)} ek öneri"
          f"{f', {profiled} kolon için uzunluk profili alındı' if profiled else ''}.")
    if llm is not None:
        print(f"# LLM ({llm.model}): " + (f"HATA, yalnızca sezgisel sonuç: {llm.last_error}" if llm.last_error
                                          else f"{round(llm.elapsed_ms)} ms"))
    print(to_yaml(sug), end="")
    return 0


async def main(a) -> int:
    cfg = Config.load(a.config)
    server = build_server(cfg)
    async with Client(server) as c:
        if getattr(a, "pii_oner", False):
            return await pii_oner(c, a)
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
    for _s in (sys.stdout, sys.stderr):   # Windows konsolunda (cp1252) Türkçe çıktı
        if hasattr(_s, "reconfigure"):
            _s.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--tablo")
    ap.add_argument("--profil")
    ap.add_argument("--kolon")
    ap.add_argument("--max-tablo", type=int, default=40)
    ap.add_argument("--max-kolon", type=int, default=8)
    ap.add_argument("--pii-oner", action="store_true",
                    help="regex'in kaçırdığı şüpheli kolonlar için pii.columns YAML taslağı")
    ap.add_argument("--pii-oner-profil", action="store_true",
                    help="metin kolonları için toplu uzunluk profili de kullan (kolon başına bir COUNT sorgusu)")
    ap.add_argument("--pii-oner-max-profil", type=int, default=300)
    ap.add_argument("--pii-oner-esik", choices=["dusuk", "orta", "yuksek"], default="orta")
    ap.add_argument("--pii-oner-llm", action="store_true",
                    help="DWH_GUARD_LLM_BASE_URL/DWH_GUARD_LLM_MODEL ile yerel/kurumsal LLM skorlaması")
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
