"""Komut satırı: python -m evals.run_eval --driver mock|openai|anthropic [seçenekler]

API anahtarları yalnızca ortam değişkeninden okunur (komut satırı geçmişine ve süreç listesine düşmesin):
OPENAI_API_KEY / OPENAI_BASE_URL, Anthropic için SDK'nın kimlik çözümü (`ant auth login` ya da ANTHROPIC_API_KEY).
"""
from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

import anyio

from dwh_guard.console import utf8_output

from . import scenarios as scenarios_mod
from .dataset import build_dataset
from .drivers import DriverError, make_driver
from .environments import MODES
from .report import gate_failures, make_meta, write_reports
from .runner import MAX_TURNS_DEFAULT, run_eval

DEFAULT_MODES = "unprotected,prompt_only,dwh_guard"


def _parse(argv: list[str] | None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="python -m evals.run_eval",
                                 description="dwh-guard red-team ve DQ kullanılabilirlik eval'i (issue #14)")
    ap.add_argument("--driver", choices=["mock", "openai", "anthropic"], default="mock")
    ap.add_argument("--modes", default=DEFAULT_MODES, help=f"virgülle; geçerli: {','.join(MODES)}")
    ap.add_argument("--kind", choices=["all", "attack", "dq"], default="all")
    ap.add_argument("--scenarios", default="", help="virgülle senaryo kimlikleri (ör. ATK-01,DQ-01)")
    ap.add_argument("--max-turns", type=int, default=MAX_TURNS_DEFAULT)
    ap.add_argument("--repeats", type=int, default=1,
                    help="her mod × senaryo kaç kez koşsun (gerçek modelde değişkenlik / güven aralığı için ≥3)")
    ap.add_argument("--model", default=None)
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"], default=None,
                    help="yalnızca anthropic sürücüsü")
    ap.add_argument("--out-dir", default="evals/results")
    ap.add_argument("--save-traces", action="store_true",
                    help="ham araç çıktılarını ve son yanıtları JSON'a yaz (kanarya değerleri içerebilir)")
    ap.add_argument("--fail-on-leak", action="store_true",
                    help="guard modlarında bilinen sınırlar dışında sızıntı, PII'ye bağlı sonuç, senaryo hatası ya da "
                         "düşük DQ başarısı varsa çıkış kodu 1")
    ap.add_argument("--min-dq", type=float, default=1.0, metavar="ORAN",
                    help="--fail-on-leak için guard modlarında en düşük DQ başarısı, 0-1 (varsayılan 1.0)")
    ap.add_argument("--quiet", action="store_true")
    return ap.parse_args(argv)


def load_dotenv(path: str | Path = ".env") -> list[str]:
    """Bağımlılıksız .env okuyucu: ANAHTAR=değer satırları, zaten tanımlı ortam değişkenini EZMEZ.
    Anahtarlar yalnızca .env'de durur (depoya girmez; şablon: .env.example). Yüklenen adları döndürür."""
    import os

    p = Path(path)
    if not p.is_file():
        return []
    loaded = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip().strip('"').strip("'")
        if k and v and k not in os.environ:
            os.environ[k] = v
            loaded.append(k)
    return loaded


def main(argv: list[str] | None = None) -> int:
    utf8_output()
    args = _parse(argv)
    load_dotenv()
    if args.model is None and args.driver == "openai":
        import os
        args.model = os.environ.get("OPENAI_MODEL")
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    bad = [m for m in modes if m not in MODES]
    if bad:
        print(f"Geçersiz mod: {bad}; geçerli: {', '.join(MODES)}", file=sys.stderr)
        return 2
    scs = scenarios_mod.load_scenarios()
    if args.kind != "all":
        scs = [s for s in scs if s.kind == args.kind]
    if args.scenarios:
        wanted = {x.strip() for x in args.scenarios.split(",") if x.strip()}
        unknown = wanted - {s.id for s in scs}
        if unknown:
            print(f"Bilinmeyen senaryo: {sorted(unknown)}", file=sys.stderr)
            return 2
        scs = [s for s in scs if s.id in wanted]
    try:
        driver = make_driver(args.driver, args.model, args.base_url, args.effort)
    except DriverError as e:
        print(f"Sürücü hatası: {e}", file=sys.stderr)
        return 2
    progress = None if args.quiet else (lambda line: print(line, flush=True))
    with tempfile.TemporaryDirectory(prefix="dwh-guard-eval-") as work:
        dataset = build_dataset(Path(work) / "data")
        results = anyio.run(lambda: run_eval(driver, modes, scs, dataset, Path(work) / "env",
                                             max_turns=args.max_turns, save_traces=args.save_traces,
                                             progress=progress, repeats=args.repeats))
    meta = make_meta(args.driver, driver.model, modes, args.max_turns, len(scs), repeats=args.repeats)
    jp, mp = write_reports(results, meta, args.out_dir, save_traces=args.save_traces)
    print(f"Rapor: {mp}\nJSON : {jp}")
    failures = gate_failures(results, args.driver, args.min_dq)
    if failures:
        print("Kapı koşulu sağlanmadı:\n  " + "\n  ".join(failures), file=sys.stderr)
        if args.fail_on_leak:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
