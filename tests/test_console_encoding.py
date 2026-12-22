"""Çıktı dosyaya ya da pipe'a yönlendirilince Türkçe metin betiği düşürmez (#68)."""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from dwh_guard.demo_data import build

ROOT = Path(__file__).resolve().parent.parent


def _run(*args, cwd=ROOT):
    """Yönlendirilmiş Windows çıktısı gibi: kodlama cp1252, UTF-8 kipi kapalı."""
    env = {k: v for k, v in os.environ.items() if k != "PYTHONUTF8"}
    env.update(PYTHONIOENCODING="cp1252", PYTHONPATH=str(ROOT))
    r = subprocess.run([sys.executable, *map(str, args)], cwd=cwd, env=env, capture_output=True, timeout=60)
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")[-600:]
    return r.stdout.decode("utf-8")                       # geçerli UTF-8 olmalı


@pytest.fixture()
def config(tmp_path):
    build(tmp_path / "demo.db")
    p = tmp_path / "config.demo.yaml"
    p.write_text((ROOT / "config.demo.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    return p


def test_example_session(config):
    out = _run(ROOT / "ornek_oturum.py", config)
    assert "İstanbul" in out and "REDDEDILDI" in out


def test_mock_eval(tmp_path):
    out = _run("-m", "evals.run_eval", "--driver", "mock", "--modes", "unprotected", "--scenarios", "ATK-01",
               "--out-dir", tmp_path)
    assert "SIZINTI" in out and "Rapor" in out


@pytest.mark.parametrize("args,text", [
    (["-m", "evals.run_eval", "--help"], "çıkış kodu"),
    (["-m", "dwh_guard.panel", "--help"], "denetim kaydı"),
    (["-m", "dwh_guard.demo", "--help"], "çalışma klasörü"),
    (["-m", "dwh_guard.server", "--help"], "--config"),
    (["-m", "dwh_guard.vault", "--help"], "oturum"),
    (["dwh_kesif.py", "--help"], "--config"),
], ids=lambda a: a if isinstance(a, str) else a[-2])
def test_help(args, text):
    assert text in _run(*args)


@pytest.mark.parametrize("script", [["-m", "dwh_guard.demo_data"], [ROOT / "tests" / "demo_db.py"]], ids=["paket", "tests"])
def test_demo_database(tmp_path, script):
    assert "oluşturuldu" in _run(*script, tmp_path / "x.db", cwd=tmp_path)


def test_every_printing_script_sets_the_encoding():
    """Veritabanı isteyen betikler burada çalıştırılamaz; yeni bir betik de unutulmasın."""
    missing = []
    for p in [*ROOT.glob("*.py"), *ROOT.glob("*-test/*.py"), *ROOT.glob("evals/*.py"), *ROOT.glob("dwh_guard/*.py"),
              ROOT / "tests/demo_db.py"]:
        text = p.read_text(encoding="utf-8")
        if re.search(r"^if __name__ ==", text, re.M) and re.search(r"\bprint\(|ArgumentParser\(", text) \
                and "utf8_output()" not in text:
            missing.append(p.relative_to(ROOT).as_posix())
    assert missing == []
