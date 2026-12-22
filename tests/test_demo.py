"""Tek komutluk demo (python -m dwh_guard.demo --no-serve): veri + örnek oturum + hafıza değişimi."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from dwh_guard import demo


def test_demo_session_end_to_end(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("DWH_GUARD_DEMO_TOKEN", raising=False)
    demo.main(["--dir", str(tmp_path / "run"), "--no-serve", "--quiet"])
    run = tmp_path / "run"
    cfg = json.loads((run / "config.yaml").read_text(encoding="utf-8"))
    tok = cfg["http"]["tokens"][0]["token"]
    assert tok.startswith("demo-") and len(tok) > 20            # her çalıştırmada rastgele
    assert cfg["panel"]["tokens"][0]["token"] != tok

    findings = [json.loads(x) for x in (run / "logs" / "findings.jsonl").read_text(encoding="utf-8").splitlines()]
    yetim = [f["sonuc"]["yetim_siparis"] for f in findings if f["ad"] == "siparis yetim kayit"]
    assert yetim == [7, 4]                                        # ETL düzeltmesi öncesi / sonrası

    audit = (run / "logs" / "audit.jsonl").read_text(encoding="utf-8")
    events = [json.loads(x) for x in audit.splitlines()]
    assert sum(e.get("status") == "rejected" for e in events) == 2   # iki sızdırma girişimi reddedildi
    assert all(e.get("client") == "demo-danisman" for e in events if e["event"] == "tool_call")


def test_demo_tokens_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("DWH_GUARD_DEMO_TOKEN", "ortamdan-gelen-token-123")
    monkeypatch.setenv("DWH_GUARD_DEMO_PANEL_TOKEN", "ortamdan-gelen-panel-token")
    demo.main(["--dir", str(tmp_path / "run"), "--no-serve", "--quiet"])
    cfg = json.loads((tmp_path / "run" / "config.yaml").read_text(encoding="utf-8"))
    assert cfg["http"]["tokens"][0]["token"] == "ortamdan-gelen-token-123"


# ---------- #69: demo, kendisinin olmayan klasöre dokunmaz ----------
def _snapshot(d):
    return {p.relative_to(d).as_posix(): p.read_bytes() for p in d.rglob("*") if p.is_file()}


@pytest.mark.parametrize("files", [
    {"config.yaml": "ONEMLI: kullanicinin ayari", "logs/audit.jsonl": '{"eski":1}'},
    {"logs/audit.jsonl.1": '{"eski":1}'},
    {"demo.db": "x"},
    {"notlar.txt": "x"},
], ids=["kurulum", "yalniz-kayit", "yalniz-db", "ilgisiz"])
def test_demo_refuses_foreign_folder(tmp_path, capsys, files):
    d = tmp_path / "mevcut"
    for name, text in files.items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(text, encoding="utf-8")
    before = _snapshot(d)
    with pytest.raises(SystemExit) as e:
        demo.main(["--dir", str(d), "--no-serve", "--quiet"])
    assert e.value.code == 2 and "--force" in capsys.readouterr().err
    assert _snapshot(d) == before


def test_demo_reruns_in_its_own_folder_and_accepts_force(tmp_path):
    d = tmp_path / "run"
    d.mkdir()                                                      # boş klasör kabul edilir

    def run(*extra):                                               # ayrı süreç: Windows açık demo.db'yi sildirmez
        return subprocess.run([sys.executable, "-m", "dwh_guard.demo", "--dir", str(d), "--no-serve", "--quiet", *extra],
                              cwd=Path(__file__).resolve().parent.parent, capture_output=True).returncode

    assert run() == 0
    lines = (d / "logs" / "audit.jsonl").read_text(encoding="utf-8").count("\n")
    assert run() == 0
    assert (d / "logs" / "audit.jsonl").read_text(encoding="utf-8").count("\n") == lines     # yeniden üretildi, eklenmedi
    (d / demo.MARKER).unlink()
    assert run() == 2
    assert run("--force") == 0
    assert (d / demo.MARKER).exists()


def test_admin_demo_is_opt_in(tmp_path, monkeypatch):
    """--admin çoklu kurulum yazar ve örnek oturum onunla da çalışır; seçenek verilmezse yönetim kapalıdır."""
    from dwh_guard.admin import AdminConfig
    monkeypatch.setenv("DWH_GUARD_DEMO_ADMIN_TOKEN", "yonetim-deneme-0123456789")
    demo.main(["--dir", str(tmp_path / "a"), "--no-serve", "--quiet"])
    with pytest.raises(SystemExit, match="kapalı"):
        AdminConfig.load(tmp_path / "a" / "config.yaml")
    demo.main(["--dir", str(tmp_path / "b"), "--no-serve", "--quiet", "--admin"])
    ac = AdminConfig.load(tmp_path / "b" / "config.yaml")
    assert list(ac.cfg.connections) == ["satis"] and (tmp_path / "b" / "eklenebilir" / "crm.db").exists()
    (tmp_path / "b" / "connections.json").write_text("{", encoding="utf-8")
    demo.prepare_dir(tmp_path / "b")                          # sonraki çalıştırma önceki bağlantı dosyasını temizler
    assert not (tmp_path / "b" / "connections.json").exists()
