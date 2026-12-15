"""Tek komutluk demo (python -m dwh_guard.demo --no-serve): veri + örnek oturum + hafıza değişimi."""
import json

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
