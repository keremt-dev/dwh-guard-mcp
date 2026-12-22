"""Üretim imajının container gerektirmeyen yanları (#64). İmajın kendisi: tests/check_container_image.sh (CI)."""
import re
import shutil
import socket
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import pytest
import yaml

from dwh_guard.config import Config
from dwh_guard.healthcheck import healthy
from dwh_guard.panel import PanelConfig

ROOT = Path(__file__).resolve().parent.parent
RAW = {"database": {"url": "sqlite:///x.db", "allowed_schemas": ["main"]}, "pii": {"column_patterns": ["tckn"]},
       "http": {"tokens": [{"label": "d", "token": "danisman-token"}]},
       "panel": {"tokens": [{"label": "bt", "token": "panel-admin-token-0123456789"}]}}


def _write(tmp_path, **sections):
    p = tmp_path / "etc" / "config.yaml"
    p.parent.mkdir(exist_ok=True)
    p.write_text(yaml.safe_dump({**RAW, **sections}), encoding="utf-8")
    return p


# ---------- denetim klasörü ----------
def test_log_dir_moves_relative_paths_for_server_and_panel(tmp_path, monkeypatch):
    logs = tmp_path / "var"
    p = _write(tmp_path, audit={"path": "logs/audit.jsonl"})
    assert Path(Config.load(p).audit_log) == p.parent / "logs" / "audit.jsonl"          # değişken yoksa eskisi gibi
    monkeypatch.setenv("DWH_GUARD_LOG_DIR", str(logs))
    c, panel = Config.load(p), PanelConfig.load(p)
    assert Path(c.audit_log) == Path(panel.audit_path) == logs / "logs" / "audit.jsonl"
    assert Path(c.findings_path) == Path(panel.findings_path) == logs / "logs" / "findings.jsonl"
    assert Path(panel.panel_audit_path).parent == logs / "logs"
    assert c.db_url.endswith("/etc/x.db")                                              # veri dosyası taşınmaz


def test_log_dir_applies_to_explicit_findings_path(tmp_path, monkeypatch):
    monkeypatch.setenv("DWH_GUARD_LOG_DIR", str(tmp_path / "var"))
    p = _write(tmp_path, findings={"path": "f.jsonl"})
    assert Path(Config.load(p).findings_path) == Path(PanelConfig.load(p).findings_path) == tmp_path / "var" / "f.jsonl"


def test_absolute_paths_ignore_log_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("DWH_GUARD_LOG_DIR", str(tmp_path / "var"))
    p = _write(tmp_path, audit={"path": str(tmp_path / "a.jsonl")})
    assert Path(Config.load(p).audit_log) == Path(PanelConfig.load(p).audit_path) == tmp_path / "a.jsonl"


def test_relative_log_dir_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("DWH_GUARD_LOG_DIR", "logs")
    p = _write(tmp_path)
    with pytest.raises(ValueError, match="DWH_GUARD_LOG_DIR"):
        Config.load(p)
    with pytest.raises(SystemExit, match="DWH_GUARD_LOG_DIR"):
        PanelConfig.load(p)


# ---------- sağlık kontrolü ----------
def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.parametrize("tls", [False, True], ids=["http", "tls"])
def test_healthcheck_against_real_server(tmp_path, monkeypatch, tls):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")          # proxy ayarı sağlık kontrolünü bozmamalı
    port, extra = _port(), []
    if tls:
        openssl = shutil.which("openssl") or pytest.skip("openssl yok")
        (tmp_path / "o.cnf").write_text("[req]\ndistinguished_name=d\nprompt=no\n[d]\nCN=dwh-guard.test\n")
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-config", "o.cnf",
                        "-keyout", "k.key", "-out", "c.crt"], cwd=tmp_path, check=True, capture_output=True)
        extra = ["--ssl-certfile", str(tmp_path / "c.crt"), "--ssl-keyfile", str(tmp_path / "k.key")]
    with open(tmp_path / "out.log", "wb") as log:
        proc = subprocess.Popen([sys.executable, "-m", "dwh_guard.server", "--config", str(_write(tmp_path)),
                                 "--transport", "http", "--port", str(port), *extra], cwd=ROOT, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 30
            while not healthy(port) and time.monotonic() < deadline and proc.poll() is None:
                time.sleep(0.2)
            r = subprocess.run([sys.executable, "-m", "dwh_guard.healthcheck", str(port)], cwd=ROOT)
            assert r.returncode == 0
        finally:
            proc.terminate()
            proc.wait(10)
    text = (tmp_path / "out.log").read_text(encoding="utf-8", errors="replace")
    assert "Invalid HTTP request" not in text and "Traceback" not in text, text      # kontrol günlüğü kirletmez


def test_healthcheck_fails_when_nothing_listens():
    assert healthy(_port()) is False


# ---------- imaj tanımı ----------
def test_dockerfile_installs_known_drivers_only():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    extras = re.search(r"^ARG EXTRAS=(\S+)$", text, re.M).group(1).split(",")
    known = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["optional-dependencies"]
    assert {"postgres", "trino"} <= set(extras) <= set(known) and "dev" not in extras
    assert "requirements.txt" not in text                                              # pytest içerir


def test_build_context_is_an_allowlist():
    """.env, config.<ad>.yaml ve test.env derleyiciye gönderilmez."""
    rules = [x for x in (ROOT / ".dockerignore").read_text(encoding="utf-8").split("\n") if x.strip() and not x.startswith("#")]
    assert [r.strip() for r in rules] == ["*", "!pyproject.toml", "!README.md", "!dwh_guard", "**/__pycache__"]
