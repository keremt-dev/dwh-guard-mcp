"""Denetim kaydı döndürme (#54): dosya başka süreçte açıkken kayıt kaybolmaz, araç çağrısı düşmez."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from dwh_guard.audit import AuditLog


def _ids(path):
    return [json.loads(line)["i"] for line in Path(path).read_text(encoding="utf-8").splitlines()]


def _all_ids(d):
    return sorted(i for p in d.glob("audit.jsonl*") if p.name.split(".")[-1].isdigit() or p.name == "audit.jsonl"
                  for i in _ids(p))


def _full_log(tmp_path, backups=3):
    """Asıl dosyası sınırda, bütün yedekleri dolu bir kayıt."""
    log = AuditLog(str(tmp_path / "audit.jsonl"), max_bytes=200, backup_count=backups)
    i = 0
    while not (Path(f"{log.path}.{backups}").exists() and log.path.stat().st_size >= log.max_bytes):
        log.write("e", i=i, p="x" * 60)
        i += 1
    return log, i


def _backups(tmp_path):
    return {p.name: p.read_bytes() for p in tmp_path.glob("audit.jsonl.[0-9]")}


def _block(monkeypatch, blocked):
    """Belirtilen kaynak dosyaların taşınması Windows'taki paylaşım ihlali gibi başarısız olur."""
    real = os.replace

    def fake(src, dst):
        if Path(src).name in blocked:
            raise PermissionError(13, "dosya başka bir süreçte açık", str(src))
        return real(src, dst)
    monkeypatch.setattr("dwh_guard.audit.os.replace", fake)


def test_normal_rotation_keeps_newest_backups(tmp_path):
    log, n = _full_log(tmp_path)
    before = _ids(log.path)
    log.write("e", i=n, p="")
    assert _ids(log.path) == [n]
    assert _ids(f"{log.path}.1") == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["audit.jsonl", "audit.jsonl.1", "audit.jsonl.2", "audit.jsonl.3",
                                                         "audit.jsonl.lock"]
    ids = _all_ids(tmp_path)
    assert ids == list(range(ids[0], n + 1))             # yalnızca en eskiler düşer, arada boşluk yok


def test_open_log_does_not_lose_backups_or_records(tmp_path, monkeypatch):
    log, n = _full_log(tmp_path)
    before = _backups(tmp_path)
    with monkeypatch.context() as m:
        _block(m, {"audit.jsonl"})
        for k in range(4):
            log.write("e", i=n + k, p="")                # hata vermez
        assert _backups(tmp_path) == before
        assert _ids(log.path)[-4:] == [n, n + 1, n + 2, n + 3]
    log.write("e", i=n + 4, p="")                        # engel kalkınca döndürme kaldığı yerden yapılır
    assert _ids(log.path) == [n + 4]
    assert _ids(f"{log.path}.1")[-1] == n + 3


@pytest.mark.parametrize("locked", ["audit.jsonl.1", "audit.jsonl.2"])
def test_open_backup_does_not_lose_records(tmp_path, monkeypatch, locked):
    log, n = _full_log(tmp_path)
    kept = [i for name in ("audit.jsonl.2", "audit.jsonl.1", "audit.jsonl") for i in _ids(tmp_path / name)]
    with monkeypatch.context() as m:
        _block(m, {locked})
        for k in range(4):
            log.write("e", i=n + k, p="")
        assert set(kept) <= set(_all_ids(tmp_path))      # en eski yedek dışında hiçbir kayıt düşmez
        assert _ids(log.path)[-4:] == [n, n + 1, n + 2, n + 3]
    log.write("e", i=n + 4, p="")
    ids = _all_ids(tmp_path)
    assert set(kept) <= set(ids) and ids[-1] == n + 4
    assert not list(tmp_path.glob("*.rotating"))


def test_interrupted_rotation_is_completed(tmp_path):
    log, n = _full_log(tmp_path)
    pending = _ids(log.path)
    os.replace(log.path, f"{log.path}.rotating")         # süreç tam döndürme sırasında kapanmış
    log.write("e", i=n, p="")
    assert _ids(f"{log.path}.1") == pending and _ids(log.path) == [n]


def test_restore_does_not_overwrite_new_log(tmp_path):
    """Döndürme yarıda kalıp geri alınırken başka süreç yeni dosya açmışsa onun kayıtları ezilmez."""
    from dwh_guard.audit import _move_if_absent
    src, dst = tmp_path / "audit.jsonl.rotating", tmp_path / "audit.jsonl"
    src.write_text("eski", encoding="utf-8")
    dst.write_text("yeni", encoding="utf-8")
    _move_if_absent(src, dst)
    assert (src.read_text(encoding="utf-8"), dst.read_text(encoding="utf-8")) == ("eski", "yeni")
    dst.unlink()
    _move_if_absent(src, dst)
    assert dst.read_text(encoding="utf-8") == "eski" and not src.exists()


def test_record_written_without_rotation_while_another_process_holds_lock(tmp_path, monkeypatch):
    monkeypatch.setattr("dwh_guard.audit._LOCK_WAIT_S", 0.05)
    log, n = _full_log(tmp_path)
    before = _backups(tmp_path)
    with AuditLog(str(log.path))._process_lock() as locked:
        assert locked
        log.write("e", i=n, p="")
        assert _backups(tmp_path) == before
        assert _ids(log.path)[-1] == n
    log.write("e", i=n + 1, p="")
    assert _ids(log.path) == [n + 1]


def test_no_backups_mode_survives_open_file(tmp_path, monkeypatch):
    log = AuditLog(str(tmp_path / "audit.jsonl"), max_bytes=50, backup_count=0)
    log.write("e", i=0, p="x" * 60)

    real = Path.unlink

    def fail(self, missing_ok=False):
        if self.name == "audit.jsonl":
            raise PermissionError(13, "açık", str(self))
        return real(self, missing_ok=missing_ok)
    with monkeypatch.context() as m:
        m.setattr(Path, "unlink", fail)
        log.write("e", i=1, p="")
    assert _ids(log.path) == [0, 1]
    log.write("e", i=2, p="")
    assert _ids(log.path) == [2]


@pytest.mark.skipif(sys.platform != "win32", reason="paylaşım ihlali yalnızca Windows'ta oluşur")
def test_windows_real_open_handle(tmp_path):
    log, n = _full_log(tmp_path)
    before = _backups(tmp_path)
    with open(log.path, "rb"):
        for k in range(4):
            log.write("e", i=n + k, p="")
        assert _backups(tmp_path) == before
    log.write("e", i=n + 4, p="")
    assert _ids(log.path) == [n + 4]


def test_append_retries_briefly_then_raises(tmp_path, monkeypatch):
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    real, calls = Path.open, []

    def flaky(self, *a, **k):
        calls.append(1)
        if len(calls) <= 3:
            raise PermissionError(13, "taşınıyor", str(self))
        return real(self, *a, **k)
    with monkeypatch.context() as m:
        m.setattr(Path, "open", flaky)
        log.write("e", i=0)
    assert _ids(log.path) == [0] and len(calls) == 4

    def always(self, *a, **k):
        raise PermissionError(13, "yazılamaz", str(self))
    with monkeypatch.context() as m:
        m.setattr("dwh_guard.audit._OPEN_RETRY_S", 0.05)
        m.setattr(Path, "open", always)
        with pytest.raises(PermissionError):             # kayıt tutulamıyorsa sessizce geçilmez
            log.write("e", i=1)


def test_concurrent_processes_do_not_lose_records(tmp_path):
    """Aynı kaydı kullanan iki süreç (ör. iki stdio sunucusu): yedek sınırı dolmadıkça hiçbir kayıt kaybolmaz."""
    code = ("import sys; from dwh_guard.audit import AuditLog\n"
            "log = AuditLog(sys.argv[1], max_bytes=5000, backup_count=200)\n"
            "for k in range(300): log.write('e', i=int(sys.argv[2]) + k, p='x' * 40)\n")
    root = str(Path(__file__).resolve().parent.parent)
    procs = [subprocess.Popen([sys.executable, "-c", code, str(tmp_path / "audit.jsonl"), str(base)], cwd=root,
                              stderr=subprocess.PIPE) for base in (0, 1000)]
    for p in procs:
        assert p.wait(60) == 0, p.stderr.read().decode("utf-8", "replace")[-500:]
    assert _all_ids(tmp_path) == list(range(300)) + list(range(1000, 1300))
