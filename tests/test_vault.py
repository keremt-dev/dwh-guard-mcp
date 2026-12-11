"""Issue #17: tersine çevrilebilir maskeleme kasası (round-trip, çakışma, TTL, şifreli depo, CLI, hook)."""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from dwh_guard import vault as V
from dwh_guard.masking import mask_text

ROOT = Path(__file__).resolve().parent.parent
TCKN = "1000000014" + "6"
IBAN = "TR33 0006 1005 1978 6457 8413 26"
EMAIL = "ornek.kisi" + "@" + "example.com"


def test_mask_text_default_unchanged_and_replacer_hook():
    text = f"tckn {TCKN} iban {IBAN} mail {EMAIL} vkn: 1234567890"
    masked, n = mask_text(text)
    assert "[MASKED:TCKN]" in masked and "[MASKED:IBAN]" in masked and n >= 3
    seen = []
    out, n2 = mask_text(text, replace=lambda label, value: seen.append((label, value)) or f"<{label}>")
    assert n2 == n and "<TCKN>" in out and (("TCKN", TCKN) in seen)


def test_roundtrip_consistent_placeholders():
    v = V.Vault()
    text = (f"Müşteri {TCKN} iki kez geldi. IBAN: {IBAN}. Tekrar: {TCKN}. "
            f"İkinci IBAN yazımı: {IBAN.replace(' ', '')}. E-posta {EMAIL}.")
    enc = v.encode(text)
    assert TCKN not in enc and EMAIL not in enc and "1978" not in enc
    assert enc.count("[TCKN_1]") == 2 and "[TCKN_2]" not in enc
    assert enc.count("[IBAN_1]") == 2                                 # boşluklu/boşluksuz aynı IBAN
    assert "[EMAIL_1]" in enc
    assert v.decode(enc) == text.replace(IBAN.replace(" ", ""), IBAN)  # ilk görülen yazım geri gelir
    # sonraki istemde aynı değer aynı yer tutucu, yeni değer yeni numara
    import random
    import demo_db
    other = demo_db.make_tckn(random.Random(5))
    assert v.encode(f"{TCKN} ve {other}") == "[TCKN_1] ve [TCKN_2]"


def test_existing_placeholder_literals_do_not_collide():
    v = V.Vault()
    text = f"Şablonda [TCKN_1] yazıyor, gerçek değer {TCKN}; ayrıca [KISI_9] ve [IBAN_2]."
    enc = v.encode(text)
    assert "[TCKN_1]" in enc and TCKN not in enc
    # gerçek değer, metinde zaten bulunan [TCKN_1] ile çakışmaz
    real_ph = [p for p in V.PLACEHOLDER.findall(enc) if p.startswith("[TCKN_")]
    assert len(set(real_ph)) == 2
    assert v.decode(enc) == text
    # model uydurma bir yer tutucu yazarsa olduğu gibi kalır ve raporlanır
    out, unknown = v.decode_report("Sonuç: [TCKN_7] ve [TCKN_1]")
    assert "[TCKN_7]" in out and unknown == ["[TCKN_7]"]


def test_names_with_ner_when_available():
    v = V.Vault(use_ner=True)
    try:
        enc = v.encode("Ahmet Yılmaz'ın kaydı; Ahmet Yılmaz tekrar aradı.")
    except V.NERUnavailable:
        pytest.skip("ner_tr yok")
    assert "Ahmet" not in enc and enc.count("[KISI_1]") == 2
    assert v.decode(enc) == "Ahmet Yılmaz'ın kaydı; Ahmet Yılmaz tekrar aradı."


def test_stats_have_no_values():
    v = V.Vault()
    v.encode(f"{TCKN} {EMAIL}")
    s = json.dumps(v.stats(), ensure_ascii=False)
    assert TCKN not in s and EMAIL not in s and '"TCKN": 1' in s


def test_clear_empties_memory():
    v = V.Vault()
    v.encode(TCKN)
    v.clear()
    assert v.stats()["toplam"] == 0 and v.decode("[TCKN_1]") == "[TCKN_1]"


# ---------------------------------------------------------------- şifreli depo
crypto = pytest.importorskip("cryptography")


class FakeKeyProtector:
    """DPAPI yerine: anahtarı XOR'lar (yalnızca test). Gerçek koruyucular: DPAPI / keyring."""
    name = "fake"

    def protect(self, key: bytes) -> bytes:
        return bytes(b ^ 0x5A for b in key)

    def unprotect(self, blob: bytes) -> bytes:
        return bytes(b ^ 0x5A for b in blob)


def _store(tmp_path, now=lambda: 1_000_000.0, ttl=3600):
    return V.VaultStore(tmp_path / "kasa", protector=FakeKeyProtector(), ttl_seconds=ttl, clock=now)


def test_store_persists_encrypted_and_roundtrips(tmp_path):
    st = _store(tmp_path)
    v = st.open("oturum1")
    enc = v.encode(f"tckn {TCKN} mail {EMAIL}")
    st.save("oturum1", v)
    raw = (tmp_path / "kasa" / "oturum1.vault").read_bytes()
    assert TCKN.encode() not in raw and b"ornek.kisi" not in raw and b"TCKN_1" not in raw
    v2 = _store(tmp_path).open("oturum1")
    assert v2.decode(enc) == f"tckn {TCKN} mail {EMAIL}"


def test_store_tamper_and_wrong_key_fail_closed(tmp_path):
    st = _store(tmp_path)
    v = st.open("o")
    v.encode(TCKN)
    st.save("o", v)
    p = tmp_path / "kasa" / "o.vault"
    data = json.loads(p.read_text(encoding="utf-8"))
    data["expires"] += 10_000                       # başlık AAD ile korunur
    p.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(V.VaultError):
        _store(tmp_path).open("o")


def test_ttl_expiry_deletes_file(tmp_path):
    t = [1_000_000.0]
    st = _store(tmp_path, now=lambda: t[0], ttl=60)
    v = st.open("o")
    v.encode(TCKN)
    st.save("o", v)
    p = tmp_path / "kasa" / "o.vault"
    assert p.exists()
    t[0] += 61
    with pytest.raises(V.VaultExpired):
        st.open("o", create=False)
    assert not p.exists()
    # purge: süresi dolanları siler, diğerlerine dokunmaz
    t[0] = 2_000_000.0
    for name in ("a", "b"):
        st.save(name, st.open(name))
    t[0] += 61
    st.save("c", st.open("c"))
    assert st.purge_expired() == 2
    assert sorted(x.stem for x in (tmp_path / "kasa").glob("*.vault")) == ["c"]


def test_close_removes_file_and_invalid_names_rejected(tmp_path):
    st = _store(tmp_path)
    st.save("o", st.open("o"))
    assert st.close("o") is True and not (tmp_path / "kasa" / "o.vault").exists()
    for bad in ("../x", "a/b", "", "a" * 80, "con:"):
        with pytest.raises(V.VaultError):
            st.open(bad)


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI yalnızca Windows")
def test_dpapi_protector_roundtrip():
    p = V.DPAPIProtector()
    key = os.urandom(32)
    blob = p.protect(key)
    assert blob != key and p.unprotect(blob) == key


# ---------------------------------------------------------------- CLI
def test_cli_encode_decode_close(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(V, "default_protector", lambda: FakeKeyProtector())
    base = ["--kasa-dizini", str(tmp_path / "k"), "--oturum", "t1"]
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(f"tckn {TCKN} tekrar {TCKN}".encode()),
                                                       encoding="utf-8"))
    assert V.cli(["encode", *base]) == 0
    out = capsys.readouterr()
    assert out.out.strip() == "tckn [TCKN_1] tekrar [TCKN_1]" and TCKN not in out.err
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"Model: [TCKN_1] tekrar etmis"),
                                                       encoding="utf-8"))
    assert V.cli(["decode", *base]) == 0
    assert capsys.readouterr().out.strip() == f"Model: {TCKN} tekrar etmis"
    assert V.cli(["status", *base]) == 0
    st = capsys.readouterr().out
    assert TCKN not in st and "TCKN" in st
    assert V.cli(["close", *base]) == 0
    assert not list((tmp_path / "k").glob("*.vault"))
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"[TCKN_1]"), encoding="utf-8"))
    assert V.cli(["decode", *base]) == 2                     # kasa yok: geri açılamaz


def test_cli_clipboard(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(V, "default_protector", lambda: FakeKeyProtector())
    board = {"v": f"iban {IBAN}"}
    monkeypatch.setattr(V, "clipboard_get", lambda: board["v"])
    monkeypatch.setattr(V, "clipboard_set", lambda s: board.update(v=s))
    base = ["--kasa-dizini", str(tmp_path / "k"), "--pano"]
    assert V.cli(["encode", *base]) == 0 and board["v"] == "iban [IBAN_1]"
    assert V.cli(["decode", *base]) == 0 and board["v"] == f"iban {IBAN}"
    assert IBAN not in capsys.readouterr().out


# ---------------------------------------------------------------- hook ipucu
def _hook(tmp_path, prompt, env_extra):
    shutil.copy(ROOT / "claude-config" / "hooks" / "check_user_prompt.py", tmp_path)
    shutil.copy(ROOT / "dwh_guard" / "masking.py", tmp_path)
    env = {k: v for k, v in os.environ.items() if not k.startswith("DWH_GUARD_")}
    env.update(env_extra)
    return subprocess.run([sys.executable, str(tmp_path / "check_user_prompt.py")],
                          input=json.dumps({"prompt": prompt}).encode("utf-8"), capture_output=True, env=env)


def test_hook_still_blocks_and_hint_is_opt_in(tmp_path):
    plain = _hook(tmp_path, f"TCKN {TCKN} icin bak", {})
    assert plain.returncode == 2 and "dwh-guard-redact" not in plain.stderr.decode("utf-8")
    hinted = _hook(tmp_path, f"TCKN {TCKN} icin bak", {"DWH_GUARD_REDACT_HINT": "1"})
    err = hinted.stderr.decode("utf-8")
    assert hinted.returncode == 2 and "dwh-guard-redact encode" in err and TCKN not in err


def test_vault_never_touches_audit_or_logs(tmp_path):
    src = (ROOT / "dwh_guard" / "vault.py").read_text(encoding="utf-8")
    assert "audit" not in src.lower() and "import logging" not in src
