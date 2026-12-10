"""PostToolUse hook betiğini, Claude Code'un yapacağı gibi stdin JSON ile çalıştırır."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(tmp_path, payload):
    shutil.copy(ROOT / "claude-config" / "hooks" / "redact_mcp_output.py", tmp_path)
    shutil.copy(ROOT / "dwh_guard" / "masking.py", tmp_path)
    # Claude Code hook'u Windows'ta varsayılan konsol kodlamasıyla (cp1252) başlatır: test ortamındaki
    # PYTHONIOENCODING/PYTHONUTF8 hatayı gizlemesin.
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "PYTHONUTF8")}
    env["PYTHONUTF8"] = "0"
    p = subprocess.run([sys.executable, str(tmp_path / "redact_mcp_output.py")],
                       input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                       capture_output=True, env=env)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    out = p.stdout.decode("utf-8")
    return json.loads(out) if out.strip() else None


def test_real_structured_string_format_with_turkish_text(tmp_path):
    # Claude Code 2.1.335'te yapılandırılmış çıktılı araçtan gelen gerçek biçim (hook_stdin.log)
    resp = json.dumps({"result": "kayıt: tckn=10000000146 iban=TR330006100519786457841326 "
                                 "email=deneme.kisi@example.com şehir=Ankara"}, ensure_ascii=False)
    out = _run(tmp_path, {"hook_event_name": "PostToolUse", "tool_name": "mcp__hooktest__sentetik_kayit",
                          "tool_input": {"purpose": "tekrarlı TCKN kontrolü"}, "tool_response": resp})
    text = out["hookSpecificOutput"]["updatedMCPToolOutput"][0]["text"]
    assert "10000000146" not in text and "TR33" not in text and "example.com" not in text
    assert "kayıt" in text and "şehir=Ankara" in text
    assert "maskelendi" in out["hookSpecificOutput"]["additionalContext"]


def test_masks_text_blocks(tmp_path):
    out = _run(tmp_path, {"hook_event_name": "PostToolUse", "tool_name": "mcp__dwh-guard__run_check",
                          "tool_response": [{"type": "text", "text": '{"x": "ali@ornek.com 10000000146"}'}]})
    blocks = out["hookSpecificOutput"]["updatedMCPToolOutput"]
    assert "[MASKED:EMAIL]" in blocks[0]["text"] and "[MASKED:TCKN]" in blocks[0]["text"]


def test_masks_dict_response(tmp_path):
    out = _run(tmp_path, {"tool_name": "mcp__x__y", "tool_response": {"a": {"b": "tel 0532 123 45 67"}}})
    assert "[MASKED:TELEFON]" in out["hookSpecificOutput"]["updatedMCPToolOutput"][0]["text"]


def test_no_output_when_clean_or_not_mcp(tmp_path):
    assert _run(tmp_path, {"tool_name": "mcp__x__y", "tool_response": "satir sayisi 500"}) is None
    assert _run(tmp_path, {"tool_name": "Bash", "tool_response": {"stdout": "ali@ornek.com"}}) is None


def test_redact_hook_fail_closed_on_missing_masking_and_bad_json(tmp_path):
    # masking.py kopyalanmadığında ve repo dışında çalıştığında kapalı başarısızlık (gizleme)
    isolated = tmp_path / "isolated"
    isolated.mkdir()
    shutil.copy(ROOT / "claude-config" / "hooks" / "redact_mcp_output.py", isolated)
    p = subprocess.run([sys.executable, str(isolated / "redact_mcp_output.py")],
                       input=b'{"tool_name":"mcp__x__y","tool_response":"10000000146"}',
                       capture_output=True)
    assert p.returncode == 0
    out = json.loads(p.stdout.decode("utf-8"))
    assert "gizlendi" in out["hookSpecificOutput"]["updatedMCPToolOutput"][0]["text"]

    # Bozuk JSON geldiğinde de kapalı başarısızlık
    shutil.copy(ROOT / "dwh_guard" / "masking.py", isolated)
    p2 = subprocess.run([sys.executable, str(isolated / "redact_mcp_output.py")],
                        input=b"{bozuk json", capture_output=True)
    assert p2.returncode == 0
    out2 = json.loads(p2.stdout.decode("utf-8"))
    assert "gizlendi" in out2["hookSpecificOutput"]["updatedMCPToolOutput"][0]["text"]


def test_redact_hook_debug_log_is_masked(tmp_path):
    shutil.copy(ROOT / "claude-config" / "hooks" / "redact_mcp_output.py", tmp_path)
    shutil.copy(ROOT / "dwh_guard" / "masking.py", tmp_path)
    env = {**os.environ, "DWH_HOOK_DEBUG": "1", "PYTHONUTF8": "0"}
    p = subprocess.run([sys.executable, str(tmp_path / "redact_mcp_output.py")],
                       input=json.dumps({"tool_name": "mcp__x__y",
                                         "tool_response": "tckn 10000000146"}).encode("utf-8"),
                       capture_output=True, env=env)
    assert p.returncode == 0
    log_text = (tmp_path / "hook_stdin.log").read_text(encoding="utf-8")
    assert "10000000146" not in log_text and "[MASKED:TCKN]" in log_text


def test_user_prompt_hook_blocks_pii_and_allows_clean(tmp_path):
    shutil.copy(ROOT / "claude-config" / "hooks" / "check_user_prompt.py", tmp_path)
    shutil.copy(ROOT / "dwh_guard" / "masking.py", tmp_path)

    # Temiz istem -> exit 0
    clean = subprocess.run([sys.executable, str(tmp_path / "check_user_prompt.py")],
                           input=json.dumps({"prompt": "musteri tablosunda tekrar kontrolu yap"}).encode("utf-8"),
                           capture_output=True)
    assert clean.returncode == 0

    # PII içeren istem -> exit 2 (engelle)
    pii = subprocess.run([sys.executable, str(tmp_path / "check_user_prompt.py")],
                         input=json.dumps({"prompt": "TCKN 10000000146 icin bak"}).encode("utf-8"),
                         capture_output=True)
    assert pii.returncode == 2
    err = pii.stderr.decode("utf-8")
    assert "DLP engeli" in err and "10000000146" not in err

    # Connection string içeren istem -> exit 2
    secret = subprocess.run([sys.executable, str(tmp_path / "check_user_prompt.py")],
                            input=json.dumps({"prompt": "baglan postgresql://admin:parola123@db/dwh"}).encode("utf-8"),
                            capture_output=True)
    assert secret.returncode == 2

    # Bozuk JSON -> fail-closed exit 2
    bad = subprocess.run([sys.executable, str(tmp_path / "check_user_prompt.py")],
                         input=b"{bozuk", capture_output=True)
    assert bad.returncode == 2


def test_user_prompt_hook_blocks_extended_secrets_and_labeled_ids(tmp_path):
    """Issue #12: JWT / webhook / etiketli plaka içeren istem de engellenmeli."""
    shutil.copy(ROOT / "claude-config" / "hooks" / "check_user_prompt.py", tmp_path)
    shutil.copy(ROOT / "dwh_guard" / "masking.py", tmp_path)
    jwt = "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjM0In0" + "." + "abcDEF123_-xyzXYZ456"
    hook = "https://hooks." + "slack.com/services/" + "T0000AAAA/B0000BBBB/" + "x" * 24
    for prompt in (f"su token ile dene: {jwt}", f"bildirim icin {hook} kullan", "musteri plaka: 06 ABC 1234"):
        r = subprocess.run([sys.executable, str(tmp_path / "check_user_prompt.py")],
                           input=json.dumps({"prompt": prompt}).encode("utf-8"), capture_output=True)
        assert r.returncode == 2, prompt
