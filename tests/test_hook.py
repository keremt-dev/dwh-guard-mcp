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
