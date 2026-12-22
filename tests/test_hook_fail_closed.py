"""Hook'larda hiçbir hata yolu maskesiz geçmez (#63). Claude Code 0 ve 2 dışındaki çıkış kodunu engelleyici saymaz."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PII = "tckn=10000000146"
OUT, PROMPT = "redact_mcp_output.py", "check_user_prompt.py"
MCP = {"tool_name": "mcp__a__b", "tool_response": PII}
DEEP = b"[" * 200_000 + b'"tckn=10000000146"' + b"]" * 200_000


@pytest.fixture
def hooks(tmp_path):
    for f in (OUT, PROMPT):
        shutil.copy(ROOT / "claude-config" / "hooks" / f, tmp_path)
    for f in ("masking.py", "ner_tr.py"):
        shutil.copy(ROOT / "dwh_guard" / f, tmp_path)
    return tmp_path


def _run(folder, script, payload, **env):
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("DWH_", "PYTHONUTF8", "PYTHONIOENCODING"))}
    r = subprocess.run([sys.executable, str(folder / script)], input=data, capture_output=True, env={**clean, **env})
    assert b"10000000146" not in r.stdout + r.stderr
    return r


def _hidden(r):
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")
    return "gizlendi" in json.loads(r.stdout)["hookSpecificOutput"]["updatedMCPToolOutput"][0]["text"]


def _blocked(r):
    return r.returncode == 2 and "DLP engeli" in r.stderr.decode("utf-8")


BROKEN = {
    "yarim": "x = (\n", "bos": "", "sistem_cikisi": "raise SystemExit(0)\n", "kesilmis": "def mask_text(t):\n    return t, 0\n",
    "calisirken_hata": "def mask_text(t):\n    raise RuntimeError(t)\nmask_value = mask_text\n",
    "calisirken_cikis": "import sys\ndef mask_text(t):\n    sys.exit(0)\nmask_value = mask_text\n",
}


@pytest.mark.parametrize("name", BROKEN)
def test_broken_masking_module(hooks, name):
    (hooks / "masking.py").write_text(BROKEN[name], encoding="utf-8")
    assert _hidden(_run(hooks, OUT, MCP))
    assert _blocked(_run(hooks, PROMPT, {"prompt": PII}))


@pytest.mark.parametrize("payload", [
    [MCP], "metin", None, {"tool_name": "mcp__a__b", "tool_output": PII}, {"tool_response": PII}, {"tool_name": 5, **{"tool_response": PII}},
    b"", b'{"tool_name":"mcp__a__b","tool_response":' + DEEP + b"}",
], ids=["liste", "metin", "null", "alan_adi_degismis", "arac_adi_yok", "arac_adi_sayi", "bos", "cok_derin"])
def test_unexpected_output_hook_input_is_hidden(hooks, payload):
    assert _hidden(_run(hooks, OUT, payload))


def test_unwritable_debug_log_does_not_stop_masking(hooks):
    (hooks / "hook_stdin.log").mkdir()
    r = _run(hooks, OUT, MCP, DWH_HOOK_DEBUG="1")
    assert "[MASKED:TCKN]" in json.loads(r.stdout)["hookSpecificOutput"]["updatedMCPToolOutput"][0]["text"]


@pytest.mark.parametrize("payload", [
    {"prompt": [{"type": "text", "text": PII}]}, {"prompt": {"text": PII}}, {"prompt": ["merhaba", ["iç", {"a": PII}]]},
    {"prompt": 10000000146}, {"prompt": {"vkn": "1234567890"}}, {"prompt": "merhaba", "user_prompt": PII},
    {"mesaj": PII}, [PII], None, b"", b'{"prompt":' + DEEP + b"}",
], ids=["bloklar", "sozluk", "ic_ice", "sayi", "etiketli_vkn", "ikinci_alan", "alan_adi_degismis", "liste", "null", "bos", "cok_derin"])
def test_unexpected_prompt_input_is_blocked(hooks, payload):
    assert _blocked(_run(hooks, PROMPT, payload))


@pytest.mark.parametrize("prompt", ["", "merhaba dünya", [{"type": "text", "text": "merhaba"}], []])
def test_clean_prompt_still_passes(hooks, prompt):
    r = _run(hooks, PROMPT, {"prompt": prompt})
    assert r.returncode == 0 and not r.stdout and not r.stderr


@pytest.mark.parametrize("budget", ["abc", "", "nan"])
def test_bad_ner_budget_falls_back_to_default(hooks, budget):
    env = {"DWH_GUARD_NER": "tr", "DWH_GUARD_NER_BUDGET_MS": budget}
    assert _run(hooks, PROMPT, {"prompt": "merhaba dünya"}, **env).returncode == 0
    assert _blocked(_run(hooks, PROMPT, {"prompt": PII}, **env))
    assert _blocked(_run(hooks, PROMPT, {"prompt": [{"text": "Müşteri adı: Ayşe Yılmaz"}]}, **env))


@pytest.mark.parametrize("body", ["x = (\n", "raise SystemExit(0)\n", "def load_backend(m):\n    return lambda t: 1 / 0\n"])
def test_broken_ner_module_blocks(hooks, body):
    (hooks / "ner_tr.py").write_text(body, encoding="utf-8")
    assert _blocked(_run(hooks, PROMPT, {"prompt": "merhaba"}, DWH_GUARD_NER="tr"))


def test_blocks_even_when_stderr_is_closed(hooks):
    code = f"import os,sys,runpy; os.close(2); sys.argv=['x']; runpy.run_path({str(hooks / PROMPT)!r}, run_name='__main__')"
    r = subprocess.run([sys.executable, "-c", code], input=json.dumps({"prompt": PII}).encode(), capture_output=True)
    assert r.returncode == 2


def test_managed_settings_block_when_prompt_hook_cannot_run():
    """Python bulunamazsa ya da süre aşılırsa betik karar veremez; Claude Code'un kendi ayarı engeller."""
    cfg = json.loads((ROOT / "claude-config" / "managed-settings.example.json").read_text(encoding="utf-8"))
    assert all(h["onFailure"] == "block" for g in cfg["hooks"]["UserPromptSubmit"] for h in g["hooks"])
