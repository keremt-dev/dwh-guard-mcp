"""CI kapsamı (#67): beklenmeyen atlama koşuyu düşürür; zorunlu `test` kontrolü iki platformu da bekler."""
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
OPTIONAL = "import pytest\npytest.importorskip('boyle_bir_paket_yok')\ndef test_a(): pass\n"
CONTAINER = "import pytest\n@pytest.mark.skipif(True, reason='POSTGRES_TEST_HOST tanımlı değil (ortam yok)')\ndef test_a(): pass\n"
WINDOWS = "import pytest\n@pytest.mark.skipif(True, reason='DPAPI yalnızca Windows')\ndef test_a(): pass\n"


@pytest.mark.parametrize("source,strict,code", [
    (OPTIONAL, "1", 1), (OPTIONAL, "", 0), (CONTAINER, "1", 0),
    (WINDOWS, "1", 1 if sys.platform == "win32" else 0),
    ("import pytest\ndef test_a(): pytest.skip('sonra')\n", "1", 1),
    ("import pytest\n@pytest.mark.xfail\ndef test_a(): assert 0\n", "1", 0),
])
def test_unexpected_skip_fails_the_run(tmp_path, source, strict, code):
    (tmp_path / "test_x.py").write_text(source, encoding="utf-8")
    (tmp_path / "test_ok.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    env = {**os.environ, "DWH_GUARD_STRICT_SKIPS": strict, "PYTHONPATH": str(ROOT / "tests"), "PYTHONIOENCODING": "utf-8"}
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "skip_policy", "-p", "no:cacheprovider", str(tmp_path)],
                       cwd=tmp_path, env=env, capture_output=True, encoding="utf-8")
    assert r.returncode == code, r.stdout + r.stderr
    assert ("beklenmeyen atlama" in r.stdout) == bool(code)


def test_required_check_waits_for_both_platforms():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    assert {"test", "mcp-inspector"} <= set(jobs)                 # dal korumasındaki adlar
    assert jobs["test"]["needs"] == "platform" and jobs["test"]["if"] == "always()"
    platform = jobs["platform"]
    assert set(platform["strategy"]["matrix"]["os"]) == {"ubuntu-latest", "windows-latest"}
    assert platform["env"]["DWH_GUARD_STRICT_SKIPS"] == "1"
    install = next(s["run"] for s in platform["steps"] if "pip install" in s.get("run", ""))
    assert all(x in install for x in ("vault", "keyring", "trino"))
