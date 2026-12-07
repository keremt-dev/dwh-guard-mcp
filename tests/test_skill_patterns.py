"""claude-config/skills/dwh-guard/references/dq-kaliplari.md içindeki her ```sql bloğu run_check'ten
geçmeli: skill'in ajana öğrettiği kalıplar guard kurallarıyla senkron kalsın."""
import re
from pathlib import Path

import pytest

from test_server import _call

DOC = Path(__file__).resolve().parent.parent / "claude-config" / "skills" / "dwh-guard" / "references" / "dq-kaliplari.md"
BLOCKS = re.findall(r"^## (.+?)$.*?```sql\n(.*?)```", DOC.read_text(encoding="utf-8"), re.S | re.M)


def test_patterns_found():
    assert len(BLOCKS) >= 10


@pytest.mark.parametrize("title,sql", BLOCKS, ids=[t for t, _ in BLOCKS])
def test_pattern_passes_run_check(cfg, title, sql):
    r = _call(cfg, "run_check", {"sql": sql, "purpose": f"skill kalıbı: {title}"})
    assert r["durum"] == "OK", r
    assert r["sonuc"], r
