"""Belgelerde ve kodda adı geçen depo dosyaları gerçekten var (#70)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATH = re.compile(r"(?<![\w/.\-<>*])((?:dwh_guard|evals|tests|claude-config|\w+-test|\.github)/[\w./\-]+"
                  r"\.(?:py|md|yaml|yml|json|ps1|sh))\b")
IGNORED = {"PROGRESS.md"}                 # günlük: o günkü durumu anlatır, silinmiş dosyayı da anabilir


def test_mentioned_files_exist():
    sources = [p for pattern in ("*.md", "*.yaml", "*.py", "dwh_guard/*.py", "evals/*.md", "evals/*.py", "tests/*.py",
                                 "*-test/*.md", "*-test/*.ps1", "claude-config/**/*.md", ".github/workflows/*.yml")
               for p in ROOT.glob(pattern) if p.name not in IGNORED and not re.fullmatch(r"config\.(?!example|demo).*", p.name)]
    missing = sorted({f"{p.relative_to(ROOT).as_posix()}: {m}" for p in sources
                      for m in PATH.findall(p.read_text(encoding="utf-8")) if not (ROOT / m).exists()})
    assert len(sources) > 60 and missing == []
