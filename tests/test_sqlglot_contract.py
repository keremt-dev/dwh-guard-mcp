"""Guard'ın sqlglot'a bağımlılığı (#66): eksik sınıf sessizce atlanmaz, sürüm aralığı üstten sınırlıdır."""
import re
import tomllib
from importlib.metadata import version
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from sqlglot import exp

from dwh_guard import guard

ROOT = Path(__file__).resolve().parent.parent


def test_unknown_class_name_is_an_error():
    with pytest.raises(ImportError, match="BoyleBirSinifYok"):
        guard._cls("Count", "BoyleBirSinifYok")
    with pytest.raises(ImportError):
        guard._cls("maybe_parse")                       # sınıf değil, fonksiyon


@pytest.mark.parametrize("name", ["Merge", "Into", "SessionUser", "CurrentUser", "NullSafeEQ"])
def test_guard_does_not_load_when_a_class_disappears(monkeypatch, name):
    """Yeniden adlandırılan sınıf guard'ı eksik kuralla açmaz; modül hiç yüklenmez."""
    real = getattr(exp, name)
    monkeypatch.delattr(exp, name)
    monkeypatch.setattr(exp, name + "Yeni", real, raising=False)
    code = compile(Path(guard.__file__).read_text(encoding="utf-8"), guard.__file__, "exec")
    with pytest.raises(ImportError, match=name):
        exec(code, {"__name__": "dwh_guard._deneme"})


def test_every_sqlglot_class_used_in_the_package_exists():
    used = {n for p in (ROOT / "dwh_guard").glob("*.py") for n in re.findall(r"\bexp\.([A-Z]\w*)", p.read_text(encoding="utf-8"))}
    assert len(used) > 40 and not {n for n in used if not hasattr(exp, n)}


def test_sqlglot_range_is_bounded_and_installed_version_is_in_it():
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    req = next(r for r in map(Requirement, deps) if r.name == "sqlglot")
    assert any(s.operator in ("<", "==", "~=") for s in req.specifier)
    assert version("sqlglot") in req.specifier
    lines = [x.split("#")[0].strip() for x in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()]
    assert next(Requirement(x) for x in lines if x.startswith("sqlglot")).specifier == req.specifier
