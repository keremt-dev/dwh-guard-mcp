import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import demo_db  # noqa: E402
from dwh_guard.config import Config  # noqa: E402
from skip_policy import (  # noqa: E402,F401  (pytest hook'ları)
    pytest_collectreport, pytest_runtest_logreport, pytest_sessionfinish, pytest_terminal_summary,
)

PII_PATTERNS = [
    "(?i)tc_?kimlik|tckn|tc_no|kimlik_no",
    "(?i)^(ad|adi|soyad|soyadi|ad_soyad|unvan|first_name|last_name|full_name)$",
    "(?i)e_?mail|eposta|e_posta",
    "(?i)telefon|tel_no|phone|gsm|cep",
    "(?i)iban|hesap_no|kart_no|card_n",
    "(?i)adres|address",
    "(?i)dogum|birth",
    "(?i)maas|salary|ucret",
]


@pytest.fixture(scope="session")
def demo_path(tmp_path_factory):
    return demo_db.build(tmp_path_factory.mktemp("db") / "demo.db")


@pytest.fixture()
def cfg(demo_path, tmp_path):
    p = tmp_path / "config.yaml"
    audit = (tmp_path / "audit.jsonl").as_posix()
    p.write_text(json.dumps({  # JSON, geçerli YAML'dır
        "database": {"url": f"sqlite:///{demo_path.as_posix()}", "allowed_schemas": ["main"],
                     "default_schema": "main", "session_init_sql": []},
        "pii": {"column_patterns": PII_PATTERNS, "columns": ["main.musteri.notlar"]},
        "limits": {"k_anonymity": 5, "max_distinct_for_distribution": 200, "max_top_n": 50},
        "audit": {"path": audit, "include_results": True},
        "http": {"tokens": [{"label": "test-danisman", "token": "test-token-123"}], "allowed_hosts": []},
    }), encoding="utf-8")
    return Config.load(p)
