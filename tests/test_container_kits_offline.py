"""Container test kitlerinin (postgres-test/, mssql-test/, oracle-test/) veritabanı ve sürücü
gerektirmeyen denetimleri: tohum betikleri yerel olmayan hedefi reddeder, entegrasyon testleri
varsayılan olarak atlanır, compose dosyaları yalnızca 127.0.0.1'e açılır ve lisans kabulünü
kullanıcıya bırakır."""
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from container_common import NonLocalTargetError, load_env, load_kit_config, require_local_host

ROOT = Path(__file__).resolve().parent.parent
KITS = {
    "postgres-test": ("seed_postgres.py", "config.postgres-test.yaml", "postgres", "run_postgres_test.ps1"),
    "mssql-test": ("seed_mssql.py", "config.mssql-test.yaml", "tsql", "run_mssql_test.ps1"),
    "oracle-test": ("seed_oracle.py", "config.oracle-test.yaml", "oracle", "run_oracle_test.ps1"),
}
# Tohum betiği olan bütün kitler (Trino'nun yapılandırması ve çalıştırma betiği farklı düzende; #35)
SEED_KITS = {**{k: v[0] for k, v in KITS.items()}, "trino-test": "seed_trino.py"}
DRIVERS = {"psycopg", "pyodbc", "oracledb", "trino"}


def load_seed(kit: str):
    path = ROOT / kit / SEED_KITS[kit]
    spec = importlib.util.spec_from_file_location(f"_seed_{kit.replace('-', '_')}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "::1", "LOCALHOST", " localhost "])
def test_local_hosts_accepted(host):
    assert require_local_host(host) == host


@pytest.mark.parametrize("host", ["db.example.com", "10.0.0.5", "192.168.1.10", "dwh-prod", "localhost.example.com",
                                  "127.0.0.1.example.com", "0.0.0.0", "", None, "host.docker.internal"])
def test_non_local_hosts_refused(host):
    with pytest.raises(NonLocalTargetError, match="ÇALIŞTIRMAYIN"):
        require_local_host(host)


@pytest.mark.parametrize("kit", SEED_KITS)
def test_seed_refuses_non_local_target_before_touching_a_driver(kit, monkeypatch):
    """Yerel olmayan hedefte seed() ve wait_ready() sürücüyü içe aktarmadan durur: bağlantı denenmez."""
    seed = load_seed(kit)
    before = DRIVERS & set(sys.modules)
    for fn in (f for f in (seed.seed, getattr(seed, "wait_ready", None)) if f):
        with pytest.raises(NonLocalTargetError):
            fn("db.example.com", 1)
    assert DRIVERS & set(sys.modules) == before


@pytest.mark.parametrize("kit", SEED_KITS)
def test_seed_script_warns_and_cli_refuses_non_local_target(kit):
    path = ROOT / kit / SEED_KITS[kit]
    head = path.read_text(encoding="utf-8")[:900]
    assert "UYARI" in head and "ÇALIŞTIRMAYIN" in head and "SİLER" in head
    r = subprocess.run([sys.executable, str(path), "db.example.com", "1"], capture_output=True, text=True,
                       encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    assert r.returncode != 0 and "yerel değil" in (r.stderr + r.stdout)


def test_integration_tests_are_skipped_by_default():
    """Ortam değişkenleri yokken üç entegrasyon modülü de tümüyle atlanır (normal pytest koşusu, CI)."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("POSTGRES_TEST_HOST", "MSSQL_TEST_HOST", "ORACLE_TEST_HOST")}
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        "tests/test_postgres_integration.py", "tests/test_mssql_integration.py",
                        "tests/test_oracle_integration.py"],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                       env={**env, "PYTHONIOENCODING": "utf-8"})
    assert r.returncode == 0, r.stdout + r.stderr
    last = r.stdout.strip().splitlines()[-1]
    assert "skipped" in last and "passed" not in last and "failed" not in last and "error" not in last, last


@pytest.mark.parametrize("kit", KITS)
def test_kit_config_loads_without_driver(kit, tmp_path):
    _, cfg_name, dialect, _ = KITS[kit]
    raw = yaml.safe_load((ROOT / kit / cfg_name).read_text(encoding="utf-8"))
    cfg = load_kit_config(kit, cfg_name, raw["database"]["url"], tmp_path / "a.jsonl", load_env(kit))
    assert cfg.dialect == dialect and cfg.default_schema == "dwh" and "dwh" in cfg.allowed_schemas
    assert ("@localhost:" in cfg.db_url or "@127.0.0.1:" in cfg.db_url) and "${" not in cfg.db_url


@pytest.mark.parametrize("kit", KITS)
def test_test_env_holds_only_generated_local_passwords(kit):
    env = load_env(kit)                                    # yoksa şablondan üretir
    text = (ROOT / kit / "test.env").read_text(encoding="utf-8")
    assert "YALNIZCA yerel" in text and "KULLANMAYIN" in text
    assert "AI_READONLY_PASSWORD" in env and "ACCEPT_EULA" not in env
    assert len(set(env.values())) == len(env)             # her parola ayrı üretilmiş
    for v in env.values():                                 # SQL Server karmaşıklık kuralı; tırnak gerektirmez
        assert re.fullmatch(r"[A-Za-z][A-Za-z0-9]{19,}", v)
        assert re.search(r"[a-z]", v) and re.search(r"[A-Z]", v) and re.search(r"\d", v)


@pytest.mark.parametrize("kit", KITS)
def test_compose_binds_to_loopback_only(kit):
    compose = yaml.safe_load((ROOT / kit / "docker-compose.yml").read_text(encoding="utf-8"))
    (svc,) = compose["services"].values()
    assert svc["env_file"] == ["test.env"]
    assert svc["ports"] and all(str(p).startswith("127.0.0.1:") for p in svc["ports"]), svc["ports"]
    run = (ROOT / kit / KITS[kit][3]).read_text(encoding="utf-8-sig")
    assert '-p "127.0.0.1:${Port}:' in run and "çalıştırmayın" in run


def test_license_acceptance_is_left_to_the_user():
    """SQL Server EULA'sı ve Oracle koşulları depoda kabul edilmez: kullanıcı açıkça vermelidir."""
    compose_text = (ROOT / "mssql-test" / "docker-compose.yml").read_text(encoding="utf-8")
    compose = yaml.safe_load(compose_text)
    eula = compose["services"]["mssql"]["environment"]["ACCEPT_EULA"]
    assert eula.startswith("${ACCEPT_EULA:?"), eula       # değer verilmezse compose hata verir
    assert not re.search(r"ACCEPT_EULA:\s*['\"]?Y", compose_text)
    mssql = (ROOT / "mssql-test" / "run_mssql_test.ps1").read_text(encoding="utf-8-sig")
    assert "[switch]$AcceptEula" in mssql and "if (-not $AcceptEula)" in mssql
    assert mssql.index("if (-not $AcceptEula)") < mssql.index("ACCEPT_EULA=Y")
    oracle = (ROOT / "oracle-test" / "run_oracle_test.ps1").read_text(encoding="utf-8-sig")
    assert "[switch]$AcceptOracleTerms" in oracle and "if (-not $AcceptOracleTerms)" in oracle
    assert oracle.index("if (-not $AcceptOracleTerms)") < oracle.index("container-registry.oracle.com")


@pytest.mark.parametrize("kit", KITS)
def test_env_template_has_no_values_and_env_is_ignored(kit):
    """Depoya yalnızca değersiz şablon girer; üretilen test.env .gitignore'dadır."""
    for line in (ROOT / kit / "test.env.example").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            assert line.rstrip().endswith("="), line
    assert "*/test.env" in (ROOT / ".gitignore").read_text(encoding="utf-8")
