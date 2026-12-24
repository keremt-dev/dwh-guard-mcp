"""Config doğrulaması (#59): yazım hatası ya da eksik güvenlik ayarı sessizce korumasız çalışmaya yol açmaz."""
import copy
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from dwh_guard.access import token_digest
from dwh_guard.audit import CLIENT_SCHEMAS
from dwh_guard.config import Config
from dwh_guard.panel import PanelConfig

from test_server import _call

ROOT = Path(__file__).resolve().parent.parent
ADMIN = "panel-admin-token-0123456789"
BASE = {
    "database": {"url": "sqlite:///x.db", "allowed_schemas": ["dwh"], "default_schema": "dwh"},
    "pii": {"column_patterns": ["(?i)tckn"], "columns": ["dwh.musteri.notlar"]},
    "limits": {"k_anonymity": 5}, "audit": {"path": "a.jsonl"}, "findings": {"path": "f.jsonl"},
    "http": {"tokens": [{"label": "d", "token": "danisman-token"}]},
    "panel": {"tokens": [{"label": "bt", "token": ADMIN}]},
}


def _load(tmp_path, raw, loader=Config):
    p = tmp_path / "c.yaml"
    p.write_text(raw if isinstance(raw, str) else yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    return loader.load(p)


def _with(path, value, drop=None):
    """BASE'in kopyasında `a.b` yolundaki anahtarı ayarlar; drop verilirse o anahtarı siler."""
    raw = copy.deepcopy(BASE)
    *parents, key = path.split(".")
    node = raw
    for k in parents:
        node = node[int(k)] if isinstance(node, list) else node.setdefault(k, {})
    node.pop(drop, None)
    node[key] = value
    return raw


def test_base_config_loads(tmp_path):
    assert _load(tmp_path, BASE).allowed_schemas == ["dwh"]
    assert _load(tmp_path, BASE, PanelConfig).access


@pytest.mark.parametrize("path,value,right", [
    ("database.alowed_schemas", ["dwh"], "allowed_schemas"),
    ("database.allowed_catalog", ["x"], "allowed_catalogs"),
    ("database.pool.sizes", 5, "size"),
    ("database.credentials.keyring_servis", "x", "keyring_service"),
    ("pii.colum_patterns", ["tckn"], "column_patterns"),
    ("pii.column", ["dwh.t.k"], "columns"),
    ("limits.k_anonimity", 50, "k_anonymity"),
    ("limits.run_check_min_row", 5, "run_check_min_rows"),
    ("audit.include_result", False, "include_results"),
    ("findings.pat", "x", "path"),
    ("http.allowed_host", ["x"], "allowed_hosts"),
    ("http.tokens.0.allowed_schema", ["dwh"], "allowed_schemas"),
    ("panel.alowed_hosts", ["x"], "allowed_hosts"),
    ("panel.tokens.0.tokn", "x", "token"),
    ("limit", {"k_anonymity": 50}, "limits"),
])
def test_misspelled_key_is_reported_with_suggestion(tmp_path, path, value, right):
    raw, key = _with(path, value), path.split(".")[-1]
    with pytest.raises(ValueError, match=rf"{re.escape(key)}.*{right}"):
        _load(tmp_path, raw)
    with pytest.raises(SystemExit, match=re.escape(key)):              # panel aynı dosyayı okur
        _load(tmp_path, raw, PanelConfig)


def test_all_misspellings_are_reported_at_once(tmp_path):
    """Issue'daki config: tek hata mesajı bütün anahtarları sayar; değerler mesaja yazılmaz."""
    raw = {"database": {"url": "sqlite:///x.db", "alowed_schemas": ["gizli_deger"]}, "pii": {"colum_patterns": ["tckn"]},
           "limits": {"k_anonimity": 50, "run_check_min_row": 5}, "audit": {"include_result": False}}
    with pytest.raises(ValueError) as e:
        _load(tmp_path, raw)
    for key in ("alowed_schemas", "colum_patterns", "k_anonimity", "run_check_min_row", "include_result"):
        assert key in str(e.value)
    assert "gizli_deger" not in str(e.value)


def test_typo_is_reported_before_missing_environment(tmp_path):
    raw = _with("database.alowed_schemas", ["dwh"])
    raw["database"]["url"] = "${DWH_GUARD_TANIMSIZ_DEGISKEN}"
    with pytest.raises(ValueError, match="alowed_schemas"):
        _load(tmp_path, raw)


@pytest.mark.parametrize("value", [None, []])
def test_missing_schema_limit_stops_startup(tmp_path, value):
    with pytest.raises(ValueError, match="allow_all_schemas"):
        _load(tmp_path, _with("database.allowed_schemas", value))
    raw = copy.deepcopy(BASE)
    del raw["database"]["allowed_schemas"]
    with pytest.raises(ValueError, match="allow_all_schemas"):
        _load(tmp_path, raw)
    raw["database"]["allow_all_schemas"] = True
    assert _load(tmp_path, raw).allowed_schemas == []


@pytest.mark.parametrize("pii", [None, {}, {"column_patterns": []}, {"column_patterns": None, "columns": []}])
def test_missing_pii_rules_stop_startup(tmp_path, pii):
    raw = {**copy.deepcopy(BASE), "pii": pii}
    with pytest.raises(ValueError, match="allow_no_pii_rules"):
        _load(tmp_path, raw)
    raw["pii"] = {**(pii or {}), "allow_no_pii_rules": True}
    assert _load(tmp_path, raw).pii_patterns == []


def test_either_patterns_or_columns_is_enough(tmp_path):
    assert _load(tmp_path, {**BASE, "pii": {"columns": ["dwh.t.k"]}}).pii_columns == ["dwh.t.k"]
    assert _load(tmp_path, {**BASE, "pii": {"column_patterns": ["tckn"]}}).pii_patterns == ["tckn"]


def test_explicit_schema_list_wins_over_allow_all(tmp_path):
    assert _load(tmp_path, _with("database.allow_all_schemas", True)).allowed_schemas == ["dwh"]


@pytest.mark.parametrize("path,value", [
    ("database.allowed_schemas", "dwh"), ("database.allow_all_schemas", "evet"), ("database", ["url"]),
    ("pii.column_patterns", "tckn"), ("pii.columns", {"a": 1}), ("pii.allow_no_pii_rules", 1), ("pii", "tckn"),
    ("audit.include_results", "belki"), ("http.tokens", {"label": "d"}), ("http.tokens", ["token"]),
    ("http.allowed_hosts", "a:1"), ("http.tokens.0.allowed_schemas", "dwh"), ("http.tokens.0.allowed_schemas", None),
])
def test_wrong_type_is_rejected(tmp_path, path, value):
    with pytest.raises(ValueError, match=re.escape(re.sub(r"\.0\.", "[0].", path))):
        _load(tmp_path, _with(path, value))


@pytest.mark.parametrize("value,expected", [(False, False), ("false", False), ("False", False), (True, True), ("true", True)])
def test_quoted_boolean_is_not_silently_true(tmp_path, value, expected):
    assert _load(tmp_path, _with("audit.include_results", value)).audit_include_results is expected


def test_boolean_from_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("T_INCLUDE", "false")
    assert _load(tmp_path, _with("audit.include_results", "${T_INCLUDE}")).audit_include_results is False


@pytest.mark.parametrize("text", [
    "pii: {columns: [dwh.t.a]}\n",                                        # bölüm iki kez
    "limits:\n  k_anonymity: 50\n  k_anonymity: 5\n",                     # anahtar iki kez
])
def test_duplicate_key_is_rejected(tmp_path, text):
    base = yaml.safe_dump({k: BASE[k] for k in ("database", "pii", "audit")})
    with pytest.raises(ValueError, match="iki kez"):
        _load(tmp_path, base + text)


def test_yaml_anchor_and_merge_still_work(tmp_path):
    c = _load(tmp_path, "database: {url: 'sqlite:///x.db', allowed_schemas: &s [dwh]}\npii: {column_patterns: [tckn]}\n"
                        "http:\n  tokens:\n    - &t {label: a, token: t1, allowed_schemas: *s}\n    - {<<: *t, token: t2}\n")
    assert [(a.digest, a.schemas) for a in c.access] == [(token_digest(t), ("dwh",)) for t in ("t1", "t2")]


def test_token_with_empty_schema_list_sees_nothing(tmp_path, cfg):
    raw = _with("http.tokens.0.allowed_schemas", [])
    assert [a.schemas for a in _load(tmp_path, raw).access] == [()]
    token = CLIENT_SCHEMAS.set([])                                          # BearerAuth'un bu token için kurduğu değer
    try:
        assert _call(cfg, "list_tables", {})["durum"] == "REDDEDILDI"
        assert _call(cfg, "run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri"})["durum"] == "REDDEDILDI"
    finally:
        CLIENT_SCHEMAS.reset(token)


def test_server_does_not_need_panel_token(tmp_path):
    raw = _with("panel.tokens.0.token", "${PANEL_TOKENI_TANIMSIZ}")
    assert _load(tmp_path, raw).allowed_schemas == ["dwh"]
    with pytest.raises(SystemExit, match="PANEL_TOKENI_TANIMSIZ"):
        _load(tmp_path, raw, PanelConfig)
    with pytest.raises(ValueError, match="bilinmeyen anahtar"):             # bölümün yazımı yine denetlenir
        _load(tmp_path, _with("panel.tokenler", []))


@pytest.mark.parametrize("item, message", [
    ({"token": ADMIN, "token_sha256": token_digest(ADMIN)}, "birlikte"),
    ({"token_sha256": "kisa"}, r"panel\.tokens\[0\]\.token_sha256"),
    ({"token_sha256": token_digest("danisman-token")}, "http.tokens aynı token"),
    ({"token": "kisa"}, "16 karakter"),
    ({"token": ""}, "en az bir admin token"),
])
def test_panel_refuses_bad_token_entry(tmp_path, item, message):
    with pytest.raises(SystemExit, match=message) as e:
        _load(tmp_path, _with("panel.tokens", [{"label": "bt", **item}]), PanelConfig)
    assert ADMIN not in str(e.value) and token_digest(ADMIN) not in str(e.value)


def test_token_without_schema_key_keeps_config_limit(tmp_path):
    assert [a.schemas for a in _load(tmp_path, BASE).access] == [None]


def _tracked_configs():
    out = subprocess.run(["git", "ls-files", "*.yaml"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    return [f for f in out if "config" in Path(f).name] or ["config.demo.yaml", "config.example.yaml"]


@pytest.mark.parametrize("name", _tracked_configs())
def test_shipped_configs_load(name, monkeypatch):
    path = ROOT / name
    for var in re.findall(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", path.read_text(encoding="utf-8")):
        monkeypatch.setenv(var, "sqlite:///x.db" if var.endswith("_URL") else f"ornek-{var}-0123456789")
    monkeypatch.setattr("dwh_guard.config._with_keyring_credentials", lambda url, *a: url)
    c = Config.load(path)
    assert c.allowed_schemas and c.pii_patterns
    if "panel:" in path.read_text(encoding="utf-8"):
        assert PanelConfig.load(path).access
