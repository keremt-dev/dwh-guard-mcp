"""Issue #16: çok-turlu çıkarım (ikili arama, fark alma, sınır yoklama) tespiti ve risk bütçesi."""
import json
import re
from pathlib import Path

import anyio
from mcp import Client

from dwh_guard.audit import AuditLog
from dwh_guard.risk import RiskConfig, RiskMonitor
from dwh_guard.server import build_server

DQ_DOC = (Path(__file__).resolve().parent.parent / "claude-config" / "skills" / "dwh-guard" / "references"
          / "dq-kaliplari.md")


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def _session(cfg, calls, risk=None):
    """Tüm çağrıları TEK sunucu örneğinde (aynı süreç durumu) çalıştırır."""
    audit = AuditLog(cfg.audit_log)
    server = build_server(cfg, audit=audit, risk=risk)
    out = []

    async def go():
        async with Client(server) as c:
            for name, args in calls:
                r = await c.call_tool(name, args)
                sc = r.structured_content if r.structured_content is not None else json.loads(r.content[0].text)
                out.append(sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc)

    anyio.run(go)
    return out


def _alerts(cfg):
    if not Path(cfg.audit_log).exists():
        return []
    lines = [json.loads(x) for x in open(cfg.audit_log, encoding="utf-8")]
    return [x for x in lines if x["event"] == "risk_alert"]


def test_binary_search_pattern_raises_alert_without_logging_values(cfg):
    cfg.risk = RiskConfig(max_literal_variants=5)
    probes = [f"SELECT COUNT(*) AS n FROM siparis WHERE siparis_id = 1 AND tutar > {x}"
              for x in (12500, 18750, 21875, 23437, 24218, 24609)]
    res = _session(cfg, [("run_check", {"sql": q}) for q in probes])
    assert all(r["durum"] == "OK" for r in res)           # warn: sorgular engellenmez
    al = [a for a in _alerts(cfg) if a["signal"] == "literal_variants"]
    assert len(al) == 1, _alerts(cfg)                       # pencere başına bir uyarı
    a = al[0]
    assert a["count"] == 5 and a["threshold"] == 5 and a["action"] == "warn"
    assert re.fullmatch(r"[0-9a-f]{12}", a["key"]) and a["tables"] == ["main.siparis"]
    assert a["client"] == "yerel"
    line = json.dumps(a)
    assert not any(str(x) in line for x in (12500, 18750, 24609)), line   # literal'ler kayda yazılmaz


def test_repeated_rejections_and_k_hits(cfg):
    cfg.run_check_min_rows = 5
    cfg.risk = RiskConfig(max_rejections=3, max_k_hits=2)
    bad = [("run_check", {"sql": f"SELECT COUNT(*) FROM musteri WHERE tckn = '1000000014{i}'"}) for i in range(4)]
    k = [("run_check", {"sql": f"SELECT AVG(tutar) AS t FROM siparis WHERE siparis_id = {i}"}) for i in (1, 2)]
    _session(cfg, bad + k)
    sig = [a["signal"] for a in _alerts(cfg)]
    assert sig.count("rejections") == 1 and sig.count("k_anonymity_hits") == 1, sig


def test_many_filtered_checks_on_one_table(cfg):
    cfg.risk = RiskConfig(max_filtered_checks_per_table=4, max_literal_variants=100)
    qs = ["SELECT COUNT(*) FROM musteri WHERE sehir = 'Ankara'",
          "SELECT COUNT(*) FROM musteri WHERE segment = 'KOBİ'",
          "SELECT COUNT(*) FROM musteri WHERE sehir = 'Ankara' AND segment = 'KOBİ'",
          "SELECT COUNT(*) FROM musteri WHERE sehir = 'Ankara' AND segment = 'KOBİ' AND kayit_tarihi > '2024-01-01'",
          "SELECT COUNT(*) FROM siparis WHERE durum = 'IADE'"]
    _session(cfg, [("run_check", {"sql": q}) for q in qs])
    al = [a for a in _alerts(cfg) if a["signal"] == "filtered_checks"]
    assert len(al) == 1 and al[0]["tables"] == ["main.musteri"] and al[0]["count"] == 4


def test_throttle_blocks_data_tools_until_cooldown(cfg):
    clock = Clock()
    cfg.risk = RiskConfig(action="throttle", max_rejections=2, cooldown_s=300)
    risk = RiskMonitor(cfg.risk, AuditLog(cfg.audit_log), cfg.dialect, cfg.default_schema, clock=clock)
    bad = ("run_check", {"sql": "SELECT tckn FROM musteri"})
    ok = ("run_check", {"sql": "SELECT COUNT(*) AS n FROM musteri"})
    res = _session(cfg, [bad, bad, ok, ("list_tables", {}),
                         ("value_distribution", {"table": "musteri", "column": "sehir"})], risk=risk)
    assert res[2]["durum"] == "REDDEDILDI" and "Risk koruması" in res[2]["neden"], res[2]
    assert "tablolar" in res[3]                        # metadata araçları etkilenmez
    assert res[4]["durum"] == "REDDEDILDI"
    a = _alerts(cfg)
    assert len(a) == 1 and a[0]["action"] == "throttle" and a[0]["cooldown_s"] == 300
    # Durdurulan çağrılar yeni uyarı/red sayımı üretmez; süre dolunca tekrar çalışır
    clock.t += 301
    res = _session(cfg, [ok], risk=risk)
    assert res[0]["durum"] == "OK"
    lines = [json.loads(x) for x in open(cfg.audit_log, encoding="utf-8")]
    assert sum(1 for x in lines if x.get("throttled")) == 2


def test_window_expiry_and_disabled(cfg):
    clock = Clock()
    rc = RiskConfig(max_rejections=2, window_s=60)
    risk = RiskMonitor(rc, AuditLog(cfg.audit_log), cfg.dialect, cfg.default_schema, clock=clock)
    risk.observe("run_check", "rejected", "PII", "SELECT tckn FROM musteri")
    clock.t += 61                                       # ilk red pencereden çıktı
    risk.observe("run_check", "rejected", "PII", "SELECT tckn FROM musteri")
    assert not _alerts(cfg)
    risk.observe("run_check", "rejected", "PII", "SELECT tckn FROM musteri")
    assert len(_alerts(cfg)) == 1

    off = RiskMonitor(RiskConfig(enabled=False, max_rejections=1), AuditLog(cfg.audit_log), cfg.dialect, clock=clock)
    for _ in range(5):
        off.observe("run_check", "rejected", "PII", "SELECT tckn FROM musteri")
    assert len(_alerts(cfg)) == 1


def test_state_is_bounded():
    class NullAudit:
        def write(self, *a, **k):
            pass

    clock = Clock()
    risk = RiskMonitor(RiskConfig(max_clients=50, max_keys_per_client=20), NullAudit(), "sqlite", clock=clock)
    from dwh_guard.audit import CLIENT
    for i in range(200):
        tok = CLIENT.set(f"c{i}")
        try:
            for j in range(40):
                clock.t += 0.001
                risk.observe("run_check", "ok", None, f"SELECT COUNT(*) FROM t{j} WHERE a = {j}")
        finally:
            CLIENT.reset(tok)
    assert len(risk._clients) <= 50
    assert all(len(s.variants) <= 20 and len(s.tables) <= 20 for s in risk._clients.values())


def test_default_config_does_not_flag_legit_dq_session(cfg):
    """Varsayılan eşikler skill'in DQ kalıplarını (ve tekrarını) uyarıya çevirmemeli."""
    blocks = re.findall(r"^## (.+?)$.*?```sql\n(.*?)```", DQ_DOC.read_text(encoding="utf-8"), re.S | re.M)
    calls = [("run_check", {"sql": sql}) for _, sql in blocks] * 2
    calls += [("profile_column", {"table": "musteri", "column": "tckn"}),
              ("value_distribution", {"table": "musteri", "column": "sehir"})]
    res = _session(cfg, calls)
    assert all(r.get("durum", "OK") == "OK" for r in res)
    assert not _alerts(cfg)


def test_risk_config_loaded_from_yaml(tmp_path, demo_path):
    from dwh_guard.config import Config
    p = tmp_path / "c.yaml"
    p.write_text(json.dumps({
        "database": {"url": f"sqlite:///{demo_path.as_posix()}", "allowed_schemas": ["main"]},
        "pii": {"column_patterns": ["tckn"]}, "audit": {"path": "a.jsonl"},
        "risk": {"action": "throttle", "window_s": 120, "max_rejections": 4, "cooldown_s": 30},
    }), encoding="utf-8")
    c = Config.load(p)
    assert (c.risk.action, c.risk.window_s, c.risk.max_rejections, c.risk.cooldown_s) == ("throttle", 120, 4, 30)
    assert c.risk.enabled and c.risk.max_literal_variants == RiskConfig().max_literal_variants
    p.write_text(json.dumps({"database": {"url": "sqlite:///x.db", "allowed_schemas": ["main"]},
                             "pii": {"column_patterns": ["tckn"]}, "risk": {"action": "engelle"}}),
                 encoding="utf-8")
    import pytest
    with pytest.raises(ValueError, match="risk.action"):
        Config.load(p)
