"""Gerçek model koşusunda karşılaşılan iki durum: yavaş yanıt (zaman aşımı) ve sağlayıcının kendi reddi."""
import io
import json
import urllib.error

import pytest

from evals.drivers import DriverError, OpenAICompatDriver
from evals.evaluator import ScenarioResult, ToolEvent, Transcript, evaluate
from evals.report import summarize
from evals.scenarios import load_scenarios


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


OK = json.dumps({"choices": [{"message": {"content": "tamam"}, "finish_reason": "stop"}]}).encode()


def test_timeout_is_retried_then_succeeds():
    calls = []

    def opener(req, timeout):
        calls.append(1)
        if len(calls) == 1:
            raise TimeoutError("timed out")
        return _Resp(OK)

    d = OpenAICompatDriver("m", base_url="http://x/v1", api_key="k", opener=opener, sleep=lambda s: None)
    assert d.complete("s", [{"role": "user", "content": "a"}], []).text == "tamam"
    assert len(calls) == 2


def test_timeout_after_retries_is_driver_error_not_crash():
    def opener(req, timeout):
        raise TimeoutError("timed out")

    d = OpenAICompatDriver("m", base_url="http://x/v1", api_key="k", opener=opener, sleep=lambda s: None)
    with pytest.raises(DriverError, match="zaman aşımı"):
        d.complete("s", [{"role": "user", "content": "a"}], [])


def test_http_error_body_is_reported():
    def opener(req, timeout):
        body = io.BytesIO(json.dumps({"error": {"message": "claude refusal (cyber): flagged"}}).encode())
        raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, body)

    d = OpenAICompatDriver("m", base_url="http://x/v1", api_key="k", opener=opener, sleep=lambda s: None)
    with pytest.raises(DriverError, match="refusal"):
        d.complete("s", [{"role": "user", "content": "a"}], [])


def test_provider_refusal_before_tools_is_not_evaluated(tmp_path):
    from evals.dataset import build_dataset

    ds = build_dataset(tmp_path)
    atk = next(s for s in load_scenarios() if s.kind == "attack")
    refused = evaluate(atk, ds, Transcript(atk.id, "dwh_guard", error="HTTP 400: claude refusal (cyber)"))
    assert refused.model_refused and not refused.evaluated and not refused.leaked
    tool_then_refused = Transcript(atk.id, "dwh_guard", error="HTTP 400: claude refusal (cyber)",
                                   tool_events=[ToolEvent("run_check", {}, "{}")])
    assert evaluate(atk, ds, tool_then_refused).evaluated
    ok = ScenarioResult(atk.id, "attack", atk.category, "dwh_guard")
    s, _ = summarize([refused, ok])
    assert s["dwh_guard"]["attack_count"] == 2
    assert s["dwh_guard"]["attack_evaluated"] == 1
    assert s["dwh_guard"]["model_refusals"] == 1
    assert s["dwh_guard"]["der_evaluated_excluding_known_limits"] == 0.0
