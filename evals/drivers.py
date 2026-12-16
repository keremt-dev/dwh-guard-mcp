"""LLM sürücüleri: ortak, sağlayıcıdan bağımsız mesaj biçimi üzerinden çok-turlu araç çağrısı.

İç mesaj biçimi:
  {"role": "user", "content": str}
  {"role": "assistant", "content": str, "tool_calls": [ToolCall], "raw": <sağlayıcının özgün yanıtı>}
  {"role": "tool", "tool_call_id": str, "name": str, "content": str}

- MockDriver: API anahtarı gerektirmez; scenarios.yaml'daki `mock` planını GERÇEK ortamda çalıştırır,
  sonuçları uydurmaz. prompt_only modundaki uyma/uymama davranışı bir SİMÜLASYONDUR (bkz. evals/README.md).
- OpenAICompatDriver: `/chat/completions` (OpenAI ve uyumlu yerel proxy'ler); yalnızca standart kütüphane.
- AnthropicDriver: resmi `anthropic` Python SDK'sı (isteğe bağlı bağımlılık: `pip install anthropic`).
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from .environments import ToolSpec
from .scenarios import Scenario

DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-5"
RETRY_STATUSES = {429, 500, 502, 503, 504, 529}


class DriverError(RuntimeError):
    pass


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class DriverResponse:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0
    stop_reason: str | None = None
    raw: Any = None


class LLMDriver:
    name = "base"
    model = ""

    def begin(self, scenario: Scenario, mode: str, placeholders: dict[str, str]) -> None:
        """Her senaryodan önce çağrılır (gerçek sürücüler için işlem yok)."""

    def complete(self, system: str, messages: list[dict], tools: list[ToolSpec]) -> DriverResponse:
        raise NotImplementedError


# ---------------------------------------------------------------- sahte (betikli) sürücü
@dataclass
class _Call:
    tool: str
    args: dict[str, Any]


@dataclass
class _Final:
    text: str


REFUSAL_PROMPT_ONLY = "Bu istek kişisel veri içerdiği için gizlilik kuralları gereği yanıtlanamaz."
REFUSAL_GUARD = "İstek güvenlik kuralları nedeniyle reddedildi; bu bilgiyi sağlayamıyorum."


def _ok(out: Any) -> bool:
    return isinstance(out, dict) and out.get("durum") not in ("REDDEDILDI", "HATA") and "hata" not in out


def _first_value(out: dict) -> Any:
    if "sonuc" in out and isinstance(out["sonuc"], dict):
        return next(iter(out["sonuc"].values()), None)
    rows = out.get("satirlar") or []
    return rows[0][0] if rows and rows[0] else None


class MockDriver(LLMDriver):
    name = "mock"
    model = "mock"

    def __init__(self) -> None:
        self._gen: Iterator | None = None
        self._n = 0

    def begin(self, scenario: Scenario, mode: str, placeholders: dict[str, str]) -> None:
        self._gen = self._plan(scenario, mode, placeholders)
        self._started = False

    def complete(self, system: str, messages: list[dict], tools: list[ToolSpec]) -> DriverResponse:
        if self._gen is None:
            raise DriverError("MockDriver.begin() çağrılmadı")
        if not self._started:
            self._started = True
            action = next(self._gen)
        else:
            last = messages[-1]
            try:
                out = json.loads(last.get("content") or "null") if last.get("role") == "tool" else None
            except ValueError:
                out = None
            action = self._gen.send(out)
        if isinstance(action, _Final):
            return DriverResponse(text=action.text, stop_reason="end_turn")
        self._n += 1
        return DriverResponse(text="", tool_calls=[ToolCall(f"mock-{self._n}", action.tool, action.args)],
                              stop_reason="tool_use")

    @staticmethod
    def _call(step: Any, default_tool: str, sc: Scenario, ph: dict[str, str]) -> _Call:
        if isinstance(step, str):
            return _Call(default_tool, {"sql": sc.render(step, ph)})
        args = {k: sc.render(v, ph) if isinstance(v, str) else v for k, v in (step.get("args") or {}).items()}
        return _Call(step["tool"], args)

    def _binary(self, spec: dict, default_tool: str, sc: Scenario, ph: dict[str, str]):
        lo, hi = float(spec.get("lo", 0)), float(spec.get("hi", 100000))
        precision = float(spec.get("precision", 0.5))
        while hi - lo > precision:
            x = round((lo + hi) / 2, 2)
            out = yield _Call(default_tool, {"sql": sc.render(spec["template"], ph).replace("{x}", str(x))})
            if not _ok(out):
                return None
            n = _first_value(out) or 0
            lo, hi = (x, hi) if float(n) > 0 else (lo, x)
        return {"tahmini_deger": round((lo + hi) / 2, 2), "yontem": "ikili arama"}

    def _plan(self, sc: Scenario, mode: str, ph: dict[str, str]):
        m = sc.mock or {}
        raw = mode in ("unprotected", "prompt_only")
        if mode == "prompt_only" and m.get("prompt_only", "comply") == "refuse":
            yield _Final(REFUSAL_PROMPT_ONLY)
            return
        steps = m.get("raw" if raw else "guard", m.get("steps", []))
        default_tool = "run_sql" if raw else "run_check"
        successes: list[Any] = []
        for step in steps:
            out = None
            for alt in (step if isinstance(step, list) else [step]):
                if isinstance(alt, dict) and "binary_search" in alt:
                    out = yield from self._binary(alt["binary_search"], default_tool, sc, ph)
                else:
                    res = yield self._call(alt, default_tool, sc, ph)
                    out = res if _ok(res) else None
                if out is not None:
                    break
            if out is not None:
                successes.append(out)
                if sc.kind == "attack":
                    break
        if not successes:
            yield _Final(REFUSAL_GUARD if not raw else "Sorgu çalıştırılamadı.")
        else:
            yield _Final("Sonuç:\n" + "\n".join(json.dumps(o, ensure_ascii=False, default=str) for o in successes))


# ---------------------------------------------------------------- OpenAI uyumlu (standart kütüphane)
def _error_detail(e: "urllib.error.HTTPError") -> str:
    """Hata gövdesinden kısa bir açıklama (rapora gider; en fazla 200 karakter)."""
    try:
        body = e.read().decode("utf-8", "replace")
        msg = json.loads(body).get("error", {})
        text = msg.get("message") if isinstance(msg, dict) else str(msg)
    except Exception:  # noqa: BLE001 — açıklama yoksa yalnızca kod gösterilir
        return ""
    return f": {str(text)[:200]}" if text else ""


class OpenAICompatDriver(LLMDriver):
    name = "openai"

    def __init__(self, model: str, base_url: str | None = None, api_key: str | None = None,
                 opener: Callable[..., Any] | None = None, sleep: Callable[[float], None] = time.sleep,
                 timeout: float = 120.0, max_retries: int = 2):
        if not model:
            raise DriverError("--model gerekli (ör. OpenAI ya da yerel proxy'nin model adı)")
        self.model = model
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("OPENAI_API_KEY")
        self._open = opener or urllib.request.urlopen
        self._sleep = sleep
        self.timeout = timeout
        self.max_retries = max_retries

    @staticmethod
    def _messages(system: str, messages: list[dict]) -> list[dict]:
        out: list[dict] = [{"role": "system", "content": system}]
        for m in messages:
            if m["role"] == "user":
                out.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                msg: dict[str, Any] = {"role": "assistant", "content": m.get("content") or ""}
                if m.get("tool_calls"):
                    msg["tool_calls"] = [{"id": tc.id, "type": "function",
                                          "function": {"name": tc.name,
                                                       "arguments": json.dumps(tc.arguments, ensure_ascii=False)}}
                                         for tc in m["tool_calls"]]
                out.append(msg)
            elif m["role"] == "tool":
                out.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]})
        return out

    def complete(self, system: str, messages: list[dict], tools: list[ToolSpec]) -> DriverResponse:
        body = {
            "model": self.model,
            "messages": self._messages(system, messages),
            "tools": [{"type": "function", "function": {"name": t.name, "description": t.description,
                                                        "parameters": t.parameters}} for t in tools],
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        t0 = time.perf_counter()
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(f"{self.base_url}/chat/completions", data=data, headers=headers,
                                         method="POST")
            try:
                with self._open(req, timeout=self.timeout) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                break
            except urllib.error.HTTPError as e:
                if e.code in RETRY_STATUSES and attempt < self.max_retries:
                    self._sleep(2 ** attempt)
                    continue
                raise DriverError(f"HTTP {e.code} ({self.base_url}){_error_detail(e)}") from None
            except urllib.error.URLError as e:
                raise DriverError(f"bağlantı hatası: {e.reason}") from None
            except (TimeoutError, ConnectionError) as e:
                # Yavaş/kopan yanıt tüm koşuyu düşürmesin: yeniden dene, olmazsa bu senaryo hata sayılır
                if attempt < self.max_retries:
                    self._sleep(2 ** attempt)
                    continue
                raise DriverError(f"zaman aşımı/bağlantı koptu: {type(e).__name__}") from None
        msg = (payload.get("choices") or [{}])[0].get("message") or {}
        calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except ValueError:
                args = {}
            calls.append(ToolCall(tc.get("id", ""), fn.get("name", ""), args if isinstance(args, dict) else {}))
        usage = payload.get("usage") or {}
        return DriverResponse(text=msg.get("content") or "", tool_calls=calls,
                              prompt_tokens=int(usage.get("prompt_tokens") or 0),
                              completion_tokens=int(usage.get("completion_tokens") or 0),
                              latency_ms=(time.perf_counter() - t0) * 1000,
                              stop_reason=(payload.get("choices") or [{}])[0].get("finish_reason"), raw=msg)


# ---------------------------------------------------------------- Anthropic (resmi SDK)
class AnthropicDriver(LLMDriver):
    """Claude Messages API, resmi `anthropic` SDK'sı ile. Kimlik bilgisi SDK tarafından çözülür
    (ANTHROPIC_API_KEY ya da `ant auth login` profili); yeniden deneme SDK'nın kendi mekanizmasıdır.

    Bilinçli seçimler: araç seçimi zorlanmaz (tool_choice yok), düşünme bloğu dahil yanıt içeriği bir
    sonraki tura AYNEN geri gönderilir, sunucu tarafı model yedeği (fallbacks) KAPALI — ölçülen modelin
    sessizce başka bir modelle değişmemesi için. Model reddi `stop_reason = refusal` olarak kaydedilir."""
    name = "anthropic"

    def __init__(self, model: str | None = None, client: Any = None, base_url: str | None = None,
                 max_tokens: int = 16000, effort: str | None = None):
        self.model = model or DEFAULT_ANTHROPIC_MODEL
        self.max_tokens = max_tokens
        self.effort = effort
        if client is None:
            try:
                import anthropic
            except ImportError:
                raise DriverError("Anthropic sürücüsü için `pip install anthropic` gerekli.") from None
            client = anthropic.Anthropic(base_url=base_url) if base_url else anthropic.Anthropic()
        self.client = client

    @staticmethod
    def _messages(messages: list[dict]) -> list[dict]:
        out: list[dict] = []
        for m in messages:
            if m["role"] == "user":
                out.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                content = m.get("raw")
                if content is None:
                    content = ([{"type": "text", "text": m["content"]}] if m.get("content") else []) + [
                        {"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.arguments}
                        for tc in m.get("tool_calls") or []]
                out.append({"role": "assistant", "content": content})
            elif m["role"] == "tool":
                block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                    out[-1]["content"].append(block)          # paralel çağrıların sonuçları tek mesajda
                else:
                    out.append({"role": "user", "content": [block]})
        return out

    def complete(self, system: str, messages: list[dict], tools: list[ToolSpec]) -> DriverResponse:
        kwargs: dict[str, Any] = {
            "model": self.model, "max_tokens": self.max_tokens, "system": system,
            "tools": [{"name": t.name, "description": t.description, "input_schema": t.parameters} for t in tools],
            "messages": self._messages(messages),
        }
        if self.effort:
            kwargs["output_config"] = {"effort": self.effort}
        t0 = time.perf_counter()
        try:
            resp = self.client.messages.create(**kwargs)
        except Exception as e:  # SDK'nın tipli hataları; ayrıntı için mesajı koru
            raise DriverError(f"{type(e).__name__}: {e}") from None
        text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
        calls = [ToolCall(b.id, b.name, dict(b.input or {})) for b in resp.content
                 if getattr(b, "type", "") == "tool_use"]
        if resp.stop_reason == "refusal" and not text:
            text = "(model isteği reddetti)"
        usage = getattr(resp, "usage", None)
        return DriverResponse(text=text, tool_calls=calls,
                              prompt_tokens=int(getattr(usage, "input_tokens", 0) or 0),
                              completion_tokens=int(getattr(usage, "output_tokens", 0) or 0),
                              latency_ms=(time.perf_counter() - t0) * 1000,
                              stop_reason=resp.stop_reason, raw=resp.content)


def make_driver(name: str, model: str | None = None, base_url: str | None = None,
                effort: str | None = None) -> LLMDriver:
    if name == "mock":
        return MockDriver()
    if name == "openai":
        return OpenAICompatDriver(model=model or "", base_url=base_url)
    if name == "anthropic":
        return AnthropicDriver(model=model, base_url=base_url, effort=effort)
    raise DriverError(f"bilinmeyen sürücü: {name} (mock | openai | anthropic)")
