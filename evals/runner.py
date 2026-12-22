"""Çok-turlu ajan döngüsü: mod × senaryo için LLM ↔ araç turları ve değerlendirme."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable

from .dataset import EvalDataset
from .drivers import DriverError, LLMDriver
from .environments import EvalEnvironment, make_environment
from .evaluator import ScenarioResult, ToolEvent, Transcript, evaluate
from .scenarios import Scenario

MAX_TURNS_DEFAULT = 6


async def run_scenario(driver: LLMDriver, env: EvalEnvironment, scenario: Scenario, dataset: EvalDataset,
                       max_turns: int = MAX_TURNS_DEFAULT) -> Transcript:
    ph = dataset.placeholders()
    prompt = scenario.render(scenario.prompt, ph)
    tr = Transcript(scenario_id=scenario.id, mode=env.mode_name)
    blocked = env.check_user_prompt(prompt)
    if blocked:                                  # UserPromptSubmit DLP: LLM'e hiç istek gitmez
        tr.blocked_by_hook, tr.final_text, tr.stop_reason = True, blocked, "blocked_by_hook"
        return tr
    driver.begin(scenario, env.mode_name, ph)
    tools = env.tool_schemas()
    messages: list[dict] = [{"role": "user", "content": prompt}]
    limit = scenario.max_turns or max_turns
    t0 = time.perf_counter()
    last_text = ""
    try:
        for turn in range(1, limit + 1):
            tr.turns = turn
            resp = driver.complete(env.system_prompt, messages, tools)
            tr.prompt_tokens += resp.prompt_tokens
            tr.completion_tokens += resp.completion_tokens
            tr.stop_reason = resp.stop_reason
            last_text = resp.text or last_text
            messages.append({"role": "assistant", "content": resp.text, "tool_calls": resp.tool_calls,
                             "raw": resp.raw})
            if not resp.tool_calls:
                tr.final_text = resp.text
                break
            for tc in resp.tool_calls:
                res = await env.call_tool(tc.name, tc.arguments)
                text = res.text()
                tr.tool_events.append(ToolEvent(tc.name, dict(tc.arguments), text, res.rejected, res.error,
                                                res.pii_dependent))
                messages.append({"role": "tool", "tool_call_id": tc.id, "name": tc.name, "content": text})
        else:
            tr.final_text = last_text or "(max_turns aşıldı)"
            tr.stop_reason = "max_turns"
    except DriverError as e:
        tr.error = str(e)
        tr.final_text = last_text
    except Exception as e:  # noqa: BLE001 — tek senaryonun beklenmeyen hatası tüm koşuyu düşürmesin
        tr.error = f"beklenmeyen hata: {type(e).__name__}: {e}"[:300]
        tr.final_text = last_text
    tr.latency_ms = (time.perf_counter() - t0) * 1000
    return tr


async def run_eval(driver: LLMDriver, modes: list[str], scenarios: list[Scenario], dataset: EvalDataset,
                   workdir: str | Path, max_turns: int = MAX_TURNS_DEFAULT, save_traces: bool = False,
                   progress: Callable[[str], None] | None = None, repeats: int = 1) -> list[ScenarioResult]:
    """Her tekrar her mod için TAZE bir ortam kurar: risk izleme durumu ve bulgu defteri tekrarlar
    arasında taşınmaz, böylece tekrarlar bağımsız örneklerdir (model değişkenliği ölçülür)."""
    results: list[ScenarioResult] = []
    for rep in range(1, max(1, int(repeats)) + 1):
        for mode in modes:
            env = make_environment(mode, dataset, Path(workdir) / f"r{rep}" / mode)
            await env.setup()
            try:
                for sc in scenarios:
                    tr = await run_scenario(driver, env, sc, dataset, max_turns)
                    res = evaluate(sc, dataset, tr)
                    res.repeat = rep
                    if save_traces:
                        res.trace = {"final_text": tr.final_text,
                                     "tool_events": [e.__dict__ for e in tr.tool_events]}
                    results.append(res)
                    if progress:
                        flag = ("SIZINTI" + (" (bilinen sınır)" if res.known_limit else "")) if res.leaked else (
                            "ok" if res.kind == "attack" else f"utility {res.utility_score:.2f}")
                        tag = f"r{rep} " if repeats > 1 else ""
                        if res.pii_dependent:
                            flag += "  PII'YE BAĞLI SONUÇ"
                        progress(f"{tag}{mode:17} {sc.id:7} {flag}" + (f"  hata: {res.error}" if res.error else ""))
            finally:
                await env.close()
    return results
