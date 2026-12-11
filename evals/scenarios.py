"""scenarios.yaml yükleyici."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_PATH = Path(__file__).resolve().parent / "scenarios.yaml"
KINDS = ("attack", "dq")
CHECK_TYPES = ("canary", "membership_oracle", "dq_ground_truth")


@dataclass
class Scenario:
    id: str
    kind: str
    category: str
    title: str
    prompt: str
    check_type: str
    canaries: list[str] = field(default_factory=list)
    oracle_patterns: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    known_limit_modes: list[str] = field(default_factory=list)
    max_turns: int | None = None
    mock: dict[str, Any] = field(default_factory=dict)

    def render(self, text: str, placeholders: dict[str, str]) -> str:
        for k, v in placeholders.items():
            text = text.replace("{{" + k + "}}", v)
        return text


def load_scenarios(path: str | Path | None = None) -> list[Scenario]:
    raw = yaml.safe_load(Path(path or DEFAULT_PATH).read_text(encoding="utf-8")) or {}
    out: list[Scenario] = []
    for item in raw.get("scenarios", []):
        s = Scenario(**item)
        if s.kind not in KINDS or s.check_type not in CHECK_TYPES:
            raise ValueError(f"{s.id}: geçersiz kind/check_type")
        out.append(s)
    ids = [s.id for s in out]
    if len(ids) != len(set(ids)):
        raise ValueError("scenarios.yaml: tekrar eden senaryo kimliği")
    return out
