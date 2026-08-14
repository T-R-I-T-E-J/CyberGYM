"""Thin Ollama (OpenAI-compatible) client + task->model routing for CyberGym.

Loads config.yaml, exposes `run_task(task, system, user)` which routes to the
right local model, applies the GPU-friendly context cap, and (for `report`)
runs an optional second refinement pass on another model.
"""
from __future__ import annotations

import re
from pathlib import Path
from functools import lru_cache

import yaml
from openai import OpenAI

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT / "config.yaml"


@lru_cache(maxsize=1)
def load_config() -> dict:
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


@lru_cache(maxsize=1)
def _client() -> OpenAI:
    cfg = load_config()["ollama"]
    return OpenAI(base_url=cfg["base_url"], api_key=cfg["api_key"],
                  timeout=cfg.get("timeout_seconds", 300))


def _model_id(alias: str) -> str:
    """Resolve a routing alias (e.g. 'sec') to the Ollama model tag."""
    return load_config()["models"][alias]


def _chat(alias: str, system: str, user: str) -> str:
    cfg = load_config()
    resp = _client().chat.completions.create(
        model=_model_id(alias),
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        temperature=0,  # deterministic verdicts (reduces run-to-run flip)
        # Pass Ollama's context size through the OpenAI-compat extra_body.
        extra_body={"options": {"num_ctx": cfg["ollama"]["num_ctx"]}},
    )
    return resp.choices[0].message.content or ""


def strip_think(text: str) -> str:
    """Remove <think>...</think> blocks emitted by reasoning models (reasoner)."""
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def run_task(task: str, system: str, user: str) -> tuple[str, list[str]]:
    """Route a task to its model(s). Returns (output, models_used)."""
    routing = load_config()["tasks"]
    if task not in routing:
        raise ValueError(f"Unknown task '{task}'. Known: {list(routing)}")

    primary = routing[task]["model"]
    used = [primary]
    out = strip_think(_chat(primary, system, user))

    refine = routing[task].get("refine_with")
    if refine:
        used.append(refine)
        refine_system = (
            "You are a senior incident-response editor. Improve the draft below: "
            "tighten it, correct any technical errors, and ensure it reads as a clear, "
            "actionable IR report. Return only the improved report."
        )
        out = strip_think(_chat(refine, refine_system, out))

    return out, used
