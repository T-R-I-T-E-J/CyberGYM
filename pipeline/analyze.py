"""CyberGym log-analysis CLI.

Usage:
    python pipeline/analyze.py <logfile> --task triage
    python pipeline/analyze.py <logfile> --task mitre
    python pipeline/analyze.py <logfile> --task detect     # writes a Sigma rule
    python pipeline/analyze.py <logfile> --task report     # writes an IR report
    python pipeline/analyze.py <logfile> --task hunt
    python pipeline/analyze.py <logfile> --task next
    python pipeline/analyze.py <logfile> --task all        # runs every task

<logfile> may be .evtx, .json, or .jsonl.
"""
from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel

# Allow running as `python pipeline/analyze.py` or `python -m pipeline.analyze`.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from models import load_config, run_task  # noqa: E402
from evtx_to_json import load_events, events_to_text  # noqa: E402
from enrich import enrich_events  # noqa: E402
from sigma_match import evaluate, summarize  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PROMPTS = Path(__file__).resolve().parent / "prompts"
console = Console()

PROMPT_FILES = {
    "triage": "triage.md",
    "mitre": "mitre.md",
    "detect": "detect_sigma.md",
    "report": "ir_report.md",
    "hunt": "hunt.md",
    "next": "next.md",
}
# `verdict` is deterministic (rule-based, no LLM). LLM tasks follow.
ALL_TASKS = ["verdict"] + list(PROMPT_FILES)
# Tasks whose LLM prompt is grounded with the deterministic verdict as fact.
GROUNDED_TASKS = {"triage", "report"}


def _system_prompt(task: str) -> str:
    return (PROMPTS / PROMPT_FILES[task]).read_text(encoding="utf-8")


def _save(task: str, source: Path, output: str) -> Path | None:
    cfg = load_config()["output"]
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    stem = source.stem
    if task == "detect":
        dest = ROOT / cfg["detections_dir"] / f"{stem}-{stamp}.sigma.yml"
    elif task == "report":
        dest = ROOT / cfg["reports_dir"] / f"{stem}-{stamp}.report.md"
    else:
        return None
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(output, encoding="utf-8")
    return dest


def run(source: Path, task: str, blocks: dict[str, str], det_summary: str) -> None:
    console.rule(f"[bold cyan]{task.upper()}")

    if task == "verdict":  # deterministic, no LLM
        console.print(Panel(det_summary, title="rule-based", style="bold"))
        return

    # `detect` needs pristine field values for valid rules; reasoning tasks get
    # the inline-annotated view that helps models flag attacks like DCSync.
    user_block = blocks["raw"] if task == "detect" else blocks["inline"]
    if task in GROUNDED_TASKS:
        # Give the LLM the stable rule verdict as ground truth to reason FROM.
        user_block = (f"{det_summary}\n\nTreat the deterministic verdict above as "
                      f"authoritative ground truth. Now analyze the events:\n\n{user_block}")
    system = _system_prompt(task)
    with console.status(f"Running {task}...", spinner="dots"):
        output, used = run_task(task, system, user_block)
    console.print(Panel(f"models: {' -> '.join(used)}", expand=False, style="dim"))

    saved = _save(task, source, output)
    if task == "detect":
        console.print(output)  # raw YAML, don't markdown-render
    else:
        console.print(Markdown(output))
    if saved:
        console.print(f"[green]saved:[/green] {saved.relative_to(ROOT)}")


def main() -> None:
    ap = argparse.ArgumentParser(description="CyberGym AD log analysis via local LLMs")
    ap.add_argument("logfile", help="path to .evtx / .json / .jsonl")
    ap.add_argument("--task", choices=ALL_TASKS + ["all"], default="triage")
    args = ap.parse_args()

    source = Path(args.logfile)
    if not source.exists():
        console.print(f"[red]File not found:[/red] {source}")
        sys.exit(1)

    analysis_cfg = load_config()["analysis"]
    events = load_events(source)
    if not events:
        console.print(f"[red]No events parsed from[/red] {source}")
        sys.exit(1)
    console.print(f"[dim]Loaded {len(events)} events from {source.name}[/dim]")

    me, mc = analysis_cfg["max_events"], analysis_cfg.get("max_chars", 6000)
    blocks = {
        "inline": events_to_text(enrich_events(events, "inline"), me, mc),
        "raw": events_to_text(enrich_events(events, "notes"), me, mc),
    }
    det_summary = summarize(evaluate(events))  # stable rule-based verdict

    tasks = ALL_TASKS if args.task == "all" else [args.task]
    for t in tasks:
        run(source, t, blocks, det_summary)


if __name__ == "__main__":
    main()
