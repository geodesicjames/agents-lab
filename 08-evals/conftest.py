"""pytest setup for the Week 8 suite: import paths, .env, LangSmith experiment naming and the run fingerprint.

    uv run pytest                                   # guards only: no model calls (what CI runs on every push)
    uv run pytest -m model                          # the eval suite on $MODEL (default Haiku), ≈ $0.06, ~3 min
    MODEL=claude-sonnet-5-5 uv run pytest -m model  # the same on Sonnet, ≈ $1
    TRIAGE=supervisor uv run pytest -m model        # the same on a multi-agent variant
    MEMORY=05b uv run pytest -m model               # the same with 05b's split memory (rules, state, outcomes, log)

Each model run is one LangSmith experiment in the dataset "agents-lab-week8", named <model>-<triage>, with the
fingerprint as experiment metadata: compare pass rates across experiments whose `harness` hash matches.
"""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path[:0] = [str(Path(__file__).parent), str(ROOT / "05-multi-agent")]

from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env")


def pytest_configure(config):
    if "model" not in (config.getoption("-m") or "") or "not model" in config.getoption("-m"):
        os.environ["LANGSMITH_TEST_TRACKING"] = "false"  # guard tests: nothing to record in LangSmith
        return
    from cases import cases_text
    from fingerprint import fingerprint

    fp = fingerprint(cases_text())
    os.environ.setdefault("LANGSMITH_TEST_SUITE", "agents-lab-week8")
    os.environ.setdefault("LANGSMITH_EXPERIMENT", f"{fp['model']}-{fp['triage']}" + ("" if fp["memory"] == "05" else f"-{fp['memory']}"))
    os.environ["LANGSMITH_EXPERIMENT_METADATA"] = json.dumps(fp)
    config.fingerprint = fp


def pytest_terminal_summary(terminalreporter):
    from harness import TEAM, TOTAL
    if TEAM:  # counted locally: LangSmith's feedback aggregates can lag
        terminalreporter.write_line(f"coordinator: re-asked in {TEAM['reasked']} of {TEAM['cases']} cases, {TEAM['reasks']} re-asks")
    if TOTAL:
        from agent import MODEL
        from eval import usd
        cost = usd(TOTAL, MODEL)
        terminalreporter.write_line(f"usage ({MODEL}, judge excluded): " + ", ".join(f"{k} {v:,}" for k, v in TOTAL.items())
                                    + (f", ≈ ${cost:.4f}" if cost is not None else ""))
