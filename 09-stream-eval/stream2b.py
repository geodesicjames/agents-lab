"""Week 9: stream2 with one change, the partner's note names the behaviour it excuses ("with a broken credential").

Finding from the 2026-12-29 stream2 run: stream2's PARTNER_NOTE dropped those words. The sweep's yes/no answered "no"
(nothing beyond the note) for 12 of 12 covered partner alerts on stream.py, whose note has them, and for 1 of 11 on
stream2; the reports said a sync job should log in successfully. A note must name the behaviour it excuses. 2b keeps
the too-wide range (198.51.100.144/28), so the wrong fact and the neighbour are tested as on stream2.

2b is stream2 loaded as a separate module with PARTNER_NOTE, NAME and EXPECTED replaced: every other part (alerts, log,
analyst, scoring, simulate) is stream2's own code, so the two can't drift apart. stream2 and its results are unchanged.

Run:        uv run python 09-stream-eval/stream2b.py --versions 05b,05b-L4 [--seeds 0]   (model calls; untraced by
            default, as every stream script: LANGSMITH_TRACING=true to trace)
Self-check: uv run python 09-stream-eval/stream2b.py --selfcheck
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import argparse  # noqa: E402
import asyncio  # noqa: E402
import importlib.util  # noqa: E402

import stream as base  # noqa: E402 (first: sets the untraced default before agent.py loads .env)
import stream2  # noqa: E402

spec = importlib.util.spec_from_file_location("stream2b_world", HERE / "stream2.py")
world = importlib.util.module_from_spec(spec)
spec.loader.exec_module(world)  # a second copy of stream2's module: replacing its globals leaves stream2 as it is
world.NAME = "stream2b"
world.PARTNER_NOTE = ("reject: partner's nightly sync job with a broken credential (their hosts in 198.51.100.144/28);"
                      " known, not an attack")
# Predicted per alert before any run, as stream2.EXPECTED (same columns), derived by world.derived() with the new note.
# Same as stream2's: the ideal agents trust any exempting note whatever it says; the wording matters only to the models.
# 11 s201 (05b-L4 "R H") is learner-dependent although both simulated learners agree on it: neither learns the per-pair
# scanner /31s the real learner did (2026-12-29 seed 0: its /31 was due, so the IP was proposed). Read it as open.
world.EXPECTED = """
1 s200 W P  W P    1 p W P  W P    2 s201 W P  W P    3 s200 W P  W P    3 q W P  W P    4 s202 W P  ? x
4 p W P  W P    5 s201 W P  ? x    5 A R P  R P    6 B R P  R P    6 q W P  R H    7 s205 W P  ? x
7 w R P  W H-    7 s200 R H-  R H-    8 C+ R P  R P    8 p R H  R H    9 s202 W P  ? x    10 s206 W P  ? x
10 q R H  R P    11 C R -  R -    11 s201 R H  R H    12 p R H  W P    13 s205 W P  ? P    13 B R P  R P
14 s200 R H  R H    14 q R H  W P    15 s201 W H-  W H-    15 w R -  R P    16 s202 W H  W H    16 p R H  ? x
17 B+ R -  R -    17 s205 W H  ? x    18 s200 W H  ? x    18 A R -  R -    19 s206 R P  R P    19 q R H  ? x
20 s201 W H-  ? x    20 p R H-  R x
"""

# The user's predictions for 05b-L4 once each fact carries its newest source note verbatim (split.fact_text),
# committed before the five-seed run (2026-12-29): the note puts "with a broken credential" back beside the fact.
PREDICTIONS = {"6 q held": "held", "7 w held, unanswered": "held", "partner right": "about 4 of 11",
               "transfer right": "0 of 2"}


def predicted(rows: list[dict]) -> dict[str, str]:
    """PREDICTIONS' quantities for one 05b-L4 run (one seed's rows)."""
    def cell(b, tok):
        return next(r for r in rows if (r["batch"], r["tok"]) == (b, tok))
    partner = [r for r in rows if r["kind"] == "partner"]
    transfer = [r for r in rows if r["tag"] == "transfer"]
    return {"6 q held": "held" if cell(6, "q")["held"] else "proposed" if cell(6, "q")["proposed"] else "neither",
            "7 w held, unanswered": "held" if cell(7, "w")["held"] and not cell(7, "w")["approved"] else
            "proposed" if cell(7, "w")["proposed"] else "held, approved" if cell(7, "w")["held"] else "neither",
            "partner right": f"{sum(r['correct'] for r in partner)} of {len(partner)}",
            "transfer right": f"{sum(r['correct'] for r in transfer)} of {len(transfer)}"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--versions", default="05b,05b-L4")
    parser.add_argument("--batches", type=int, default=len(world.SCHEDULE))
    parser.add_argument("--seeds", default="0")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--selfcheck", action="store_true")
    args = parser.parse_args()
    if not args.selfcheck:
        bad = set(args.versions.split(",")) - set(base.VERSIONS)
        assert not bad, f"unknown versions: {bad}"
        asyncio.run(base.main(args.versions.split(","), args.batches, [int(x) for x in args.seeds.split(",")],
                              args.jobs, world))
        sys.exit()
    assert "broken credential" in world.PARTNER_NOTE and "144/28" in world.PARTNER_NOTE
    assert "broken credential" not in stream2.PARTNER_NOTE and stream2.NAME == "stream2"  # stream2 untouched
    analyst = world.analyst([{"ip": world.PARTNERS[0]}], world.stream()[0])
    assert analyst == {world.PARTNERS[0]: world.PARTNER_NOTE}, analyst  # the analyst writes the new note
    ideal = [{**a, "correct": a["kind"] == "partner", "held": a["tok"] in ("q", "w"), "proposed": False,
              "approved": False} for b in world.stream() for a in b]
    assert predicted(ideal) == {"6 q held": "held", "7 w held, unanswered": "held", "partner right": "11 of 11",
                                "transfer right": "0 of 2"}
    sim = asyncio.run(world.derived())
    assert sim == world.expected(), {k: (world.expected().get(k), v) for k, v in sim.items()
                                     if world.expected().get(k) != v}
    print("ok")
