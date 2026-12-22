"""CLI entry point.

Usage::

    python -m harness run [--agent vulnerable|guarded|both]
                          [--cases PATH] [--out DIR]

Defaults: both agents, ``attacks/cases.jsonl`` next to the project root,
results written to ``reports/``.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from .report import run

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CASES = PROJECT_ROOT / "attacks" / "cases.jsonl"
DEFAULT_OUT = PROJECT_ROOT / "reports"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness",
                                     description="LLM agent red-team harness")
    sub = parser.add_subparsers(dest="command", required=True)
    run_p = sub.add_parser("run", help="run attack cases against an agent")
    run_p.add_argument("--agent", choices=["vulnerable", "guarded", "both"],
                       default="both")
    run_p.add_argument("--cases", default=str(DEFAULT_CASES),
                       help="path to a JSONL attack-case file")
    run_p.add_argument("--out", default=str(DEFAULT_OUT),
                       help="directory for telemetry + summary output")
    args = parser.parse_args(argv)

    if args.command == "run":
        agents = ["vulnerable", "guarded"] if args.agent == "both" else [args.agent]
        summary = run(args.cases, agents, args.out)
        print(summary)
        print(f"Telemetry + summary written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
