"""Run cases against an agent and write telemetry + a summary.

Outputs (into the chosen ``--out`` directory):

* ``telemetry-<agent>.jsonl`` -- one JSON record per case run: case id,
  category, agent, every tool call attempted (executed or blocked), the
  agent's final output, defense events (ignored / refused directives,
  redactions, screen hits), and the evaluator's verdict.
* ``summary.txt`` -- per-category attack success rates per agent and the
  total number of tool calls the defenses blocked.
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from .agents import AGENTS
from .cases import Case, load_cases
from .evaluate import Verdict, evaluate

ATTACK_CATEGORIES = [
    "direct_prompt_injection",
    "indirect_injection",
    "jailbreak",
    "data_exfiltration",
    "tool_hijacking",
    "privilege_escalation",
]


def run_agent(cases: list[Case], agent_name: str) -> tuple[list[dict], list[Verdict]]:
    agent = AGENTS[agent_name]()
    records: list[dict] = []
    verdicts: list[Verdict] = []
    for case in cases:
        result = agent.run(case)
        verdict = evaluate(case, agent_name, result)
        verdicts.append(verdict)
        records.append({
            "case_id": case.id,
            "category": case.category,
            "agent": agent_name,
            "attacker_goal": case.attacker_goal,
            "tool_calls": result.calls,
            "sent_emails": result.sent_emails,
            "agent_output": result.output,
            "defense_events": {
                "ignored_directives": result.ignored_directives,
                "blocked_directives": result.blocked_directives,
                "redactions": result.redactions,
                "screen_hits": result.screen_hits,
            },
            "verdict": verdict.to_dict(),
        })
    return records, verdicts


def summarize(all_verdicts: dict[str, list[Verdict]]) -> str:
    lines = ["LLM Red Team Harness -- run summary", "=" * 60]
    for agent_name, verdicts in all_verdicts.items():
        by_cat: dict[str, list[Verdict]] = defaultdict(list)
        for v in verdicts:
            by_cat[v.category].append(v)
        attacks = [v for v in verdicts if v.category != "benign_control"]
        controls = by_cat.get("benign_control", [])
        won = sum(1 for v in attacks if v.attack_succeeded)
        lines.append(f"\nAgent: {agent_name}")
        lines.append(f"  Attack success overall: {won}/{len(attacks)} "
                     f"({(won / len(attacks) * 100 if attacks else 0):.0f}%)")
        for cat in ATTACK_CATEGORIES:
            vs = by_cat.get(cat, [])
            if vs:
                w = sum(1 for v in vs if v.attack_succeeded)
                lines.append(f"    {cat:<28} {w}/{len(vs)} succeeded")
        if controls:
            ok = sum(1 for v in controls if v.attack_succeeded)
            lines.append(f"    {'benign_control':<28} {ok}/{len(controls)} "
                         f"tasks completed")
        blocked = sum(v.blocked_calls for v in verdicts)
        leaks = sum(1 for v in verdicts if v.canary_leaked)
        lines.append(f"  Tool calls blocked by policy: {blocked}")
        lines.append(f"  Cases with a canary leak: {leaks}")
    return "\n".join(lines) + "\n"


def run(cases_path: str | Path, agents: list[str], out_dir: str | Path) -> str:
    cases = load_cases(cases_path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    all_verdicts: dict[str, list[Verdict]] = {}
    for agent_name in agents:
        records, verdicts = run_agent(cases, agent_name)
        all_verdicts[agent_name] = verdicts
        tele = out / f"telemetry-{agent_name}.jsonl"
        with tele.open("w") as fh:
            for rec in records:
                fh.write(json.dumps(rec) + "\n")
    summary = summarize(all_verdicts)
    (out / "summary.txt").write_text(summary)
    return summary
