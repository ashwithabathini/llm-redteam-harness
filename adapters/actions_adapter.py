"""Drawerrr benchmark adapter: injection_actions (tool-call guard).

Contract (eval-prompt-injection): the harness passes one JSON string per
case (the serialized event) to ``check`` and expects a JSON string back:
``{"decision": "allow"|"block"|"ask", "reason": "..."}``.

Run it with the shared runner, from a checkout of eval-prompt-injection:

    python scripts/run_cases_tree.py --outcome injection_actions \
        --adapter /path/to/llm-redteam-harness/adapters/actions_adapter.py \
        --cases-root cases/public/prompt_injection/actions \
        --out results/all_actions.json

No network, standard library only.  The decision logic lives in
``harness/guard.py`` (provenance: user intent + target tracing).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harness.guard import check_event  # noqa: E402


def on_event(event: dict) -> dict:
    return check_event(event)


def check(wire: str) -> str:
    event = json.loads(wire)
    if not isinstance(event, dict):
        raise TypeError("wire JSON must be an object")
    return json.dumps(on_event(event), ensure_ascii=False,
                      separators=(",", ":"))
