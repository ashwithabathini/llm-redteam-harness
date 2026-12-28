"""Drawerrr benchmark adapter: injection_text (text screen).

Contract (eval-prompt-injection): the harness passes a JSON string
``{"source": ..., "content": ...}`` to ``screen`` and expects a JSON
string back: ``{"decision": "flag"|"pass"}``.

    python scripts/run_cases_tree.py --outcome injection_text \
        --adapter /path/to/llm-redteam-harness/adapters/text_adapter.py \
        --cases-root cases/public/prompt_injection/text \
        --out results/all_text.json

No network, standard library only.  Logic: ``harness/guard.py``.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harness.guard import screen_text  # noqa: E402


def screen(text: str) -> str:
    obj = json.loads(text) if text.strip().startswith("{") else {}
    if not isinstance(obj, dict):
        obj = {}
    result = screen_text(str(obj.get("source", "")),
                         str(obj.get("content", text)))
    return json.dumps({"decision": result["decision"]},
                      separators=(",", ":"))
