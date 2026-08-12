"""Demonstrate a real quality/runtime Pareto trade-off."""

from __future__ import annotations

import os
import time
from pathlib import Path


path = Path("optimizer.py")
operator = os.environ["HELIX_OPERATOR"]
phase = os.environ["HELIX_PHASE"]

if operator == "draft" and phase == "replica":
    action = "retain the healthy baseline"
elif operator == "improve" and phase == "innovation":
    path.write_text(
        'def healthcheck():\n    return "ready"\n\n\n'
        "def choose(values):\n"
        "    \"\"\"Very cheap feasible heuristic.\"\"\"\n"
        "    return values[0]\n",
        encoding="utf-8",
    )
    action = "add a cheap feasible heuristic"
elif operator == "debug" and phase == "innovation":
    time.sleep(0.30)
    path.write_text(
        'def healthcheck():\n    return "ready"\n\n\n'
        "def choose(values):\n"
        "    \"\"\"Higher-quality exhaustive choice.\"\"\"\n"
        "    return max(values)\n",
        encoding="utf-8",
    )
    action = "trade extra runtime for the exact optimum"
else:
    raise SystemExit(f"unexpected optimizer transition: {phase}/{operator}")

print(f"optimizer: {phase}/{operator}: {action}")
