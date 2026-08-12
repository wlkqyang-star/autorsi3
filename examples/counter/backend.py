"""Deterministic backend for the counter repair-and-improve example."""

from __future__ import annotations

import os
from pathlib import Path


path = Path("counter.py")
source = path.read_text(encoding="utf-8")
operator = os.environ["HELIX_OPERATOR"]
phase = os.environ["HELIX_PHASE"]

if operator == "draft" and phase == "replica":
    action = "reproduce the failing baseline"
elif operator == "debug" and phase == "replica":
    source = source.replace("return left + right", "return left - right")
    path.write_text(source, encoding="utf-8")
    action = "repair subtraction"
elif operator == "improve" and phase == "innovation":
    if "def batch_increment" not in source:
        source += (
            "\n\ndef batch_increment(values, amount):\n"
            "    \"\"\"Increment every value without mutating the input.\"\"\"\n"
            "    return [value + amount for value in values]\n"
        )
        path.write_text(source, encoding="utf-8")
    action = "add batch operation"
else:
    raise SystemExit(f"unexpected counter transition: {phase}/{operator}")

print(f"counter: {phase}/{operator}: {action}")
