"""Deterministic demonstration backend; never reads or edits evaluation files."""

import os
import time
from pathlib import Path


operator = os.environ["HELIX_OPERATOR"]
phase = os.environ["HELIX_PHASE"]
counter = Path("counter.py")
source = counter.read_text(encoding="utf-8")

# A small delay makes PID/log monitoring visible in the documented demonstration.
time.sleep(0.35)

if operator == "debug":
    source = source.replace("return a + b", "return a - b")
elif phase == "innovation" and "def batch_increment" not in source:
    source += (
        "\n\ndef batch_increment(values, amount):\n"
        "    \"\"\"Return an incremented copy of values.\"\"\"\n"
        "    return [value + amount for value in values]\n"
    )

counter.write_text(source, encoding="utf-8")
print(f"operator={operator} phase={phase} updated={counter}")
