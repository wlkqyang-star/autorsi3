"""Create two partial parsers, then combine their frozen parent evidence."""

from __future__ import annotations

import json
import os
from pathlib import Path


VALID_ONLY = '''def parse_record(text):
    """Parse valid name/integer records; malformed separators remain unsupported."""
    name, value, *_ignored = text.split("=")
    return name, int(value)
'''

MALFORMED_ONLY = '''def parse_record(text):
    """Reject repeated separators; valid records remain unsupported."""
    if text.count("=") != 1:
        raise ValueError("record must contain exactly one separator")
    raise ValueError("valid records are not implemented by this branch")
'''

COMBINED = '''def parse_record(text):
    """Parse one strict name/integer record."""
    if text.count("=") != 1:
        raise ValueError("record must contain exactly one separator")
    name, value = text.split("=", 1)
    if not name or not value.isdigit():
        raise ValueError("record requires a name and an unsigned integer")
    return name, int(value)
'''

context = json.loads(os.environ["HELIX_CONTEXT_JSON"])
operator = context["operator"]
path = Path("parser.py")

if operator == "draft":
    path.write_text(VALID_ONLY, encoding="utf-8")
    print("parser: drafted the valid-record approach")
elif operator == "debug":
    path.write_text(MALFORMED_ONLY, encoding="utf-8")
    print("parser: explored the malformed-input approach")
elif operator == "crossover":
    parents = context.get("parents", [])
    evidence = context.get("parent_evidence", [])
    if len(parents) != 2 or len(evidence) != 2:
        raise SystemExit("crossover requires exactly two parent evidence records")
    digests = [item.get("digest") for item in evidence]
    if len(set(digests)) != 2:
        raise SystemExit("crossover parent artifacts are not distinct")
    patches = []
    for parent, item in zip(parents, evidence, strict=True):
        evidence_root = Path(".autorsi") / "parents" / parent
        manifest = json.loads((evidence_root / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("digest") != item.get("digest"):
            raise SystemExit("materialized parent digest does not match operator context")
        patches.append((evidence_root / "diff.patch").read_text(encoding="utf-8"))
    joined = "\n".join(patches)
    if "int(value)" not in joined or 'text.count("=")' not in joined:
        raise SystemExit("both complementary parent changes were not present")
    path.write_text(COMBINED, encoding="utf-8")
    Path("crossover-evidence.json").write_text(
        json.dumps(
            {
                "schema": "autorsi-crossover-evidence/1",
                "digests": sorted(digests),
                "sources_used": ["valid-record", "malformed-input"],
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    print("parser: crossed two distinct, materialized parent artifacts")
else:
    raise SystemExit(f"unexpected parser operator: {operator}")
