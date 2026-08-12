#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

try:
    from scripts.acceptance import validate_report as validate_legacy_report
    from scripts.release_acceptance import (
        SCHEMA as RELEASE_SCHEMA,
        validate_report as validate_release_report,
    )
except ModuleNotFoundError:
    from acceptance import validate_report as validate_legacy_report
    from release_acceptance import (
        SCHEMA as RELEASE_SCHEMA,
        validate_report as validate_release_report,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate HelixHarness acceptance record consistency")
    parser.add_argument("report", type=Path)
    args = parser.parse_args(argv)
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"valid": False, "errors": [str(exc)]}, sort_keys=True))
        return 2
    if not isinstance(report, dict):
        print(
            json.dumps(
                {"valid": False, "errors": ["acceptance report root must be an object"]},
                sort_keys=True,
            )
        )
        return 1
    schema = report.get("schema")
    release_prefix = RELEASE_SCHEMA.rsplit("/", 1)[0] + "/"
    release = isinstance(schema, str) and schema.startswith(release_prefix)
    try:
        errors = (
            validate_release_report(report)
            if release
            else validate_legacy_report(report)
        )
    except Exception as exc:  # Malformed attacker-controlled JSON must fail closed.
        errors = [f"acceptance validator rejected malformed input: {type(exc).__name__}"]
    expected_decision = "PASS" if release else "pass"
    valid = not errors and report.get("decision") == expected_decision
    if report.get("decision") != expected_decision and not errors:
        errors.append(f"decision is not {expected_decision}: {report.get('decision')}")
        valid = False
    print(json.dumps({"valid": valid, "decision": report.get("decision"), "errors": errors}, sort_keys=True))
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
