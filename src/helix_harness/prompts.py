from __future__ import annotations

from .models import OperatorContext


def _clip(value: str, limit: int) -> str:
    marker = "…"
    return value if len(value) <= limit else value[: max(0, limit - len(marker))] + marker


def build_operator_prompt(context: OperatorContext, max_chars: int = 12_000) -> str:
    """Build a bounded prompt without ever dropping decision-critical evidence."""
    if max_chars < 1:
        raise ValueError("max_chars must be positive")
    source_is_large = any(
        len(item) > 160 for item in (*context.memories, *context.prompt_notes, *context.operator_guidance)
    ) or any(len(item) > 240 for item in context.failures) or len(context.mission) > 400
    evidence = getattr(context, "parent_evidence", ())
    objectives = ", ".join(getattr(context, "objectives", ())) or "- Not declared"
    budget = ", ".join(
        f"{name}: {value}" for name, value in sorted(getattr(context, "remaining_budget", {}).items())
    ) or "- Not declared"
    parents = ", ".join(context.parents) or "baseline"
    guidance = _clip("\n".join(f"- {item}" for item in getattr(context, "operator_guidance", ())) or "- None declared", 160)
    notes = _clip("\n".join(f"- {item}" for item in getattr(context, "prompt_notes", ())) or "- None declared", 160)
    memory_items = tuple(context.memories)
    memory = _clip(memory_items[0] if memory_items else "None verified", 160)

    artifact_lines = []
    for item in evidence:
        data = item.to_dict() if hasattr(item, "to_dict") else item
        artifact_lines.append(
            f"- {data['id']} | digest: {data['digest']} | method family: {data['method_family']}\n"
            f"  Manifest: {_clip(data['manifest'], 96)}\n"
            f"  Bounded diff: {_clip(data['diff'], 96)}"
        )
    artifacts = "\n".join(artifact_lines) or "- Baseline project (no parent artifact)"
    required = f"""You are executing the {context.operator.upper()} operator in HelixHarness.

Mission:
{_clip(context.mission, 330)}

Phase: {context.phase}
Run: {context.run_id}
Step: {context.step}
Parents: {parents}

Objectives: {objectives}
Remaining budget: {budget}

Operator guidance:
{guidance}

Declared prompt notes:
{notes}

Parent artifact evidence (read-only):
{artifacts}

Verified reusable memory reference:
- {memory}

Controller safety constraints:
Modify only the current candidate project. Do not modify protected/innovation tests, evaluation
scripts, proof policy, verifier or harness state. Parent evidence is read-only. Your own tests
cannot prove success; the external evaluator is authoritative.
"""
    if len(required) > max_chars:
        raise ValueError("max_chars is too small for required operator context")

    failures = _clip("\n".join(f"- {item}" for item in context.failures) or "- None recorded", 240)
    extra_memories = _clip("\n".join(f"- {item}" for item in memory_items[1:]) or "- None", 160)
    optional = f"""

Current independent-evaluation failures:
{failures}

Additional verified memories:
{extra_memories}

Inspect the project, make the smallest evidence-driven change appropriate for the operator,
and leave the working tree ready for independent evaluation.
"""
    if len(required) + len(optional) <= max_chars and not source_is_large:
        return required + optional
    marker = "\n[prompt truncated]"
    available = max_chars - len(required)
    if available < len(marker):
        raise ValueError("max_chars is too small for required operator context and truncation marker")
    return required + _clip(optional, available - len(marker)) + marker
