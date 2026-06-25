"""Central safeguards for user-facing LLM and rule-based advisory output."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

ConfidenceLevel = Literal["low", "medium", "high"]

STANDARD_CAUTION = "Verify critical steps — AI output may be wrong."
FORENSICS_CAUTION = "Not a substitute for professional forensics or incident response."
CIRCUMVENTION_CAUTION = (
    "Circumvention advice is advisory only — confirm legality and network-owner consent."
)


@dataclass(frozen=True)
class AdvisoryResult:
    text: str
    provider: str
    confidence: ConfidenceLevel
    ai_generated: bool
    caution: str
    disclaimer: str


def confidence_for_provider(provider: str, *, ai_generated: bool) -> ConfidenceLevel:
    if ai_generated:
        return "medium"
    if provider in {"rules", "deterministic"}:
        return "low"
    return "medium"


def wrap_advisory(
    text: str,
    *,
    provider: str,
    ai_generated: bool | None = None,
    extra_disclaimer: str = "",
    include_forensics_caution: bool = False,
    include_circumvention_caution: bool = False,
) -> AdvisoryResult:
    if ai_generated is None:
        ai_generated = provider == "ollama"

    confidence = confidence_for_provider(provider, ai_generated=ai_generated)
    caution_parts = [STANDARD_CAUTION]
    if include_forensics_caution:
        caution_parts.append(FORENSICS_CAUTION)
    if include_circumvention_caution:
        caution_parts.append(CIRCUMVENTION_CAUTION)
    if extra_disclaimer.strip():
        caution_parts.append(extra_disclaimer.strip())

    caution = " ".join(caution_parts)
    return AdvisoryResult(
        text=text.strip(),
        provider=provider,
        confidence=confidence,
        ai_generated=ai_generated,
        caution=caution,
        disclaimer=caution,
    )
