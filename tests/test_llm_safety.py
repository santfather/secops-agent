"""Tests for the shared LLM advisory safeguard layer."""

import asyncio

import pytest

from secops.llm.engine import generate_advisory
from secops.llm.llm_safety import STANDARD_CAUTION, wrap_advisory


def test_wrap_advisory_includes_standard_caution():
    result = wrap_advisory("Use FileVault.", provider="rules", ai_generated=False)
    assert STANDARD_CAUTION in result.caution
    assert result.confidence == "low"
    assert result.ai_generated is False


def test_wrap_advisory_forensics_caution():
    result = wrap_advisory(
        "Check logs.",
        provider="ollama",
        include_forensics_caution=True,
    )
    assert "forensics" in result.caution.lower()
    assert result.ai_generated is True
    assert result.confidence == "medium"


@pytest.mark.asyncio
async def test_generate_advisory_fallback_when_ollama_unavailable(monkeypatch):
    async def unavailable() -> bool:
        return False

    monkeypatch.setattr("secops.llm.engine.ollama_available", unavailable)
    result = await generate_advisory("system", "how to enable filevault encryption")
    assert result.provider == "rules"
    assert result.ai_generated is False
    assert result.text
    assert STANDARD_CAUTION in result.caution
