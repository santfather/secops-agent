from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from secops.core.config import PLAYBOOKS_DIR
from secops.core.privacy import LOCAL_ONLY_DISCLAIMER
from secops.llm.engine import generate_advisory
from secops.llm.prompts import UserLevel, chat_system_prompt

UserLevelType = Literal["beginner", "journalist", "technical"]


def load_playbook(level: UserLevelType) -> dict:
    path = PLAYBOOKS_DIR / f"{level}.json"
    if not path.exists():
        path = PLAYBOOKS_DIR / "beginner.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {"title": "Аудит", "steps": []}


async def chat(message: str, level: UserLevelType = "beginner") -> dict:
    system = chat_system_prompt(level)
    advisory = await generate_advisory(
        system,
        message,
        include_forensics_caution=True,
    )
    playbook = load_playbook(level)
    return {
        "reply": advisory.text,
        "provider": advisory.provider,
        "confidence": advisory.confidence,
        "ai_generated": advisory.ai_generated,
        "caution": advisory.caution,
        "level": level,
        "playbook": playbook,
        "disclaimer": f"{LOCAL_ONLY_DISCLAIMER} {advisory.caution}",
    }
