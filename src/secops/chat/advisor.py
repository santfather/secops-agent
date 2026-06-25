from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from secops.core.config import PLAYBOOKS_DIR
from secops.core.privacy import LOCAL_ONLY_DISCLAIMER
from secops.llm.engine import generate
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
    reply, provider = await generate(system, message)
    playbook = load_playbook(level)
    return {
        "reply": reply,
        "provider": provider,
        "level": level,
        "playbook": playbook,
        "disclaimer": LOCAL_ONLY_DISCLAIMER,
    }
