from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import httpx

from secops.core.config import OLLAMA_BASE_URL, OLLAMA_MODEL, OLLAMA_TIMEOUT
from secops.llm.llm_safety import AdvisoryResult, wrap_advisory

try:
    _COMMON = Path(__file__).resolve().parents[4] / "shared" / "otf_common" / "src"
    if _COMMON.is_dir() and str(_COMMON) not in sys.path:
        sys.path.insert(0, str(_COMMON))
    from otf_common.ollama_models import resolve_ollama_model
except ImportError:

    def resolve_ollama_model(  # type: ignore[misc]
        _base_url: str,
        preferred: str,
        _fallbacks: list[str] | None = None,
    ) -> tuple[str, list[str]]:
        return preferred, []

_STRUCTURED_SUFFIX = (
    "\n\nОтветь ТОЛЬКО валидным JSON без markdown:\n"
    '{"verdict":"...","confidence":0.0,"risk_level":"low|medium|high|critical",'
    '"source_lines":["..."],"recommendations":["..."],"disclaimer":"..."}'
)


async def ollama_available() -> bool:
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            r = await client.get(f"{OLLAMA_BASE_URL}/api/tags")
            return r.status_code == 200
    except httpx.HTTPError:
        return False


def _resolved_model() -> str:
    model, _ = resolve_ollama_model(OLLAMA_BASE_URL, OLLAMA_MODEL)
    return model


async def generate(system: str, user: str, *, structured: bool = False) -> tuple[str | dict, str]:
    """Returns (response_text or dict, provider)."""
    if not await ollama_available():
        text = _fallback(user)
        return (_structured_fallback(text) if structured else text), "rules"

    sys_prompt = system + (_STRUCTURED_SUFFIX if structured else "")
    payload = {
        "model": _resolved_model(),
        "messages": [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": user},
        ],
        "stream": False,
        "options": {"temperature": 0.3},
    }
    try:
        async with httpx.AsyncClient(timeout=OLLAMA_TIMEOUT) as client:
            r = await client.post(f"{OLLAMA_BASE_URL}/api/chat", json=payload)
            r.raise_for_status()
            content = r.json().get("message", {}).get("content", "")
            if content.strip():
                if structured:
                    parsed = _parse_structured(content)
                    return parsed, "ollama"
                return content.strip(), "ollama"
    except httpx.HTTPError:
        pass
    text = _fallback(user)
    return (_structured_fallback(text) if structured else text), "rules"


async def generate_advisory(
    system: str,
    user: str,
    *,
    structured: bool = False,
    include_forensics_caution: bool = False,
) -> AdvisoryResult:
    """Route model or rule-based output through the shared advisory safeguard layer."""
    raw, provider = await generate(system, user, structured=structured)
    if structured and isinstance(raw, dict):
        text = str(raw.get("verdict", ""))
    else:
        text = str(raw)
    return wrap_advisory(
        text,
        provider=provider,
        include_forensics_caution=include_forensics_caution,
    )


def _parse_structured(content: str) -> dict:
    match = re.search(r"\{.*\}", content, re.DOTALL)
    if match:
        try:
            data = json.loads(match.group(0))
            if isinstance(data, dict) and "verdict" in data:
                return data
        except json.JSONDecodeError:
            pass
    return _structured_fallback(content)


def _structured_fallback(text: str) -> dict:
    return {
        "verdict": text[:200],
        "confidence": 0.5,
        "risk_level": "medium",
        "source_lines": [],
        "recommendations": [text[:300]],
        "disclaimer": "Rule-based fallback — Ollama unavailable",
    }


def _fallback(user: str) -> str:
    lower = user.lower()
    rules: list[tuple[tuple[str, ...], str]] = [
        (("шифр", "encrypt", "filevault", "bitlocker", "luks"), (
            "На Mac: Системные настройки → Конфиденциальность → FileVault → Включить. "
            "На Windows: Параметры → Конфиденциальность → Шифрование устройства. "
            "На Linux: LUKS при установке или cryptsetup."
        )),
        (("signal", "мессендж", "telegram", "whatsapp", "threema"), (
            "Для чувствительной переписки используйте Signal (signal.org): регистрационный PIN, "
            "блокировка экрана, отключите резервные копии в iCloud/Google. "
            "Telegram — только Secret Chats для E2E; обычные чаты не end-to-end."
        )),
        (("vpn", "tor", "прокси"), (
            "VPN: выбирайте проверенного провайдера без логов (Mullvad, Proton). "
            "Tor Browser — для анонимного веб-доступа. "
            "Бесплатные VPN часто монетизируют ваш трафик — избегайте."
        )),
        (("pegasus", "mvt", "spyware", "шпион", "стилер"), (
            "При подозрении на spyware: установите MVT (mvt.re), сделайте forensic backup, "
            "не перезагружайте устройство. Публичные IOC не покрывают zero-day — "
            "при серьёзном риске обратитесь в Amnesty Security Lab."
        )),
        (("лог", "log", "ioc", "анализ", "аномал"), (
            "Загрузите лог в блок «Системный лог» справа и нажмите «Анализировать». "
            "Система найдёт IOC, аномалии и threat score. "
            "Кнопка «Системный лог» подтягивает локальный unified log (macOS/Linux)."
        )),
        (("парол", "password", "2fa", "mfa", "фишинг"), (
            "Используйте менеджер паролей (Bitwarden, KeePass). Включите 2FA везде, где возможно. "
            "Не переходите по ссылкам из писем — вводите URL вручную. "
            "Для активистов — отдельные пароли и аккаунты для чувствительной работы."
        )),
        (("wifi", "wi-fi", "сеть", "router"), (
            "Дома: WPA3/WPA2, смените пароль роутера по умолчанию. "
            "В публичных сетях — только через VPN. "
            "Отключите авто-подключение к открытым Wi‑Fi."
        )),
        (("backup", "бэкап", "резерв"), (
            "Шифруйте резервные копии. iCloud/Google — отключите для Signal и чувствительных данных. "
            "Локальный зашифрованный бэкап надёжнее облака для расследований."
        )),
    ]
    for keywords, answer in rules:
        if any(word in lower for word in keywords):
            return answer + " Все ответы формируются локально."
    return (
        "Локальный SecOps-помощник. Я могу помочь с: шифрованием диска, мессенджерами (Signal), "
        "VPN/Tor, анализом логов (вкладка справа), проверкой на spyware (MVT), паролями и 2FA. "
        "Задайте конкретный вопрос — например «как включить FileVault» или «как проверить лог». "
        "Все ответы формируются локально."
    )
