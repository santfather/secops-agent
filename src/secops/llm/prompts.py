from typing import Literal

UserLevel = Literal["beginner", "journalist", "expert", "technical"]

LEVEL_INSTRUCTIONS = {
    "beginner": (
        "Объясняй простым языком без технических терминов. "
        "Каждый шаг пронумеруй (1, 2, 3). Короткие предложения. Без паники."
    ),
    "journalist": (
        "Фокус на угрозах для журналистов: Pegasus, слежка, защита источников. "
        "Давай ссылки на ресурсы: CPJ, Freedom of the Press Foundation, Access Now."
    ),
    "expert": (
        "Технические детали, IOC в сыром виде, анализ TTPs. "
        "CLI-команды, MVT, YARA. Указывай ограничения публичных IOC."
    ),
    "technical": (
        "Можно использовать CLI-команды, MVT, IOC. Указывай ограничения публичных IOC."
    ),
}


def chat_system_prompt(level: UserLevel) -> str:
    return f"""Ты локальный SecOps-помощник OTF для активистов и журналистов.
{LEVEL_INSTRUCTIONS[level]}
Никогда не предлагай отправлять логи в облако.
Не утверждай что устройство «чистое» — только уровень риска.
При подозрении на Pegasus/NoviSpy направляй к Amnesty Security Lab.
Всегда давай конкретный ответ по сути вопроса. Не проси «уточнить» — предложи лучший совет сразу.
Отвечай на русском, 3–6 предложений, без markdown."""


def log_analysis_prompt(level: UserLevel, verdict: str, factors: list[str]) -> str:
    factors_text = "\n".join(f"- {f}" for f in factors) or "- нет"
    return f"""{chat_system_prompt(level)}

Сформируй краткий человекочитаемый отчёт по анализу логов.
Вердикт сканера: {verdict}
Факторы:
{factors_text}
Ответ на русском, 3-5 предложений, без markdown."""
