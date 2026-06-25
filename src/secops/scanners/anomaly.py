from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from secops.parsers.base import LogEntry, ParsedLogs

Severity = Literal["low", "medium", "high"]


@dataclass
class Anomaly:
    line_number: int
    severity: Severity
    category: str
    description: str
    evidence: str
    score_delta: int


@dataclass
class ThreatReport:
    threat_score: int
    level: Literal["low", "medium", "high", "critical"]
    ioc_matches: int
    anomaly_count: int
    anomalies: list[Anomaly] = field(default_factory=list)
    factors: list[str] = field(default_factory=list)
    verdict: str = ""
    recommendations: list[str] = field(default_factory=list)


PATTERNS: list[tuple[str, Severity, str, int, re.Pattern[str]]] = [
    (
        "suspicious_outbound",
        "medium",
        "Неизвестный исходящий процесс",
        12,
        re.compile(r"unknown process|outbound.*:443|suspicious.*connect", re.I),
    ),
    (
        "unusual_file_access",
        "medium",
        "Необычный доступ к файлам",
        10,
        re.compile(r"unusual file access|/private/var/mobile|keychain", re.I),
    ),
    (
        "usb_anomaly",
        "low",
        "Подозрительное USB-устройство",
        8,
        re.compile(r"IOUSBDevice|VID:PID|usb enumeration", re.I),
    ),
    (
        "pegasus_ioc",
        "high",
        "Возможное совпадение с IOC spyware",
        25,
        re.compile(r"processmigration|bh|frida|lockdownd abuse|nso", re.I),
    ),
    (
        "privilege_escalation",
        "high",
        "Признаки повышения привилегий",
        20,
        re.compile(r"sudo.*fail|privilege escalation|setuid", re.I),
    ),
    (
        "dns_exfil",
        "medium",
        "Подозрительный DNS-трафик",
        10,
        re.compile(r"dns.*tunnel|high entropy.*dns|dga", re.I),
    ),
]


def scan_logs(parsed: ParsedLogs) -> ThreatReport:
    anomalies: list[Anomaly] = []
    score = 5

    for entry in parsed.entries:
        text = entry.raw
        for cat, severity, desc, delta, pattern in PATTERNS:
            if pattern.search(text):
                anomalies.append(
                    Anomaly(
                        line_number=entry.line_number,
                        severity=severity,
                        category=cat,
                        description=desc,
                        evidence=text[:200],
                        score_delta=delta,
                    )
                )
                score += delta

    ioc_matches = sum(1 for a in anomalies if a.category == "pegasus_ioc")
    score = min(100, score)

    if score >= 70:
        level = "critical"
    elif score >= 45:
        level = "high"
    elif score >= 25:
        level = "medium"
    else:
        level = "low"

    factors = [f"{a.description} (строка {a.line_number})" for a in anomalies[:5]]
    recommendations = _recommendations(level, anomalies)

    verdict = _build_verdict(level, len(anomalies), ioc_matches)

    return ThreatReport(
        threat_score=score,
        level=level,
        ioc_matches=ioc_matches,
        anomaly_count=len(anomalies),
        anomalies=anomalies,
        factors=factors,
        verdict=verdict,
        recommendations=recommendations,
    )


def _build_verdict(level: str, count: int, ioc: int) -> str:
    if ioc > 0:
        return (
            f"Обнаружено {count} аномалий, включая {ioc} возможных IOC. "
            "Требуется профессиональная форензика (MVT)."
        )
    if count == 0:
        return "Явных аномалий в предоставленных логах не найдено. Это не гарантирует отсутствие компрометации."
    return f"Обнаружено {count} предупреждений. Уровень риска: {level}."


def _recommendations(level: str, anomalies: list[Anomaly]) -> list[str]:
    recs = [
        "Включите полное дисковое шифрование (FileVault/BitLocker).",
        "Используйте Signal для чувствительной переписки.",
    ]
    if any(a.category == "pegasus_ioc" for a in anomalies):
        recs.insert(0, "Срочно: обратитесь в Amnesty Security Lab или Access Now Digital Security Helpline.")
        recs.append("Запустите MVT: mvt-ios check-backup или mvt-android check-androidqf.")
    elif level in ("high", "critical"):
        recs.append("Соберите форензический бэкап и проанализируйте через MVT.")
    if any(a.category == "suspicious_outbound" for a in anomalies):
        recs.append("Проверьте исходящие соединения и список установленных профилей/VPN.")
    return recs
