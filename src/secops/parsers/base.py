from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

Platform = Literal["macos", "linux", "windows", "generic"]


@dataclass
class LogEntry:
    raw: str
    line_number: int
    timestamp: str | None = None
    process: str | None = None
    message: str | None = None


@dataclass
class ParsedLogs:
    platform: Platform
    source: str
    entries: list[LogEntry] = field(default_factory=list)
    line_count: int = 0


def detect_log_platform(text: str) -> Platform:
    if re.search(r"^TimeCreated\s*:", text, re.MULTILINE) or re.search(
        r"^EventId\s*:", text, re.MULTILINE
    ):
        return "windows"
    if re.search(r"^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+systemd\[", text, re.MULTILINE):
        return "linux"
    if re.search(r"^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+\[\d+\]:", text, re.MULTILINE):
        return "macos"
    return "generic"


def parse_text_lines(text: str, platform: Platform = "generic") -> ParsedLogs:
    if platform == "generic":
        platform = detect_log_platform(text)
    if platform == "windows":
        from secops.parsers.windows import parse_windows_eventlog

        return parse_windows_eventlog(text)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    entries: list[LogEntry] = []
    ts_re = re.compile(
        r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    )
    for i, raw in enumerate(lines, start=1):
        ts_match = ts_re.search(raw)
        entries.append(
            LogEntry(
                raw=raw,
                line_number=i,
                timestamp=ts_match.group(1) if ts_match else None,
                message=raw,
            )
        )
    return ParsedLogs(platform=platform, source="text", entries=entries, line_count=len(entries))
