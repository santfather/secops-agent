from __future__ import annotations

import re

from secops.parsers.base import LogEntry, ParsedLogs

_TIME_CREATED = re.compile(r"^TimeCreated\s*:\s*(.+)$", re.MULTILINE)
_EVENT_ID = re.compile(r"^(?:EventId|Id)\s*:\s*(\d+)$", re.MULTILINE)
_LEVEL = re.compile(r"^LevelDisplayName\s*:\s*(.+)$", re.MULTILINE)
_MESSAGE = re.compile(r"^Message\s*:\s*(.+)$", re.MULTILINE | re.DOTALL)
_PROCESS = re.compile(r"^(?:ProcessName|ProviderName)\s*:\s*(.+)$", re.MULTILINE)


def parse_windows_eventlog(text: str) -> ParsedLogs:
    """Parse Windows Event Log text export (Format-List style)."""
    entries: list[LogEntry] = []
    blocks = re.split(r"\n\s*\n", text.strip())
    for block in blocks:
        if not block.strip():
            continue
        time_m = _TIME_CREATED.search(block)
        id_m = _EVENT_ID.search(block)
        level_m = _LEVEL.search(block)
        msg_m = _MESSAGE.search(block)
        proc_m = _PROCESS.search(block)
        if not (time_m or id_m or msg_m):
            continue
        message = (msg_m.group(1).strip() if msg_m else block.strip())[:500]
        entries.append(
            LogEntry(
                raw=block.strip(),
                line_number=len(entries) + 1,
                timestamp=time_m.group(1).strip() if time_m else None,
                process=proc_m.group(1).strip() if proc_m else "Windows",
                message=message,
            )
        )
    return ParsedLogs(platform="windows", entries=entries, source="windows_eventlog")
