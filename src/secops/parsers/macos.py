from __future__ import annotations

import platform
import subprocess

from secops.parsers.base import ParsedLogs, parse_text_lines


def capture_system_log(last: str = "1h", limit: int = 200) -> ParsedLogs:
    if platform.system() != "Darwin":
        return parse_text_lines("", platform="macos")

    try:
        result = subprocess.run(
            ["log", "show", "--last", last, "--style", "compact"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        text = "\n".join(result.stdout.splitlines()[:limit])
        parsed = parse_text_lines(text, platform="macos")
        parsed.source = "log show"
        return parsed
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return parse_text_lines("", platform="macos")


def sample_log_text() -> str:
    return """2026-06-08 10:12:01 com.apple.network connection established
2026-06-08 10:12:03 unknown process outbound :443 → 185.12.44.1
2026-06-08 10:15:22 backupd encrypted volume OK
2026-06-08 10:18:44 mdworker unusual file access /private/var/mobile
2026-06-08 10:22:01 wifi association trusted network
2026-06-08 10:25:33 kernel IOUSBDevice enumeration suspicious VID:PID
2026-06-08 10:30:00 loginwindow user session active"""
