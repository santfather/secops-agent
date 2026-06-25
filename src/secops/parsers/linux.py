from __future__ import annotations

import platform
import subprocess

from secops.parsers.base import ParsedLogs, parse_text_lines


def capture_journal(last: str = "1 hour ago", limit: int = 200) -> ParsedLogs:
    if platform.system() != "Linux":
        return parse_text_lines("", platform="linux")

    try:
        result = subprocess.run(
            ["journalctl", "--since", last, "--no-pager", "-n", str(limit)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        parsed = parse_text_lines(result.stdout, platform="linux")
        parsed.source = "journalctl"
        return parsed
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return parse_text_lines("", platform="linux")
