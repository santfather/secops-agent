from secops.parsers.windows import parse_windows_eventlog


def test_parse_windows_eventlog():
    text = """
TimeCreated : 6/9/2025 12:34:56 PM
EventId : 4624
LevelDisplayName : Information
ProcessName : Microsoft-Windows-Security-Auditing
Message : An account was successfully logged on.

TimeCreated : 6/9/2025 12:35:01 PM
EventId : 4625
LevelDisplayName : Warning
ProcessName : Microsoft-Windows-Security-Auditing
Message : An account failed to log on.
"""
    parsed = parse_windows_eventlog(text)
    assert parsed.platform == "windows"
    assert len(parsed.entries) == 2
    assert parsed.entries[0].process == "Microsoft-Windows-Security-Auditing"
    assert "4624" in parsed.entries[0].raw or "logged on" in (parsed.entries[0].message or "")
