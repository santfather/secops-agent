from secops.parsers.base import parse_text_lines
from secops.parsers.macos import sample_log_text
from secops.scanners.anomaly import scan_logs


def test_scan_finds_anomalies():
    parsed = parse_text_lines(sample_log_text(), platform="macos")
    report = scan_logs(parsed)
    assert report.anomaly_count >= 2
    assert report.threat_score >= 20


def test_clean_log_low_score():
    text = "2026-06-08 10:00:00 backupd encrypted volume OK\n2026-06-08 10:01:00 wifi trusted"
    parsed = parse_text_lines(text)
    report = scan_logs(parsed)
    assert report.threat_score < 30
