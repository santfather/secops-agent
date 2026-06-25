import json
from unittest.mock import patch

from secops.scanners.nuclei_adapter import (
    nuclei_available,
    parse_nuclei_jsonl,
    run_nuclei_scan,
)


def test_parse_nuclei_jsonl():
    line = json.dumps(
        {
            "template-id": "phishing-test",
            "info": {"name": "Phish", "severity": "high"},
            "matched-at": "https://evil.example",
            "type": "http",
        }
    )
    findings = parse_nuclei_jsonl(line + "\n\n")
    assert len(findings) == 1
    assert findings[0]["template_id"] == "phishing-test"
    assert findings[0]["severity"] == "high"


@patch("secops.scanners.nuclei_adapter.nuclei_available", return_value=False)
def test_nuclei_not_installed(_mock):
    result = run_nuclei_scan("https://example.com")
    assert result["available"] is False
    assert result["findings"] == []


@patch("secops.scanners.nuclei_adapter.nuclei_available", return_value=True)
@patch("secops.scanners.nuclei_adapter.subprocess.run")
def test_nuclei_scan_parses_output(mock_run, _avail):
    mock_run.return_value.returncode = 0
    mock_run.return_value.stdout = json.dumps(
        {"template-id": "t1", "info": {"name": "n", "severity": "low"}, "host": "h"}
    )
    result = run_nuclei_scan("https://example.com")
    assert result["available"] is True
    assert result["success"] is True
    assert len(result["findings"]) == 1


def test_nuclei_available_is_bool():
    assert isinstance(nuclei_available(), bool)
