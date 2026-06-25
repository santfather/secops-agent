import json
from pathlib import Path
from unittest.mock import patch

import pytest

from secops.scanners.mvt_adapter import mvt_available, parse_mvt_output, run_mvt_check


def test_parse_mvt_output(tmp_path):
    report = tmp_path / "detection.json"
    report.write_text(json.dumps({"matched_ioc": "test.ioc", "severity": "high"}))
    timeline = tmp_path / "timeline.json"
    timeline.write_text(json.dumps([{"event": "login", "timestamp": "2025-01-01"}]))
    result = parse_mvt_output(str(tmp_path))
    assert result["summary"]
    assert len(result["detections"]) >= 1


@patch("secops.scanners.mvt_adapter.mvt_available", return_value=False)
def test_mvt_not_installed(_mock):
    result = run_mvt_check("/tmp/backup")
    assert result["available"] is False
    assert "install" in result["install_instructions"].lower()


@pytest.mark.skipif(not mvt_available(), reason="MVT not installed")
def test_mvt_available_reports_true_when_installed():
    assert mvt_available() is True
