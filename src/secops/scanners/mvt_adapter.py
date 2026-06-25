from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

MVT_OUTPUT_HINT = "pip install mvt"


def mvt_available() -> bool:
    return shutil.which("mvt-ios") is not None or shutil.which("mvt-android") is not None


def run_mvt_check(backup_path: str, *, platform: str = "ios") -> dict:
    if not mvt_available():
        return {
            "available": False,
            "install_instructions": MVT_OUTPUT_HINT,
        }
    cmd = "mvt-ios" if platform == "ios" else "mvt-android"
    out_dir = Path("/tmp") / f"mvt_out_{Path(backup_path).name}"
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(
            [cmd, "check-backup", "--output", str(out_dir), backup_path],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"available": True, "success": False, "error": str(exc)}
    parsed = parse_mvt_output(str(out_dir))
    parsed["available"] = True
    parsed["success"] = True
    parsed["output_dir"] = str(out_dir)
    return parsed


def parse_mvt_output(output_dir: str) -> dict:
    root = Path(output_dir)
    ioc_matches: list[dict] = []
    detections: list[dict] = []
    timeline: list[dict] = []

    for path in sorted(root.rglob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        if isinstance(data, list):
            for entry in data:
                if isinstance(entry, dict):
                    if "matched_ioc" in entry or "ioc" in entry:
                        ioc_matches.append(entry)
                    elif "event" in entry or "timestamp" in entry:
                        timeline.append(entry)
                    else:
                        detections.append(entry)
        elif isinstance(data, dict):
            detections.append(data)

    summary = f"{len(detections)} detections, {len(ioc_matches)} IOC matches"
    return {
        "ioc_matches": ioc_matches,
        "detections": detections,
        "timeline": timeline,
        "summary": summary,
    }
