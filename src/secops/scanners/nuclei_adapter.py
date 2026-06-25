"""Nuclei CLI adapter — on-demand vulnerability/threat scanning."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

NUCLEI_INSTALL_HINT = "https://github.com/projectdiscovery/nuclei#install"


def nuclei_available() -> bool:
    return shutil.which("nuclei") is not None


def run_nuclei_scan(
    target: str,
    *,
    templates: str | None = None,
    severity: str = "medium,high,critical",
    timeout: int = 120,
) -> dict:
    """Run nuclei against a target URL or host. Returns parsed findings."""
    if not nuclei_available():
        return {
            "available": False,
            "install_instructions": NUCLEI_INSTALL_HINT,
            "findings": [],
        }

    cmd = [
        "nuclei",
        "-target",
        target,
        "-severity",
        severity,
        "-jsonl",
        "-silent",
    ]
    if templates:
        cmd.extend(["-t", templates])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"available": True, "success": False, "error": str(exc), "findings": []}

    findings = parse_nuclei_jsonl(proc.stdout)
    return {
        "available": True,
        "success": proc.returncode in (0, 1),
        "returncode": proc.returncode,
        "findings": findings,
        "summary": f"{len(findings)} finding(s)",
    }


def parse_nuclei_jsonl(output: str) -> list[dict]:
    findings: list[dict] = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(entry, dict):
            findings.append(
                {
                    "template_id": entry.get("template-id") or entry.get("templateID"),
                    "name": entry.get("info", {}).get("name"),
                    "severity": entry.get("info", {}).get("severity"),
                    "matched_at": entry.get("matched-at") or entry.get("host"),
                    "type": entry.get("type"),
                }
            )
    return findings


def load_local_templates(path: str | Path) -> list[str]:
    """Return template IDs from a local YAML directory listing (offline reference)."""
    root = Path(path)
    if not root.is_dir():
        return []
    return sorted(p.stem for p in root.glob("*.yaml"))
