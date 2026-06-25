from __future__ import annotations

import platform
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from secops.api.schemas import (
    AnomalyOut,
    ChatRequest,
    ChatResponse,
    LogAnalyzeRequest,
    LogAnalyzeResponse,
)
from secops.chat.advisor import chat
from secops.core.privacy import LOCAL_ONLY_DISCLAIMER, MVT_DISCLAIMER, panic_wipe
from secops.llm.engine import generate_advisory, ollama_available
from secops.llm.prompts import log_analysis_prompt
from secops.parsers.base import parse_text_lines
from secops.parsers.linux import capture_journal
from secops.parsers.macos import capture_system_log, sample_log_text
from secops.scanners.anomaly import scan_logs
from secops.scanners.mvt_adapter import mvt_available, run_mvt_check

try:
    from otf_common.health import build_health_response
except ImportError:
    build_health_response = None  # type: ignore[misc, assignment]

PROJECT_ROOT = Path(__file__).resolve().parents[3]
PROTOTYPE_DIR = PROJECT_ROOT / "prototype"
SHARED_DIR = PROJECT_ROOT.parent / "shared"

app = FastAPI(title="SecOps Agent", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health():
    ollama = await ollama_available()
    extra = {"platform": platform.system(), "ollama": ollama, "mvt_available": mvt_available()}
    if build_health_response is not None:
        return build_health_response(ollama_available=ollama, extra=extra)
    return {"status": "ok", "local_only": True, **extra}


@app.post("/api/chat", response_model=ChatResponse)
async def api_chat(req: ChatRequest):
    result = await chat(req.message, req.level)
    return ChatResponse(
        reply=result["reply"],
        provider=result["provider"],
        confidence=result["confidence"],
        ai_generated=result["ai_generated"],
        caution=result["caution"],
        level=result["level"],
        disclaimer=result["disclaimer"],
    )


@app.post("/api/panic")
async def api_panic():
    return panic_wipe()


@app.post("/api/mvt/analyze")
async def api_mvt_analyze(body: dict):
    backup_path = body.get("backup_path", "")
    platform = body.get("platform", "ios")
    if platform not in ("ios", "android"):
        raise HTTPException(status_code=422, detail="platform must be ios or android")
    return run_mvt_check(backup_path, platform=platform)


@app.get("/api/mvt/status")
async def api_mvt_status():
    return {"available": mvt_available(), "install_instructions": "pip install mvt"}


@app.post("/api/logs/analyze", response_model=LogAnalyzeResponse)
async def analyze_logs(req: LogAnalyzeRequest):
    if req.source == "sample":
        text = sample_log_text()
        parsed = parse_text_lines(text, platform="macos")
        parsed.source = "sample"
    elif req.source == "system":
        sys = platform.system()
        if sys == "Darwin":
            parsed = capture_system_log()
        elif sys == "Linux":
            parsed = capture_journal()
        else:
            parsed = parse_text_lines(req.text or sample_log_text())
    else:
        parsed = parse_text_lines(req.text or "", platform="generic")

    report = scan_logs(parsed)
    advisory = await generate_advisory(
        log_analysis_prompt(req.level, report.verdict, report.factors),
        "Сформируй итоговый отчёт для пользователя.",
        include_forensics_caution=True,
    )

    preview_lines = [e.raw for e in parsed.entries[:15]]
    return LogAnalyzeResponse(
        threat_score=report.threat_score,
        level=report.level,
        ioc_matches=report.ioc_matches,
        anomaly_count=report.anomaly_count,
        anomalies=[
            AnomalyOut(
                line_number=a.line_number,
                severity=a.severity,
                category=a.category,
                description=a.description,
                evidence=a.evidence,
            )
            for a in report.anomalies
        ],
        verdict=report.verdict,
        summary=advisory.text,
        recommendations=report.recommendations,
        provider=advisory.provider,
        confidence=advisory.confidence,
        ai_generated=advisory.ai_generated,
        caution=advisory.caution,
        disclaimer=f"{LOCAL_ONLY_DISCLAIMER} {MVT_DISCLAIMER} {advisory.caution}",
        log_preview="\n".join(preview_lines),
        platform=parsed.platform,
    )


@app.get("/api/logs/sample")
async def sample_logs():
    return {"text": sample_log_text(), "platform": "macos"}


@app.get("/favicon.ico", include_in_schema=False)
async def favicon() -> FileResponse:
    return FileResponse(SHARED_DIR / "favicons" / "secops.svg", media_type="image/svg+xml")


if SHARED_DIR.is_dir():
    app.mount("/shared", StaticFiles(directory=str(SHARED_DIR)), name="shared")

if PROTOTYPE_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(PROTOTYPE_DIR), html=True), name="ui")
