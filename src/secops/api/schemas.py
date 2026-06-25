from typing import Literal

from pydantic import BaseModel, Field


class StructuredVerdict(BaseModel):
    verdict: str
    confidence: float = Field(ge=0.0, le=1.0)
    risk_level: Literal["low", "medium", "high", "critical"]
    source_lines: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    disclaimer: str


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    level: Literal["beginner", "journalist", "expert", "technical"] = "beginner"


class ChatResponse(BaseModel):
    reply: str
    provider: str
    confidence: str
    ai_generated: bool
    caution: str
    level: str
    disclaimer: str


class LogAnalyzeRequest(BaseModel):
    text: str | None = None
    source: Literal["text", "system", "sample"] = "text"
    level: Literal["beginner", "journalist", "technical"] = "beginner"


class AnomalyOut(BaseModel):
    line_number: int
    severity: str
    category: str
    description: str
    evidence: str


class LogAnalyzeResponse(BaseModel):
    threat_score: int
    level: str
    ioc_matches: int
    anomaly_count: int
    anomalies: list[AnomalyOut]
    verdict: str
    summary: str
    recommendations: list[str]
    provider: str
    confidence: str
    ai_generated: bool
    caution: str
    disclaimer: str
    log_preview: str
    platform: str
