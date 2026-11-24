from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class XRayRequest(BaseModel):
    text: Optional[str] = None
    url: Optional[str] = None
    image_base64: Optional[str] = None
    image_mime: Optional[str] = None
    tier1_signals: Optional[Dict[str, Any]] = None


class AgentFinding(BaseModel):
    agent: str
    status: str  # AN TOÀN | CẢNH BÁO | NGUY HIỂM | LOCKDOWN
    score: int = Field(ge=0, le=100)
    detail: str


class XRayAnalysisResponse(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    level: str  # SAFE | WARN | BLOCK | LOCKDOWN
    scam_category: str
    verdict: str
    elderly_voice_script: str
    recommended_actions: List[str] = Field(default_factory=list)
    findings: List[AgentFinding] = Field(default_factory=list)
    forensics: Optional[Dict[str, Any]] = None
    matched_patterns: List[Dict[str, Any]] = Field(default_factory=list)
    engine: str = "heuristic-fallback"
