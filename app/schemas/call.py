from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, model_validator


class CallChunkRequest(BaseModel):
    room_id: str
    transcript_chunk: str
    history: List[str] = Field(default_factory=list)


class PsychVectors(BaseModel):
    authority: int = Field(ge=0, le=100)
    urgency: int = Field(ge=0, le=100)
    fear: int = Field(ge=0, le=100)
    isolation: int = Field(ge=0, le=100)
    greed: int = Field(ge=0, le=100)
    financial: int = Field(ge=0, le=100)


class CallAnalysisResponse(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    level: str  # SAFE | WARN | BLOCK | LOCKDOWN
    kill_chain_stage: int = Field(ge=0, le=4)
    kill_chain_label: str
    psych_vectors: PsychVectors
    detected_tactics: List[str] = Field(default_factory=list)
    counter_question: Optional[str] = None
    voice_warning_script: Optional[str] = None
    voice_warning: Optional[str] = None
    matched_patterns: List[Dict[str, Any]] = Field(default_factory=list)
    engine: str = "heuristic-fallback"

    @model_validator(mode="after")
    def sync_voice_warning_fields(self) -> "CallAnalysisResponse":
        script = self.voice_warning_script or self.voice_warning
        self.voice_warning_script = script
        self.voice_warning = script
        return self
