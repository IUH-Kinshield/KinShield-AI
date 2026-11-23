import os
from typing import Dict, List, Optional
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.gemini_engine import CallAnalysisPayload, analyze_call_with_gemini
from app.tts_service import DEFAULT_VOICE, synthesize_vietnamese_speech

load_dotenv()

app = FastAPI(
    title="KinShield AI Service",
    description="Multi-Agent Scam Detection, Psychological Kill-Chain & Vietnamese TTS Engine",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class XRayRequest(BaseModel):
    text: Optional[str] = None
    url: Optional[str] = None
    image_base64: Optional[str] = None


class AgentFinding(BaseModel):
    agent: str
    status: str
    score: int = Field(ge=0, le=100)
    detail: str


class XRayResponse(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    level: str  # SAFE | WARN | BLOCK | LOCKDOWN
    verdict: str
    elderly_voice_script: str
    findings: List[AgentFinding]


class CallChunkRequest(BaseModel):
    room_id: str
    transcript_chunk: str
    history: List[str] = Field(default_factory=list)


class TTSRequest(BaseModel):
    text: str
    voice: str = DEFAULT_VOICE


@app.get("/health")
async def health() -> Dict[str, object]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_ready = bool(api_key and api_key != "your_gemini_api_key_here")
    return {
        "service": "kinshield-ai",
        "status": "ok",
        "gemini_configured": gemini_ready,
        "model": os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
    }


@app.post("/ai/xray", response_model=XRayResponse)
async def analyze_xray(req: XRayRequest):
    content = f"{req.text or ''} {req.url or ''}".lower()
    has_apk = ".apk" in content or "vneid" in content
    has_otp = any(k in content for k in ["otp", "mật khẩu", "mat khau", "6 số", "6 so"])
    has_bad_tld = any(k in content for k in [".top", ".xyz", ".vip", "m0mo"])

    score = min(99, 15 + (35 if has_apk else 0) + (35 if has_otp else 0) + (30 if has_bad_tld else 0))
    level = "LOCKDOWN" if score >= 90 else "BLOCK" if score >= 75 else "WARN" if score >= 50 else "SAFE"

    return XRayResponse(
        risk_score=score,
        level=level,
        verdict="Phát hiện dấu hiệu lừa đảo nguy hiểm" if score >= 75 else "Cần xác minh thêm" if score >= 50 else "Chưa phát hiện dấu hiệu bất thường",
        elderly_voice_script=(
            "Cô chú dừng lại một chút nhé. Nội dung này có dấu hiệu lừa đảo, cô chú đừng bấm link lạ và đừng đưa mã OTP cho ai."
            if score >= 75
            else "Nội dung hiện chưa thấy nguy hiểm rõ rệt, nhưng cô chú vẫn nên kiểm tra lại người gửi trước khi chuyển tiền."
        ),
        findings=[
            AgentFinding(
                agent="Intake & Entity Agent",
                status="NGUY HIỂM" if (has_apk or has_otp) else "ỔN ĐỊNH",
                score=92 if (has_apk or has_otp) else 15,
                detail="Phát hiện yêu cầu nhạy cảm (OTP / file .apk)." if (has_apk or has_otp) else "Không phát hiện yêu cầu OTP hay file cài đặt lạ.",
            ),
            AgentFinding(
                agent="Domain & Link Forensics Agent",
                status="NGUY HIỂM" if has_bad_tld else "ỔN ĐỊNH",
                score=95 if has_bad_tld else 15,
                detail="Phát hiện tên miền rủi ro cao hoặc dấu hiệu giả mạo ký tự." if has_bad_tld else "Chưa phát hiện tên miền giả mạo rõ ràng.",
            ),
        ],
    )


@app.post("/ai/call-chunk", response_model=CallAnalysisPayload)
async def analyze_call_chunk(req: CallChunkRequest):
    return await analyze_call_with_gemini(req.transcript_chunk, req.history)


@app.post("/ai/tts")
async def synthesize_tts(req: TTSRequest):
    if not req.text.strip():
        raise HTTPException(status_code=400, detail="Text must not be empty")
    try:
        audio = await synthesize_vietnamese_speech(req.text, req.voice)
        return Response(content=audio, media_type="audio/mpeg")
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"TTS unavailable: {exc}")
