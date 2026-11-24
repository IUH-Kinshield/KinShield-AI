from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from app.providers.tts_provider import synthesize_vietnamese_speech
from app.schemas.tts import TTSRequest

router = APIRouter(prefix="/ai", tags=["tts"])


@router.post("/tts")
async def post_tts(req: TTSRequest) -> Response:
    if not req.text.strip():
        raise HTTPException(status_code=400, detail="Text must not be empty")
    try:
        audio = await synthesize_vietnamese_speech(req.text, req.voice)
        return Response(content=audio, media_type="audio/mpeg")
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"TTS unavailable: {exc}")
