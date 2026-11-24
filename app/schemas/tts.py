from pydantic import BaseModel
from app.core.config import get_settings


class TTSRequest(BaseModel):
    text: str
    voice: str = get_settings().tts_voice
