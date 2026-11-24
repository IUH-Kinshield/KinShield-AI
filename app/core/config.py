from dataclasses import dataclass
import os
from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    port: int
    anthropic_api_key: str
    anthropic_model: str
    anthropic_vision_model: str
    anthropic_base_url: str
    tts_voice: str
    prompt_reload: bool
    qdrant_url: str
    qdrant_api_key: str
    qdrant_collection: str
    embedding_provider: str
    embedding_model: str
    embedding_api_key: str
    embedding_base_url: str

    @property
    def claude_configured(self) -> bool:
        return bool(
            self.anthropic_api_key
            and not self.anthropic_api_key.startswith("sk-ant-your_")
        )


def get_settings() -> Settings:
    api_key = (
        os.getenv("ANTHROPIC_API_KEY", "").strip()
        or os.getenv("CLAUDE_API_KEY", "").strip()
    )
    text_model = os.getenv("ANTHROPIC_MODEL", "").strip() or "claude-haiku-5-5"
    vision_model = (
        os.getenv("ANTHROPIC_VISION_MODEL", "").strip()
        or os.getenv("ANTHROPIC_MODEL", "").strip()
        or "claude-sonnet-5-5"
    )
    return Settings(
        port=int(os.getenv("PORT", "8000")),
        anthropic_api_key=api_key,
        anthropic_model=text_model,
        anthropic_vision_model=vision_model,
        anthropic_base_url=(
            os.getenv("ANTHROPIC_BASE_URL", "https://api.anthropic.com")
            .strip()
            .rstrip("/")
        ),
        tts_voice=os.getenv("TTS_VOICE", "vi-VN-HoaiMyNeural").strip(),
        prompt_reload=os.getenv("PROMPT_RELOAD", "").lower() in {"1", "true", "yes"},
        qdrant_url=os.getenv("QDRANT_URL", "").strip(),
        qdrant_api_key=os.getenv("QDRANT_API_KEY", "").strip(),
        qdrant_collection=os.getenv("QDRANT_COLLECTION", "vn_scam_patterns").strip(),
        embedding_provider=os.getenv("EMBEDDING_PROVIDER", "auto").strip().lower(),
        embedding_model=os.getenv(
            "EMBEDDING_MODEL", "intfloat/multilingual-e5-small"
        ).strip(),
        embedding_api_key=os.getenv("EMBEDDING_API_KEY", "").strip(),
        embedding_base_url=os.getenv("EMBEDDING_BASE_URL", "").strip().rstrip("/"),
    )
