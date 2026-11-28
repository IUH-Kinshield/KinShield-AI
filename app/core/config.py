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
    cf_aig_token: str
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
        has_anthropic_key = bool(
            self.anthropic_api_key
            and not self.anthropic_api_key.startswith("sk-ant-your_")
        )
        has_cloudflare_unified = bool(
            self.cf_aig_token and "cloudflare.com" in self.anthropic_base_url
        )
        return has_anthropic_key or has_cloudflare_unified


def _clean_env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip().strip('"').strip("'").strip()


def get_settings() -> Settings:
    api_key = _clean_env("ANTHROPIC_API_KEY") or _clean_env("CLAUDE_API_KEY")
    cf_aig_token = _clean_env("CF_AIG_TOKEN") or _clean_env(
        "CLOUDFLARE_AI_GATEWAY_TOKEN"
    )
    text_model = _clean_env("ANTHROPIC_MODEL") or "claude-haiku-4-5-20251001"
    vision_model = (
        _clean_env("ANTHROPIC_VISION_MODEL")
        or _clean_env("ANTHROPIC_MODEL")
        or "claude-sonnet-4-5-20250929"
    )
    base_url = _clean_env("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/")
    if base_url.endswith("/v1/messages"):
        base_url = base_url[:-12].rstrip("/")
    elif base_url.endswith("/v1"):
        base_url = base_url[:-3].rstrip("/")
    return Settings(
        port=int(_clean_env("PORT", "8000") or "8000"),
        anthropic_api_key=api_key,
        anthropic_model=text_model,
        anthropic_vision_model=vision_model,
        anthropic_base_url=base_url or "https://api.anthropic.com",
        cf_aig_token=cf_aig_token,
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
