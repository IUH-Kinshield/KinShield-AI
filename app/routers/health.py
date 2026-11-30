from datetime import datetime, timezone
import time
from typing import Dict
from urllib.parse import urlparse
from fastapi import APIRouter

from app.core.config import get_settings
from app.core.prompt_loader import load_prompt
from app.providers.claude_client import get_last_claude_error
from app.rag.qdrant_store import get_scam_rag

# Health endpoint for monitoring & Dokploy auto-deploy verification.
router = APIRouter(tags=["health"])
_STARTED_AT = time.monotonic()


def _build_health_payload() -> Dict[str, object]:
    settings = get_settings()
    call_spec = load_prompt("call_analysis")
    xray_spec = load_prompt("xray_agents")
    return {
        "service": "kinshield-ai",
        "status": "ok",
        "uptime_sec": int(time.monotonic() - _STARTED_AT),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "active_provider": "claude" if settings.claude_configured else "heuristic-fallback",
        "claude_configured": settings.claude_configured,
        "cf_gateway_auth_configured": bool(settings.cf_aig_token),
        "anthropic_base_host": urlparse(settings.anthropic_base_url).netloc,
        "last_claude_error": get_last_claude_error(),
        "text_model": settings.anthropic_model,
        "vision_model": settings.anthropic_vision_model,
        "prompts": {
            call_spec.name: call_spec.version,
            xray_spec.name: xray_spec.version,
        },
        "rag": get_scam_rag().status(),
    }


@router.get("/")
@router.get("/health")
@router.get("/api/health")
async def health() -> Dict[str, object]:
    return _build_health_payload()
