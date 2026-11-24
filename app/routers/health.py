from typing import Dict
from fastapi import APIRouter

from app.core.config import get_settings
from app.core.prompt_loader import load_prompt

router = APIRouter(tags=["health"])


@router.get("/health")
async def health() -> Dict[str, object]:
    settings = get_settings()
    call_spec = load_prompt("call_analysis")
    xray_spec = load_prompt("xray_agents")
    return {
        "service": "kinshield-ai",
        "status": "ok",
        "active_provider": "claude" if settings.claude_configured else "heuristic-fallback",
        "claude_configured": settings.claude_configured,
        "text_model": settings.anthropic_model,
        "vision_model": settings.anthropic_vision_model,
        "prompts": {
            call_spec.name: call_spec.version,
            xray_spec.name: xray_spec.version,
        },
    }
