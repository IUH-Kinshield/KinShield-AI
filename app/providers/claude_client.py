import json
import re
from typing import Any, Dict, List, Optional
import httpx

from app.core.config import get_settings

SUPPORTED_IMAGE_MIMES = {"image/jpeg", "image/png", "image/gif", "image/webp"}


def extract_json_object(raw_text: str) -> Dict[str, Any]:
    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{[\s\S]*\})\s*```", cleaned)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    return json.loads(cleaned)


async def call_claude_json(
    prompt: str,
    system_prompt: str,
    image_base64: Optional[str] = None,
    image_mime: Optional[str] = None,
    max_tokens: int = 1200,
    timeout_sec: float = 12.0,
) -> Optional[tuple[Dict[str, Any], str]]:
    settings = get_settings()
    if not settings.claude_configured:
        return None

    model = (
        settings.anthropic_vision_model
        if image_base64
        else settings.anthropic_model
    )

    content_blocks: List[Dict[str, Any]] = []
    if image_base64:
        raw_b64 = image_base64.split(",")[-1].strip()
        mime = (image_mime or "image/png").lower()
        if mime not in SUPPORTED_IMAGE_MIMES:
            mime = "image/png"
        content_blocks.append(
            {
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": mime,
                    "data": raw_b64,
                },
            }
        )
    content_blocks.append({"type": "text", "text": prompt})

    payload = {
        "model": model,
        "max_tokens": max_tokens,
        "temperature": 0.1,
        "system": system_prompt,
        "messages": [{"role": "user", "content": content_blocks}],
    }
    headers = {
        "x-api-key": settings.anthropic_api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }

    async with httpx.AsyncClient(timeout=timeout_sec) as client:
        res = await client.post(
            f"{settings.anthropic_base_url}/v1/messages",
            headers=headers,
            json=payload,
        )
        res.raise_for_status()
        body = res.json()

    text_parts = [
        block.get("text", "")
        for block in body.get("content", [])
        if block.get("type") == "text"
    ]
    combined = "\n".join(text_parts).strip()
    if not combined:
        return None
    return extract_json_object(combined), model
