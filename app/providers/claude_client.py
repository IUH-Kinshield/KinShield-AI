import json
import logging
import re
from typing import Any, Dict, List, Optional
import httpx

from app.core.config import get_settings

logger = logging.getLogger("kinshield.claude")

SUPPORTED_IMAGE_MIMES = {"image/jpeg", "image/png", "image/gif", "image/webp"}

_last_claude_error: Optional[str] = None


def get_last_claude_error() -> Optional[str]:
    return _last_claude_error


def _record_claude_error(message: str) -> None:
    global _last_claude_error
    _last_claude_error = message[:300]
    logger.warning("Claude API error: %s", _last_claude_error)


def _clear_claude_error() -> None:
    global _last_claude_error
    _last_claude_error = None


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
    return json.loads(cleaned, strict=False)


async def call_claude_json(
    prompt: str,
    system_prompt: str,
    image_base64: Optional[str] = None,
    image_mime: Optional[str] = None,
    max_tokens: int = 1200,
    timeout_sec: float = 18.0,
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
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    if settings.anthropic_api_key and not settings.anthropic_api_key.startswith(
        "sk-ant-your_"
    ):
        headers["x-api-key"] = settings.anthropic_api_key
    if settings.cf_aig_token:
        headers["cf-aig-authorization"] = f"Bearer {settings.cf_aig_token}"
        if "api.cloudflare.com" in settings.anthropic_base_url:
            headers["Authorization"] = f"Bearer {settings.cf_aig_token}"

    url = f"{settings.anthropic_base_url}/v1/messages"
    try:
        async with httpx.AsyncClient(timeout=timeout_sec) as client:
            res = await client.post(url, headers=headers, json=payload)
            if res.status_code >= 400:
                detail = res.text[:240].replace("\n", " ")
                _record_claude_error(f"HTTP {res.status_code} ({model}): {detail}")
                res.raise_for_status()
            body = res.json()
    except httpx.HTTPStatusError:
        raise
    except Exception as exc:
        _record_claude_error(f"{type(exc).__name__} ({model}): {exc}")
        raise

    text_parts = [
        block.get("text", "")
        for block in body.get("content", [])
        if block.get("type") == "text"
    ]
    combined = "\n".join(text_parts).strip()
    if not combined:
        _record_claude_error(f"Empty content from {model}")
        return None

    try:
        parsed = extract_json_object(combined)
    except Exception as exc:
        _record_claude_error(f"JSONParseError ({model}): {exc}")
        raise
    _clear_claude_error()
    return parsed, model
