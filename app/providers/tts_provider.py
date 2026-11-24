from collections import OrderedDict
import edge_tts

from app.core.config import get_settings

_MAX_CACHE_ITEMS = 64
_audio_cache: "OrderedDict[str, bytes]" = OrderedDict()


async def synthesize_vietnamese_speech(
    text: str,
    voice: str | None = None,
) -> bytes:
    cleaned = text.strip()
    if not cleaned:
        return b""

    target_voice = voice or get_settings().tts_voice
    cache_key = f"{target_voice}::{cleaned}"
    if cache_key in _audio_cache:
        _audio_cache.move_to_end(cache_key)
        return _audio_cache[cache_key]

    communicate = edge_tts.Communicate(cleaned, target_voice)
    audio_bytes = bytearray()
    async for chunk in communicate.stream():
        if chunk["type"] == "audio":
            audio_bytes.extend(chunk["data"])

    result = bytes(audio_bytes)
    _audio_cache[cache_key] = result
    if len(_audio_cache) > _MAX_CACHE_ITEMS:
        _audio_cache.popitem(last=False)
    return result
