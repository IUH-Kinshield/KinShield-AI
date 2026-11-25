"""
===============================================================================
LỚP 2 — VIETNAMESE VOICE TTS (Edge-TTS + Bộ nhớ đệm LRU)
===============================================================================
Chuyển câu cảnh báo ngắn thành giọng nữ tiếng Việt ấm áp (`vi-VN-HoaiMyNeural`)
để phát thẳng ra loa ngoài kéo cha mẹ ra khỏi cơn hoảng loạn.
Dùng LRU Cache (64 câu) trong RAM giúp các câu cảnh báo quen thuộc phản hồi < 10ms.
===============================================================================
"""

from collections import OrderedDict
import edge_tts

from app.core.config import get_settings

_MAX_CACHE_ITEMS = 64
_audio_cache: "OrderedDict[str, bytes]" = OrderedDict()


async def synthesize_vietnamese_speech(
    text: str,
    voice: str | None = None,
) -> bytes:
    """Chuyển văn bản tiếng Việt sang audio MP3 (ưu tiên lấy từ RAM cache nếu đã đọc)."""
    cleaned = text.strip()
    if not cleaned:
        return b""

    target_voice = voice or get_settings().tts_voice
    cache_key = f"{target_voice}::{cleaned}"

    # Bước 1: Kiểm tra bộ nhớ đệm LRU trong RAM (tránh gọi lại Edge-TTS nhiều lần)
    if cache_key in _audio_cache:
        _audio_cache.move_to_end(cache_key)
        return _audio_cache[cache_key]

    # Bước 2: Gọi Edge-TTS stream dữ liệu âm thanh MP3
    communicate = edge_tts.Communicate(cleaned, target_voice)
    audio_bytes = bytearray()
    async for chunk in communicate.stream():
        if chunk["type"] == "audio":
            audio_bytes.extend(chunk["data"])

    # Bước 3: Lưu lại vào cache (xóa câu cũ nhất nếu vượt 64 mục)
    result = bytes(audio_bytes)
    _audio_cache[cache_key] = result
    if len(_audio_cache) > _MAX_CACHE_ITEMS:
        _audio_cache.popitem(last=False)
    return result
