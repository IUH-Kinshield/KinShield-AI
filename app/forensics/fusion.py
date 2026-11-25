"""
===============================================================================
LỚP 1 — FUSION ENGINE (Hợp nhất điểm từ 3 bộ máy pháp y)
===============================================================================
Nguyên tắc:
  - Không lấy trung bình cộng (vì 1 ảnh bill giả 87đ + 0 URL sẽ bị kéo tụt còn 43đ).
  - Dùng công thức: `Max(Core, URL, Image) + Điểm cộng hưởng` (tối đa 99đ).
  - Nếu >= 2 bộ máy cùng phát hiện bất thường → cộng thưởng cộng hưởng để chốt mức cao.
===============================================================================
"""

from typing import Any, Dict, List, Optional

from app.forensics.constants import (
    FUSION_BASE_BOOST_THRESHOLD,
    FUSION_HIGH_THRESHOLD,
    FUSION_MAX_FLAGS,
    FUSION_MEDIUM_THRESHOLD,
    FUSION_RESONANCE_HIGH,
    FUSION_RESONANCE_MEDIUM,
    FUSION_SCORE_MAX,
)


def fuse_forensics_signals(
    tier1_signals: Optional[Dict[str, Any]],
    url_report: Optional[Dict[str, Any]],
    image_report: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Hợp nhất điểm số và danh sách cờ cảnh báo từ Core lọc nhanh, URL và Ảnh."""
    t1 = tier1_signals or {}
    u = url_report or {}
    im = image_report or {}

    # Bước 1: Trích điểm riêng của từng bộ máy (mặc định 0 nếu không có đầu vào)
    t1_score = int(t1.get("riskScore", 0) or 0)
    url_score = int(u.get("forensicsScore", 0) or 0)
    img_score = int(im.get("forensicsScore", 0) or 0)

    scores = [t1_score, url_score, img_score]
    base_score = max(scores)  # Lấy điểm cao nhất làm nền

    # Bước 2: Tính điểm cộng hưởng khi nhiều bộ máy cùng bắt được dấu hiệu lừa đảo
    high_engines = sum(1 for s in scores if s >= FUSION_HIGH_THRESHOLD)
    medium_engines = sum(1 for s in scores if s >= FUSION_MEDIUM_THRESHOLD)

    resonance_bonus = 0
    if high_engines >= 2:
        resonance_bonus = FUSION_RESONANCE_HIGH
    elif base_score >= FUSION_BASE_BOOST_THRESHOLD and medium_engines >= 2:
        resonance_bonus = FUSION_RESONANCE_MEDIUM

    combined_score = min(FUSION_SCORE_MAX, base_score + resonance_bonus)

    # Bước 3: Gộp cờ bằng chứng (ưu tiên URL → Ảnh → Core) và lọc trùng lặp
    merged_flags: List[str] = []
    seen = set()
    for source_flags in (
        u.get("flags") or [],
        im.get("flags") or [],
        t1.get("flags") or [],
    ):
        for flag in source_flags:
            if flag and flag not in seen:
                seen.add(flag)
                merged_flags.append(flag)

    return {
        "combinedScore": combined_score,
        "resonanceBonus": resonance_bonus,
        "scores": {
            "tier1Core": t1_score,
            "urlInspector": url_score,
            "imageInspector": img_score,
        },
        "flags": merged_flags[:FUSION_MAX_FLAGS],
        "urlInspector": u,
        "imageInspector": im,
    }
