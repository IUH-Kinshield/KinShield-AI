import base64
import io
import math
from typing import Any, Dict, List, Optional

try:
    import numpy as np
except ImportError:  # pragma: no cover
    np = None  # type: ignore[assignment]

try:
    import exifread
except ImportError:  # pragma: no cover
    exifread = None  # type: ignore[assignment]

from PIL import Image, ImageChops

from app.forensics.constants import (
    EDITOR_SIGNATURES,
    ELA_BLOCK_HIGH,
    ELA_BLOCK_MAX_DIFF_HIGH,
    ELA_HEADER_SCAN_BYTES,
    ELA_JPEG_QUALITY,
    ELA_MAX_DIFF_HIGH,
    ELA_MAX_DIFF_MODERATE,
    ELA_MAX_DIMENSION,
    ELA_SPIKE_HIGH,
    ELA_SPIKE_MODERATE,
    ELA_THUMBNAIL_RATIO_TOLERANCE,
    IMAGE_SCORE_EDITOR_META,
    IMAGE_SCORE_ELA_HIGH,
    IMAGE_SCORE_ELA_MODERATE,
    IMAGE_SCORE_MAX,
    IMAGE_SCORE_THUMBNAIL_MISMATCH,
)


def _decode_image_bytes(image_base64: str) -> bytes:
    cleaned = image_base64.strip()
    if "," in cleaned and cleaned.lower().startswith("data:image"):
        cleaned = cleaned.split(",", 1)[1]
    return base64.b64decode(cleaned)


def _compute_ela_metrics(rgb: Image.Image, quality: int = ELA_JPEG_QUALITY) -> Dict[str, float]:
    work = rgb.copy()
    work.thumbnail((ELA_MAX_DIMENSION, ELA_MAX_DIMENSION))

    buf = io.BytesIO()
    work.save(buf, format="JPEG", quality=quality)
    buf.seek(0)
    resaved = Image.open(buf).convert("RGB")
    diff_img = ImageChops.difference(work, resaved)

    if np is not None:
        arr = np.asarray(diff_img, dtype=np.float32)
        per_pixel = arr.mean(axis=2)
        median_err = float(np.median(per_pixel))
        p99_err = float(np.percentile(per_pixel, 99))
        max_diff = float(np.max(per_pixel))
        spike_ratio = round(p99_err / (median_err + 0.5), 2)

        h, w = per_pixel.shape
        bh, bw = max(1, h // 8), max(1, w // 8)
        block_means: List[float] = []
        for r in range(0, h - bh + 1, bh):
            for c in range(0, w - bw + 1, bw):
                block_means.append(float(per_pixel[r : r + bh, c : c + bw].mean()))
        block_med = float(np.median(block_means)) if block_means else median_err
        block_max = max(block_means) if block_means else p99_err
        block_ratio = round(block_max / (block_med + 0.5), 2)
    else:
        gray = diff_img.convert("L")
        hist = gray.histogram()
        total = sum(hist) or 1

        def _percentile(p: float) -> float:
            target = total * p
            acc = 0
            for val, cnt in enumerate(hist):
                acc += cnt
                if acc >= target:
                    return float(val)
            return 0.0

        median_err = _percentile(0.50)
        p99_err = _percentile(0.99)
        max_diff = float(max((i for i, c in enumerate(hist) if c > 0), default=0))
        spike_ratio = round(p99_err / (median_err + 0.5), 2)
        block_ratio = spike_ratio

    return {
        "medianError": round(median_err, 2),
        "p99Error": round(p99_err, 2),
        "maxDiff": round(max_diff, 1),
        "spikeRatio": spike_ratio,
        "blockRatio": block_ratio,
    }


def _check_exif_and_metadata(raw_bytes: bytes, img: Image.Image) -> Dict[str, Any]:
    meta_blobs: List[str] = []
    has_exif = False
    thumbnail_mismatch = False

    try:
        exif = img.getexif()
        if exif and len(exif) > 0:
            has_exif = True
            for val in exif.values():
                meta_blobs.append(str(val).lower())
    except Exception:
        pass

    for k, v in (img.info or {}).items():
        if isinstance(v, bytes):
            meta_blobs.append(f"{k}:{v[:2000].decode('latin1', errors='ignore')}".lower())
        elif isinstance(v, (str, int, float)):
            meta_blobs.append(f"{k}:{v}".lower())

    header_text = raw_bytes[:ELA_HEADER_SCAN_BYTES].decode("latin1", errors="ignore").lower()
    meta_blobs.append(header_text)

    if exifread is not None:
        try:
            tags = exifread.process_file(io.BytesIO(raw_bytes), details=True)
            if tags:
                has_exif = True
                for k, v in tags.items():
                    if k != "JPEGThumbnail":
                        meta_blobs.append(f"{k}:{v}".lower())
                thumb_bytes = tags.get("JPEGThumbnail")
                if isinstance(thumb_bytes, (bytes, bytearray)) and len(thumb_bytes) > 100:
                    try:
                        thumb = Image.open(io.BytesIO(thumb_bytes))
                        main_ratio = img.width / max(1, img.height)
                        thumb_ratio = thumb.width / max(1, thumb.height)
                        if (
                            math.fabs(main_ratio - thumb_ratio) / max(main_ratio, 0.01)
                            > ELA_THUMBNAIL_RATIO_TOLERANCE
                        ):
                            thumbnail_mismatch = True
                    except Exception:
                        pass
        except Exception:
            pass

    joined = " ".join(meta_blobs)
    matched_editors = sorted({sig for sig in EDITOR_SIGNATURES if sig in joined})
    return {
        "hasExif": has_exif,
        "matchedEditors": matched_editors,
        "thumbnailMismatch": thumbnail_mismatch,
    }


def analyze_image_forensics(image_base64: Optional[str]) -> Dict[str, Any]:
    if not image_base64 or not image_base64.strip():
        return {
            "checked": False,
            "forensicsScore": 0,
            "flags": [],
        }

    try:
        raw_bytes = _decode_image_bytes(image_base64)
        img = Image.open(io.BytesIO(raw_bytes))
        img.load()
    except Exception as exc:
        return {
            "checked": False,
            "forensicsScore": 0,
            "flags": [f"Không đọc được dữ liệu ảnh ({type(exc).__name__})"],
        }

    flags: List[str] = []
    score = 0

    meta = _check_exif_and_metadata(raw_bytes, img)
    if meta["matchedEditors"]:
        score += IMAGE_SCORE_EDITOR_META
        flags.append(
            f"Metadata ảnh chứa dấu vết công cụ chỉnh sửa: {', '.join(meta['matchedEditors'])}"
        )

    if meta["thumbnailMismatch"]:
        score += IMAGE_SCORE_THUMBNAIL_MISMATCH
        flags.append("Ảnh thu nhỏ EXIF không khớp tỷ lệ với ảnh chính — dấu hiệu ảnh đã bị cắt sửa")

    rgb = img.convert("RGB")
    ela = _compute_ela_metrics(rgb)

    if (ela["spikeRatio"] >= ELA_SPIKE_HIGH and ela["maxDiff"] >= ELA_MAX_DIFF_HIGH) or (
        ela["blockRatio"] >= ELA_BLOCK_HIGH and ela["maxDiff"] >= ELA_BLOCK_MAX_DIFF_HIGH
    ):
        score += IMAGE_SCORE_ELA_HIGH
        flags.append(
            f"ELA phát hiện vùng lệch nén bất thường (spike={ela['spikeRatio']}x, block={ela['blockRatio']}x, max={int(ela['maxDiff'])}) — nghi vấn sửa số tiền hoặc cắt ghép bill"
        )
    elif ela["spikeRatio"] >= ELA_SPIKE_MODERATE and ela["maxDiff"] >= ELA_MAX_DIFF_MODERATE:
        score += IMAGE_SCORE_ELA_MODERATE
        flags.append(
            f"ELA ghi nhận chênh lệch nén cục bộ ({ela['spikeRatio']}x) — cần đối chiếu số dư thật trước khi giao dịch"
        )

    return {
        "checked": True,
        "forensicsScore": min(IMAGE_SCORE_MAX, score),
        "dimensions": f"{rgb.width}x{rgb.height}",
        "format": img.format or "UNKNOWN",
        "hasExif": meta["hasExif"],
        "matchedEditors": meta["matchedEditors"],
        "thumbnailMismatch": meta["thumbnailMismatch"],
        "ela": ela,
        "flags": flags,
    }
