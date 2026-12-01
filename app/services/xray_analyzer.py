"""
===============================================================================
LỚP 1 — ZERO-DAY X-RAY ANALYZER (Soi Link · Ảnh Bill · VietQR · Tin nhắn)
===============================================================================
Luồng xử lý chính (hàm `analyze_xray_multiagent`):
  1. Chạy SONG SONG 3 bộ máy không tốn token LLM (`asyncio.gather`):
     - URL Inspector   : Chặn SSRF, bóc tối đa 5 hop redirect, soi HTML OTP/.apk
     - Image Forensics : Quét dấu vết Photoshop/Canva (EXIF) + soi vùng sửa ELA (<50ms)
     - Qdrant RAG      : Tra Top-3 kịch bản khớp trong 22 thủ đoạn lừa đảo VN
  2. Hợp nhất bằng chứng cứng (`fuse_forensics_signals`: Max + điểm cộng hưởng).
  3. Gửi bằng chứng + ảnh sang Claude Vision (nếu đã cấu hình API key).
     - Áp dụng KHÓA SÀN AN TOÀN: nếu bằng chứng pháp y >= 85đ, LLM KHÔNG được hạ điểm.
  4. Nếu mất mạng / chưa có key Claude → hạ cánh mượt sang `heuristic_xray_analysis`.
===============================================================================
"""

import asyncio
import json
import unicodedata
from typing import Any, Dict, List, Optional

from app.core.config import get_settings
from app.core.prompt_loader import load_prompt
from app.forensics.fusion import fuse_forensics_signals
from app.forensics.image_forensics import analyze_image_forensics
from app.forensics.url_inspector import inspect_url_forensics
from app.forensics.vietqr_parser import parse_vietqr_payload
from app.providers.claude_client import call_claude_json
from app.rag.qdrant_store import get_scam_rag
from app.schemas.xray import AgentFinding, XRayAnalysisResponse


def _strip_accents(text: str) -> str:
    """Bỏ dấu tiếng Việt và chuyển chữ thường để so khớp từ khóa ổn định."""
    nfkd = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).replace("đ", "d")


def _score_to_level(score: int) -> str:
    """Quy đổi điểm rủi ro (0-99) sang 4 mức hành động của hệ thống."""
    if score >= 90:
        return "LOCKDOWN"  # Nguy hiểm cực cao → tự khóa Lớp 3 & báo Máy Con
    if score >= 75:
        return "BLOCK"     # Chặn ngay + đọc cảnh báo giọng Việt
    if score >= 50:
        return "WARN"      # Cảnh báo kiểm tra kỹ trước khi giao dịch
    return "SAFE"          # An toàn


def heuristic_xray_analysis(
    text: Optional[str],
    url: Optional[str],
    has_image: bool,
    tier1_signals: Optional[Dict[str, Any]],
    forensics_report: Optional[Dict[str, Any]] = None,
    matched_patterns: Optional[List[Dict[str, Any]]] = None,
) -> XRayAnalysisResponse:
    """
    Bộ chấm điểm dự phòng offline (không cần gọi Claude).
    Vẫn tận dụng đầy đủ kết quả từ URL Inspector, Image Forensics (ELA/EXIF) và Qdrant RAG.
    """
    raw = f"{text or ''} {url or ''}".strip()
    norm = _strip_accents(raw)
    t1 = dict(tier1_signals or {})
    t1_score = int(t1.get("riskScore", 0) or 0)
    t1_flags: List[str] = list(t1.get("flags", []) or [])
    vietqr = t1.get("vietQr") or parse_vietqr_payload(raw)
    if vietqr and not t1.get("vietQr"):
        t1["vietQr"] = vietqr

    # Lấy báo cáo đã hợp nhất từ 3 bộ máy (Lọc nhanh Core + URL + Ảnh)
    fused = forensics_report or fuse_forensics_signals(t1, None, None)
    fused_score = int(fused.get("combinedScore", t1_score) or 0)
    fused_flags: List[str] = list(fused.get("flags", []) or t1_flags)
    url_rep = fused.get("urlInspector") or {}
    img_rep = fused.get("imageInspector") or {}
    url_signals = url_rep.get("signals") or {}
    rag_hits = list(matched_patterns or [])
    top_rag = rag_hits[0] if rag_hits else None

    # --- Bước 1: Nhận diện các dấu hiệu nguy hiểm cốt lõi ---
    has_apk = (
        ".apk" in norm
        or "dichvucong" in norm
        or "vneid" in norm
        or bool(url_signals.get("directApk"))
        or bool(url_signals.get("hasApkLink"))
    )
    url_suspicious_form = (
        (bool(url_signals.get("hasPasswordInput")) or bool(url_signals.get("hasSensitivePrompt")))
        and not bool(url_rep.get("isOfficial"))
        and (
            bool(url_signals.get("matchedBrands"))
            or bool(url_signals.get("riskyTld"))
            or bool(url_signals.get("externalFormAction"))
            or int(url_rep.get("forensicsScore", 0) or 0) >= 45
        )
    )
    has_otp = (
        any(k in norm for k in ["otp", "mat khau", "6 so", "ma pin", "nhap the"])
        or url_suspicious_form
    )
    has_bill = (
        any(
            k in norm
            for k in ["bien lai", "chuyen roi", "chua noi tien", "giao hang gap", "bill", "photoshop"]
        )
        or int(img_rep.get("forensicsScore", 0) or 0) >= 45
    )
    has_momo_phish = any(
        k in norm for k in ["m0mo", "hoan tien", "tri an", "nhan qua", "trung thuong"]
    ) or bool(url_signals.get("matchedBrands"))
    has_isolation = any(
        k in norm
        for k in ["khong chia se", "khong duoc ke", "giu bi mat", "15 phut", "truoc 21h", "khan cap"]
    )
    has_rent_scam = any(k in norm for k in ["coc phong", "giu phong", "coc tro", "ve concert"])

    # --- Bước 2: Chấm điểm theo 4 góc nhìn (tương ứng 4 Agent của Lớp 1) ---
    # Agent 1: Bắt tệp .apk, đòi OTP/mật khẩu hoặc thông tin giải mã VietQR
    a1_score = 12
    a1_detail = "Đã kiểm tra nội dung — không thấy yêu cầu mã OTP hay tệp cài đặt lạ."
    if has_apk:
        a1_score = 96
        a1_detail = "Phát hiện tệp cài đặt Android ngoài kho (.apk) hoặc giả cập nhật VNeID để chiếm quyền điện thoại."
    elif has_otp:
        a1_score = 92
        a1_detail = "Phát hiện yêu cầu mã OTP hoặc mật khẩu — ví điện tử và ngân hàng không bao giờ hỏi thông tin này."
    elif vietqr:
        qr_purpose_norm = _strip_accents(str(vietqr.get("purpose") or ""))
        qr_scam_purpose = any(
            k in qr_purpose_norm
            for k in [
                "cong an",
                "tam giu",
                "xac minh",
                "shipper",
                "hoi vien",
                "hoan thue",
                "cat dien",
                "coc don",
                "evn",
            ]
        )
        if vietqr.get("crcValid") is False:
            a1_score = 85
        elif qr_scam_purpose:
            a1_score = 84
        else:
            a1_score = 24
        amount_note = (
            f" • {int(vietqr['amountVnd']):,}₫".replace(",", ".")
            if vietqr.get("amountVnd")
            else ""
        )
        crc_note = " • CẢNH BÁO: Mã CRC QR không hợp lệ!" if vietqr.get("crcValid") is False else ""
        a1_detail = (
            f"Giải mã VietQR: {vietqr.get('bankName', 'Ngân hàng')} • "
            f"STK {vietqr.get('accountNumber', 'Ẩn')}{amount_note}{crc_note}. "
            "Cần đối chiếu kỹ tên người nhận."
        )

    # Agent 2: Bằng chứng pháp y cứng từ URL Inspector & Image Forensics (ELA + EXIF)
    a2_score = max(12, fused_score)
    if fused_flags:
        a2_detail = " • ".join(fused_flags[:3])
    elif has_bill:
        a2_score = max(a2_score, 88)
        a2_detail = "Có dấu hiệu kịch bản ảnh biên lai chuyển khoản giả (giục giao hàng gấp khi tài khoản chưa nổi tiền)."
    elif has_image:
        a2_detail = "Đã chạy kiểm tra ELA & EXIF trên ảnh chụp màn hình — chưa phát hiện dấu vết chỉnh sửa bất thường."
    else:
        a2_detail = "Chưa ghi nhận tên miền giả mạo hay đường dẫn bất thường."

    # Agent 3: Phân loại kịch bản lừa đảo VN + đối chiếu Qdrant RAG (22 thủ đoạn A05/MoMo)
    a3_score = 10
    category = "Nội dung bình thường"
    a3_detail = "Chưa phát hiện dấu hiệu hối thúc gấp gáp, đe dọa hay cô lập nạn nhân."
    if has_apk:
        a3_score = 95
        category = "Giả mạo Công an / Dịch vụ công VNeID"
        a3_detail = "Khớp kịch bản giả cán bộ yêu cầu cài ứng dụng dịch vụ công giả kèm đe dọa khóa tài khoản."
    elif has_momo_phish and (has_otp or fused_score >= 50):
        a3_score = 94
        category = "Giả mạo thương hiệu Ví điện tử / Hoàn tiền"
        a3_detail = "Đánh vào ưu đãi hoàn tiền kết hợp trang web giả mạo thu thập thông tin đăng nhập/OTP."
    elif has_bill:
        a3_score = 90
        category = "Nghi vấn Bill chuyển khoản giả"
        a3_detail = "Phát hiện dấu hiệu chỉnh sửa ảnh biên lai hoặc dùng áp lực giao hàng trước khi tài khoản nổi tiền thật."
    elif has_rent_scam or (vietqr and fused_score >= 55):
        a3_score = 86
        category = "Quishing / Lừa đảo cọc ảo qua VietQR"
        a3_detail = "Dấu hiệu giục đặt cọc nhanh qua mã QR hoặc đường dẫn rút gọn che giấu đích đến."
    elif has_isolation or has_otp:
        a3_score = 85
        category = "Thao túng tâm lý chiếm đoạt tài khoản"
        a3_detail = "Phát hiện ngôn ngữ thúc ép thời gian và yêu cầu thông tin bảo mật."
    elif top_rag and float(top_rag.get("score", 0)) >= 0.35:
        rag_sev = top_rag.get("severity", "WARN")
        a3_score = 88 if rag_sev == "LOCKDOWN" else 78 if rag_sev == "BLOCK" else 62
        category = str(top_rag.get("category") or top_rag.get("title"))
        a3_detail = f"Qdrant RAG khớp [{top_rag['id']}] {top_rag['title']} (độ tương đồng {int(float(top_rag['score']) * 100)}%)."

    if top_rag and top_rag.get("id") not in a3_detail and a3_score >= 50:
        a3_detail = f"[{top_rag['id']}] {a3_detail}"

    # --- Bước 3: Tổng hợp điểm cuối & sinh lời khuyên tiếng Việt dễ hiểu cho cha mẹ ---
    final_score = min(99, max(a1_score, a2_score, a3_score, fused_score))
    level = _score_to_level(final_score)

    # An toàn khi gửi ảnh nhưng không có Claude Vision/OCR: KHÔNG BAO GIỜ báo SAFE 12đ cho ảnh chưa đọc được nội dung
    if has_image and not (text or "").strip() and not (url or "").strip() and final_score < 50:
        final_score = 52
        level = "WARN"
        category = "Ảnh chưa được AI đọc chữ — cần kiểm tra kỹ"
        verdict = "Chưa thể đọc hết chữ trong ảnh — không nên tin tưởng ngay ảnh chụp này"
        voice = (
            "Hiện bộ phận đọc chữ trên ảnh đang tạm bận nên chưa kiểm tra được nội dung trong ảnh chụp này. "
            "Cô chú khoan vội bấm link hay chuyển tiền theo ảnh, hãy kiểm tra số dư thật hoặc gọi con xem cùng nhé."
        )
        actions = [
            "Không tin ảnh biên lai hay thông báo cắt điện — hãy mở app ngân hàng kiểm tra số dư thật.",
            "Gọi trực tiếp cho người thân để xác minh trước khi chuyển tiền.",
        ]
    elif final_score >= 75:
        verdict = f"Phát hiện nguy cơ cao: {category}"
        voice = (
            str(top_rag.get("elderly_advice"))
            if top_rag and top_rag.get("elderly_advice")
            else (
                f"Cô chú dừng lại nhé, đây có dấu hiệu rõ rệt của chiêu trò {category.lower()}. "
                "Cô chú đừng bấm đường dẫn lạ, đừng cài ứng dụng ngoài kho và tuyệt đối không đọc mã OTP hay chuyển tiền."
            )
        )
        actions = [
            "Dừng bấm đường dẫn, không tải tệp .apk và không chuyển tiền.",
            "Không đọc 6 số OTP, mật khẩu hay chia sẻ màn hình cho người lạ.",
            "Bấm Báo động sang Máy Con để người thân kiểm tra cùng.",
        ]
    elif final_score >= 50:
        verdict = f"Cần kiểm tra kỹ trước khi giao dịch ({category})"
        voice = (
            "Cô chú khoan vội chuyển tiền nhé, nội dung này có vài điểm chưa rõ ràng. "
            "Cô chú hãy gọi hỏi trực tiếp người thân hoặc kiểm tra kỹ tên chủ tài khoản nhận tiền."
        )
        actions = [
            "Đối chiếu kỹ tên chủ tài khoản nhận tiền trước khi bấm xác nhận.",
            "Gọi trực tiếp vào số điện thoại quen thuộc để xác minh.",
        ]
    else:
        verdict = "Chưa phát hiện dấu hiệu lừa đảo rõ rệt"
        voice = (
            "Nội dung này hiện chưa thấy dấu hiệu lừa đảo rõ ràng. "
            "Tuy vậy cô chú vẫn luôn giữ nguyên tắc không chia sẻ mã OTP hay mật khẩu cho ai nhé."
        )
        actions = [
            "Luôn kiểm tra kỹ tên người nhận trước khi chuyển khoản.",
            "Không bao giờ cung cấp mật khẩu hoặc mã OTP cho người khác.",
        ]

    a4_status = (
        "LOCKDOWN"
        if level == "LOCKDOWN"
        else "NGUY HIỂM"
        if level == "BLOCK"
        else "CẢNH BÁO"
        if level == "WARN"
        else "AN TOÀN"
    )

    return XRayAnalysisResponse(
        risk_score=final_score,
        level=level,
        scam_category=category,
        verdict=verdict,
        elderly_voice_script=voice,
        recommended_actions=actions,
        findings=[
            AgentFinding(
                agent="Agent 1 • Intake & OCR / VietQR",
                status="NGUY HIỂM" if a1_score >= 75 else "CẢNH BÁO" if a1_score >= 50 else "AN TOÀN",
                score=a1_score,
                detail=a1_detail,
            ),
            AgentFinding(
                agent="Agent 2 • Zero-Day Domain & Bill Forensics",
                status="NGUY HIỂM" if a2_score >= 75 else "CẢNH BÁO" if a2_score >= 50 else "AN TOÀN",
                score=a2_score,
                detail=a2_detail,
            ),
            AgentFinding(
                agent="Agent 3 • Tâm Lý & Kịch Bản Lừa Đảo VN (Qdrant RAG)",
                status="NGUY HIỂM" if a3_score >= 75 else "CẢNH BÁO" if a3_score >= 50 else "AN TOÀN",
                score=a3_score,
                detail=a3_detail,
            ),
            AgentFinding(
                agent="Agent 4 • Policy & Trợ Lý Giọng Nói Gia Đình",
                status=a4_status,
                score=final_score,
                detail=f"Kết luận tổng hợp mức {level} ({final_score}/100) — sẵn sàng đọc cảnh báo và báo Máy Con.",
            ),
        ],
        forensics=fused,
        matched_patterns=rag_hits,
        engine="heuristic-fallback",
    )


async def analyze_xray_multiagent(
    text: Optional[str],
    url: Optional[str],
    image_base64: Optional[str],
    image_mime: Optional[str],
    tier1_signals: Optional[Dict[str, Any]],
) -> XRayAnalysisResponse:
    """
    Điểm vào chính của Lớp 1 (`POST /ai/xray-analyze`).
    Chạy song song URL Inspector + Image Forensics + Qdrant RAG trước khi gọi Claude.
    """
    rag_query = " ".join(part for part in (text or "", url or "") if part).strip()

    # Bước 1: Giải mã VietQR offline (nếu client chưa gửi sẵn) + chạy SONG SONG 3 bộ máy (0 token LLM)
    enriched_t1: Dict[str, Any] = dict(tier1_signals or {})
    if not enriched_t1.get("vietQr"):
        decoded_qr = parse_vietqr_payload(f"{text or ''} {url or ''}")
        if decoded_qr:
            enriched_t1["vietQr"] = decoded_qr
            if decoded_qr.get("crcValid") is False:
                enriched_t1["riskScore"] = max(int(enriched_t1.get("riskScore", 0) or 0), 78)
                flags = list(enriched_t1.get("flags") or [])
                flags.append("Mã toàn vẹn CRC-16 của VietQR không hợp lệ (nghi QR bị chỉnh sửa)")
                enriched_t1["flags"] = flags

    url_task = inspect_url_forensics(url=url, text=text)
    image_task = asyncio.to_thread(analyze_image_forensics, image_base64)
    rag_task = asyncio.to_thread(get_scam_rag().search, rag_query, 3)

    url_report, image_report, matched_patterns = await asyncio.gather(
        url_task, image_task, rag_task
    )

    # Bước 1.5: Nếu ảnh chứa mã QR (đã decode bằng zxing-cpp) → bóc VietQR & kiểm tra CRC-16 ngay
    qr_payloads = list((image_report or {}).get("decodedQrPayloads") or [])
    if qr_payloads and not enriched_t1.get("vietQr"):
        for qr_raw in qr_payloads:
            decoded_img_qr = parse_vietqr_payload(qr_raw)
            if decoded_img_qr:
                enriched_t1["vietQr"] = decoded_img_qr
                purpose_norm = _strip_accents(str(decoded_img_qr.get("purpose") or ""))
                flags = list(enriched_t1.get("flags") or [])
                if decoded_img_qr.get("crcValid") is False:
                    enriched_t1["riskScore"] = max(int(enriched_t1.get("riskScore", 0) or 0), 86)
                    flags.append("Mã toàn vẹn CRC-16 của VietQR trong ảnh không hợp lệ (nghi QR bị chỉnh sửa)")
                elif any(
                    k in purpose_norm
                    for k in ["cong an", "tam giu", "xac minh", "shipper", "hoi vien", "hoan thue", "cat dien", "coc don"]
                ):
                    enriched_t1["riskScore"] = max(int(enriched_t1.get("riskScore", 0) or 0), 86)
                    flags.append(f"Nội dung VietQR trong ảnh có dấu hiệu lừa đảo: {decoded_img_qr.get('purpose')}")
                enriched_t1["flags"] = flags
                break

    # Bước 2: Hợp nhất điểm bằng chứng cứng (Max + điểm cộng hưởng)
    fused_forensics = fuse_forensics_signals(
        tier1_signals=enriched_t1,
        url_report=url_report,
        image_report=image_report,
    )
    if enriched_t1.get("vietQr"):
        fused_forensics["vietQr"] = enriched_t1["vietQr"]

    # Bước 3: Gửi toàn bộ bằng chứng sang Claude Vision để phân tích ngữ cảnh & viết lời khuyên
    if get_settings().claude_configured:
        spec = load_prompt("xray_agents")
        prompt = spec.render_user(
            text=text or "(Không có)",
            url=url or "(Không có)",
            tier1_json=json.dumps(enriched_t1, ensure_ascii=False),
            forensics_json=json.dumps(fused_forensics, ensure_ascii=False),
            rag_context_json=json.dumps(matched_patterns, ensure_ascii=False),
        )
        try:
            claude_res = await call_claude_json(
                prompt=prompt,
                system_prompt=spec.system_prompt,
                image_base64=image_base64,
                image_mime=image_mime,
                max_tokens=2200,
                timeout_sec=35.0,
            )
            if claude_res:
                data, used_model = claude_res
                # KHÓA SÀN AN TOÀN: bằng chứng pháp y >= 85đ thì LLM không được tự ý hạ điểm
                hard_score = int(fused_forensics.get("combinedScore", 0) or 0)
                if hard_score >= 85 and int(data.get("risk_score", 0) or 0) < hard_score:
                    data["risk_score"] = hard_score
                    data["level"] = _score_to_level(hard_score)
                data["forensics"] = fused_forensics
                data["matched_patterns"] = matched_patterns
                data["engine"] = used_model
                return XRayAnalysisResponse.model_validate(data)
        except Exception:
            # Nếu Claude timeout / lỗi mạng → tự hạ cánh sang luật dự phòng bên dưới
            pass

    # Bước 4: Fallback offline khi không có Claude API key hoặc Claude lỗi
    return heuristic_xray_analysis(
        text=text,
        url=url,
        has_image=bool(image_base64),
        tier1_signals=enriched_t1,
        forensics_report=fused_forensics,
        matched_patterns=matched_patterns,
    )
