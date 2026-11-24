import json
import unicodedata
from typing import Any, Dict, List, Optional

from app.core.config import get_settings
from app.core.prompt_loader import load_prompt
from app.providers.claude_client import call_claude_json
from app.schemas.xray import AgentFinding, XRayAnalysisResponse


def _strip_accents(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).replace("đ", "d")


def heuristic_xray_analysis(
    text: Optional[str],
    url: Optional[str],
    has_image: bool,
    tier1_signals: Optional[Dict[str, Any]],
) -> XRayAnalysisResponse:
    raw = f"{text or ''} {url or ''}".strip()
    norm = _strip_accents(raw)
    t1 = tier1_signals or {}
    t1_score = int(t1.get("riskScore", 0) or 0)
    t1_flags: List[str] = list(t1.get("flags", []) or [])
    vietqr = t1.get("vietQr")

    has_apk = ".apk" in norm or "dichvucong" in norm or "vneid" in norm
    has_otp = any(k in norm for k in ["otp", "mat khau", "6 so", "ma pin", "nhap the"])
    has_bill = any(
        k in norm
        for k in ["bien lai", "chuyen roi", "chua noi tien", "giao hang gap", "bill", "photoshop"]
    )
    has_momo_phish = any(
        k in norm for k in ["m0mo", "hoan tien", "tri an", "nhan qua", "trung thuong"]
    )
    has_isolation = any(
        k in norm
        for k in ["khong chia se", "khong duoc ke", "giu bi mat", "15 phut", "truoc 21h", "khan cap"]
    )
    has_rent_scam = any(k in norm for k in ["coc phong", "giu phong", "coc tro", "ve concert"])

    a1_score = 12
    a1_detail = "Đã kiểm tra nội dung — không thấy yêu cầu mã OTP hay tệp cài đặt lạ."
    if has_apk:
        a1_score = 96
        a1_detail = "Phát hiện tệp cài đặt Android ngoài kho (.apk) hoặc giả cập nhật VNeID để chiếm quyền điện thoại."
    elif has_otp:
        a1_score = 92
        a1_detail = "Phát hiện yêu cầu mã OTP hoặc mật khẩu — ví điện tử và ngân hàng không bao giờ hỏi thông tin này."
    elif vietqr:
        a1_score = 55
        a1_detail = (
            f"Giải mã VietQR: {vietqr.get('bankName', 'Ngân hàng')} • "
            f"STK {vietqr.get('accountNumber', 'Ẩn')}. Cần đối chiếu kỹ tên người nhận."
        )

    a2_score = max(12, t1_score)
    if t1_flags:
        a2_detail = " • ".join(t1_flags[:3])
    elif has_bill:
        a2_score = max(a2_score, 88)
        a2_detail = "Có dấu hiệu kịch bản ảnh biên lai chuyển khoản giả (giục giao hàng gấp khi tài khoản chưa nổi tiền)."
    elif has_image:
        a2_detail = "Đã tiếp nhận ảnh chụp màn hình để đối chiếu dấu hiệu giao diện và biên lai giả."
    else:
        a2_detail = "Chưa ghi nhận tên miền giả mạo hay đường dẫn bất thường."

    a3_score = 10
    category = "Nội dung bình thường"
    a3_detail = "Chưa phát hiện dấu hiệu hối thúc gấp gáp, đe dọa hay cô lập nạn nhân."
    if has_apk:
        a3_score = 95
        category = "Giả mạo Công an / Dịch vụ công VNeID"
        a3_detail = "Khớp kịch bản giả cán bộ yêu cầu cài ứng dụng dịch vụ công giả kèm đe dọa khóa tài khoản."
    elif has_momo_phish:
        a3_score = 94
        category = "Giả mạo thương hiệu Ví điện tử / Hoàn tiền"
        a3_detail = "Đánh vào ưu đãi hoàn tiền kết hợp tên miền giả mạo và thúc ép trước giờ chót."
    elif has_bill:
        a3_score = 90
        category = "Nghi vấn Bill chuyển khoản giả"
        a3_detail = "Dùng áp lực shipper đứng chờ để chủ cửa hàng giao hàng trước khi kiểm tra số dư thật."
    elif has_rent_scam or (vietqr and t1_score >= 55):
        a3_score = 86
        category = "Quishing / Lừa đảo cọc ảo qua VietQR"
        a3_detail = "Dấu hiệu giục đặt cọc nhanh qua mã QR hoặc đường dẫn rút gọn che giấu đích đến."
    elif has_isolation or has_otp:
        a3_score = 85
        category = "Thao túng tâm lý chiếm đoạt tài khoản"
        a3_detail = "Phát hiện ngôn ngữ thúc ép thời gian và yêu cầu thông tin bảo mật."

    final_score = min(99, max(a1_score, a2_score, a3_score, t1_score))
    level = (
        "LOCKDOWN"
        if final_score >= 90
        else "BLOCK"
        if final_score >= 75
        else "WARN"
        if final_score >= 50
        else "SAFE"
    )

    if final_score >= 75:
        verdict = f"Phát hiện nguy cơ cao: {category}"
        voice = (
            f"Cô chú dừng lại nhé, đây có dấu hiệu rõ rệt của chiêu trò {category.lower()}. "
            "Cô chú đừng bấm đường dẫn lạ, đừng cài ứng dụng ngoài kho và tuyệt đối không đọc mã OTP hay chuyển tiền."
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
                agent="Agent 3 • Tâm Lý & Kịch Bản Lừa Đảo VN",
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
        engine="heuristic-fallback",
    )


async def analyze_xray_multiagent(
    text: Optional[str],
    url: Optional[str],
    image_base64: Optional[str],
    image_mime: Optional[str],
    tier1_signals: Optional[Dict[str, Any]],
) -> XRayAnalysisResponse:
    if get_settings().claude_configured:
        spec = load_prompt("xray_agents")
        prompt = spec.render_user(
            text=text or "(Không có)",
            url=url or "(Không có)",
            tier1_json=json.dumps(tier1_signals or {}, ensure_ascii=False),
        )
        try:
            claude_res = await call_claude_json(
                prompt=prompt,
                system_prompt=spec.system_prompt,
                image_base64=image_base64,
                image_mime=image_mime,
                max_tokens=1400,
                timeout_sec=15.0,
            )
            if claude_res:
                data, used_model = claude_res
                data["engine"] = used_model
                return XRayAnalysisResponse.model_validate(data)
        except Exception:
            pass

    return heuristic_xray_analysis(text, url, bool(image_base64), tier1_signals)
