import asyncio
import json
import unicodedata
from typing import Any, Dict, List, Optional

from app.core.config import get_settings
from app.core.prompt_loader import load_prompt
from app.forensics.fusion import fuse_forensics_signals
from app.forensics.image_forensics import analyze_image_forensics
from app.forensics.url_inspector import inspect_url_forensics
from app.providers.claude_client import call_claude_json
from app.rag.qdrant_store import get_scam_rag
from app.schemas.xray import AgentFinding, XRayAnalysisResponse


def _strip_accents(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).replace("đ", "d")


def _score_to_level(score: int) -> str:
    if score >= 90:
        return "LOCKDOWN"
    if score >= 75:
        return "BLOCK"
    if score >= 50:
        return "WARN"
    return "SAFE"


def heuristic_xray_analysis(
    text: Optional[str],
    url: Optional[str],
    has_image: bool,
    tier1_signals: Optional[Dict[str, Any]],
    forensics_report: Optional[Dict[str, Any]] = None,
    matched_patterns: Optional[List[Dict[str, Any]]] = None,
) -> XRayAnalysisResponse:
    raw = f"{text or ''} {url or ''}".strip()
    norm = _strip_accents(raw)
    t1 = tier1_signals or {}
    t1_score = int(t1.get("riskScore", 0) or 0)
    t1_flags: List[str] = list(t1.get("flags", []) or [])
    vietqr = t1.get("vietQr")

    fused = forensics_report or fuse_forensics_signals(t1, None, None)
    fused_score = int(fused.get("combinedScore", t1_score) or 0)
    fused_flags: List[str] = list(fused.get("flags", []) or t1_flags)
    url_rep = fused.get("urlInspector") or {}
    img_rep = fused.get("imageInspector") or {}
    url_signals = url_rep.get("signals") or {}
    rag_hits = list(matched_patterns or [])
    top_rag = rag_hits[0] if rag_hits else None

    has_apk = (
        ".apk" in norm
        or "dichvucong" in norm
        or "vneid" in norm
        or bool(url_signals.get("directApk"))
        or bool(url_signals.get("hasApkLink"))
    )
    has_otp = (
        any(k in norm for k in ["otp", "mat khau", "6 so", "ma pin", "nhap the"])
        or bool(url_signals.get("hasPasswordInput"))
        or bool(url_signals.get("hasSensitivePrompt"))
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

    final_score = min(99, max(a1_score, a2_score, a3_score, fused_score))
    level = _score_to_level(final_score)

    if final_score >= 75:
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
    rag_query = " ".join(part for part in (text or "", url or "") if part).strip()

    # Run Block 1 (URL + Image Forensics) & Block 2 (Qdrant Vector RAG) in parallel
    url_task = inspect_url_forensics(url=url, text=text)
    image_task = asyncio.to_thread(analyze_image_forensics, image_base64)
    rag_task = asyncio.to_thread(get_scam_rag().search, rag_query, 3)

    url_report, image_report, matched_patterns = await asyncio.gather(
        url_task, image_task, rag_task
    )

    fused_forensics = fuse_forensics_signals(
        tier1_signals=tier1_signals,
        url_report=url_report,
        image_report=image_report,
    )

    if get_settings().claude_configured:
        spec = load_prompt("xray_agents")
        prompt = spec.render_user(
            text=text or "(Không có)",
            url=url or "(Không có)",
            tier1_json=json.dumps(tier1_signals or {}, ensure_ascii=False),
            forensics_json=json.dumps(fused_forensics, ensure_ascii=False),
            rag_context_json=json.dumps(matched_patterns, ensure_ascii=False),
        )
        try:
            claude_res = await call_claude_json(
                prompt=prompt,
                system_prompt=spec.system_prompt,
                image_base64=image_base64,
                image_mime=image_mime,
                max_tokens=1500,
                timeout_sec=15.0,
            )
            if claude_res:
                data, used_model = claude_res
                hard_score = int(fused_forensics.get("combinedScore", 0) or 0)
                if hard_score >= 85 and int(data.get("risk_score", 0) or 0) < hard_score:
                    data["risk_score"] = hard_score
                    data["level"] = _score_to_level(hard_score)
                data["forensics"] = fused_forensics
                data["matched_patterns"] = matched_patterns
                data["engine"] = used_model
                return XRayAnalysisResponse.model_validate(data)
        except Exception:
            pass

    return heuristic_xray_analysis(
        text=text,
        url=url,
        has_image=bool(image_base64),
        tier1_signals=tier1_signals,
        forensics_report=fused_forensics,
        matched_patterns=matched_patterns,
    )
