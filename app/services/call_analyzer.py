"""
===============================================================================
LỚP 2 — LIVE CALL PSYCHOLOGICAL INTERVENTION (Phát hiện 4 bước thao túng cuộc gọi)
===============================================================================
Cách hoạt động (nhận từng đoạn lời thoại STT khi cha mẹ mở loa ngoài nghe cùng):
  1. Tra Qdrant RAG (22 kịch bản lừa đảo VN) theo ngữ cảnh 4 câu gần nhất.
  2. Chấm điểm 6 vector tâm lý: Uy quyền · Gấp gáp · Sợ hãi · Cô lập · Lòng tham · Đòi tiền.
  3. Xác định 4 bước leo thang (Kill Chain Stage 1 → 4) và 3 ngưỡng can thiệp:
     - >= 55đ (WARN)     : Hiện câu hỏi vặn ngắn trên màn hình cho cha mẹ hỏi lại.
     - >= 75đ (BLOCK)    : Phát giọng nữ tiếng Việt ấm áp (Edge-TTS) cắt cơn hoảng loạn.
     - >= 90đ (LOCKDOWN) : Tự kích hoạt Lớp 3 (khóa tạm 180s + báo SOS Máy Con, ẩn thoại).
  4. Dùng Claude phân tích sâu nếu có API key; mất mạng tự hạ cánh sang Heuristic offline.
===============================================================================
"""

import asyncio
import json
import unicodedata
from typing import Any, Dict, List, Optional

from app.core.config import get_settings
from app.core.prompt_loader import load_prompt
from app.providers.claude_client import call_claude_json
from app.rag.qdrant_store import get_scam_rag
from app.schemas.call import CallAnalysisResponse, PsychVectors

# 4 giai đoạn leo thang kinh điển của kịch bản lừa đảo qua điện thoại tại VN
KILL_CHAIN_LABELS = {
    0: "Hội thoại bình thường",
    1: "Bước 1: Giả danh để tạo lòng tin",
    2: "Bước 2: Dọa nạt và hối thúc",
    3: "Bước 3: Dặn giữ bí mật, tách khỏi gia đình",
    4: "Bước 4: Yêu cầu chuyển tiền, đọc OTP hoặc cài ứng dụng lạ",
}


def _strip_accents(text: str) -> str:
    """Bỏ dấu tiếng Việt để so khớp câu thoại không phụ thuộc lỗi chính tả STT."""
    nfkd = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).replace("đ", "d")


def heuristic_call_analysis(
    transcript_chunk: str,
    history: List[str],
    matched_patterns: Optional[List[Dict[str, Any]]] = None,
) -> CallAnalysisResponse:
    """
    Bộ chấm điểm tâm lý cuộc gọi dự phòng offline (chạy < 5ms, không cần Claude).
    Gộp lịch sử hội thoại + câu thoại mới nhất để bắt đúng chuỗi leo thang 4 bước.
    """
    full_raw = " ".join([*history, transcript_chunk])
    norm = _strip_accents(full_raw)
    tactics: List[str] = []

    # --- Bước 1: Đo 6 vector tâm lý thao túng ---
    # 1) Uy quyền (giả công an, viện kiểm sát, ngân hàng, điện lực, thuế, shipper...)
    authority = 10
    if any(
        k in norm
        for k in [
            "cong an",
            "canh sat",
            "vien kiem sat",
            "toa an",
            "trung uy",
            "can bo",
            "bo cong an",
            "tong dai",
            "nhan vien momo",
            "ngan hang",
            "dien luc",
            "evn",
            "bao hiem xa hoi",
            "csgt",
            "cuc thue",
            "co quan dieu tra",
            "ky thuat vien",
            "giam doc san",
        ]
    ):
        authority = 86
        tactics.append("Giả danh cơ quan chức năng, điện lực hoặc nhân viên ngân hàng")
    elif any(k in norm for k in ["shipper", "giao hang", "buu ta", "cskh", "nha chua", "thu ky thay"]):
        authority = 55
        tactics.append("Giả danh người giao hàng hoặc tổ chức uy tín gọi thu phí lạ")

    # 2) Gấp gáp (ép xử lý trong vài phút để cha mẹ không kịp kiểm chứng)
    urgency = 10
    if any(
        k in norm
        for k in [
            "15 phut",
            "30 phut",
            "10 phut",
            "60 giay",
            "30 giay",
            "2 gio",
            "2 tieng",
            "ngay lap tuc",
            "khan cap",
            "gap lam",
            "truoc 21h",
            "ngay bay gio",
            "sap sap nguon",
            "phong mo",
            "ngay tai cho",
            "hom nay",
            "dong cong",
            "lien di",
            "nhanh",
        ]
    ):
        urgency = 92
        tactics.append("Hối thúc làm gấp trong vài phút để không kịp suy nghĩ")

    # 3) Sợ hãi (dọa rửa tiền, khởi tố, tai nạn cấp cứu, cắt điện, mất lương hưu, bồi thường)
    fear = 8
    if any(
        k in norm
        for k in [
            "rua tien",
            "khoi to",
            "bat giu",
            "lenh bat",
            "vu an",
            "khoa tai khoan",
            "tu dong tru",
            "tai nan",
            "cap cuu",
            "bi phat",
            "cat dien",
            "mat luong huu",
            "bo tron",
            "bi hack",
            "mat sach tien",
            "van han",
            "boi thuong",
            "khong mo",
            "nga xe",
            "lam hong xe",
        ]
    ):
        fear = 92
        tactics.append("Dọa dính vụ án, tai nạn, cắt điện hoặc bị trừ tiền tự động")

    # 4) Cô lập gia đình (dấu hiệu đặc trưng nhất: "cấm kể cho con", "giữ bí mật")
    isolation = 5
    if any(
        k in norm
        for k in [
            "khong duoc ke",
            "khong noi ai",
            "giu bi mat",
            "giu kin",
            "vu an mat",
            "dieu tra mat",
            "dung noi cho con",
            "dung ke",
            "dung bao",
            "cam bao",
            "dung ban voi",
            "dung goi lai",
            "dung goi cho bo me",
            "dung goi cho ai",
            "tuyet doi khong chia se",
            "cho vang nguoi",
            "khong duoc tat may",
            "mot minh",
        ]
    ):
        isolation = 96
        tactics.append("Dặn giữ bí mật, không cho kể với con cái")

    # 5) Lòng tham / Ưu đãi bất thường
    greed = 0
    if any(
        k in norm
        for k in [
            "trung thuong",
            "hoan tien",
            "hoa hong",
            "viec nhe",
            "nhan qua",
            "cong tac vien",
            "nhiem vu",
            "san vang",
            "loi nhuan",
            "chiet khau",
            "co phieu noi bo",
            "song lon",
            "luong 1 trieu",
            "rut loi",
        ]
    ):
        greed = 84
        tactics.append("Hứa thưởng tiền, việc nhẹ lương cao hoặc lợi nhuận bất thường")

    # 6) Đòi tiền / OTP / Cài .apk / Điều khiển từ xa AnyDesk
    financial = 5
    if any(
        k in norm
        for k in [
            "chuyen tien",
            "chuyen khoan",
            "chuyen gap",
            "chuyen tam",
            "chuyen ngay",
            "chuyen toan bo",
            "nap truoc",
            "nap thu",
            "dong tien ngay",
            "xac minh tai khoan",
            "tam giu",
            "tai khoan bao lanh",
            "tai khoan dinh danh",
            "tai khoan ca nhan",
            "tai khoan ban chau",
            "niem phong",
            "ky quy",
            "cong duc",
            "otp",
            "o t p",
            "6 so",
            "mat khau",
            "ma pin",
            ".apk",
            "apk",
            "anydesk",
            "teamviewer",
            "quyen tro nang",
            "dieu khien tu xa",
            "cai ung dung",
            "cai tep",
            "link",
            "stk",
            "so tai khoan",
            "mo momo",
            "chuyen momo",
        ]
    ):
        financial = 98
        tactics.append("Yêu cầu chuyển tiền, đọc mã OTP hoặc cài ứng dụng điều khiển từ xa")

    # Bảo vệ chống báo nhầm ca bình thường / người thân cảnh báo / tổng đài nhắc không đòi OTP
    has_benign_disclaimer = any(
        k in norm
        for k in [
            "khong bao gio yeu cau otp",
            "khong giao dich chuyen tien qua dien thoai",
            "khong thu bat ky khoan phi",
            "canh bao bon gia danh",
            "tuyet doi khong tin",
            "con ve con dong tien",
            "ra chi nhanh ngan hang",
            "ra tru so uy ban phuong",
        ]
    )
    if has_benign_disclaimer and isolation < 50:
        financial = 5
        authority = min(authority, 20)
        fear = min(fear, 15)
        urgency = min(urgency, 15)
        tactics = []

    # --- Bước 2: Tính tổng điểm có trọng số + luật leo thang tổ hợp ---
    weighted = int(
        authority * 0.18
        + urgency * 0.16
        + fear * 0.16
        + isolation * 0.22
        + financial * 0.28
        + greed * 0.10
    )
    if financial >= 90 and (isolation >= 80 or fear >= 80 or urgency >= 80):
        risk = max(weighted, 94)  # Tổ hợp đòi tiền + cô lập/dọa → chốt LOCKDOWN
    elif isolation >= 85 and (authority >= 75 or fear >= 80):
        risk = max(weighted, 72)
    elif financial >= 90:
        risk = max(weighted, 82)
    else:
        risk = min(99, weighted)

    # Xác định giai đoạn Kill Chain (0 → 4)
    stage = 0
    if financial >= 80:
        stage = 4
    elif isolation >= 75:
        stage = 3
    elif fear >= 65 or urgency >= 65:
        stage = 2
    elif authority >= 45 or greed >= 60:
        stage = 1

    # Quy đổi sang 4 mức can thiệp (55 WARN / 75 BLOCK+TTS / 90 LOCKDOWN→Lớp 3)
    level = (
        "LOCKDOWN"
        if risk >= 90
        else "BLOCK"
        if risk >= 75
        else "WARN"
        if risk >= 55
        else "SAFE"
    )

    # --- Bước 3: Chọn câu hỏi vặn (>= 55đ) & kịch bản giọng đọc Edge-TTS (>= 75đ) ---
    counter_question = None
    voice_warning = None

    if "cong an" in norm or "canh sat" in norm or "vu an" in norm:
        counter_question = (
            'Hỏi lại: "Cho tôi xin họ tên, số hiệu và gửi giấy mời chính thức về công an phường."'
        )
        if risk >= 75:
            voice_warning = (
                "Cô chú dừng lại ngay nhé. Công an không bao giờ gọi điện dặn giữ bí mật "
                "hay yêu cầu chuyển tiền xác minh. Giao dịch đã được tạm giữ và báo cho con của cô chú."
            )
    elif "shipper" in norm or "hoi vien" in norm or "giao hang" in norm:
        counter_question = 'Nói lại: "Tôi không bấm đường dẫn hủy gói nào cả, anh cứ hoàn đơn về cho cửa hàng."'
        if risk >= 75:
            voice_warning = (
                "Cô chú đừng bấm vào đường dẫn lạ và đừng đọc 6 số OTP cho ai nhé. "
                "Không có gói hội viên giao hàng nào tự động trừ tiền mỗi tháng cả."
            )
    elif "tai nan" in norm or "cap cuu" in norm or "phong mo" in norm:
        counter_question = "Gọi lại trực tiếp vào số điện thoại quen thuộc của con để kiểm tra ngay."
        if risk >= 75:
            voice_warning = (
                "Cô chú bình tĩnh dừng chuyển tiền đã nhé. Kẻ gian hay giả giọng người thân bị tai nạn "
                "để hối chuyển vào tài khoản lạ. Hãy gọi lại vào số quen của con trước."
            )
    elif risk >= 55:
        counter_question = 'Nói lại: "Tôi cần gọi hỏi lại người thân trước khi làm bất kỳ giao dịch nào."'
        if risk >= 75:
            voice_warning = (
                "Cô chú tạm dừng lại nhé, cuộc gọi này có nhiều dấu hiệu lừa đảo. "
                "Tuyệt đối không chuyển tiền và không đọc mã OTP cho người lạ."
            )

    # Nếu chưa có câu mẫu cứng → lấy câu hỏi vặn & lời khuyên từ Top-1 Qdrant RAG
    rag_hits = list(matched_patterns or [])
    top_rag = rag_hits[0] if rag_hits else None
    if top_rag and not counter_question and risk >= 55:
        counter_question = f'Hỏi lại: "{top_rag.get("counter_question", "")}"'
    if top_rag and not voice_warning and risk >= 75:
        voice_warning = str(top_rag.get("elderly_advice") or "") or None

    return CallAnalysisResponse(
        risk_score=risk,
        level=level,
        kill_chain_stage=stage,
        kill_chain_label=KILL_CHAIN_LABELS[stage],
        psych_vectors=PsychVectors(
            authority=authority,
            urgency=urgency,
            fear=fear,
            isolation=isolation,
            greed=greed,
            financial=financial,
        ),
        detected_tactics=tactics[:3],
        counter_question=counter_question,
        voice_warning_script=voice_warning,
        matched_patterns=rag_hits,
        engine="heuristic-fallback",
    )


async def analyze_call_chunk(
    transcript_chunk: str,
    history: List[str],
) -> CallAnalysisResponse:
    """
    Điểm vào chính của Lớp 2 (`POST /ai/call-analyze`).
    Tra Qdrant RAG theo lời thoại gần nhất → gọi Claude chấm tâm lý → fallback Heuristic.
    """
    conversation_text = "\n".join([f"- {line}" for line in [*history[-8:], transcript_chunk]])
    rag_query = " ".join([*history[-4:], transcript_chunk]).strip()

    # Bước 1: Tra Top-3 kịch bản lừa đảo VN gần nhất từ Qdrant Vector DB
    matched_patterns = await asyncio.to_thread(get_scam_rag().search, rag_query, 3)

    # Bước 2: Gọi Claude đọc ngữ cảnh cuộc gọi + kịch bản RAG để chấm 4 bước & viết câu nhắc
    if get_settings().claude_configured:
        spec = load_prompt("call_analysis")
        prompt = spec.render_user(
            conversation_text=conversation_text,
            rag_context_json=json.dumps(matched_patterns, ensure_ascii=False),
        )
        try:
            claude_res = await call_claude_json(
                prompt=prompt,
                system_prompt=spec.system_prompt,
                max_tokens=1200,
                timeout_sec=14.0,
            )
            if claude_res:
                data, used_model = claude_res
                data["matched_patterns"] = matched_patterns
                data["engine"] = used_model
                return CallAnalysisResponse.model_validate(data)
        except Exception:
            pass

    # Bước 3: Fallback offline đảm bảo luôn trả kết quả tức thì không gián đoạn cuộc gọi
    return heuristic_call_analysis(
        transcript_chunk, history, matched_patterns=matched_patterns
    )
