import asyncio
import json
import unicodedata
from typing import Any, Dict, List, Optional

from app.core.config import get_settings
from app.core.prompt_loader import load_prompt
from app.providers.claude_client import call_claude_json
from app.rag.qdrant_store import get_scam_rag
from app.schemas.call import CallAnalysisResponse, PsychVectors

KILL_CHAIN_LABELS = {
    0: "Hội thoại bình thường",
    1: "Bước 1: Giả danh để tạo lòng tin",
    2: "Bước 2: Dọa nạt và hối thúc",
    3: "Bước 3: Dặn giữ bí mật, tách khỏi gia đình",
    4: "Bước 4: Yêu cầu chuyển tiền, đọc OTP hoặc cài ứng dụng lạ",
}


def _strip_accents(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).replace("đ", "d")


def heuristic_call_analysis(
    transcript_chunk: str,
    history: List[str],
    matched_patterns: Optional[List[Dict[str, Any]]] = None,
) -> CallAnalysisResponse:
    full_raw = " ".join([*history, transcript_chunk])
    norm = _strip_accents(full_raw)
    tactics: List[str] = []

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
        ]
    ):
        authority = 86
        tactics.append("Giả danh công an hoặc nhân viên ngân hàng")
    elif any(k in norm for k in ["shipper", "giao hang", "buu ta", "cskh"]):
        authority = 48
        tactics.append("Giả danh người giao hàng gọi thu phí lạ")

    urgency = 10
    if any(
        k in norm
        for k in [
            "15 phut",
            "30 phut",
            "10 phut",
            "60 giay",
            "ngay lap tuc",
            "khan cap",
            "gap lam",
            "truoc 21h",
            "ngay bay gio",
            "sap sap nguon",
            "phong mo",
        ]
    ):
        urgency = 92
        tactics.append("Hối thúc làm gấp trong vài phút để không kịp suy nghĩ")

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
        ]
    ):
        fear = 92
        tactics.append("Dọa dính vụ án, tai nạn hoặc bị trừ tiền tự động")

    isolation = 5
    if any(
        k in norm
        for k in [
            "khong duoc ke",
            "khong noi ai",
            "giu bi mat",
            "vu an mat",
            "dung noi cho con",
            "dung goi lai",
            "tuyet doi khong chia se",
            "mot minh",
        ]
    ):
        isolation = 96
        tactics.append("Dặn giữ bí mật, không cho kể với con cái")

    greed = 0
    if any(
        k in norm
        for k in ["trung thuong", "hoan tien", "hoa hong", "viec nhe", "nhan qua", "mien phi"]
    ):
        greed = 82
        tactics.append("Hứa thưởng tiền hoặc hoàn tiền bất thường")

    financial = 5
    if any(
        k in norm
        for k in [
            "chuyen tien",
            "chuyen khoan",
            "xac minh tai khoan",
            "tam giu",
            "otp",
            "6 so",
            "mat khau",
            "ma pin",
            ".apk",
            "link",
            "stk",
            "so tai khoan",
            "momo",
        ]
    ):
        financial = 98
        tactics.append("Yêu cầu chuyển tiền, đọc mã OTP hoặc cài tệp lạ")

    weighted = int(
        authority * 0.18
        + urgency * 0.16
        + fear * 0.16
        + isolation * 0.22
        + financial * 0.28
        + greed * 0.10
    )
    if financial >= 90 and (isolation >= 80 or fear >= 80 or urgency >= 80):
        risk = max(weighted, 94)
    elif isolation >= 85 and (authority >= 75 or fear >= 80):
        risk = max(weighted, 72)
    elif financial >= 90:
        risk = max(weighted, 82)
    else:
        risk = min(99, weighted)

    stage = 0
    if financial >= 80:
        stage = 4
    elif isolation >= 75:
        stage = 3
    elif fear >= 65 or urgency >= 65:
        stage = 2
    elif authority >= 45 or greed >= 60:
        stage = 1

    level = (
        "LOCKDOWN"
        if risk >= 90
        else "BLOCK"
        if risk >= 75
        else "WARN"
        if risk >= 55
        else "SAFE"
    )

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
    conversation_text = "\n".join([f"- {line}" for line in [*history[-8:], transcript_chunk]])
    rag_query = " ".join([*history[-4:], transcript_chunk]).strip()
    matched_patterns = await asyncio.to_thread(get_scam_rag().search, rag_query, 3)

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
                max_tokens=900,
                timeout_sec=10.0,
            )
            if claude_res:
                data, used_model = claude_res
                data["matched_patterns"] = matched_patterns
                data["engine"] = used_model
                return CallAnalysisResponse.model_validate(data)
        except Exception:
            pass

    return heuristic_call_analysis(
        transcript_chunk, history, matched_patterns=matched_patterns
    )
