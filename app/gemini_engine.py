import json
import os
import unicodedata
from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class PsychVectors(BaseModel):
    authority: int = Field(ge=0, le=100)
    urgency: int = Field(ge=0, le=100)
    fear: int = Field(ge=0, le=100)
    isolation: int = Field(ge=0, le=100)
    greed: int = Field(ge=0, le=100)
    financial: int = Field(ge=0, le=100)


class CallAnalysisPayload(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    level: str  # SAFE | WARN | BLOCK | LOCKDOWN
    kill_chain_stage: int = Field(ge=0, le=4)
    kill_chain_label: str
    psych_vectors: PsychVectors
    detected_tactics: List[str] = Field(default_factory=list)
    counter_question: Optional[str] = None
    voice_warning_script: Optional[str] = None
    engine: str = "heuristic-fallback"


KILL_CHAIN_LABELS = {
    0: "Hội thoại bình thường",
    1: "Bước 1: Mạo danh để tạo lòng tin",
    2: "Bước 2: Dọa nạt và hối thúc",
    3: "Bước 3: Dặn giữ bí mật, không cho kể với ai",
    4: "Bước 4: Đòi tiền hoặc mã OTP",
}


def _strip_accents(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).replace("đ", "d")


def _heuristic_call_analysis(transcript_chunk: str, history: List[str]) -> CallAnalysisPayload:
    full_raw = " ".join([*history, transcript_chunk])
    norm = _strip_accents(full_raw)

    tactics: List[str] = []

    authority = 10
    if any(k in norm for k in ["cong an", "canh sat", "vien kiem sat", "toa an", "trung uy", "can bo", "bo cong an", "tong dai", "nhan vien momo", "ngan hang"]):
        authority = 86
        tactics.append("Mạo danh công an, ngân hàng hoặc tổng đài để tạo lòng tin")
    elif any(k in norm for k in ["shipper", "giao hang", "buu ta", "cskh"]):
        authority = 48
        tactics.append("Tự xưng shipper hoặc nhân viên chăm sóc khách hàng")

    urgency = 10
    if any(k in norm for k in ["15 phut", "30 phut", "10 phut", "60 giay", "ngay lap tuc", "khan cap", "gap lam", "truoc 21h", "ngay bay gio", "sap sap nguon", "phong mo"]):
        urgency = 92
        tactics.append("Hối thúc, bắt làm ngay không cho suy nghĩ")

    fear = 8
    if any(k in norm for k in ["rua tien", "khoi to", "bat giu", "lenh bat", "vu an", "khoa tai khoan", "tu dong tru", "tai nan", "cap cuu", "bi phat"]):
        fear = 92
        tactics.append("Dọa bị bắt, bị trừ tiền hoặc báo người thân gặp nạn")

    isolation = 5
    if any(k in norm for k in ["khong duoc ke", "khong noi ai", "giu bi mat", "vu an mat", "dung noi cho con", "dung goi lai", "tuyet doi khong chia se", "mot minh"]):
        isolation = 96
        tactics.append("Dặn giữ bí mật, không cho kể với con cái")

    greed = 0
    if any(k in norm for k in ["trung thuong", "hoan tien", "hoa hong", "viec nhe", "nhan qua", "mien phi", "loi nhuan"]):
        greed = 82
        tactics.append("Hứa hoàn tiền, trúng thưởng hoặc hoa hồng")

    financial = 5
    if any(k in norm for k in ["chuyen tien", "chuyen khoan", "xac minh tai khoan", "tam giu", "otp", "6 so", "mat khau", "ma pin", ".apk", "link", "stk", "so tai khoan", "momo"]):
        financial = 98
        tactics.append("Đòi chuyển tiền, đọc mã OTP hoặc bấm link lạ")

    # Weighted risk score with escalation boost for fatal combos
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

    if risk >= 90:
        level = "LOCKDOWN"
    elif risk >= 75:
        level = "BLOCK"
    elif risk >= 55:
        level = "WARN"
    else:
        level = "SAFE"

    # Tailored counter-question & elderly voice warning
    counter_question = None
    voice_warning = None

    if "cong an" in norm or "canh sat" in norm or "vu an" in norm:
        counter_question = "Hỏi lại: “Anh cho tôi xin họ tên, đơn vị và giấy mời chính thức. Tôi sẽ lên công an phường làm việc trực tiếp.”"
        if risk >= 75:
            voice_warning = "Cô chú dừng lại một chút nhé. Công an không bao giờ gọi điện bắt giữ bí mật hay bảo chuyển tiền để xác minh. Khoản chuyển đã được giữ lại và con của cô chú đã được báo."
    elif "shipper" in norm or "hoi vien" in norm or "giao hang" in norm:
        counter_question = "Nói lại: “Tôi không bấm link nào cả, em cứ hoàn đơn về cho cửa hàng nhé.”"
        if risk >= 75:
            voice_warning = "Cô chú đừng bấm vào đường link lạ và đừng đọc mã OTP cho ai nhé. Không có gói hội viên giao hàng nào tự trừ tiền cả."
    elif "tai nan" in norm or "cap cuu" in norm or "phong mo" in norm:
        counter_question = "Cúp máy rồi gọi lại vào số quen của con, hoặc hỏi một chuyện riêng chỉ người nhà mới biết."
        if risk >= 75:
            voice_warning = "Cô chú bình tĩnh nhé. Kẻ gian hay giả giọng người thân bị tai nạn để đòi tiền gấp. Cô chú khoan chuyển tiền và gọi lại vào số quen của con trước đã."
    elif risk >= 55:
        counter_question = "Nói lại: “Tôi sẽ hỏi con tôi và gọi tổng đài chính thức trước khi làm gì.”"
        if risk >= 75:
            voice_warning = "Cô chú dừng lại một chút nhé. Cuộc gọi này rất giống lừa đảo, cô chú đừng chuyển tiền và đừng đọc mã OTP cho ai cả."

    return CallAnalysisPayload(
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
        detected_tactics=tactics,
        counter_question=counter_question,
        voice_warning_script=voice_warning,
        engine="heuristic-fallback",
    )


async def analyze_call_with_gemini(transcript_chunk: str, history: List[str]) -> CallAnalysisPayload:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_gemini_api_key_here":
        return _heuristic_call_analysis(transcript_chunk, history)

    model_name = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    conversation_text = "\n".join([f"- {line}" for line in [*history[-8:], transcript_chunk]])

    prompt = f"""Bạn là chuyên gia AI chống lừa đảo trực tuyến tại Việt Nam (hệ thống KinShield tích hợp ví MoMo).
Phân tích đoạn hội thoại cuộc gọi dưới đây để phát hiện lừa đảo thao túng tâm lý (giả công an/VNeID, giả shipper thu 15k, giả người thân cấp cứu/deepfake, việc nhẹ lương cao, đòi OTP, đòi chuyển tiền xác minh).

Hội thoại gần nhất:
{conversation_text}

Quy tắc chấm điểm bắt buộc:
- risk_score: 0-100.
- level: SAFE (<55), WARN (55-74), BLOCK (75-89), LOCKDOWN (>=90).
- kill_chain_stage: 0 (bình thường), 1 (giả danh), 2 (gây sợ/gấp gáp), 3 (cô lập cấm kể ai), 4 (đòi chuyển tiền/OTP/cài APK/bấm link độc).
- kill_chain_label: dạng "Bước N: ..." bằng lời thường ngày, ví dụ "Bước 2: Dọa nạt và hối thúc".
- psych_vectors: chấm 0-100 cho 6 chiều: authority, urgency, fear, isolation, greed, financial.
- detected_tactics: 1-3 thủ đoạn phát hiện được, mỗi ý dưới 12 chữ, lời thường ngày như "Dặn giữ bí mật, không cho kể với con cái".
- counter_question: nếu risk_score >= 55, một gợi ý ngắn cho người lớn tuổi: bắt đầu bằng "Hỏi lại:" hoặc "Nói lại:" kèm một câu trong ngoặc kép, hoặc một việc nên làm ngay (ví dụ gọi lại vào số quen của con).
- voice_warning_script: nếu risk_score >= 75, viết 2-3 câu ngắn bằng tiếng Việt cho người lớn tuổi (xưng "cô chú"): ấm áp, bình tĩnh nhưng dứt khoát, nói rõ việc cần làm.
- Văn phong chung cho mọi trường chữ: lời nói thường ngày, không viết IN HOA, không dùng dấu chấm than, không dùng thuật ngữ kỹ thuật hay tiếng Anh (OTP được phép).
- engine: "{model_name}"
"""
    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=CallAnalysisPayload,
                temperature=0.1,
            ),
        )
        raw = response.text or ""
        parsed = CallAnalysisPayload.model_validate(json.loads(raw))
        parsed.engine = model_name
        return parsed
    except Exception:
        return _heuristic_call_analysis(transcript_chunk, history)
