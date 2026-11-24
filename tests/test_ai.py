from app.core.prompt_loader import load_prompt
from app.main import app
from app.services.call_analyzer import heuristic_call_analysis
from app.services.xray_analyzer import heuristic_xray_analysis


def run_checks() -> None:
    call_prompt = load_prompt("call_analysis")
    xray_prompt = load_prompt("xray_agents")
    assert call_prompt.version == "1.1.0"
    assert xray_prompt.version == "1.2.0"
    assert "{conversation_text}" in call_prompt.user_template
    assert "{rag_context_json}" in call_prompt.user_template
    assert "{tier1_json}" in xray_prompt.user_template
    assert "{forensics_json}" in xray_prompt.user_template
    assert "{rag_context_json}" in xray_prompt.user_template

    safe_call = heuristic_call_analysis("Mẹ ơi chiều nay con ghé về ăn cơm nha", [])
    assert safe_call.level == "SAFE"

    scam_call = heuristic_call_analysis(
        "Tôi là cán bộ Công an, CCCD của cô dính đường dây rửa tiền. "
        "Tuyệt đối không được kể cho con cái, mở MoMo chuyển tiền xác minh 50 triệu trong 15 phút!",
        [],
    )
    assert scam_call.level == "LOCKDOWN"
    assert scam_call.kill_chain_stage == 4
    assert scam_call.voice_warning_script is not None

    xray_res = heuristic_xray_analysis(
        text="Bấm https://m0mo-hoantien.xyz nhập mật khẩu và 6 số OTP trước 21h",
        url="https://m0mo-hoantien.xyz",
        has_image=False,
        tier1_signals={"riskScore": 95, "flags": ["Giả mạo thương hiệu MOMO"]},
    )
    assert xray_res.level == "LOCKDOWN"
    assert len(xray_res.findings) == 4

    print(
        f"OK: {app.title} | routes={len(app.routes)} | "
        f"prompts=({call_prompt.name}@{call_prompt.version}, {xray_prompt.name}@{xray_prompt.version}) | "
        f"call={scam_call.risk_score}/{scam_call.level} | xray={xray_res.risk_score}/{xray_res.level}"
    )


if __name__ == "__main__":
    run_checks()
