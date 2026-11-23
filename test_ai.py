import asyncio
from app.main import CallChunkRequest, analyze_call_chunk, health


async def main() -> None:
    h = await health()
    print("HEALTH:", h)
    assert h["status"] == "ok"

    safe = await analyze_call_chunk(
        CallChunkRequest(
            room_id="FAM-2026",
            transcript_chunk="Mẹ ơi chiều nay con ghé về ăn cơm nha",
        )
    )
    print("SAFE:", safe.risk_score, safe.level, safe.kill_chain_stage)
    assert safe.level == "SAFE"

    scam = await analyze_call_chunk(
        CallChunkRequest(
            room_id="FAM-2026",
            transcript_chunk=(
                "Tôi là cán bộ Công an, CCCD của cô dính đường dây rửa tiền. "
                "Tuyệt đối không được kể cho con cái, mở MoMo chuyển tiền xác minh 50 triệu trong 15 phút!"
            ),
        )
    )
    print(
        "LOCKDOWN:",
        scam.risk_score,
        scam.level,
        "stage=",
        scam.kill_chain_stage,
        "engine=",
        scam.engine,
        "tactics=",
        len(scam.detected_tactics),
    )
    assert scam.level == "LOCKDOWN"
    assert scam.kill_chain_stage == 4
    assert scam.voice_warning_script is not None
    print("ALL AI SERVICE CHECKS PASSED")


if __name__ == "__main__":
    asyncio.run(main())
