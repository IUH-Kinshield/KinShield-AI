from app.rag.qdrant_store import ScamPatternRAG
from app.routers.health import _build_health_payload
from app.services.call_analyzer import heuristic_call_analysis
from app.services.xray_analyzer import heuristic_xray_analysis


def run_rag_tests() -> None:
    rag = ScamPatternRAG()
    status = rag.status()
    assert status["patternCount"] == 22, f"Expected 22 patterns, got {status}"
    assert status["vectorDim"] >= 128

    # Test Top-1 recall across 6 distinct Vietnamese scam categories via Qdrant cosine + hybrid search
    cases = [
        (
            "Tôi là cán bộ công an, CCCD của cô dính đường dây rửa tiền, giữ bí mật không kể con cái và chuyển tiền xác minh",
            "VN-SCAM-01",
        ),
        (
            "Cập nhật định danh mức 2 VNeID qua đường link tải file .apk dichvucong",
            "VN-SCAM-02",
        ),
        (
            "Shipper giao hàng gọi báo bấm link hủy gói hội viên tự động trừ tiền 3.5 triệu mỗi tháng",
            "VN-SCAM-03",
        ),
        (
            "Khách gửi ảnh bill chuyển khoản thành công chỉnh sửa Photoshop giục giao hàng gấp khi tài khoản chưa nổi tiền",
            "VN-SCAM-06",
        ),
        (
            "Tuyển cộng tác viên online Shopee TikTok việc nhẹ lương cao nạp tiền làm nhiệm vụ chốt đơn nhận hoa hồng",
            "VN-SCAM-09",
        ),
        (
            "Thông báo phạt nguội cảnh sát giao thông CSGT yêu cầu bấm link nộp phạt online nếu không sẽ tước bằng lái",
            "VN-SCAM-21",
        ),
    ]

    for query, expected_id in cases:
        hits = rag.search(query, top_k=3)
        assert hits, f"No RAG hits for: {query}"
        assert hits[0]["id"] == expected_id, f"Expected {expected_id}, got {hits[0]['id']} ({hits[0]['score']}) for: {query}"

    # Anti-false-positive check: benign everyday message should not trigger high-confidence scam match
    benign_hits = rag.search("Mẹ ơi chiều nay 6 giờ con ghé nhà ăn cơm với canh chua cá lóc nha", top_k=3)
    assert not benign_hits or benign_hits[0]["score"] < 0.35, f"Benign false hit: {benign_hits}"

    # End-to-end integration with X-Ray & Call heuristics
    ctv_hits = rag.search("Tuyển cộng tác viên chốt đơn Shopee nạp tiền làm nhiệm vụ", top_k=3)
    xray = heuristic_xray_analysis(
        text="Tuyển cộng tác viên chốt đơn Shopee nạp tiền làm nhiệm vụ",
        url=None,
        has_image=False,
        tier1_signals=None,
        matched_patterns=ctv_hits,
    )
    assert xray.risk_score >= 75
    assert xray.matched_patterns and xray.matched_patterns[0]["id"] == "VN-SCAM-09"

    call = heuristic_call_analysis(
        "Tôi là cán bộ công an, chuyển tiền xác minh ngay",
        [],
        matched_patterns=rag.search("công an chuyển tiền xác minh rửa tiền", top_k=3),
    )
    assert call.matched_patterns and call.matched_patterns[0]["id"] == "VN-SCAM-01"

    health = _build_health_payload()
    assert health["rag"]["patternCount"] == 22

    print(
        f"QDRANT RAG OK: mode={status['qdrantMode']} | embedder={status['embedder']} | "
        f"dim={status['vectorDim']} | patterns={status['patternCount']} | top1_accuracy=6/6 | benign_hits={len(benign_hits)}"
    )


if __name__ == "__main__":
    run_rag_tests()
