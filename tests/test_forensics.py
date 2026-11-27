import base64
import io

from PIL import Image, ImageDraw, PngImagePlugin

from app.forensics.fusion import fuse_forensics_signals
from app.forensics.image_forensics import analyze_image_forensics
from app.forensics.url_inspector import (
    extract_candidate_urls,
    inspect_html_dom,
    is_official_vn_domain,
    is_safe_public_host,
)
from app.forensics.vietqr_parser import _crc16_ccitt_false, parse_vietqr_payload
from app.services.xray_analyzer import heuristic_xray_analysis


def _make_clean_jpeg_b64() -> str:
    img = Image.new("RGB", (320, 480), color=(248, 246, 240))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=90)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _make_tampered_bill_png_b64() -> str:
    # Start with a compressed JPEG base, then paste sharp edited text + Adobe Photoshop metadata
    base = Image.new("RGB", (360, 520), color=(244, 240, 232))
    draw_base = ImageDraw.Draw(base)
    draw_base.rectangle([20, 20, 340, 500], outline=(180, 175, 165), width=2)
    jbuf = io.BytesIO()
    base.save(jbuf, format="JPEG", quality=45)
    jbuf.seek(0)
    reopened = Image.open(jbuf).convert("RGB")

    # Simulate forged high-contrast amount patch pasted on top
    draw = ImageDraw.Draw(reopened)
    draw.rectangle([70, 180, 290, 250], fill=(255, 255, 255), outline=(220, 30, 30), width=4)
    for y in range(192, 242, 6):
        draw.line([(85, y), (275, y)], fill=(10, 20, 30), width=3)

    meta = PngImagePlugin.PngInfo()
    meta.add_text("Software", "Adobe Photoshop 2026 (Windows)")
    out = io.BytesIO()
    reopened.save(out, format="PNG", pnginfo=meta)
    return base64.b64encode(out.getvalue()).decode("ascii")


def run_forensics_tests() -> None:
    # 1. URL extraction & defanged URL normalization
    urls = extract_candidate_urls(
        text="Bấm vào m0mo[.]xyz hoặc https://bit.ly/qua-tang để nhận thưởng!",
        explicit_url="m0mo[.]xyz/login",
    )
    assert urls[0] == "https://m0mo.xyz/login"
    assert "https://bit.ly/qua-tang" in urls

    # 2. SSRF Guard checks (loopback, private, AWS metadata, DNS rebinding)
    for bad_host in ("localhost", "127.0.0.1", "10.0.0.5", "192.168.1.10", "169.254.169.254", "::1", "db.internal"):
        ok, reason = is_safe_public_host(bad_host)
        assert not ok and reason and "SSRF" in reason, f"Expected SSRF block for {bad_host}"

    ok_rebinding, reason_rebind = is_safe_public_host(
        "evil-rebind.xyz", resolver=lambda _h: ["127.0.0.1"]
    )
    assert not ok_rebinding and reason_rebind and "SSRF" in reason_rebind

    ok_public, _ = is_safe_public_host("momo.vn", resolver=lambda _h: ["104.18.22.10"])
    assert ok_public
    assert is_official_vn_domain("momo.vn")
    assert is_official_vn_domain("pay.momo.vn")
    assert is_official_vn_domain("kinshield.click")
    assert is_official_vn_domain("www.kinshield.click")
    assert not is_official_vn_domain("m0mo-hoantien.xyz")
    assert not is_official_vn_domain("docs.google.com")
    assert not is_official_vn_domain("sites.google.com")

    # 3. HTML DOM Inspector: Fake MoMo credential harvesting after 2-hop redirect
    phish_html = """
    <html><head><title>Ví MoMo - Xác nhận hoàn tiền 2.000.000đ</title></head>
    <body>
      <h1>Đăng nhập Ví MoMo để nhận quà</h1>
      <form action="https://collector-evil.top/steal" method="POST">
        <input type="text" name="phone" placeholder="Số điện thoại" />
        <input type="password" name="pin" placeholder="Nhập mật khẩu và 6 số OTP" />
        <button type="submit">Nhận tiền ngay</button>
      </form>
    </body></html>
    """
    phish_res = inspect_html_dom(
        html=phish_html,
        final_url="https://m0mo-hoantien.xyz/login",
        redirect_chain=[
            "https://bit.ly/uu-dai-momo",
            "https://t.ly/hop2",
            "https://m0mo-hoantien.xyz/login",
        ],
    )
    assert phish_res["forensicsScore"] >= 90, f"Got {phish_res['forensicsScore']}"
    assert phish_res["signals"]["hasPasswordInput"] is True
    assert phish_res["signals"]["hasSensitivePrompt"] is True
    assert "momo" in phish_res["signals"]["matchedBrands"]
    assert len(phish_res["signals"]["externalFormActions"]) == 1

    # 4. HTML DOM Inspector: Direct .apk drop
    apk_res = inspect_html_dom(
        html="",
        final_url="https://dichvucong-vneid-vn.top/VNeID-update.apk",
        redirect_chain=["https://dichvucong-vneid-vn.top/VNeID-update.apk"],
        direct_apk=True,
    )
    assert apk_res["forensicsScore"] >= 90

    # 5. Anti-False-Positive: Official MoMo login & benign news article
    official_res = inspect_html_dom(
        html=phish_html,
        final_url="https://momo.vn/login",
        redirect_chain=["https://momo.vn/login"],
    )
    assert official_res["forensicsScore"] == 0
    assert official_res["isOfficial"] is True

    news_html = """
    <html><head><title>MoMo ra mắt tính năng bảo vệ gia đình - VnExpress</title></head>
    <body><h1>Tin công nghệ</h1><p>Ví MoMo vừa công bố tính năng cảnh báo lừa đảo mới.</p></body></html>
    """
    news_res = inspect_html_dom(
        html=news_html,
        final_url="https://vnexpress.net/momo-tinh-nang-moi",
        redirect_chain=["https://vnexpress.net/momo-tinh-nang-moi"],
    )
    assert news_res["forensicsScore"] <= 15, f"News false positive: {news_res}"

    # 6. Image Forensics: Clean JPEG vs Photoshopped bill with ELA spike
    clean_img = analyze_image_forensics(_make_clean_jpeg_b64())
    assert clean_img["checked"] is True
    assert clean_img["forensicsScore"] == 0, f"Clean image flagged: {clean_img}"

    tampered_img = analyze_image_forensics(_make_tampered_bill_png_b64())
    assert tampered_img["checked"] is True
    assert "photoshop" in tampered_img["matchedEditors"]
    assert tampered_img["forensicsScore"] >= 69, f"Tampered image score too low: {tampered_img}"

    # 7. 3-Engine Fusion (Max + Resonance Bonus) & X-Ray Heuristic wiring
    fused = fuse_forensics_signals(
        tier1_signals={"riskScore": 72, "flags": ["TLD rủi ro cao (.xyz)"]},
        url_report=phish_res,
        image_report=tampered_img,
    )
    assert fused["combinedScore"] == 99
    assert fused["resonanceBonus"] == 8
    assert len(fused["flags"]) >= 3

    xray = heuristic_xray_analysis(
        text="Nhận quà hoàn tiền gấp",
        url="https://bit.ly/uu-dai-momo",
        has_image=True,
        tier1_signals={"riskScore": 72, "flags": ["TLD rủi ro cao (.xyz)"]},
        forensics_report=fused,
    )
    assert xray.level == "LOCKDOWN"
    assert xray.risk_score >= 95
    assert xray.forensics is not None
    assert xray.findings[1].score == 99

    # 8. Offline EMVCo VietQR TLV Parser (valid CRC + tampered CRC)
    qr_body = (
        "000201010212"
        "38540010A00000072701240006970436011001234567890208QRIBFTTA"
        "5303704540750000005802VN62150811COC PHONG 16304"
    )
    valid_qr = qr_body + _crc16_ccitt_false(qr_body)
    qr_decoded = parse_vietqr_payload(f"Chuyển khoản theo mã: {valid_qr}")
    assert qr_decoded is not None
    assert qr_decoded["bankBin"] == "970436"
    assert qr_decoded["bankName"] == "Vietcombank"
    assert qr_decoded["accountNumber"] == "0123456789"
    assert qr_decoded["amountVnd"] == 5000000
    assert qr_decoded["crcValid"] is True

    bad_crc_qr = qr_body + "FFFF"
    bad_decoded = parse_vietqr_payload(bad_crc_qr)
    assert bad_decoded is not None and bad_decoded["crcValid"] is False

    print(
        f"FORENSICS OK: ssrf=7/7 | phish={phish_res['forensicsScore']} | "
        f"apk={apk_res['forensicsScore']} | official={official_res['forensicsScore']} | "
        f"news={news_res['forensicsScore']} | clean_img={clean_img['forensicsScore']} | "
        f"tampered_img={tampered_img['forensicsScore']} (ela_spike={tampered_img['ela']['spikeRatio']}x) | "
        f"fused={fused['combinedScore']} | vietqr={qr_decoded['bankName']}/{qr_decoded['accountNumber']}"
    )


if __name__ == "__main__":
    run_forensics_tests()
