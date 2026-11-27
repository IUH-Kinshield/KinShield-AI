"""
===============================================================================
LỚP 1 — OFFLINE VIETQR (EMVCo TLV) PARSER
===============================================================================
Giải mã trực tiếp chuỗi payload VietQR / NAPAS 247 chuẩn EMVCo (không cần mạng):
  - Bóc Tag 38 (NAPAS AID `A000000727`) → Mã BIN ngân hàng (6 số) + Số tài khoản (STK)
  - Bóc Tag 54 (Số tiền chuyển khoản VND) và Tag 62→08 (Nội dung chuyển khoản)
  - Kiểm tra mã toàn vẹn CRC-16/CCITT-FALSE (Tag 63) để phát hiện QR bị sửa chắp vá
===============================================================================
"""

import re
from typing import Any, Dict, Optional

# Bảng mã BIN NAPAS phổ biến tại Việt Nam
NAPAS_BANK_BINS: Dict[str, str] = {
    "970436": "Vietcombank",
    "970407": "Techcombank",
    "970422": "MBBank",
    "970418": "BIDV",
    "970415": "VietinBank",
    "970416": "ACB",
    "970432": "VPBank",
    "970423": "TPBank",
    "970405": "Agribank",
    "970403": "Sacombank",
    "970441": "VIB",
    "970443": "SHB",
    "970437": "HDBank",
    "970448": "OCB",
    "970426": "MSB",
    "970431": "Eximbank",
    "970440": "SeABank",
    "970428": "Nam A Bank",
    "970449": "LPBank",
    "970454": "BVBank / Timo",
    "971005": "Ví MoMo (NAPAS)",
}

_VIETQR_CANDIDATE_RE = re.compile(r"000201[0-9A-Za-z\-_. /:@+?=&%]{24,512}")


def _crc16_ccitt_false(data: str) -> str:
    """Tính mã CRC-16/CCITT-FALSE chuẩn EMVCo (poly 0x1021, init 0xFFFF)."""
    crc = 0xFFFF
    for byte in data.encode("utf-8"):
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def _parse_tlv(payload: str) -> Dict[str, str]:
    """Đọc các cặp Tag (2 ký tự) - Length (2 số) - Value theo chuẩn EMVCo."""
    tags: Dict[str, str] = {}
    idx = 0
    total = len(payload)
    while idx + 4 <= total:
        tag = payload[idx : idx + 2]
        length_str = payload[idx + 2 : idx + 4]
        if not length_str.isdigit():
            break
        length = int(length_str)
        val_start = idx + 4
        val_end = val_start + length
        if val_end > total:
            break
        tags[tag] = payload[val_start:val_end]
        idx = val_end
    return tags


def parse_vietqr_payload(raw_payload: Optional[str]) -> Optional[Dict[str, Any]]:
    """
    Tìm và giải mã chuỗi VietQR trong văn bản đầu vào.
    Trả về dict chi tiết (bankBin, bankName, accountNumber, amountVnd, purpose, crcValid)
    hoặc None nếu không chứa chuỗi EMVCo VietQR.
    """
    if not raw_payload or "000201" not in raw_payload:
        return None

    match = _VIETQR_CANDIDATE_RE.search(raw_payload.strip())
    if not match:
        return None

    candidate = match.group(0).strip()
    root_tags = _parse_tlv(candidate)
    if root_tags.get("00") != "01":
        return None

    # Tag 38 chứa thông tin tài khoản thụ hưởng NAPAS 247 (VietQR)
    merchant_raw = root_tags.get("38") or root_tags.get("39")
    if not merchant_raw:
        return None

    merchant_tags = _parse_tlv(merchant_raw)
    aid = (merchant_tags.get("00") or "").upper()
    beneficiary_raw = merchant_tags.get("01") or ""
    beneficiary_tags = _parse_tlv(beneficiary_raw)

    bank_bin = beneficiary_tags.get("00", "")
    account_number = beneficiary_tags.get("01", "")
    if not bank_bin and not account_number:
        return None

    bank_name = NAPAS_BANK_BINS.get(bank_bin, f"Ngân hàng (BIN {bank_bin})" if bank_bin else "Không rõ")

    # Tag 54: số tiền chuyển khoản (nếu là QR động)
    amount_raw = root_tags.get("54")
    amount_vnd: Optional[int] = None
    if amount_raw:
        digits = re.sub(r"[^0-9]", "", amount_raw.split(".")[0])
        if digits.isdigit():
            amount_vnd = int(digits)

    # Tag 62 → subtag 08: nội dung chuyển khoản
    additional_tags = _parse_tlv(root_tags.get("62", ""))
    purpose = additional_tags.get("08") or additional_tags.get("05") or ""

    # Kiểm tra CRC-16 (Tag 63 nằm ở cuối chuỗi, dài 4 ký tự hex)
    crc_valid: Optional[bool] = None
    crc_tag = root_tags.get("63")
    if crc_tag and len(crc_tag) == 4:
        crc_pos = candidate.rfind("6304")
        if crc_pos != -1:
            expected_crc = _crc16_ccitt_false(candidate[: crc_pos + 4])
            crc_valid = expected_crc == crc_tag.upper()

    return {
        "aid": aid,
        "bankBin": bank_bin,
        "bankName": bank_name,
        "accountNumber": account_number,
        "amountVnd": amount_vnd,
        "purpose": purpose,
        "crcValid": crc_valid,
        "isDynamic": root_tags.get("01") == "12",
    }
