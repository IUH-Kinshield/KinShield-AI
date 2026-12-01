"""Centralized constants, string tables, and scoring thresholds for Block 1 Forensics."""

# ---------------------------------------------------------------------------
# URL & Domain Inspection Constants
# ---------------------------------------------------------------------------
# Only include official domains where arbitrary users cannot host custom phishing forms.
# Intentionally excludes open user-content hosts (google.com/forms, sites.google.com, facebook.com).
OFFICIAL_VN_DOMAINS = (
    "kinshield.click",
    "momo.vn",
    "zalopay.vn",
    "dichvucong.gov.vn",
    "vneid.gov.vn",
    "bocongan.gov.vn",
    "gov.vn",
    "vietcombank.com.vn",
    "techcombank.com",
    "mbbank.com.vn",
    "bidv.com.vn",
    "vietinbank.vn",
    "acb.com.vn",
    "vpbank.com.vn",
    "tpb.vn",
    "agribank.com.vn",
    "sacombank.com.vn",
    "ghn.vn",
    "giaohangtietkiem.vn",
    "viettelpost.com.vn",
    "vnpost.vn",
    "shopee.vn",
    "vietnamairlines.com",
    "vietjetair.com",
    "vnexpress.net",
    "tuoitre.vn",
    "vtv.vn",
    "evn.com.vn",
    "evnhcmc.vn",
    "viettel.vn",
    "vnpt.com.vn",
    "mobifone.vn",
)

RISKY_TLDS = (
    ".top",
    ".xyz",
    ".vip",
    ".click",
    ".cc",
    ".tk",
    ".ml",
    ".ga",
    ".icu",
    ".buzz",
    ".cfd",
    ".work",
    ".site",
)

VN_BRAND_KEYWORDS = (
    "momo",
    "vi momo",
    "vneid",
    "dich vu cong",
    "bo cong an",
    "vietcombank",
    "techcombank",
    "mbbank",
    "bidv",
    "vietinbank",
    "agribank",
    "acb",
    "vpbank",
    "sacombank",
    "zalopay",
    "giao hang nhanh",
    "giao hang tiet kiem",
    "viettel post",
)

SENSITIVE_FIELD_HINTS = (
    "otp",
    "ma xac thuc",
    "6 so",
    "mat khau",
    "password",
    "ma pin",
    "cccd",
    "cmnd",
    "so the",
    "cvv",
    "so tai khoan",
)

ALLOWED_URL_SCHEMES = ("http", "https")
REDIRECT_STATUS_CODES = (301, 302, 303, 307, 308)
INTERNAL_HOST_EXACT = ("localhost", "ip6-localhost", "ip6-loopback")
INTERNAL_HOST_SUFFIXES = (".local", ".internal", ".localhost")
VN_SECOND_LEVEL_ZONES = ("com", "gov", "edu", "org", "net")

APK_EXTENSION = ".apk"
APK_CONTENT_TYPE = "application/vnd.android.package-archive"
URL_INSPECTOR_USER_AGENT = "KinShield-URL-Inspector/1.0 (+https://kinshield.vn)"
MAX_HTML_BYTES = 250_000
MAX_CANDIDATE_URLS = 2
DEFAULT_MAX_HOPS = 5
DEFAULT_URL_TIMEOUT_SEC = 2.5

# URL Inspector Scoring Weights
URL_SCORE_DIRECT_APK = 90
URL_SCORE_RAW_IP = 35
URL_SCORE_RISKY_TLD = 20
URL_SCORE_MULTI_REDIRECT = 20
URL_SCORE_APK_LINK = 65
URL_SCORE_SENSITIVE_FORM = 45
URL_SCORE_EXTERNAL_FORM = 35
URL_SCORE_BRAND_MISMATCH = 30
URL_SCORE_PHISHING_COMBO = 20
URL_NEWS_CAP_SCORE = 15
URL_SCORE_MAX = 98

# ---------------------------------------------------------------------------
# Image Forensics Constants (EXIF + ELA)
# ---------------------------------------------------------------------------
EDITOR_SIGNATURES = (
    "photoshop",
    "adobe",
    "canva",
    "picsart",
    "snapseed",
    "gimp",
    "photopea",
    "figma",
    "meitu",
    "pixelmator",
    "lightroom",
    "capcut",
    "fakebill",
    "billfake",
)

ELA_JPEG_QUALITY = 90
ELA_MAX_DIMENSION = 1024
ELA_HEADER_SCAN_BYTES = 32_768
ELA_THUMBNAIL_RATIO_TOLERANCE = 0.15

ELA_SPIKE_HIGH = 4.5
ELA_MAX_DIFF_HIGH = 35.0
ELA_BLOCK_HIGH = 3.5
ELA_BLOCK_MAX_DIFF_HIGH = 30.0
ELA_SPIKE_MODERATE = 3.2
ELA_MAX_DIFF_MODERATE = 24.0

# Image Inspector Scoring Weights
IMAGE_SCORE_EDITOR_META = 45
IMAGE_SCORE_THUMBNAIL_MISMATCH = 35
IMAGE_SCORE_ELA_HIGH = 42
IMAGE_SCORE_ELA_MODERATE = 24
IMAGE_SCORE_MAX = 95

# ---------------------------------------------------------------------------
# 3-Engine Forensics Fusion Constants
# ---------------------------------------------------------------------------
FUSION_HIGH_THRESHOLD = 50
FUSION_MEDIUM_THRESHOLD = 30
FUSION_BASE_BOOST_THRESHOLD = 75
FUSION_RESONANCE_HIGH = 8
FUSION_RESONANCE_MEDIUM = 5
FUSION_SCORE_MAX = 99
FUSION_MAX_FLAGS = 8
