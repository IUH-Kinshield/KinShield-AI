import ipaddress
import re
import socket
import unicodedata
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from app.forensics.constants import (
    ALLOWED_URL_SCHEMES,
    APK_CONTENT_TYPE,
    APK_EXTENSION,
    DEFAULT_MAX_HOPS,
    DEFAULT_URL_TIMEOUT_SEC,
    INTERNAL_HOST_EXACT,
    INTERNAL_HOST_SUFFIXES,
    MAX_CANDIDATE_URLS,
    MAX_HTML_BYTES,
    OFFICIAL_VN_DOMAINS,
    REDIRECT_STATUS_CODES,
    RISKY_TLDS,
    SENSITIVE_FIELD_HINTS,
    URL_INSPECTOR_USER_AGENT,
    URL_NEWS_CAP_SCORE,
    URL_SCORE_APK_LINK,
    URL_SCORE_BRAND_MISMATCH,
    URL_SCORE_DIRECT_APK,
    URL_SCORE_EXTERNAL_FORM,
    URL_SCORE_MAX,
    URL_SCORE_MULTI_REDIRECT,
    URL_SCORE_PHISHING_COMBO,
    URL_SCORE_RAW_IP,
    URL_SCORE_RISKY_TLD,
    URL_SCORE_SENSITIVE_FORM,
    VN_BRAND_KEYWORDS,
    VN_SECOND_LEVEL_ZONES,
)

URL_REGEX = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
BARE_DOMAIN_REGEX = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}(/.*)?$", re.IGNORECASE)
META_REFRESH_URL_REGEX = re.compile(r"url\s*=\s*['\"]?([^'\"\s;>]+)", re.IGNORECASE)
JS_REDIRECT_REGEX = re.compile(
    r"(?:window\.)?location(?:\.href)?\s*=\s*['\"]([^'\"]+)['\"]|"
    r"(?:window\.)?location\.replace\(\s*['\"]([^'\"]+)['\"]\s*\)",
    re.IGNORECASE,
)


def _strip_accents(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).replace("đ", "d")


def _registrable_suffix(host: str) -> str:
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-1] == "vn" and parts[-2] in VN_SECOND_LEVEL_ZONES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_official_vn_domain(hostname: str) -> bool:
    host = (hostname or "").lower().strip(".")
    if not host:
        return False
    return any(host == d or host.endswith("." + d) for d in OFFICIAL_VN_DOMAINS)


def _is_raw_ip(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def extract_candidate_urls(text: Optional[str] = None, explicit_url: Optional[str] = None) -> List[str]:
    found: List[str] = []
    seen = set()

    def _add(candidate: str) -> None:
        cleaned = candidate.strip().rstrip(".,;!?")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)

    if explicit_url and explicit_url.strip():
        raw = explicit_url.strip().replace("[.]", ".")
        if re.match(r"^https?://", raw, re.IGNORECASE):
            _add(raw)
        elif BARE_DOMAIN_REGEX.match(raw):
            _add(f"https://{raw}")

    combined = f"{explicit_url or ''} {text or ''}".replace("[.]", ".")
    for match in URL_REGEX.findall(combined):
        _add(match)

    return found[:MAX_CANDIDATE_URLS]


def is_safe_public_host(
    hostname: str,
    resolver: Optional[Callable[[str], List[str]]] = None,
) -> Tuple[bool, Optional[str]]:
    host = (hostname or "").strip().lower().strip(".")
    if not host:
        return False, "Tên miền rỗng"
    if host in INTERNAL_HOST_EXACT or host.endswith(INTERNAL_HOST_SUFFIXES):
        return False, f"Chặn SSRF: tên miền nội bộ ({host})"

    try:
        literal_ip = ipaddress.ip_address(host)
        if not literal_ip.is_global:
            return False, f"Chặn SSRF: địa chỉ IP nội bộ/không công khai ({host})"
        return True, None
    except ValueError:
        pass

    try:
        if resolver is not None:
            ips = resolver(host)
        else:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            ips = list({info[4][0] for info in infos})
    except OSError:
        return False, f"Không phân giải được DNS cho {host}"

    if not ips:
        return False, f"Không tìm thấy địa chỉ IP cho {host}"

    for ip_str in ips:
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"Địa chỉ IP không hợp lệ ({ip_str})"
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or not ip.is_global
        ):
            return False, f"Chặn SSRF: {host} phân giải về IP nội bộ ({ip_str})"

    return True, None


def extract_client_redirect(html: str, base_url: str) -> Optional[str]:
    if not html:
        return None
    soup = BeautifulSoup(html[:40_000], "html.parser")
    for meta in soup.find_all("meta"):
        http_equiv = str(meta.get("http-equiv") or "").lower()
        if http_equiv == "refresh":
            content = str(meta.get("content") or "")
            m = META_REFRESH_URL_REGEX.search(content)
            if m:
                return urljoin(base_url, m.group(1).strip())

    if len(html) <= 8_000:
        for script in soup.find_all("script"):
            js = script.string or ""
            m = JS_REDIRECT_REGEX.search(js)
            if m:
                target = m.group(1) or m.group(2)
                if target:
                    return urljoin(base_url, target.strip())
    return None


def inspect_html_dom(
    html: str,
    final_url: str,
    redirect_chain: List[str],
    direct_apk: bool = False,
) -> Dict[str, Any]:
    parsed = urlparse(final_url)
    final_host = (parsed.hostname or "").lower()
    flags: List[str] = []

    if is_official_vn_domain(final_host):
        return {
            "finalUrl": final_url,
            "finalHost": final_host,
            "isOfficial": True,
            "redirectChain": redirect_chain,
            "redirectCount": max(0, len(redirect_chain) - 1),
            "forensicsScore": 0,
            "signals": {
                "directApk": False,
                "hasPasswordInput": False,
                "hasSensitivePrompt": False,
                "hasApkLink": False,
                "externalFormActions": [],
                "matchedBrands": [],
                "riskyTld": False,
                "rawIpHost": False,
            },
            "flags": [f"Tên miền đích thuộc danh sách chính chủ VN ({final_host})"],
        }

    score = 0
    redirect_count = max(0, len(redirect_chain) - 1)
    raw_ip = _is_raw_ip(final_host)
    risky_tld = any(final_host.endswith(tld) for tld in RISKY_TLDS)

    # Step 2 scoring: Redirect & Final URL
    is_direct_apk = direct_apk or parsed.path.lower().endswith(APK_EXTENSION)
    if is_direct_apk:
        score += URL_SCORE_DIRECT_APK
        flags.append(f"Đường dẫn đích tải trực tiếp tệp cài đặt Android (.apk) từ {final_host}")
    if raw_ip:
        score += URL_SCORE_RAW_IP
        flags.append(f"Trang đích sử dụng địa chỉ IP trần ({final_host}) thay vì tên miền hợp pháp")
    if risky_tld:
        score += URL_SCORE_RISKY_TLD
        flags.append(f"Tên miền đích dùng đuôi TLD rủi ro cao ({final_host})")
    if redirect_count >= 2:
        score += URL_SCORE_MULTI_REDIRECT
        flags.append(f"Chuyển hướng qua {redirect_count} bước trung gian tới {final_host}")

    # Step 3 scoring: Static HTML DOM Inspection
    has_password_input = False
    has_sensitive_prompt = False
    has_apk_link = False
    external_form_actions: List[str] = []
    matched_brands: List[str] = []
    matched_sensitive: List[str] = []
    page_title = ""

    if html:
        soup = BeautifulSoup(html[:MAX_HTML_BYTES], "html.parser")
        if soup.title and soup.title.string:
            page_title = soup.title.string.strip()[:140]

        has_password_input = bool(
            soup.find("input", attrs={"type": re.compile(r"^password$", re.IGNORECASE)})
        )

        base_suffix = _registrable_suffix(final_host)
        for form in soup.find_all("form"):
            action = str(form.get("action") or "").strip()
            if action:
                abs_action = urljoin(final_url, action)
                action_host = (urlparse(abs_action).hostname or "").lower()
                if action_host and _registrable_suffix(action_host) != base_suffix:
                    external_form_actions.append(abs_action)

        input_blobs: List[str] = []
        for inp in soup.find_all(["input", "textarea", "label", "button"]):
            for attr in ("name", "id", "placeholder", "aria-label"):
                v = inp.get(attr)
                if v:
                    input_blobs.append(str(v))
            txt = inp.get_text(" ", strip=True)
            if txt:
                input_blobs.append(txt)

        headings_text = " ".join(
            h.get_text(" ", strip=True) for h in soup.find_all(["h1", "h2", "h3"])
        )
        body_text = soup.get_text(" ", strip=True)[:6000]
        norm_title_head = _strip_accents(f"{page_title} {headings_text}")
        norm_body = _strip_accents(body_text)
        norm_inputs = _strip_accents(" ".join(input_blobs))

        for brand in VN_BRAND_KEYWORDS:
            if brand in norm_title_head or brand in norm_body:
                matched_brands.append(brand)

        has_form_or_input = bool(soup.find(["form", "input"]))
        for hint in SENSITIVE_FIELD_HINTS:
            if hint in norm_inputs or (has_form_or_input and hint in norm_body):
                matched_sensitive.append(hint)
        has_sensitive_prompt = bool(matched_sensitive)

        for anchor in soup.find_all("a", href=True):
            href = str(anchor["href"]).strip().lower()
            if APK_EXTENSION in href:
                has_apk_link = True
                break

        if has_apk_link:
            score += URL_SCORE_APK_LINK
            flags.append("Trang web lạ chứa nút hoặc đường dẫn tải tệp .apk ngoài kho ứng dụng")

        if has_password_input or has_sensitive_prompt:
            score += URL_SCORE_SENSITIVE_FORM
            detail_fields = ", ".join(matched_sensitive[:3]) if matched_sensitive else "mật khẩu"
            flags.append(
                f"Phát hiện biểu mẫu yêu cầu thông tin nhạy cảm ({detail_fields}) trên tên miền lạ"
            )

        if external_form_actions:
            score += URL_SCORE_EXTERNAL_FORM
            flags.append(
                f"Biểu mẫu gửi dữ liệu ra tên miền ngoài ({urlparse(external_form_actions[0]).hostname})"
            )

        if matched_brands:
            score += URL_SCORE_BRAND_MISMATCH
            flags.append(
                f"Nội dung tự xưng thương hiệu VN ({', '.join(matched_brands[:2])}) trên tên miền không chính chủ ({final_host})"
            )

    # Anti-false-positive cap for benign news/blog pages merely mentioning a brand
    only_brand_mention = (
        bool(matched_brands)
        and not is_direct_apk
        and not has_apk_link
        and not has_password_input
        and not has_sensitive_prompt
        and not external_form_actions
        and not risky_tld
        and not raw_ip
        and redirect_count < 2
    )
    if only_brand_mention:
        score = min(score, URL_NEWS_CAP_SCORE)
        flags = [
            f"Trang chỉ nhắc tên thương hiệu ({', '.join(matched_brands[:2])}) nhưng không có biểu mẫu mật khẩu/OTP hay tệp lạ"
        ]

    # PhishIntention 2-condition combo (Brand Impersonation + Credential Harvesting)
    if matched_brands and (has_password_input or has_sensitive_prompt or bool(external_form_actions)):
        score += URL_SCORE_PHISHING_COMBO
        flags.append(
            "Tổ hợp Phishing xác định: vừa giả danh thương hiệu VN vừa thu thập thông tin đăng nhập/OTP"
        )

    return {
        "finalUrl": final_url,
        "finalHost": final_host,
        "pageTitle": page_title,
        "isOfficial": False,
        "redirectChain": redirect_chain,
        "redirectCount": redirect_count,
        "forensicsScore": min(URL_SCORE_MAX, score),
        "signals": {
            "directApk": is_direct_apk,
            "hasPasswordInput": has_password_input,
            "hasSensitivePrompt": has_sensitive_prompt,
            "hasApkLink": has_apk_link,
            "externalFormActions": external_form_actions[:3],
            "matchedBrands": matched_brands[:4],
            "riskyTld": risky_tld,
            "rawIpHost": raw_ip,
        },
        "flags": flags,
    }


async def inspect_url_forensics(
    url: Optional[str] = None,
    text: Optional[str] = None,
    max_hops: int = DEFAULT_MAX_HOPS,
    timeout_sec: float = DEFAULT_URL_TIMEOUT_SEC,
    client: Optional[httpx.AsyncClient] = None,
    resolver: Optional[Callable[[str], List[str]]] = None,
) -> Dict[str, Any]:
    candidates = extract_candidate_urls(text=text, explicit_url=url)
    if not candidates:
        return {
            "checked": False,
            "forensicsScore": 0,
            "flags": [],
        }

    target = candidates[0]
    parsed_init = urlparse(target)
    if parsed_init.scheme.lower() not in ALLOWED_URL_SCHEMES:
        return {
            "checked": True,
            "ssrfBlocked": True,
            "finalUrl": target,
            "redirectChain": [target],
            "forensicsScore": 0,
            "flags": [f"Chặn giao thức không an toàn ({parsed_init.scheme})"],
        }

    chain: List[str] = [target]
    current = target
    html_text = ""
    http_status: Optional[int] = None
    fetch_error: Optional[str] = None
    direct_apk = parsed_init.path.lower().endswith(APK_EXTENSION)

    owns_client = client is None
    active_client = client or httpx.AsyncClient(
        follow_redirects=False,
        timeout=httpx.Timeout(timeout_sec),
        headers={"User-Agent": URL_INSPECTOR_USER_AGENT},
    )

    try:
        for _ in range(max_hops):
            parsed = urlparse(current)
            if parsed.scheme.lower() not in ALLOWED_URL_SCHEMES:
                return {
                    "checked": True,
                    "ssrfBlocked": True,
                    "finalUrl": current,
                    "redirectChain": chain,
                    "forensicsScore": 0,
                    "flags": [f"Chặn SSRF: chuyển hướng sang giao thức không hợp lệ ({parsed.scheme})"],
                }

            host = parsed.hostname or ""
            safe, ssrf_reason = is_safe_public_host(host, resolver=resolver)
            if not safe:
                if ssrf_reason and "SSRF" in ssrf_reason:
                    return {
                        "checked": True,
                        "ssrfBlocked": True,
                        "finalUrl": current,
                        "redirectChain": chain,
                        "forensicsScore": 0,
                        "flags": [ssrf_reason],
                    }
                fetch_error = ssrf_reason
                break

            if parsed.path.lower().endswith(APK_EXTENSION):
                direct_apk = True
                break

            try:
                resp = await active_client.get(current)
                http_status = resp.status_code
            except Exception as exc:
                fetch_error = f"Không truy cập được trang đích ({type(exc).__name__})"
                break

            if resp.status_code in REDIRECT_STATUS_CODES and resp.headers.get("location"):
                nxt = urljoin(current, resp.headers["location"].strip())
                if nxt not in chain:
                    chain.append(nxt)
                current = nxt
                continue

            ctype = (resp.headers.get("content-type") or "").lower()
            if APK_CONTENT_TYPE in ctype:
                direct_apk = True
                break

            if "text/html" in ctype or not ctype:
                body = resp.text[:MAX_HTML_BYTES]
                client_redirect = extract_client_redirect(body, current)
                if client_redirect and client_redirect != current and client_redirect not in chain:
                    chain.append(client_redirect)
                    current = client_redirect
                    continue
                html_text = body
            break
    finally:
        if owns_client:
            await active_client.aclose()

    result = inspect_html_dom(
        html=html_text,
        final_url=current,
        redirect_chain=chain,
        direct_apk=direct_apk,
    )
    result["checked"] = True
    result["ssrfBlocked"] = False
    result["httpStatus"] = http_status
    if fetch_error:
        result["fetchNote"] = fetch_error
    return result
