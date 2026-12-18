"""Modular phishing detection rules.

Each check function inspects one specific indicator family and returns a list
of Indicator objects with clear weights and human-readable explanations.
"""

from __future__ import annotations

import ipaddress
import re
from html import unescape
from urllib.parse import urlparse

from .models import Indicator, ParsedEmail

# ---------------------------------------------------------------------------
# Reference Lists
# ---------------------------------------------------------------------------

# Commonly impersonated brands mapped to their legitimate domains
PROTECTED_BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypalobjects.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoftonline.com", "azure.com"},
    "google": {"google.com", "gmail.com", "accounts.google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "g.co", "youtube.com"},
    "apple": {"apple.com", "icloud.com", "mzstatic.com"},
    "amazon": {"amazon.com", "aws.amazon.com", "amazonaws.com", "media-amazon.com"},
    "netflix": {"netflix.com"},
    "dropbox": {"dropbox.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "stripe": {"stripe.com"},
    "okta": {"okta.com"},
    "slack": {"slack.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "upwind": {"upwind.io"},
}

# Uncommon or frequently abused TLDs in phishing campaigns
SUSPICIOUS_TLDS: set[str] = {
    "xyz", "top", "ru", "tk", "ml", "ga", "cf", "gq", "pw",
    "click", "link", "zip", "mov", "work", "support", "buzz",
    "loan", "men", "country", "stream", "download", "icu",
}

URL_SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc",
}

DANGEROUS_EXTENSIONS: set[str] = {
    "exe", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
    "jar", "msi", "msp", "com", "pif", "hta", "iso", "img", "lnk",
    "reg", "dll", "wsf",
}

CAUTION_EXTENSIONS: set[str] = {
    "docm", "xlsm", "pptm", "zip", "rar", "7z", "html", "htm", "svg",
}

# Expected MIME prefixes for common benign extensions (to catch MIME spoofing)
EXTENSION_MIME_MAP: dict[str, tuple[str, ...]] = {
    "pdf": ("application/pdf",),
    "png": ("image/png",),
    "jpg": ("image/jpeg",),
    "jpeg": ("image/jpeg",),
    "txt": ("text/plain",),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip"),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/zip"),
}

# Regex patterns
_URL_RE = re.compile(r"https?://[^\s<>\"')\]}]+", re.IGNORECASE)
_ANCHOR_RE = re.compile(
    r'<a\s+[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)
_TAG_STRIP_RE = re.compile(r"<[^>]+>")

# Wording rule groups: (title, severity, weight, compiled patterns)
_WORDING_GROUPS: list[tuple[str, str, int, list[re.Pattern[str]]]] = [
    (
        "Urgency or account-threat language",
        "medium",
        18,
        [
            re.compile(r"\b(urgent|immediately|right away|as soon as possible|final (notice|warning))\b", re.I),
            re.compile(r"\b(within\s+\d+\s+hours?|expires?\s+(today|soon|in\s+\d+))\b", re.I),
            re.compile(r"\baccount\s+(will be|has been|is)\s+(suspended|locked|closed|terminated|restricted|disabled)\b", re.I),
            re.compile(r"\b(unauthorized|suspicious)\s+(access|activity|login|sign-?in|transaction)\b", re.I),
            re.compile(r"\baction\s+required\b", re.I),
        ],
    ),
    (
        "Credential or sensitive data harvesting request",
        "high",
        22,
        [
            re.compile(r"\b(verify|confirm|validate|update|re-?enter)\s+your\s+(account|identity|password|credentials|login|billing|payment|card)\b", re.I),
            re.compile(r"\bclick\s+(here|the\s+link|below)\s+to\s+(verify|confirm|login|log\s+in|sign\s+in|unlock|restore|update)\b", re.I),
            re.compile(r"\b(social security|ssn|credit card number|cvv|pin code|bank account details)\b", re.I),
            re.compile(r"\breset\s+your\s+password\s+immediately\b", re.I),
        ],
    ),
    (
        "Financial pressure or lure wording",
        "medium",
        15,
        [
            re.compile(r"\b(wire transfer|urgent payment|overdue invoice|unpaid invoice)\b", re.I),
            re.compile(r"\b(gift\s*cards?|bitcoin|crypto\s*wallet|btc\s*address)\b", re.I),
            re.compile(r"\b(claim\s+your\s+(prize|reward|refund|bonus)|lottery\s+winner|inheritance)\b", re.I),
        ],
    ),
    (
        "Generic impersonal greeting",
        "low",
        8,
        [
            re.compile(r"\bdear\s+(valued\s+)?(customer|user|member|client|account\s+holder)\b", re.I),
        ],
    ),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_domain(address_or_url: str) -> str:
    """Extract lowercase hostname/domain from an email address or URL."""
    val = address_or_url.strip().lower()
    if "@" in val and "://" not in val:
        return val.rsplit("@", 1)[-1].strip("<>[]() ")
    parsed = urlparse(val if "://" in val else f"http://{val}")
    return (parsed.hostname or "").lower()


def _base_domain(host: str) -> str:
    """Return the registrable-ish last two labels (e.g. 'sub.paypal.com' -> 'paypal.com')."""
    if _is_ip_address(host):
        return host
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-part public suffixes like .co.uk, .co.il, .com.au
    if parts[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _normalize_lookalike(text: str) -> str:
    """Convert common visual homoglyphs / leetspeak to canonical ASCII letters."""
    s = text.lower()
    replacements = (
        ("rn", "m"),
        ("vv", "w"),
        ("0", "o"),
        ("1", "l"),
        ("3", "e"),
        ("5", "s"),
        ("4", "a"),
        ("7", "t"),
        ("@", "a"),
    )
    for src, dst in replacements:
        s = s.replace(src, dst)
    return s


def _levenshtein(a: str, b: str) -> int:
    """Standard Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def extract_urls(parsed: ParsedEmail) -> list[str]:
    """Collect deduplicated URLs across plain text and HTML bodies."""
    combined = f"{parsed.body}\n{parsed.html_body}"
    raw_urls = _URL_RE.findall(combined)
    cleaned: list[str] = []
    seen: set[str] = set()
    for url in raw_urls:
        u = unescape(url).rstrip(".,;:!?)\"'")
        if u not in seen:
            seen.add(u)
            cleaned.append(u)
    return cleaned


# ---------------------------------------------------------------------------
# Rule 1: Suspicious Links
# ---------------------------------------------------------------------------

def check_suspicious_links(parsed: ParsedEmail) -> list[Indicator]:
    """Inspect URLs in text/HTML for IPs, shady TLDs, shorteners, mismatches, and tricks."""
    indicators: list[Indicator] = []
    urls = extract_urls(parsed)

    # Check HTML anchor text vs real href mismatch (e.g., <a href="http://evil.xyz">https://paypal.com</a>)
    if parsed.html_body:
        for href, inner_html in _ANCHOR_RE.findall(parsed.html_body):
            href_clean = unescape(href).strip()
            visible_text = unescape(_TAG_STRIP_RE.sub("", inner_html)).strip()
            if visible_text.lower().startswith(("http://", "https://", "www.")):
                href_domain = _base_domain(_extract_domain(href_clean))
                visible_domain = _base_domain(_extract_domain(visible_text))
                if href_domain and visible_domain and href_domain != visible_domain:
                    indicators.append(
                        Indicator(
                            category="suspicious_link",
                            severity="critical",
                            weight=35,
                            title="Mismatched link text and destination",
                            detail=(
                                f"Link displays '{visible_domain}' to the reader, "
                                f"but actually points to '{href_domain}'."
                            ),
                            evidence=f"display={visible_text} -> href={href_clean}",
                        )
                    )

    seen_rules: set[tuple[str, str]] = set()
    for url in urls:
        parsed_url = urlparse(url)
        host = (parsed_url.hostname or "").lower()
        if not host:
            continue
        base = _base_domain(host)
        tld = host.rsplit(".", 1)[-1] if "." in host else ""

        # 1. Raw IP address in URL
        if _is_ip_address(host):
            key = ("ip_url", host)
            if key not in seen_rules:
                seen_rules.add(key)
                indicators.append(
                    Indicator(
                        category="suspicious_link",
                        severity="high",
                        weight=30,
                        title="URL uses a raw IP address",
                        detail=f"Legitimate services rarely send users to raw IP links ({host}).",
                        evidence=url,
                    )
                )
            continue

        # 2. '@' credential-confusion trick in URL (e.g. http://paypal.com@evil.xyz)
        if "@" in parsed_url.netloc:
            key = ("at_url", host)
            if key not in seen_rules:
                seen_rules.add(key)
                indicators.append(
                    Indicator(
                        category="suspicious_link",
                        severity="high",
                        weight=30,
                        title="Deceptive '@' symbol in URL",
                        detail="Browsers ignore everything before '@' in a URL, masking the true destination.",
                        evidence=url,
                    )
                )

        # 3. Punycode / IDN homograph domain
        if "xn--" in host:
            key = ("punycode", host)
            if key not in seen_rules:
                seen_rules.add(key)
                indicators.append(
                    Indicator(
                        category="suspicious_link",
                        severity="high",
                        weight=30,
                        title="Punycode (homograph) domain detected",
                        detail=f"Domain '{host}' uses internationalized encoding often abused to imitate trusted brands.",
                        evidence=url,
                    )
                )

        # 4. Uncommon / high-abuse TLD
        if tld in SUSPICIOUS_TLDS:
            key = ("tld", base)
            if key not in seen_rules:
                seen_rules.add(key)
                indicators.append(
                    Indicator(
                        category="suspicious_link",
                        severity="medium",
                        weight=20,
                        title=f"Uncommon/high-risk top-level domain (.{tld})",
                        detail=f"Link points to '{base}', using a '.{tld}' TLD frequently associated with phishing.",
                        evidence=url,
                    )
                )

        # 5. URL shortener hiding real destination
        if base in URL_SHORTENERS or host in URL_SHORTENERS:
            key = ("shortener", host)
            if key not in seen_rules:
                seen_rules.add(key)
                indicators.append(
                    Indicator(
                        category="suspicious_link",
                        severity="medium",
                        weight=15,
                        title="Shortened URL obscures final destination",
                        detail=f"Link uses URL shortener '{host}', hiding where the user will actually land.",
                        evidence=url,
                    )
                )

        # 6. Brand name stuffed into subdomain or unrelated domain (e.g., paypal.com.verify-login.net)
        for brand, legit_domains in PROTECTED_BRANDS.items():
            if brand in host and base not in legit_domains:
                key = ("brand_url", host)
                if key not in seen_rules:
                    seen_rules.add(key)
                    indicators.append(
                        Indicator(
                            category="suspicious_link",
                            severity="high",
                            weight=25,
                            title=f"Link impersonates '{brand}' on an external domain",
                            detail=(
                                f"URL references '{brand}' in '{host}', "
                                f"but the actual domain is '{base}'."
                            ),
                            evidence=url,
                        )
                    )
                break

        # 7. Excessive subdomains (e.g., login.secure.account.verify.example.com)
        if host.count(".") >= 4:
            key = ("subdomains", host)
            if key not in seen_rules:
                seen_rules.add(key)
                indicators.append(
                    Indicator(
                        category="suspicious_link",
                        severity="medium",
                        weight=15,
                        title="Excessive subdomains in URL",
                        detail=f"Host '{host}' has unusually deep subdomain nesting used to hide the true domain.",
                        evidence=url,
                    )
                )

        # 8. Plain HTTP link on login/verify/account path
        if parsed_url.scheme == "http" and re.search(
            r"(login|signin|verify|account|secure|update|password|billing)",
            url,
            re.IGNORECASE,
        ):
            key = ("insecure_login", host)
            if key not in seen_rules:
                seen_rules.add(key)
                indicators.append(
                    Indicator(
                        category="suspicious_link",
                        severity="low",
                        weight=10,
                        title="Unencrypted HTTP link for account/login action",
                        detail="Sensitive login or verification links should always use HTTPS.",
                        evidence=url,
                    )
                )

    return indicators


# ---------------------------------------------------------------------------
# Rule 2: Spoofed Sender & Email Authentication
# ---------------------------------------------------------------------------

def check_spoofed_sender(parsed: ParsedEmail) -> list[Indicator]:
    """Detect lookalike sender domains, brand impersonation, Reply-To mismatch, and auth failures."""
    indicators: list[Indicator] = []
    sender_domain = _extract_domain(parsed.sender)
    sender_base = _base_domain(sender_domain) if sender_domain else ""
    sender_label = sender_base.split(".")[0] if sender_base else ""

    if sender_domain:
        # 1. Check lookalike / typosquatted domain against protected brands
        normalized_label = _normalize_lookalike(sender_label)
        for brand, legit_domains in PROTECTED_BRANDS.items():
            if sender_base in legit_domains:
                break

            # Direct homoglyph substitution match (e.g. paypa1 -> paypal, micros0ft -> microsoft)
            if normalized_label == brand and sender_label != brand:
                indicators.append(
                    Indicator(
                        category="spoofed_sender",
                        severity="critical",
                        weight=35,
                        title=f"Lookalike/typosquatted sender domain impersonating '{brand}'",
                        detail=(
                            f"Sender domain '{sender_domain}' visually mimics '{brand}' "
                            f"using character substitution."
                        ),
                        evidence=parsed.sender,
                    )
                )
                break

            # Brand embedded in a lookalike domain (e.g. paypal-security-alert.com or micros0ft-security.top)
            if (brand in sender_label or brand in normalized_label) and sender_base not in legit_domains:
                indicators.append(
                    Indicator(
                        category="spoofed_sender",
                        severity="high",
                        weight=30,
                        title=f"Sender domain impersonates '{brand}'",
                        detail=(
                            f"Sender domain '{sender_domain}' mimics '{brand}' "
                            f"but is not an official {brand} domain."
                        ),
                        evidence=parsed.sender,
                    )
                )
                break

            # Close Levenshtein distance (1 edit for short brands, <=2 for longer brands)
            max_dist = 1 if len(brand) <= 6 else 2
            dist = _levenshtein(sender_label, brand)
            if 0 < dist <= max_dist and abs(len(sender_label) - len(brand)) <= 1:
                indicators.append(
                    Indicator(
                        category="spoofed_sender",
                        severity="high",
                        weight=35,
                        title=f"Typosquatted sender domain similar to '{brand}'",
                        detail=(
                            f"Sender domain '{sender_domain}' is only {dist} character(s) "
                            f"away from '{brand}'."
                        ),
                        evidence=parsed.sender,
                    )
                )
                break

        # 2. Display-name brand spoofing (e.g. "PayPal Security <random@gmail.com>")
        display_lower = parsed.sender_display_name.lower()
        if display_lower:
            for brand, legit_domains in PROTECTED_BRANDS.items():
                if brand in display_lower and sender_base not in legit_domains:
                    indicators.append(
                        Indicator(
                            category="spoofed_sender",
                            severity="high",
                            weight=30,
                            title=f"Display name impersonates '{brand}'",
                            detail=(
                                f"Display name '{parsed.sender_display_name}' claims to be {brand}, "
                                f"but the actual sender domain is '{sender_domain}'."
                            ),
                            evidence=f"{parsed.sender_display_name} <{parsed.sender}>",
                        )
                    )
                    break

    # 3. From vs Reply-To domain mismatch
    if parsed.reply_to and sender_domain:
        reply_domain = _extract_domain(parsed.reply_to)
        if reply_domain and _base_domain(reply_domain) != sender_base:
            indicators.append(
                Indicator(
                    category="spoofed_sender",
                    severity="medium",
                    weight=20,
                    title="Reply-To domain differs from From domain",
                    detail=(
                        f"Email appears to come from '{sender_domain}', "
                        f"but replies are redirected to '{reply_domain}'."
                    ),
                    evidence=f"From: {parsed.sender} | Reply-To: {parsed.reply_to}",
                )
            )

    # 4. SPF / DKIM / DMARC failure in email headers (when .eml headers are available)
    auth_header = (
        parsed.headers.get("authentication-results", "")
        + " "
        + parsed.headers.get("received-spf", "")
    ).lower()
    if auth_header.strip():
        failed_checks = [
            proto
            for proto in ("spf", "dkim", "dmarc")
            if re.search(rf"\b{proto}\s*=\s*(fail|softfail|temperror)\b", auth_header)
        ]
        if failed_checks:
            indicators.append(
                Indicator(
                    category="header_anomaly",
                    severity="high",
                    weight=25,
                    title=f"Email authentication failed ({', '.join(c.upper() for c in failed_checks)})",
                    detail="Mail server authentication headers indicate the sender could not be verified.",
                    evidence=auth_header.strip()[:160],
                )
            )

    return indicators


# ---------------------------------------------------------------------------
# Rule 3: Suspicious Wording
# ---------------------------------------------------------------------------

def check_suspicious_wording(parsed: ParsedEmail) -> list[Indicator]:
    """Scan subject and body for social-engineering urgency, credential, and financial lures."""
    indicators: list[Indicator] = []
    # Strip HTML tags so wording checks work on HTML-only emails too
    html_as_text = _TAG_STRIP_RE.sub(" ", parsed.html_body) if parsed.html_body else ""
    text = f"{parsed.subject}\n{parsed.body}\n{html_as_text}"

    for title, severity, base_weight, patterns in _WORDING_GROUPS:
        matches: list[str] = []
        for pattern in patterns:
            for m in pattern.finditer(text):
                snippet = m.group(0).strip()
                if snippet.lower() not in {x.lower() for x in matches}:
                    matches.append(snippet)

        if matches:
            # Slightly boost weight when multiple distinct phrases from the same category appear
            bonus = min((len(matches) - 1) * 4, 8)
            indicators.append(
                Indicator(
                    category="suspicious_wording",
                    severity=severity,
                    weight=base_weight + bonus,
                    title=title,
                    detail=f"Detected {len(matches)} social-engineering phrase(s) in email content.",
                    evidence=", ".join(f'"{m}"' for m in matches[:4]),
                )
            )

    return indicators


# ---------------------------------------------------------------------------
# Rule 4: Attachment Analysis
# ---------------------------------------------------------------------------

def check_attachments(parsed: ParsedEmail) -> list[Indicator]:
    """Analyze email attachments for double extensions, dangerous types, and MIME spoofing."""
    indicators: list[Indicator] = []

    for att in parsed.attachments:
        filename = att.filename.strip()
        if not filename:
            continue

        parts = filename.lower().split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        prev_ext = parts[-2] if len(parts) > 2 else ""

        # 1. Double extension masquerading (e.g., invoice.pdf.exe, report.docx.js)
        benign_decoy_exts = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "csv"}
        if prev_ext in benign_decoy_exts and ext in DANGEROUS_EXTENSIONS:
            indicators.append(
                Indicator(
                    category="dangerous_attachment",
                    severity="critical",
                    weight=40,
                    title="Disguised double-extension attachment",
                    detail=(
                        f"Attachment '{filename}' masquerades as a '.{prev_ext}' file "
                        f"but is actually an executable/script '.{ext}' file."
                    ),
                    evidence=filename,
                )
            )
            continue

        # 2. High-risk executable or script extension
        if ext in DANGEROUS_EXTENSIONS:
            indicators.append(
                Indicator(
                    category="dangerous_attachment",
                    severity="high",
                    weight=35,
                    title=f"Dangerous executable/script attachment (.{ext})",
                    detail=f"Attachment '{filename}' has a high-risk file type commonly used to deliver malware.",
                    evidence=filename,
                )
            )
            continue

        # 3. Macro-enabled Office docs, archives, or HTML smuggling attachments
        if ext in CAUTION_EXTENSIONS:
            indicators.append(
                Indicator(
                    category="dangerous_attachment",
                    severity="medium",
                    weight=15,
                    title=f"Potentially risky attachment type (.{ext})",
                    detail=(
                        f"Attachment '{filename}' uses a format (.{ext}) frequently abused "
                        f"for macro malware, password-protected payloads, or HTML smuggling."
                    ),
                    evidence=filename,
                )
            )

        # 4. MIME content-type mismatch (for real MIME .eml attachments)
        if att.content_type and ext in EXTENSION_MIME_MAP:
            allowed_mimes = EXTENSION_MIME_MAP[ext]
            ctype = att.content_type.lower().split(";")[0].strip()
            if ctype not in allowed_mimes and ctype != "application/octet-stream":
                indicators.append(
                    Indicator(
                        category="dangerous_attachment",
                        severity="high",
                        weight=30,
                        title="Attachment MIME type does not match filename extension",
                        detail=(
                            f"Attachment '{filename}' claims to be '.{ext}', "
                            f"but its MIME content type is '{ctype}'."
                        ),
                        evidence=f"{filename} ({ctype})",
                    )
                )

    return indicators
