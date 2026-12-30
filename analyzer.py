"""
PhishGuard URL Feature Extraction, Pattern Detection & Risk Assessment Engine.

Performs safe, local, non-intrusive static analysis of URL structure without
making outbound network requests to potentially malicious hosts.
"""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

# Common multi-part public suffixes so registered domains are extracted accurately.
MULTI_PART_TLDS = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.nz", "net.nz", "org.nz",
    "com.br", "org.br", "net.br", "gov.br",
    "com.mx", "com.cn", "com.sg", "com.hk", "com.tw",
    "com.tr", "com.my", "com.ph", "com.pk", "com.bd",
    "co.za", "co.kr", "co.id", "co.th", "com.ua", "eu.org",
}

# Frequently abused / high-risk top-level domains seen in phishing campaigns.
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "zip", "mov", "top", "xyz", "click",
    "loan", "work", "support", "icu", "buzz", "rest", "cfd", "sbs", "cyou",
    "cam", "fit", "surf", "monster", "quest", "beauty", "hair", "skin",
    "shop", "online", "site", "website", "space", "fun", "uno", "bid",
    "win", "download", "stream", "gdn", "kim", "men", "review", "party",
    "country", "cricket", "faith", "science", "racing", "accountant",
}

# Known URL shortening services that hide the final destination.
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "lnkd.in", "rebrand.ly",
    "bl.ink", "s.id", "v.gd", "clck.ru", "qr.ae", "adf.ly", "shorte.st",
    "t.ly", "dub.sh", "soo.gd", "mcaf.ee", "ity.im", "bit.do",
}

# Dangerous executable / script file extensions used in malware & phishing lures.
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".hta", ".msi", ".msp", ".pif", ".com", ".apk", ".jar", ".wsf", ".dll",
    ".reg", ".lnk", ".iso", ".img", ".dmg", ".pkg",
}

# Benign lure extensions commonly paired in double-extension attacks (e.g., invoice.pdf.exe).
DECOY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".jpg", ".jpeg", ".png", ".gif", ".txt", ".csv", ".rtf", ".zip", ".mp4",
}

# Dangerous non-web URI schemes.
DANGEROUS_SCHEMES = {"javascript", "vbscript", "data", "file", "blob", "ftp", "gopher"}

# Standard web ports.
STANDARD_PORTS = {80, 443}

# Phishing-related keywords grouped by category for clear explanations.
CREDENTIAL_KEYWORDS = {
    "login", "log-in", "signin", "sign-in", "logon", "auth", "authenticate",
    "password", "passwd", "pwd", "credential", "credentials", "webscr",
    "account", "myaccount", "sso", "oauth", "session", "token",
}
URGENCY_KEYWORDS = {
    "verify", "verification", "confirm", "update", "unlock", "suspend",
    "suspended", "locked", "lock", "urgent", "alert", "warning", "expire",
    "expired", "expiring", "deactivate", "deactivated", "reactivate",
    "action-required", "validate", "kyc", "restore", "unusual", "restricted",
    "compromised", "breach",
}
FINANCIAL_KEYWORDS = {
    "banking", "bank", "billing", "invoice", "payment", "pay", "refund",
    "payroll", "wire", "transfer", "wallet", "seed", "mnemonic", "recovery",
    "crypto", "airdrop", "claim", "reward", "bonus", "prize", "winner",
    "gift", "voucher", "checkout", "card", "cvv", "ssn", "tax", "irs",
    "otp", "2fa", "mfa", "passcode", "pin",
}

# Redirect query parameter names commonly abused in open-redirect phishing.
REDIRECT_PARAMS = {
    "url", "redirect", "redirect_uri", "redirect_url", "next", "goto",
    "return", "return_url", "returnurl", "dest", "destination", "target",
    "continue", "redir", "out", "view", "link", "u", "r",
}

# Major targeted brands -> set of verified legitimate registered domains.
BRAND_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "google": {
        "google.com", "google.co.in", "google.co.uk", "google.ca", "google.de",
        "google.fr", "google.com.au", "gmail.com", "googleapis.com",
        "googleusercontent.com", "gstatic.com", "youtube.com", "youtu.be",
    },
    "microsoft": {
        "microsoft.com", "microsoftonline.com", "live.com", "outlook.com",
        "office.com", "office365.com", "azure.com", "windows.com",
        "sharepoint.com", "onedrive.com", "msn.com", "bing.com",
    },
    "apple": {"apple.com", "icloud.com", "me.com", "mac.com", "mzstatic.com"},
    "amazon": {
        "amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.fr",
        "amazon.ca", "amazon.co.jp", "amazon.com.au", "amazonaws.com", "amzn.to",
    },
    "netflix": {"netflix.com", "nflxext.com", "nflximg.net"},
    "facebook": {"facebook.com", "fb.com", "fb.me", "messenger.com", "meta.com"},
    "instagram": {"instagram.com", "cdninstagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "telegram": {"telegram.org", "t.me"},
    "linkedin": {"linkedin.com", "lnkd.in"},
    "twitter": {"twitter.com", "x.com", "t.co", "twimg.com"},
    "github": {"github.com", "github.io", "githubusercontent.com", "gist.github.com"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com"},
    "adobe": {"adobe.com", "adobe.io", "behance.net"},
    "discord": {"discord.com", "discordapp.com", "discord.gg"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "roblox": {"roblox.com", "rbxcdn.com"},
    "spotify": {"spotify.com", "open.spotify.com", "scdn.co"},
    "chase": {"chase.com", "jpmorganchase.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citibank.com", "citi.com", "citigroup.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com", "binance.us"},
    "metamask": {"metamask.io"},
    "stripe": {"stripe.com"},
    "cloudflare": {"cloudflare.com", "workers.dev"},
    "docusign": {"docusign.com", "docusign.net"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "sbi": {"onlinesbi.sbi", "sbi.co.in", "statebankofindia.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "outlook": {"outlook.com", "live.com", "office.com", "microsoftonline.com"},
    "icloud": {"icloud.com", "apple.com"},
    "office365": {"office365.com", "office.com", "microsoft.com", "microsoftonline.com"},
}

# Additional well-known legitimate domains for accurate baseline trust signals.
KNOWN_TRUSTED_DOMAINS = {
    "wikipedia.org", "wikimedia.org", "python.org", "mozilla.org", "w3.org",
    "stackoverflow.com", "stackexchange.com", "npmjs.com", "pypi.org",
    "docs.python.org", "developer.mozilla.org", "bbc.com", "bbc.co.uk",
    "reuters.com", "nytimes.com", "nasa.gov", "cdc.gov", "who.int", "nih.gov",
    "mit.edu", "stanford.edu", "harvard.edu", "gitlab.com", "bitbucket.org",
    "docker.com", "kubernetes.io", "vercel.com", "netlify.com", "heroku.com",
    "zoom.us", "slack.com", "notion.so", "figma.com", "canva.com", "shopify.com",
    "reddit.com", "quora.com", "medium.com", "yahoo.com", "duckduckgo.com",
    "proton.me", "protonmail.com", "signal.org", "1password.com", "bitwarden.com",
    "openai.com", "anthropic.com", "huggingface.co", "kaggle.com", "coursera.org",
    "edx.org", "khanacademy.org", "ebay.com", "etsy.com", "walmart.com", "target.com",
    "flipkart.com", "airbnb.com", "booking.com", "uber.com",
}

ALL_LEGITIMATE_DOMAINS = KNOWN_TRUSTED_DOMAINS.union(*BRAND_DOMAINS.values())

# Brands where edit-distance matching is prone to everyday-word false positives.
FUZZY_SKIP_WORDS = {"apple", "steam", "chase", "stripe", "sbi", "dhl", "ups", "usps", "meta"}

# Leetspeak / visual confusable replacements used for typosquat detection.
LEET_TRANSLATION = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "g",
    "7": "t", "8": "b", "9": "g", "@": "a", "$": "s",
})

# Basic Cyrillic / Greek visual confusable characters mapped to ASCII lookalikes.
CONFUSABLE_SCRIPTS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u043d": "h", "\u0432": "b", "\u043c": "m", "\u0442": "t", "\u04cf": "l",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03bd": "v",
    "\u03b9": "i", "\u03ba": "k", "\u03c4": "t", "\u03c7": "x",
}

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "safe": -1}

BASE64_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_-]{28,}$")
HEX_IP_RE = re.compile(r"^0x[0-9a-f]+(?:\.0x[0-9a-f]+){0,3}$", re.IGNORECASE)
OCTAL_IP_RE = re.compile(r"^0[0-7]+(?:\.0[0-7]+){3}$")
DECIMAL_IP_RE = re.compile(r"^\d{8,10}$")
PERCENT_HEX_RE = re.compile(r"%[0-9a-fA-F]{2}")
DOMAIN_LIKE_PATH_RE = re.compile(r"(?:www\.)?[a-z0-9-]{3,}\.(?:com|net|org|co|io|gov|edu|in|uk)", re.IGNORECASE)


def _shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) for randomness estimation."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_confusables(text: str) -> str:
    """Normalize leetspeak and multi-char visual substitutions to detect spoofing."""
    out = text.lower()
    for ch, rep in CONFUSABLE_SCRIPTS.items():
        out = out.replace(ch, rep)
    out = out.translate(LEET_TRANSLATION)
    out = out.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return out


def _detect_mixed_scripts(host: str) -> tuple[bool, list[str]]:
    """Detect non-ASCII homograph scripts (Cyrillic, Greek, etc.) inside a hostname."""
    scripts: set[str] = set()
    for ch in host:
        if ch in ".-:0123456789":
            continue
        if ord(ch) < 128 and ch.isalpha():
            scripts.add("Latin")
        elif ch.isalpha():
            try:
                name = unicodedata.name(ch, "")
            except ValueError:
                name = ""
            if "CYRILLIC" in name:
                scripts.add("Cyrillic")
            elif "GREEK" in name:
                scripts.add("Greek")
            else:
                scripts.add("Non-ASCII")
    suspicious = bool(scripts - {"Latin"})
    return suspicious, sorted(scripts)


def _extract_domain_parts(hostname: str) -> tuple[str, str, str, str]:
    """
    Split a hostname into (subdomain, sld, tld, registered_domain).
    Handles IP addresses and multi-part public suffixes.
    """
    if not hostname:
        return "", "", "", ""
    # Skip splitting IP literals.
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return "", hostname, "", hostname
    except ValueError:
        pass

    labels = [lbl for lbl in hostname.lower().strip(".").split(".") if lbl]
    if len(labels) == 1:
        return "", labels[0], "", labels[0]

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_TLDS and len(labels) >= 3:
        tld = last_two
        sld = labels[-3]
        sub = ".".join(labels[:-3])
        registered = f"{sld}.{tld}"
    else:
        tld = labels[-1]
        sld = labels[-2]
        sub = ".".join(labels[:-2])
        registered = f"{sld}.{tld}"
    return sub, sld, tld, registered


def _detect_ip_host(hostname: str) -> tuple[bool, str | None]:
    """Detect standard IPv4/IPv6 as well as obfuscated decimal/hex/octal IP hosts."""
    clean = hostname.strip("[]").strip()
    if not clean:
        return False, None
    try:
        ip = ipaddress.ip_address(clean)
        kind = "IPv6" if ip.version == 6 else "IPv4"
        if ip.is_private or ip.is_loopback:
            return True, f"{kind} (private/local address: {clean})"
        return True, f"{kind} ({clean})"
    except ValueError:
        pass

    if DECIMAL_IP_RE.match(clean):
        try:
            val = int(clean)
            if 0 <= val <= 0xFFFFFFFF:
                decoded = str(ipaddress.IPv4Address(val))
                return True, f"Obfuscated decimal IP ({clean} -> {decoded})"
        except ValueError:
            pass

    if HEX_IP_RE.match(clean):
        return True, f"Obfuscated hexadecimal IP ({clean})"

    if OCTAL_IP_RE.match(clean):
        return True, f"Obfuscated octal IP ({clean})"

    return False, None


def _build_anatomy(
    scheme: str,
    userinfo: str,
    subdomain: str,
    registered: str,
    port: int | None,
    path: str,
    query: str,
    fragment: str,
    is_ip: bool,
    is_https: bool,
    has_suspicious_tld: bool,
) -> list[dict[str, str]]:
    """Return color-coded URL segments for visual anatomy rendering in the UI."""
    parts: list[dict[str, str]] = []
    if scheme:
        parts.append({
            "part": "scheme",
            "label": "Protocol",
            "value": f"{scheme}://",
            "tone": "safe" if is_https else "warn",
        })
    if userinfo:
        parts.append({
            "part": "userinfo",
            "label": "Embedded User Info",
            "value": f"{userinfo}@",
            "tone": "danger",
        })
    if subdomain:
        parts.append({
            "part": "subdomain",
            "label": "Subdomain",
            "value": f"{subdomain}.",
            "tone": "info",
        })
    if registered:
        parts.append({
            "part": "domain",
            "label": "IP Host" if is_ip else "Real Registered Domain",
            "value": registered,
            "tone": "danger" if (is_ip or has_suspicious_tld) else "primary",
        })
    if port is not None:
        parts.append({
            "part": "port",
            "label": "Port",
            "value": f":{port}",
            "tone": "warn" if port not in STANDARD_PORTS else "neutral",
        })
    if path and path != "/":
        parts.append({
            "part": "path",
            "label": "Path",
            "value": path,
            "tone": "neutral",
        })
    elif path == "/":
        parts.append({"part": "path", "label": "Path", "value": "/", "tone": "neutral"})
    if query:
        parts.append({
            "part": "query",
            "label": "Query Parameters",
            "value": f"?{query}",
            "tone": "info",
        })
    if fragment:
        parts.append({
            "part": "fragment",
            "label": "Fragment",
            "value": f"#{fragment}",
            "tone": "neutral",
        })
    return parts


def _build_recommendations(risk_level: str, findings: list[dict[str, Any]], is_https: bool) -> list[dict[str, str]]:
    """Generate tailored, actionable security advice based on triggered findings."""
    recs: list[dict[str, str]] = []
    categories = {f["category"] for f in findings}
    ids = {f["id"] for f in findings}

    def add(priority: str, title: str, detail: str) -> None:
        if any(r["title"] == title for r in recs):
            return
        recs.append({"priority": priority, "title": title, "detail": detail})

    if risk_level in ("Critical Threat", "High Risk"):
        add(
            "critical",
            "Do not open or submit any information",
            "Avoid clicking this link and never enter passwords, OTP codes, payment details, or personal records on the destination page.",
        )

    if "dangerous_scheme" in ids:
        add(
            "critical",
            "Block script and data URI links",
            "Schemes like javascript: or data: can execute code or render fake login pages directly inside your browser. Never paste or open them.",
        )

    if "Brand Impersonation" in categories:
        add(
            "high",
            "Navigate directly via official bookmarks",
            "Ignore the link and type the brand's official domain directly into your browser address bar, or open the official mobile app instead.",
        )

    if "ip_host" in ids:
        add(
            "high",
            "Treat raw IP addresses with extreme caution",
            "Legitimate consumer services almost always use verified domain names rather than numeric IP addresses for login or billing pages.",
        )

    if "punycode_homograph" in ids or "mixed_script_homograph" in ids:
        add(
            "high",
            "Inspect the domain characters carefully",
            "Internationalized lookalike characters can mimic real brands. Copy the address into a plain-text inspector or rely on a password manager that only autofills on exact domains.",
        )

    if "double_extension" in ids or "executable_download" in ids:
        add(
            "high",
            "Do not download or run files from this URL",
            "Executable or double-extension files disguised as invoices or PDFs are a common malware delivery vector. Scan any suspicious file in a sandbox or antivirus first.",
        )

    if "url_shortener" in ids:
        add(
            "medium",
            "Expand shortened links before visiting",
            "Use a trusted link expander to reveal the real destination domain before opening shortened URLs from unexpected messages or emails.",
        )

    if "open_redirect" in ids:
        add(
            "medium",
            "Verify the final redirect target",
            "Even when a URL starts on a familiar domain, embedded redirect parameters can forward you to an attacker-controlled website.",
        )

    if "at_symbol_authority" in ids:
        add(
            "high",
            "Ignore everything before the '@' symbol",
            "Browsers treat text before '@' as user credentials and actually connect to the domain after it. Always read the real registered domain on the right.",
        )

    if not is_https and "dangerous_scheme" not in ids:
        add(
            "medium",
            "Avoid entering sensitive data over HTTP",
            "Unencrypted HTTP traffic can be intercepted or altered on public networks. Ensure the final website uses valid HTTPS before signing in.",
        )

    if "suspicious_tld" in ids:
        add(
            "medium",
            "Be skeptical of low-cost or abused TLDs",
            "Verify the sender through a separate trusted channel when a link uses a free or frequently abused top-level domain for account or financial notices.",
        )

    if risk_level in ("Critical Threat", "High Risk"):
        add(
            "medium",
            "Report and isolate if already clicked",
            "If you already interacted with this link, change your password immediately, revoke active sessions, enable multi-factor authentication, and run a malware scan.",
        )
    elif risk_level == "Suspicious":
        add(
            "medium",
            "Confirm the sender independently",
            "Before interacting, verify the message with the sender through an official phone number or known contact channel—never reply to the suspicious message.",
        )
    else:
        add(
            "low",
            "Stay vigilant with unexpected messages",
            "No major structural red flags were detected, but static URL analysis cannot guarantee a page's runtime content is safe. Always check the browser padlock and domain before signing in.",
        )
        add(
            "low",
            "Use a password manager and MFA",
            "Password managers refuse to autofill on mismatched domains, providing strong protection against lookalike phishing websites.",
        )

    return recs


def _classify_threat_type(findings: list[dict[str, Any]], risk_level: str) -> str:
    """Assign a human-friendly primary threat classification label."""
    if risk_level == "Safe":
        return "Benign / Clean"

    ids = {f["id"] for f in findings}
    if "dangerous_scheme" in ids:
        return "Malicious URI Scheme"
    if "double_extension" in ids or "executable_download" in ids:
        return "Malware Download Lure"
    if "brand_subdomain" in ids or "brand_in_domain" in ids or "brand_typosquat" in ids or "brand_in_path" in ids:
        return "Brand Impersonation"
    if "punycode_homograph" in ids or "mixed_script_homograph" in ids:
        return "Homograph Spoofing"
    if "ip_host" in ids:
        return "IP-Based Phishing"
    if "at_symbol_authority" in ids or "excessive_encoding" in ids or "base64_payload" in ids:
        return "Obfuscated Phishing Link"
    if "open_redirect" in ids or "double_slash_redirect" in ids:
        return "Suspicious Redirect"
    if "url_shortener" in ids:
        return "Masked / Shortened Link"
    if "keyword_credential" in ids or "keyword_urgency" in ids:
        return "Credential Phishing"
    if "keyword_financial" in ids:
        return "Financial / Scam Lure"
    return "Suspicious URL Structure"


def _risk_level_from_score(score: int) -> str:
    if score >= 70:
        return "Critical Threat"
    if score >= 45:
        return "High Risk"
    if score >= 20:
        return "Suspicious"
    return "Safe"


def analyze_url(raw_input: str) -> dict[str, Any]:
    """
    Analyze a submitted URL and return a structured threat intelligence report.
    """
    if not isinstance(raw_input, str):
        raise ValueError("URL must be a text string.")

    original_url = raw_input.strip()
    if not original_url:
        raise ValueError("Please enter a URL to scan.")
    if len(original_url) > 2048:
        raise ValueError("URL exceeds maximum supported length of 2,048 characters.")
    if any(ch in original_url for ch in ("\r", "\n", "\x00")):
        raise ValueError("URL contains invalid control characters.")

    findings: list[dict[str, Any]] = []
    positive_signals: list[str] = []
    score = 0

    def add_finding(
        fid: str,
        title: str,
        severity: str,
        points: int,
        category: str,
        evidence: str,
        explanation: str,
    ) -> None:
        nonlocal score
        score += points
        findings.append({
            "id": fid,
            "title": title,
            "severity": severity,
            "score_impact": points,
            "category": category,
            "evidence": evidence[:160],
            "explanation": explanation,
        })

    # Detect dangerous non-HTTP URI schemes immediately.
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", original_url)
    missing_scheme = False
    if scheme_match:
        detected_scheme = scheme_match.group(1).lower()
        # Treat host:port (like example.com:8080) as missing scheme, not a scheme.
        if detected_scheme not in {"http", "https"} and detected_scheme not in DANGEROUS_SCHEMES:
            after_colon = original_url[scheme_match.end():]
            if re.match(r"^\d+(/|$|\?|#)", after_colon):
                normalized_url = f"http://{original_url}"
                missing_scheme = True
            else:
                normalized_url = original_url
        else:
            normalized_url = original_url
    else:
        normalized_url = f"http://{original_url}"
        missing_scheme = True

    parsed = urlsplit(normalized_url)
    scheme = (parsed.scheme or "").lower()

    # Handle dangerous schemes safely without pretending they are normal web URLs.
    if scheme in DANGEROUS_SCHEMES or (scheme and scheme not in {"http", "https"}):
        is_known_dangerous = scheme in DANGEROUS_SCHEMES
        add_finding(
            "dangerous_scheme",
            f"Dangerous URI scheme ({scheme}:)" if is_known_dangerous else f"Non-web URI scheme ({scheme}:)",
            "critical" if is_known_dangerous else "high",
            85 if is_known_dangerous else 55,
            "Protocol",
            f"{scheme}:",
            "Attackers use non-HTTP schemes such as javascript:, data:, or file: to run scripts, bypass filters, or render spoofed login screens locally inside a browser.",
        )
        final_score = min(100, score)
        risk_level = _risk_level_from_score(final_score)
        features = {
            "url_length": len(original_url),
            "hostname_length": 0,
            "path_length": len(parsed.path or ""),
            "query_length": len(parsed.query or ""),
            "dot_count": original_url.count("."),
            "subdomain_depth": 0,
            "hyphen_count": original_url.count("-"),
            "digit_count": sum(c.isdigit() for c in original_url),
            "digit_ratio": round(sum(c.isdigit() for c in original_url) / max(len(original_url), 1), 3),
            "special_char_count": sum(c in "@?=&%!$*;~" for c in original_url),
            "url_entropy": _shannon_entropy(original_url),
            "host_entropy": 0.0,
            "percent_encoded_count": len(PERCENT_HEX_RE.findall(original_url)),
            "is_https": False,
            "is_ip_host": False,
            "is_shortener": False,
            "is_trusted_domain": False,
            "has_punycode": False,
            "port": None,
            "tld": "",
        }
        return {
            "url": original_url,
            "normalized_url": original_url,
            "domain": f"{scheme}:",
            "registered_domain": "",
            "subdomain": "",
            "scheme": scheme,
            "is_https": False,
            "risk_score": final_score,
            "risk_level": risk_level,
            "threat_type": _classify_threat_type(findings, risk_level),
            "findings": findings,
            "findings_count": len(findings),
            "positive_signals": [],
            "recommendations": _build_recommendations(risk_level, findings, False),
            "features": features,
            "anatomy": [
                {"part": "scheme", "label": "Dangerous Scheme", "value": f"{scheme}:", "tone": "danger"},
                {"part": "path", "label": "Payload", "value": original_url[len(scheme) + 1:], "tone": "warn"},
            ],
        }

    # Extract host & validate.
    netloc = parsed.netloc
    userinfo = ""
    host_port = netloc
    has_at_symbol = "@" in netloc
    if has_at_symbol:
        userinfo, host_port = netloc.rsplit("@", 1)

    try:
        port = parsed.port
    except ValueError:
        port = None
        add_finding(
            "invalid_port",
            "Malformed port number in URL",
            "high",
            30,
            "URL Structure",
            netloc,
            "The authority portion contains an invalid port specification, which is sometimes used to confuse parsers or hide the true destination host.",
        )

    hostname = (parsed.hostname or "").lower().strip()
    is_ip, ip_detail = _detect_ip_host(hostname)
    if not hostname or " " in hostname or (not is_ip and "." not in hostname and ":" not in hostname and hostname != "localhost"):
        raise ValueError("Please provide a valid URL or domain name (e.g., https://example.com).")

    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    decoded_path = unquote(path)
    decoded_query = unquote(query)
    decoded_full = unquote(normalized_url)

    is_https = scheme == "https"
    subdomain, sld, tld, registered = _extract_domain_parts(hostname)
    subdomain_labels = [s for s in subdomain.split(".") if s] if subdomain else []
    subdomain_depth = len(subdomain_labels)
    is_trusted_domain = (not is_ip) and (registered in ALL_LEGITIMATE_DOMAINS)
    is_shortener = (not is_ip) and (registered in URL_SHORTENERS or hostname in URL_SHORTENERS)
    has_punycode = "xn--" in hostname
    has_suspicious_tld = (not is_ip) and (tld in SUSPICIOUS_TLDS)

    # Compute numerical URL features.
    digit_count = sum(c.isdigit() for c in normalized_url)
    host_digit_count = sum(c.isdigit() for c in hostname)
    percent_encoded_matches = PERCENT_HEX_RE.findall(normalized_url)
    url_entropy = _shannon_entropy(normalized_url)
    host_entropy = _shannon_entropy(sld)

    features = {
        "url_length": len(original_url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": hostname.count("."),
        "subdomain_depth": subdomain_depth,
        "hyphen_count": hostname.count("-"),
        "digit_count": digit_count,
        "digit_ratio": round(digit_count / max(len(normalized_url), 1), 3),
        "special_char_count": sum(c in "@?=&%!$*;~" for c in original_url),
        "url_entropy": url_entropy,
        "host_entropy": host_entropy,
        "percent_encoded_count": len(percent_encoded_matches),
        "is_https": is_https,
        "is_ip_host": is_ip,
        "is_shortener": is_shortener,
        "is_trusted_domain": is_trusted_domain,
        "has_punycode": has_punycode,
        "port": port,
        "tld": tld,
    }

    # --- 1. Protocol & Transport Checks ---
    if missing_scheme:
        add_finding(
            "missing_scheme",
            "No protocol specified in input",
            "info",
            0,
            "Protocol",
            original_url,
            "The submitted link omitted http:// or https://, so PhishGuard analyzed it using HTTP as a cautious baseline. Verify whether the real link uses HTTPS.",
        )

    if is_https:
        positive_signals.append("Uses encrypted HTTPS protocol")
    else:
        add_finding(
            "no_https",
            "Unencrypted HTTP connection",
            "low",
            12,
            "Protocol",
            f"{scheme}://",
            "Traffic over plain HTTP is unencrypted and can be intercepted or tampered with. While HTTPS alone does not prove safety, missing HTTPS on login or payment links is a strong warning sign.",
        )

    # --- 2. Authority / Credential Trick Checks ---
    if has_at_symbol:
        add_finding(
            "at_symbol_authority",
            "Embedded '@' symbol hiding real destination",
            "critical",
            45,
            "Obfuscation",
            f"{userinfo}@{hostname}",
            "URLs with '@' deceive users by placing a trusted name before '@' (treated as ignored user info) while the browser actually navigates to the host after '@'.",
        )

    if is_ip:
        add_finding(
            "ip_host",
            "Direct IP address used instead of domain name",
            "high",
            38,
            "Domain",
            ip_detail or hostname,
            "Phishing sites and malware servers frequently use raw or obfuscated IP addresses to evade domain-based filters and avoid registering recognizable names.",
        )
    else:
        positive_signals.append("Uses a standard domain name (no raw IP address)")

    if port is not None and port not in STANDARD_PORTS:
        add_finding(
            "non_standard_port",
            f"Non-standard network port (:{port})",
            "medium",
            18,
            "Network",
            f":{port}",
            "Legitimate web services almost exclusively serve traffic over ports 80 (HTTP) and 443 (HTTPS). Unusual ports often indicate compromised hosts or temporary phishing servers.",
        )
    elif port is None:
        positive_signals.append("Uses default web port")

    # --- 3. Homograph / Punycode / IDN Checks ---
    if has_punycode:
        try:
            decoded_idn = hostname.encode("ascii").decode("idna")
        except Exception:
            decoded_idn = hostname
        add_finding(
            "punycode_homograph",
            "Punycode / internationalized domain (IDN) detected",
            "high",
            32,
            "Obfuscation",
            f"{hostname} -> {decoded_idn}",
            "Punycode ('xn--') encodes non-ASCII Unicode characters in domain names. Attackers exploit lookalike alphabets to make fake domains visually resemble trusted brands.",
        )

    mixed_scripts, script_list = _detect_mixed_scripts(hostname)
    if mixed_scripts:
        add_finding(
            "mixed_script_homograph",
            "Suspicious mixed-script / lookalike Unicode characters",
            "critical",
            45,
            "Obfuscation",
            f"{hostname} ({', '.join(script_list)})",
            "This hostname contains characters from non-Latin scripts that can visually imitate English letters (IDN homograph attack).",
        )

    # --- 4. Domain Reputation, TLD & Shortener Checks ---
    if is_trusted_domain:
        positive_signals.append(f"Registered domain ({registered}) matches a well-known platform")

    if is_shortener:
        add_finding(
            "url_shortener",
            "URL shortening service hides final destination",
            "medium",
            22,
            "Obfuscation",
            registered,
            "Shortened links obscure the actual target domain until clicked, making them a popular tactic for bypassing spam filters and hiding phishing URLs.",
        )

    if has_suspicious_tld:
        add_finding(
            "suspicious_tld",
            f"High-risk top-level domain (.{tld})",
            "medium",
            18,
            "Domain",
            f".{tld}",
            f"The .{tld} domain extension is frequently abused in phishing and spam campaigns due to low cost or relaxed registration enforcement.",
        )

    # --- 5. Brand Impersonation & Typosquatting Checks ---
    normalized_sld = _normalize_confusables(sld)
    normalized_sub = _normalize_confusables(subdomain)
    lower_path = decoded_path.lower()
    brand_hit = False

    if not is_ip and not is_trusted_domain:
        for brand, legit_domains in BRAND_DOMAINS.items():
            if registered in legit_domains:
                continue

            # Skip very short brands for loose substring checks to avoid false positives.
            if len(brand) >= 4:
                # Brand in subdomain (e.g., paypal.com.evil-verify.xyz)
                if brand in normalized_sub:
                    add_finding(
                        "brand_subdomain",
                        f"Possible {brand.capitalize()} impersonation in subdomain",
                        "critical",
                        42,
                        "Brand Impersonation",
                        f"{subdomain} (real domain: {registered})",
                        f"The brand name '{brand}' appears inside the subdomain, while the actual owner of the site is '{registered}'. Attackers do this to trick users skimming the left side of a URL.",
                    )
                    brand_hit = True
                    break

                # Brand embedded inside a fake registered domain (e.g., secure-paypal-login.top)
                if brand in sld.lower() and sld.lower() != brand:
                    add_finding(
                        "brand_in_domain",
                        f"Possible {brand.capitalize()} impersonation in domain",
                        "high",
                        35,
                        "Brand Impersonation",
                        registered,
                        f"The registered domain '{registered}' embeds the brand '{brand}' with extra words or hyphens. Official {brand.capitalize()} pages are hosted on its verified domain.",
                    )
                    brand_hit = True
                    break

                # Homoglyph / leetspeak brand match (e.g., paypa1.com, g00gle.com)
                if brand in normalized_sld and brand not in sld.lower():
                    add_finding(
                        "brand_typosquat",
                        f"Lookalike / typosquatted {brand.capitalize()} domain",
                        "critical",
                        45,
                        "Brand Impersonation",
                        f"{registered} (mimics '{brand}')",
                        f"The domain '{registered}' uses visually similar character substitutions (like '1' for 'l' or '0' for 'o') to impersonate {brand.capitalize()}.",
                    )
                    brand_hit = True
                    break

                # Edit-distance typosquatting (only for longer distinctive brand names)
                if brand not in FUZZY_SKIP_WORDS and len(brand) >= 6:
                    # Compare against hyphen-split tokens and full SLD
                    tokens = [t for t in re.split(r"[-_]", sld.lower()) if len(t) >= 5]
                    matched_tok = None
                    for tok in tokens:
                        dist = _levenshtein(tok, brand)
                        max_dist = 1 if len(brand) < 9 else 2
                        if 0 < dist <= max_dist:
                            matched_tok = tok
                            break
                    if matched_tok:
                        add_finding(
                            "brand_typosquat",
                            f"Typosquatted {brand.capitalize()} domain detected",
                            "high",
                            38,
                            "Brand Impersonation",
                            f"{registered} (similar to '{brand}')",
                            f"'{matched_tok}' is within 1–2 keystrokes of '{brand}', a classic typosquatting pattern used to catch mistyped or rushed clicks.",
                        )
                        brand_hit = True
                        break
            else:
                # Exact label match for short high-value brands (sbi, dhl, ups, usps)
                if brand in subdomain_labels or (brand in sld.lower().split("-") and len(sld) > len(brand)):
                    add_finding(
                        "brand_subdomain" if brand in subdomain_labels else "brand_in_domain",
                        f"Possible {brand.upper()} impersonation in hostname",
                        "high",
                        34,
                        "Brand Impersonation",
                        hostname,
                        f"This URL references '{brand.upper()}' while resolving to '{registered}', which is not an official {brand.upper()} domain.",
                    )
                    brand_hit = True
                    break

        # Brand domain embedded inside the URL path (e.g., evil.xyz/www.paypal.com/signin)
        if not brand_hit:
            for m in DOMAIN_LIKE_PATH_RE.finditer(lower_path):
                embedded = m.group(0).removeprefix("www.")
                if embedded in ALL_LEGITIMATE_DOMAINS and embedded != registered:
                    add_finding(
                        "brand_in_path",
                        "Third-party domain name embedded in URL path",
                        "high",
                        28,
                        "Brand Impersonation",
                        m.group(0),
                        f"The path contains '{embedded}' even though the website actually belongs to '{registered}'. Attackers include trusted domain names in paths to create a false sense of legitimacy.",
                    )
                    break

    # --- 6. URL Structure & Length Checks ---
    if len(original_url) >= 120:
        add_finding(
            "very_long_url",
            "Unusually long URL",
            "medium",
            14,
            "URL Structure",
            f"{len(original_url)} characters",
            "Overly long URLs are commonly used to push suspicious parameters out of view in mobile or email address bars.",
        )
    elif len(original_url) >= 85:
        add_finding(
            "long_url",
            "Elevated URL length",
            "low",
            6,
            "URL Structure",
            f"{len(original_url)} characters",
            "Moderately long URLs can sometimes conceal tracking tokens or redirect destinations.",
        )

    if subdomain_depth >= 3:
        add_finding(
            "excessive_subdomains",
            f"Deep subdomain nesting ({subdomain_depth} levels)",
            "high" if subdomain_depth >= 4 else "medium",
            22 if subdomain_depth >= 4 else 14,
            "URL Structure",
            subdomain,
            "Legitimate services rarely chain three or more subdomains. Attackers stack subdomains to mimic legitimate folder structures and hide the true registered domain.",
        )
    elif subdomain_depth <= 1 and not is_ip:
        positive_signals.append("Clean, shallow subdomain structure")

    hyphen_count_domain = sld.count("-") + subdomain.count("-")
    if hyphen_count_domain >= 3:
        add_finding(
            "excessive_hyphens",
            f"Excessive hyphens in hostname ({hyphen_count_domain})",
            "medium",
            14,
            "URL Structure",
            hostname,
            "Phishing domains frequently join multiple persuasive words with hyphens (e.g., secure-account-verify-now.com).",
        )

    if not is_ip and len(sld) >= 8 and host_entropy >= 3.5:
        add_finding(
            "high_host_entropy",
            "Randomized / high-entropy domain name",
            "medium",
            18,
            "Domain",
            f"{sld} (entropy {host_entropy})",
            "High character randomness in a domain name often indicates an automatically generated (DGA) or disposable phishing domain.",
        )

    if not is_ip and host_digit_count >= 5 and len(subdomain + sld) > 0:
        digit_share = host_digit_count / len(subdomain + sld)
        if digit_share >= 0.3:
            add_finding(
                "numeric_hostname",
                "Unusually high number of digits in hostname",
                "low",
                10,
                "Domain",
                hostname,
                "Throwaway phishing hosts frequently embed random numeric strings to bypass blocklists and generate unique campaign URLs.",
            )

    # --- 7. Redirect, Obfuscation & Malware Lure Checks ---
    if "//" in path.lstrip("/"):
        add_finding(
            "double_slash_redirect",
            "Embedded '//' redirect sequence in path",
            "medium",
            16,
            "URL Structure",
            path,
            "An extra double slash ('//') inside the URL path can trick certain web servers or users into misreading redirect targets.",
        )

    # Inspect query parameters for open redirects and Base64 blobs.
    query_pairs = parse_qsl(query, keep_blank_values=True)
    for k, v in query_pairs:
        kl = k.lower()
        vl = unquote(v).strip()
        if kl in REDIRECT_PARAMS and (vl.lower().startswith(("http://", "https://", "//"))):
            target_host = (urlsplit(vl if not vl.startswith("//") else f"http:{vl}").hostname or "").lower()
            if target_host and target_host != hostname and target_host != registered:
                add_finding(
                    "open_redirect",
                    f"External open-redirect parameter ({k}=)",
                    "high" if is_trusted_domain else "medium",
                    24,
                    "Content Pattern",
                    f"{k}={vl[:90]}",
                    f"This URL instructs the site to forward visitors to an external host ('{target_host}'). Attackers abuse open redirects to borrow trust from legitimate websites.",
                )
                break
        if len(vl) >= 28 and BASE64_TOKEN_RE.match(vl) and ("=" in vl or (any(c.isupper() for c in vl) and any(c.islower() for c in vl) and any(c.isdigit() for c in vl))):
            if not is_trusted_domain:
                add_finding(
                    "base64_payload",
                    "Suspicious encoded payload in query string",
                    "low",
                    10,
                    "Obfuscation",
                    f"{k}={vl[:50]}...",
                    "Long Base64-like tokens can conceal victim email addresses or redirect URLs inside phishing campaigns.",
                )
                break

    if len(percent_encoded_matches) >= 5:
        add_finding(
            "excessive_encoding",
            f"Heavy percent-encoding obfuscation ({len(percent_encoded_matches)} sequences)",
            "medium",
            16,
            "Obfuscation",
            ", ".join(percent_encoded_matches[:8]),
            "Excessive %XX encoding obscures characters inside the URL to evade keyword-based security filters and confuse readers.",
        )

    # File extension lure checks (run even on trusted domains!).
    path_lower = decoded_path.lower().rstrip("/")
    last_segment = path_lower.rsplit("/", 1)[-1] if "/" in path_lower else path_lower
    for ext in DANGEROUS_EXTENSIONS:
        if last_segment.endswith(ext):
            base_part = last_segment[:-len(ext)]
            is_double = any(base_part.endswith(dec) for dec in DECOY_EXTENSIONS)
            if is_double:
                add_finding(
                    "double_extension",
                    f"Deceptive double file extension ({last_segment})",
                    "critical",
                    48,
                    "Content Pattern",
                    last_segment,
                    "Disguising an executable behind a document or image extension (like .pdf.exe) is a classic malware delivery trick.",
                )
            else:
                add_finding(
                    "executable_download",
                    f"Direct link to executable/script file ({ext})",
                    "high",
                    28,
                    "Content Pattern",
                    last_segment,
                    f"Links pointing directly to '{ext}' files can trigger malicious downloads or drive-by malware execution.",
                )
            break

    # --- 8. Phishing Keyword Pattern Checks ---
    # Split URL parts into tokens for accurate matching.
    # Suppress generic auth keywords on verified trusted domains (e.g., https://github.com/login).
    if not is_trusted_domain:
        token_source = f"{hostname} {decoded_path} {decoded_query}".lower()
        tokens = set(re.split(r"[^a-z0-9-]+", token_source))
        subtokens = set(re.split(r"[^a-z0-9]+", token_source))
        all_tokens = tokens | subtokens

        cred_hits = sorted(all_tokens & CREDENTIAL_KEYWORDS)
        urg_hits = sorted(all_tokens & URGENCY_KEYWORDS)
        fin_hits = sorted(all_tokens & FINANCIAL_KEYWORDS)

        if cred_hits:
            add_finding(
                "keyword_credential",
                "Credential-harvesting keywords detected",
                "medium",
                14 if len(cred_hits) == 1 else 20,
                "Content Pattern",
                ", ".join(cred_hits[:5]),
                "Words associated with login pages or passwords on an unverified domain are a common indicator of credential-phishing forms.",
            )

        if urg_hits:
            add_finding(
                "keyword_urgency",
                "Account-urgency / threat keywords detected",
                "medium",
                14 if len(urg_hits) == 1 else 20,
                "Content Pattern",
                ", ".join(urg_hits[:5]),
                "Urgency terms like 'verify', 'suspended', or 'locked' pressure victims into acting quickly without inspecting the link.",
            )

        if fin_hits:
            add_finding(
                "keyword_financial",
                "Financial / scam lure keywords detected",
                "medium",
                14 if len(fin_hits) == 1 else 20,
                "Content Pattern",
                ", ".join(fin_hits[:5]),
                "Terms referencing banking, invoices, wallets, OTP codes, or rewards are heavily targeted by phishing and fraud campaigns.",
            )

        # Compound risk amplifier: non-HTTPS combined with sensitive credential/financial keywords.
        if not is_https and (cred_hits or fin_hits or urg_hits):
            add_finding(
                "insecure_sensitive_flow",
                "Sensitive keywords requested over unencrypted HTTP",
                "high",
                16,
                "Protocol",
                f"http:// + {', '.join((cred_hits + fin_hits + urg_hits)[:3])}",
                "Requesting login, verification, or payment actions over unencrypted HTTP violates modern security standards and strongly signals phishing.",
            )

    # Sort findings by severity (most critical first), then by score impact.
    findings.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 0), f["score_impact"]), reverse=True)

    final_score = max(0, min(100, score))
    risk_level = _risk_level_from_score(final_score)
    threat_type = _classify_threat_type(findings, risk_level)
    recommendations = _build_recommendations(risk_level, findings, is_https)

    if not findings and not positive_signals:
        positive_signals.append("No suspicious structural indicators found")
    elif final_score < 20 and not any("No suspicious" in s for s in positive_signals):
        positive_signals.append("No phishing keywords or obfuscation patterns detected")

    anatomy = _build_anatomy(
        scheme=scheme,
        userinfo=userinfo,
        subdomain=subdomain,
        registered=registered,
        port=port,
        path=path,
        query=query,
        fragment=fragment,
        is_ip=is_ip,
        is_https=is_https,
        has_suspicious_tld=has_suspicious_tld,
    )

    return {
        "url": original_url,
        "normalized_url": normalized_url,
        "domain": hostname,
        "registered_domain": registered,
        "subdomain": subdomain,
        "scheme": scheme,
        "is_https": is_https,
        "risk_score": final_score,
        "risk_level": risk_level,
        "threat_type": threat_type,
        "findings": findings,
        "findings_count": sum(1 for f in findings if f["severity"] != "info"),
        "positive_signals": positive_signals,
        "recommendations": recommendations,
        "features": features,
        "anatomy": anatomy,
    }
