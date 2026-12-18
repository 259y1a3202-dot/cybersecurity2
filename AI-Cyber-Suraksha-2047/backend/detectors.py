import ipaddress
import re
from urllib.parse import urlparse


URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "ow.ly",
    "buff.ly",
}
SUSPICIOUS_TERMS = {
    "login",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "password",
    "wallet",
    "banking",
    "claim",
    "reward",
    "kyc",
    "upi",
}
SCAM_TERMS = {
    "urgent": 12,
    "immediately": 12,
    "suspended": 16,
    "blocked": 13,
    "expire": 12,
    "verify": 10,
    "click": 10,
    "claim": 10,
    "prize": 15,
    "winner": 15,
    "refund": 12,
    "cashback": 10,
    "limited time": 12,
}
OTP_TERMS = ("otp", "one time password", "verification code", "share the code")
PAYMENT_TERMS = (
    "upi",
    "payment",
    "transfer",
    "collect request",
    "pay now",
    "qr code",
    "bank account",
    "debit card",
)


def _result(category: str, score: int, reasons: list[str], explanation: str) -> dict:
    return {
        "category": category,
        "risk_score": min(max(score, 0), 100),
        "reasons": reasons,
        "explanation": explanation,
    }


def analyze_url(value: str) -> dict:
    candidate = value.strip()
    if re.search(r"\s", candidate):
        raise ValueError("Enter a valid website URL, such as https://example.com.")
    try:
        parsed = urlparse(candidate if "://" in candidate else f"https://{candidate}")
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Enter a valid website URL, such as https://example.com.") from exc
    if parsed.scheme not in {"http", "https"} or not host:
        raise ValueError("Enter a valid website URL, such as https://example.com.")

    host = host.lower().rstrip(".")
    full_url = candidate if "://" in candidate else f"https://{candidate}"
    score = 0
    reasons = []

    if len(full_url) > 100:
        score += 15
        reasons.append("Unusually long URL")
    if "@" in parsed.netloc:
        score += 25
        reasons.append("Contains @, which can disguise the actual destination")
    if parsed.scheme != "https":
        score += 8
        reasons.append("Uses unencrypted HTTP")
    if port is not None and port not in {80, 443}:
        score += 8
        reasons.append("Uses a non-standard web port")
    if host.startswith("xn--") or ".xn--" in host:
        score += 30
        reasons.append("Contains an internationalized/punycode domain")
    try:
        ipaddress.ip_address(host)
        score += 30
        reasons.append("Uses a raw IP address instead of a domain name")
    except ValueError:
        pass
    if host in URL_SHORTENERS:
        score += 30
        reasons.append("Uses a URL shortener that hides the final destination")
    if host.count(".") >= 4:
        score += 12
        reasons.append("Has an unusually deep subdomain structure")
    if re.search(r"\d{5,}", host):
        score += 10
        reasons.append("Domain contains a long numeric sequence")
    terms_found = sorted(term for term in SUSPICIOUS_TERMS if term in full_url.lower())
    if terms_found:
        score += min(8 * len(terms_found), 24)
        reasons.append("Contains suspicious terms: " + ", ".join(terms_found))
    if re.search(r"%[0-9a-fA-F]{2}", full_url):
        score += 5
        reasons.append("Contains percent-encoded characters")

    category = "Malicious" if score >= 65 else "Suspicious" if score >= 30 else "Safe"
    explanation = {
        "Safe": "No strong URL risk indicators were found by the demo rules. This is not a guarantee that the site is safe.",
        "Suspicious": "Several URL characteristics deserve caution. Do not enter credentials unless you independently trust the destination.",
        "Malicious": "Multiple strong risk indicators were found. Avoid opening this link or entering personal information.",
    }[category]
    return _result(category, score, reasons or ["No notable URL patterns detected"], explanation)


def analyze_sms(message: str) -> dict:
    text = message.strip()
    lowered = text.lower()
    score = 0
    reasons = []

    matched_terms = [(term, points) for term, points in SCAM_TERMS.items() if term in lowered]
    if matched_terms:
        score += min(sum(points for _, points in matched_terms), 40)
        reasons.append(
            "Pressure or scam wording: " + ", ".join(term for term, _ in matched_terms)
        )
    if re.search(r"https?://|www\.", lowered):
        score += 30
        reasons.append("Contains a web link; verify its destination independently")
    if re.search(r"\b(?:\d[\s-]?){4,8}\b", text) and any(
        term in lowered for term in OTP_TERMS
    ):
        score += 35
        reasons.append("May expose a one-time password or verification code")
    elif any(term in lowered for term in OTP_TERMS):
        score += 22
        reasons.append("Mentions an OTP or verification code")
    if any(term in lowered for term in PAYMENT_TERMS):
        score += 12
        reasons.append("Discusses a payment or banking action")
    if re.search(r"\b(?:send|share|tell|provide)\b.{0,30}\b(?:otp|pin|password|code)\b", lowered):
        score += 25
        reasons.append("Asks the recipient to share a secret code or credential")
    if re.search(r"\b(?:collect request|receive money|scan.{0,10}qr)\b", lowered):
        score += 18
        reasons.append("May be asking you to approve a payment/UPI collect request")

    category = "Fraudulent" if score >= 65 else "Suspicious" if score >= 30 else "Safe"
    explanation = {
        "Safe": "No strong scam indicators were found by the demo rules. Treat unexpected messages cautiously.",
        "Suspicious": "This message has warning signs. Verify with the organization using a known, official contact method.",
        "Fraudulent": "This message matches multiple common fraud patterns. Do not share OTPs, PINs, passwords, or approve unexpected payment requests.",
    }[category]
    return _result(category, score, reasons or ["No notable scam patterns detected"], explanation)


def classify_network_event(event: dict) -> dict:
    reasons = []
    score = 0
    if event["port"] in {23, 445, 3389, 4444}:
        score += 35
        reasons.append(f"Connection uses a commonly sensitive port ({event['port']})")
    if event["connection_count"] >= 20:
        score += 35
        reasons.append("High connection frequency in the simulated interval")
    if event["bytes_sent"] > 5_000_000:
        score += 25
        reasons.append("Unusually high outbound data volume in the simulated interval")
    if event["source"] == "unknown":
        score += 20
        reasons.append("Source is marked unknown in this simulated event")
    category = "Suspicious" if score >= 30 else "Safe"
    return {
        **_result(
            category,
            score,
            reasons or ["No notable indicators in this simulated event"],
            "Simulated event only; this project does not scan or monitor a real network.",
        ),
        **event,
    }


def is_payment_related(message: str) -> bool:
    lowered = message.lower()
    return any(term in lowered for term in PAYMENT_TERMS)
