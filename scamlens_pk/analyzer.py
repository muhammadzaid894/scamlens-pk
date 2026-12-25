import re
from typing import Any

# Risk category thresholds (0-100 scale)
RISK_LEVELS: list[tuple[int, str, str]] = [
    (75, "VERY HIGH RISK", "High concentration of strong scam indicators."),
    (50, "HIGH RISK", "Multiple warning signs detected; verify independently."),
    (25, "MEDIUM RISK", "Some caution signals found; double-check sender and intent."),
    (0, "LOW RISK", "Few or no common scam phrase patterns detected."),
]

# Rule definitions: English + Roman Urdu phrases, weights, and explanations
SCAM_RULES: dict[str, dict[str, Any]] = {
    "otp_request": {
        "label": "Requests an OTP or sensitive code",
        "weight": 35,
        "explanation": "A request for a one-time password (OTP), PIN, or login code is a major sensitive-information warning sign.",
        "phrases": [
            "otp", "one time password", "verification code", "pin code",
            "password", "cnic", "cvv", "code bhejen", "code share", "otp btao"
        ],
    },
    "urgent_threat": {
        "label": "Urgent account or service threat",
        "weight": 25,
        "explanation": "The message pressures the recipient to act immediately to avoid account suspension, blocking, or loss.",
        "phrases": [
            "account will be blocked", "account blocked", "suspended", "immediately",
            "urgent", "within 24 hours", "last warning", "final notice",
            "account band", "band ho jayega", "foran", "jaldi", "akhri warning"
        ],
    },
    "prize_claim": {
        "label": "Prize, reward, or lottery claim",
        "weight": 20,
        "explanation": "Unexpected prize or reward claims are commonly used to lure users into sharing details or paying fees.",
        "phrases": [
            "congratulations", "you have won", "claim your prize", "lucky draw",
            "reward", "free gift", "bonus", "inaam", "jeeta hai", "qurandazi", "mubarak ho"
        ],
    },
    "payment_demand": {
        "label": "Unexpected payment or fee demand",
        "weight": 25,
        "explanation": "Requests to transfer money, send advance fees, or pay charges unexpectedly are strong risk signals.",
        "phrases": [
            "send money", "transfer fee", "processing fee", "pay now", "tax",
            "advance payment", "raqam bhejen", "paise bhejen", "fees jama",
            "easypaisa", "jazzcash", "account number"
        ],
    },
    "suspicious_link": {
        "label": "Suspicious link or shortened URL",
        "weight": 20,
        "explanation": "Unverified links or URL shorteners can lead to credential-harvesting pages. Never tap unknown links.",
        "phrases": [
            "http://", "https://", "www.", "bit.ly", "tinyurl", "click here",
            "verify link", "login link", "link par click"
        ],
    },
}


def normalize_text(text: str) -> str:
    """Lowercase text and collapse extra whitespace for consistent matching."""
    lowered = text.lower().strip()
    cleaned = re.sub(r"\s+", " ", lowered)
    return cleaned


def analyze_message(raw_text: str) -> dict[str, Any]:
    """Analyze a message using rule-based checks and return score, level, and findings."""
    cleaned_text = normalize_text(raw_text)
    raw_score = 0
    findings: list[dict[str, Any]] = []

    # Loop through each rule category and check matching phrases
    for rule_key, rule_data in SCAM_RULES.items():
        matched_phrases: list[str] = []
        for phrase in rule_data["phrases"]:
            if phrase in cleaned_text:
                matched_phrases.append(phrase)

        if len(matched_phrases) > 0:
            weight = int(rule_data["weight"])
            raw_score += weight
            findings.append({
                "key": rule_key,
                "label": rule_data["label"],
                "weight": weight,
                "matched_phrases": matched_phrases,
                "explanation": rule_data["explanation"],
            })

    # Cap score between 0 and 100
    risk_score = min(100, max(0, raw_score))

    # Determine risk category using conditional checks
    risk_level = "LOW RISK"
    risk_summary = RISK_LEVELS[-1][2]
    for threshold, level_name, summary_text in RISK_LEVELS:
        if risk_score >= threshold:
            risk_level = level_name
            risk_summary = summary_text
            break

    return {
        "score": risk_score,
        "risk_level": risk_level,
        "summary": risk_summary,
        "findings": findings,
        "indicator_count": len(findings),
    }