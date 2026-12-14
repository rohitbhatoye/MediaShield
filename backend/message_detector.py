
import re
from backend.gemini_message_analyzer import analyze_message_with_gemini
from backend.link_detector import analyze_link
from backend.authority_verifier import BANK_COMPLAINT_LINKS
from backend.authority_verifier import (
    verify_official_domain,
    get_bank_complaint_link,
    get_rbi_complaint_link
)
from backend.authority_verifier import (
    verify_official_domain,
    get_bank_complaint_link,
    get_rbi_complaint_link,
    identify_authority
)
URL_PATTERN = re.compile(
    r"https?://[^\s<>'\"]+|www\.[^\s<>'\"]+",
    re.IGNORECASE
)

def analyze_message(message):

    text = message.lower().strip()
    score = 0
    reasons = []

    if not text:
        return {
            "score": 0,
            "risk": "Invalid Input",
            "reasons": ["Please enter a message to scan."]
        }

    # 1. Requests for confidential information
    sensitive_patterns = [
        r"\b(share|send|provide|enter|verify|update)\s+(your\s+)?(otp|pin|cvv|password)\b",
        r"\b(otp|cvv|atm pin|upi pin)\s+(is required|needed|must be shared)\b"
    ]

    if any(re.search(pattern, text) for pattern in sensitive_patterns):
        score += 45
        reasons.append(
            "The message requests confidential banking information."
        )

    # 2. Fake KYC and account update warnings
    kyc_phrases = [
        "kyc expired",
        "complete your kyc",
        "update your kyc",
        "kyc verification pending",
        "kyc will expire",
        "kyc update required"
    ]

    if any(phrase in text for phrase in kyc_phrases):
        score += 25
        reasons.append(
            "The message contains a KYC update or verification request."
        )

    # 3. Account blocking or suspension threats
    threat_phrases = [
        "account will be blocked",
        "account will be suspended",
        "your account is blocked",
        "bank account blocked",
        "account will be deactivated",
        "sim card will be blocked",
        "mobile number will be blocked"
    ]

    if any(phrase in text for phrase in threat_phrases):
        score += 30
        reasons.append(
            "The message uses account or SIM blocking threats."
        )

    # 4. Urgent pressure
    urgency_phrases = [
        "immediately",
        "within 24 hours",
        "act now",
        "urgent action required",
        "last warning",
        "today only",
        "without delay"
    ]

    if any(phrase in text for phrase in urgency_phrases):
        score += 15
        reasons.append(
            "The message creates pressure to act quickly."
        )

    # 5. Suspicious payment or app installation
    payment_phrases = [
        "pay verification fee",
        "pay kyc fee",
        "processing fee required",
        "install this apk",
        "download this app to unblock",
        "pay to reactivate",
        "send money to verify"
    ]

    if any(phrase in text for phrase in payment_phrases):
        score += 35
        reasons.append(
            "The message requests a suspicious payment or app installation."
        )

    # 6. Suspicious links
    if re.search(r"https?://|www\.", text):
        score += 20
        reasons.append(
            "The message contains a website link. Verify it before opening."
        )

    # 7. Fake rewards and prize claims
    reward_phrases = [
        "you have won",
        "claim your reward",
        "free cashback",
        "lucky winner",
        "prize money",
        "claim your prize"
    ]

    if any(phrase in text for phrase in reward_phrases):
        score += 20
        reasons.append(
            "The message contains a suspicious reward or prize claim."
        )

    # Final score
    score = min(score, 100)

    # Risk classification
    if score >= 60:
        risk = "High Risk"
    elif score >= 30:
        risk = "Medium Risk"
    else:
        risk = "Needs Verification"

    if not reasons:
        reasons.append(
            "No strong suspicious indicators were detected."
        )
            # AUTOMATIC URL SCANNING

    found_urls = URL_PATTERN.findall(message)

    link_results = []

    for raw_url in found_urls:

        clean_url = raw_url.rstrip(".,!?;:)]}")

        if clean_url:

            link_results.append({
                "url": clean_url,
                "result": analyze_link(clean_url)
            })
                # OFFICIAL AUTHORITY IDENTIFICATION

    authority_result = identify_authority(message)

    complaint_result = None

    if authority_result.get("status") == "identified":

        authority_key = authority_result.get("key")

        if authority_key in BANK_COMPLAINT_LINKS:
            complaint_result = get_bank_complaint_link(authority_key)

        elif authority_key == "RBI":
            complaint_result = get_rbi_complaint_link()
                # OFFICIAL DOMAIN VERIFICATION

    domain_results = []

    if authority_result.get("status") == "identified":

        for item in link_results:

            domain_result = verify_official_domain(
                item["url"],
                authority_result["key"]
            )

            domain_results.append({
                "url": item["url"],
                "verification": domain_result
            })

            

   
    # Gemini AI analysis
    gemini_result = analyze_message_with_gemini(message)

    return {
    "score": score,
    "risk": risk,
    "reasons": reasons,
    "gemini": gemini_result,
    "links": link_results,
    "authority": authority_result,
    "complaint": complaint_result,
    "domain_verification": domain_results
}