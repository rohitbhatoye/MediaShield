
import base64
import binascii
import re
from urllib.parse import urlparse, parse_qs

from backend.link_detector import analyze_link


# ==========================================
# RESULT FORMAT
# ==========================================

def make_result(status, title, message, action, **extra):
    result = {
        "status": status,
        "title": title,
        "message": message,
        "action": action,
        "risk": title,
        "result": title,
        "reasons": [message, action]
    }
    result.update(extra)
    return result


# ==========================================
# LIMITS
# ==========================================

MAX_PAYLOAD_LENGTH = 2_000_000


# ==========================================
# RECOGNIZED FILE SIGNATURES
# ==========================================

FILE_SIGNATURES = {
    b"%PDF-": "PDF document",
    b"\x89PNG\r\n\x1a\n": "PNG image",
    b"\xff\xd8\xff": "JPEG image",
    b"GIF87a": "GIF image",
    b"GIF89a": "GIF image",
    b"PK\x03\x04": "ZIP archive",
    b"Rar!\x1a\x07": "RAR archive",
    b"7z\xbc\xaf\x27\x1c": "7-Zip archive",
    b"\x1f\x8b": "GZIP archive",
    b"SQLite format 3\x00": "SQLite database",
    b"MZ": "Windows executable"
}


# ==========================================
# KNOWN ENCRYPTED FORMAT INDICATORS
# ==========================================

def detect_known_encryption(data):

    if data.startswith(b"-----BEGIN PGP MESSAGE-----"):
        return "PGP encrypted message format"

    if data.startswith(b"Salted__"):
        return "OpenSSL salted data format"

    if data.startswith(b"age-encryption.org/"):
        return "Age encrypted data format"

    return None


# ==========================================
# BINARY PAYLOAD INSPECTION
# ==========================================

def inspect_binary(data):

    if not isinstance(data, bytes) or not data:
        return None

    encryption = detect_known_encryption(data)

    if encryption:
        return make_result(
            "check",
            "Known Encrypted Format Detected",
            f"The payload matches a recognized format: {encryption}.",
            "This is format identification, not a malware scan or proof of safety."
        )

    for signature, file_type in FILE_SIGNATURES.items():

        if data.startswith(signature):
            return make_result(
                "check",
                "File Payload Detected",
                f"A recognized {file_type} file signature was found in the decoded payload.",
                "The file has not been malware-scanned. Do not open unknown files.",
                detected_type=file_type,
                file_payload_detected=True,
                malware_scan="not_performed"
            )

    return make_result(
        "check",
        "Binary Payload Detected",
        "Binary data was found, but its file type and encryption status could not be confirmed.",
        "Do not treat this payload as safe. Further file inspection is required.",
        file_payload_detected="unknown",
        malware_scan="not_performed"
    )


# ==========================================
# BASE64 PAYLOAD INSPECTION
# ==========================================

def inspect_base64(data):

    candidate = data.strip()

    if candidate.startswith("data:") and "," in candidate:
        candidate = candidate.split(",", 1)[1]

    candidate = re.sub(r"\s+", "", candidate)

    if len(candidate) < 32:
        return None

    if len(candidate) > MAX_PAYLOAD_LENGTH:
        return make_result(
            "check",
            "Payload Too Large",
            "The encoded QR content exceeds the local inspection limit.",
            "The payload was not fully inspected."
        )

    if not re.fullmatch(r"[A-Za-z0-9+/_-]*={0,2}", candidate):
        return None

    try:
        encoded = candidate.encode("ascii")

        if "-" in candidate or "_" in candidate:
            decoded = base64.urlsafe_b64decode(encoded)
        else:
            decoded = base64.b64decode(encoded, validate=True)

    except (ValueError, binascii.Error):
        return None

    if not decoded:
        return None

    return inspect_binary(decoded)


# ==========================================
# WEBSITE SECURITY CHECK
# ==========================================

def check_website(url):

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if parsed.scheme.lower() not in ("http", "https") or not hostname:
            return make_result(
                "invalid",
                "Invalid QR Destination",
                "The QR contains an invalid website address.",
                "Do not open this destination."
            )

        if parsed.username or parsed.password:
            return make_result(
                "suspicious",
                "Suspicious Website Address",
                "The website address contains unusual login information.",
                "Avoid opening this destination."
            )

        link_result = analyze_link(url)

        risk = link_result.get("risk", "")
        reasons = link_result.get("reasons", [])

        extra = {"destination": hostname}

        if risk == "Known Malicious URL":
            return make_result(
                "dangerous",
                "Malicious QR Destination Detected",
                "Security databases reported this website as malicious.",
                "Do not open this QR destination.",
                **extra
            )

        if risk in ["Unable to Verify", "Unable to Fully Verify"]:
            return make_result(
                "check",
                "Security Check Incomplete",
                "SafeStep could not complete the website security check.",
                "Do not rely on this result as proof of safety.",
                **extra
            )

        if risk in ["High Risk", "Medium Risk"]:
            return make_result(
                "suspicious",
                "Suspicious QR Destination",
                "The website has characteristics associated with potentially unsafe links.",
                "Avoid opening this destination.",
                **extra
            )

        warning_phrases = [
            "uses HTTP instead of HTTPS",
            "link-shortening service",
            "IP address instead of a domain",
            "unusual @ symbol",
            "multiple hyphens"
        ]

        has_warning = any(
            phrase.lower() in str(reason).lower()
            for reason in reasons
            for phrase in warning_phrases
        )

        if has_warning:
            return make_result(
                "check",
                "QR Destination Needs Checking",
                "No known threat match was found, but this destination has unusual characteristics.",
                "Verify the destination before opening it.",
                **extra
            )

        if risk not in ["No Known Threat Match", "No Known Threat Found"]:
            return make_result(
                "check",
                "Security Check Incomplete",
                "SafeStep could not confirm the security status of this website.",
                "Do not treat this result as proof of safety.",
                **extra
            )

        return make_result(
            "clear",
            "No Known Threat Found",
            "Available security databases did not find a known malicious match.",
            "This does not guarantee that the website is completely safe.",
            **extra
        )

    except Exception as error:

        print("QR WEBSITE CHECK ERROR:", error)

        return make_result(
            "check",
            "Security Check Unavailable",
            "SafeStep could not complete the website security check.",
            "Do not rely on this result as confirmation of safety."
        )


# ==========================================
# MAIN QR CONTENT ANALYZER
# ==========================================

def analyze_qr_destination(data):

    if not isinstance(data, str):
        return make_result(
            "invalid",
            "QR Could Not Be Read",
            "SafeStep did not receive readable text from this QR.",
            "Try scanning the QR image again."
        )

    data = data.strip()

    if not data:
        return make_result(
            "invalid",
            "No QR Content Found",
            "No information was detected in this QR code.",
            "Try scanning the QR image again."
        )

    lower_data = data.lower()

    # --------------------------------------
    # WEBSITE QR
    # --------------------------------------

    if lower_data.startswith(("http://", "https://")):
        return check_website(data)

    # --------------------------------------
    # UPI PAYMENT QR
    # --------------------------------------

    if lower_data.startswith("upi://"):

        parsed = urlparse(data)

        if parsed.netloc.lower() != "pay":
            return make_result(
                "check",
                "Unrecognized UPI QR Format",
                "The QR uses a UPI format that SafeStep cannot fully inspect.",
                "Verify it using a trusted payment app."
            )

        params = parse_qs(parsed.query)

        if not params.get("pa"):
            return make_result(
                "check",
                "Incomplete UPI QR Content",
                "The expected UPI payment field was not found.",
                "Verify the QR source before proceeding."
            )

        embedded_url = params.get("url", [""])[0].strip()

        if embedded_url.lower().startswith(("http://", "https://")):
            return check_website(embedded_url)

        return make_result(
            "clear",
            "UPI QR Identified — No Embedded File Detected",
            "The decoded content contains UPI payment instructions. This inspection did not identify a separate embedded file payload or recognized encrypted file format. A full malware scan was not performed.",
            "Review payment details in your trusted payment app. Never enter your UPI PIN to receive money.",
            detected_type="UPI payment data",
            file_payload_detected=False,
            malware_scan="not_performed"
        )

    # --------------------------------------
    # UNSUPPORTED FILE OR APPLICATION URI
    # --------------------------------------

    if lower_data.startswith(("file:", "javascript:", "intent:")):
        return make_result(
            "check",
            "Unsupported QR Reference",
            "The QR contains a file or application reference. The referenced file itself is not embedded in the decoded text.",
            "Do not open unknown references.",
            malware_scan="not_performed"
        )

    # --------------------------------------
    # DATA URI / BASE64 PAYLOAD
    # --------------------------------------

    if lower_data.startswith("data:"):

        result = inspect_base64(data)

        if result:
            return result

        return make_result(
            "check",
            "Data Payload Not Identified",
            "The QR contains a data URI, but its payload could not be identified by the local inspector.",
            "Do not assume the payload is safe.",
            malware_scan="not_performed"
        )

    # --------------------------------------
    # POSSIBLE BASE64 PAYLOAD
    # --------------------------------------

    result = inspect_base64(data)

    if result:
        return result

    # --------------------------------------
    # OTHER URI SCHEMES
    # --------------------------------------

    if "://" in data:
        return make_result(
            "check",
            "Unsupported QR Destination",
            "This QR contains a link type that SafeStep cannot currently inspect.",
            "Do not open it until independently verified."
        )

    # --------------------------------------
    # PLAIN TEXT
    # --------------------------------------

    return make_result(
        "clear",
        "Text QR Identified — No File Signature Detected",
        "The decoded QR contains readable text. This inspection did not identify a recognized embedded file signature.",
        "This is not a malware scan and does not guarantee that the QR content is safe.",
        detected_type="plain text",
        file_payload_detected=False,
        malware_scan="not_performed"
    )
