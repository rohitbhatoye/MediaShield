
from io import BytesIO
from PIL import Image, ImageSequence, UnidentifiedImageError
import exifread
import hashlib
import struct
import requests
import os
import warnings
from dotenv import load_dotenv

load_dotenv(override=True)


# ==========================================
# CONFIGURATION
# ==========================================

MAX_IMAGE_SIZE = 10 * 1024 * 1024
MAX_IMAGE_PIXELS = 25_000_000
MAX_TOTAL_FRAME_PIXELS = 100_000_000
MAX_IMAGE_FRAMES = 200

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

ALLOWED_FORMATS = {
    "PNG", "JPEG", "WEBP", "GIF", "BMP", "TIFF"
}


# ==========================================
# FILE HASH
# ==========================================

def calculate_sha256(data):
    return hashlib.sha256(data).hexdigest()


# ==========================================
# VIRUSTOTAL HASH CHECK
# ==========================================

def check_hash_reputation(file_hash):

    if not VIRUSTOTAL_API_KEY:
        return {
            "status": "not_configured",
            "message": "VirusTotal API key is not configured."
        }

    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/files/{file_hash}",
            headers={"x-apikey": VIRUSTOTAL_API_KEY},
            timeout=15
        )

        if response.status_code == 200:

            stats = response.json()["data"]["attributes"]["last_analysis_stats"]

            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)

            if malicious > 0:
                status = "malicious"
                message = "Known malicious detections were reported."

            elif suspicious > 0:
                status = "suspicious"
                message = "Suspicious detections were reported."

            else:
                status = "no_known_detection"
                message = "No malicious detections were reported."

            return {
                "status": status,
                "message": message,
                "malicious": malicious,
                "suspicious": suspicious,
                "undetected": stats.get("undetected", 0),
                "harmless": stats.get("harmless", 0)
            }

        if response.status_code == 404:
            return {
                "status": "not_found",
                "message": "No existing hash report found."
            }

        if response.status_code in (401, 403):
            return {
                "status": "api_error",
                "message": "VirusTotal API access is unavailable."
            }

        if response.status_code == 429:
            return {
                "status": "rate_limited",
                "message": "VirusTotal request limit reached."
            }

        return {
            "status": "api_error",
            "message": f"VirusTotal returned HTTP {response.status_code}."
        }

    except requests.RequestException:
        return {
            "status": "connection_error",
            "message": "Could not connect to VirusTotal."
        }

    except (ValueError, KeyError, TypeError):
        return {
            "status": "api_error",
            "message": "Could not read VirusTotal response."
        }


# ==========================================
# EXIF METADATA INSPECTION
# ==========================================

def inspect_exif(data):

    try:
        tags = exifread.process_file(
            BytesIO(data),
            details=False
        )

        return {
            str(key): str(value)[:300]
            for key, value in tags.items()
        }

    except Exception:
        return {}


# ==========================================
# METADATA SECURITY INDICATORS
# ==========================================
def inspect_metadata_indicators(exif_data):

    findings = []

    suspicious_terms = [
        "javascript:",
        "<script",
        "powershell",
        "cmd.exe",
        "base64,",
        "vbscript:"
    ]

    if not isinstance(exif_data, dict):
        return findings

    for field, value in exif_data.items():

        text_value = str(value).lower()

        for term in suspicious_terms:

            if term in text_value:

                findings.append({
                    "field": str(field),
                    "indicator": term,
                    "message": (
                        "Unusual script-related text found in metadata. "
                        "This is not proof of malware."
                    )
                })

                break

    return findings

# ==========================================
# IMAGE STRUCTURE VALIDATION
# ==========================================

def validate_image_structure(data):

    try:

        with warnings.catch_warnings():
            warnings.simplefilter(
                "error",
                Image.DecompressionBombWarning
            )

            with Image.open(BytesIO(data)) as img:

                image_format = (img.format or "").upper()

                if image_format not in ALLOWED_FORMATS:
                    return {
                        "valid": False,
                        "error": "Unsupported image format."
                    }

                width, height = img.size

                if (
                    width <= 0
                    or height <= 0
                    or width * height > MAX_IMAGE_PIXELS
                ):
                    return {
                        "valid": False,
                        "error": "Image dimensions exceed inspection limits."
                    }

                frame_count = getattr(img, "n_frames", 1)

                if frame_count > MAX_IMAGE_FRAMES:
                    return {
                        "valid": False,
                        "error": "Image contains too many frames."
                    }

                img.verify()

            total_frame_pixels = 0

            with Image.open(BytesIO(data)) as img:

                for frame in ImageSequence.Iterator(img):

                    frame_pixels = (
                        frame.width * frame.height
                    )

                    if (
                        frame.width <= 0
                        or frame.height <= 0
                        or frame_pixels > MAX_IMAGE_PIXELS
                    ):
                        return {
                            "valid": False,
                            "error": "An image frame has invalid dimensions."
                        }

                    total_frame_pixels += frame_pixels

                    if total_frame_pixels > MAX_TOTAL_FRAME_PIXELS:
                        return {
                            "valid": False,
                            "error": "Total image frame size exceeds inspection limits."
                        }

                    frame.load()

        return {
            "valid": True,
            "format": image_format,
            "width": width,
            "height": height,
            "frame_count": frame_count
        }

    except (
        UnidentifiedImageError,
        OSError,
        ValueError,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning
    ):

        return {
            "valid": False,
            "error": "Image is damaged, invalid, or could not be decoded."
        }


# ==========================================
# TRAILING DATA DETECTION
# ==========================================

def inspect_trailing_data(data, image_format):

    warnings_found = []

    try:

        # JPEG END MARKER

        if image_format == "JPEG":

            marker = data.rfind(b"\xff\xd9")

            if marker == -1:

                warnings_found.append(
                    "JPEG end marker could not be located."
                )

            elif marker + 2 < len(data):

                warnings_found.append(
                    "Additional bytes exist after the JPEG end marker."
                )

        # PNG CHUNK VALIDATION

        elif image_format == "PNG":

            if not data.startswith(b"\x89PNG\r\n\x1a\n"):
                warnings_found.append(
                    "Invalid PNG signature."
                )
                return warnings_found

            position = 8
            found_iend = False

            while position + 12 <= len(data):

                chunk_length = struct.unpack(
                    ">I",
                    data[position:position + 4]
                )[0]

                chunk_type = data[position + 4:position + 8]

                chunk_end = position + 12 + chunk_length

                if chunk_end > len(data):
                    warnings_found.append(
                        "PNG chunk extends beyond file boundary."
                    )
                    break

                if chunk_type == b"IEND":

                    found_iend = True

                    if chunk_length != 0:
                        warnings_found.append(
                            "Invalid PNG IEND chunk length."
                        )

                    if chunk_end < len(data):
                        warnings_found.append(
                            "Additional bytes exist after the PNG end chunk."
                        )

                    break

                position = chunk_end

            if not found_iend:
                warnings_found.append(
                    "PNG end chunk could not be verified."
                )

        # WEBP FILE SIZE

        elif image_format == "WEBP":

            if len(data) < 12:
                warnings_found.append(
                    "WEBP header is incomplete."
                )

            else:

                declared_size = struct.unpack(
                    "<I",
                    data[4:8]
                )[0] + 8

                if declared_size < len(data):
                    warnings_found.append(
                        "Additional bytes exist beyond the declared WEBP size."
                    )

                elif declared_size > len(data):
                    warnings_found.append(
                        "WEBP declared size exceeds available file data."
                    )

        # BMP FILE SIZE

        elif image_format == "BMP":

            if len(data) >= 6:

                declared_size = struct.unpack(
                    "<I",
                    data[2:6]
                )[0]

                if 0 < declared_size < len(data):
                    warnings_found.append(
                        "Additional bytes exist beyond the declared BMP size."
                    )

                elif declared_size > len(data):
                    warnings_found.append(
                        "BMP declared size exceeds available file data."
                    )

    except (ValueError, struct.error, IndexError):

        warnings_found.append(
            "Image boundary inspection could not be completed."
        )

    return warnings_found


# ==========================================
# EMBEDDED FILE DETECTION
# ==========================================


def detect_embedded_file_signatures(data):
    # Do not report unverified byte signatures as embedded files.
    # Proper extraction and format validation are not implemented yet.
    return []



# ==========================================
# MAIN IMAGE ANALYSIS
# ==========================================

def analyze_image(image_bytes):

    if not image_bytes:

        return {
            "status": "warning",
            "title": "Empty File",
            "message": "Uploaded file contains no image data.",
            "action": "Upload a valid image file."
        }

    if len(image_bytes) > MAX_IMAGE_SIZE:

        return {
            "status": "warning",
            "title": "File Too Large",
            "message": "Image exceeds the 10 MB inspection limit.",
            "action": "Upload an image smaller than 10 MB."
        }

    # ======================================
    # VALIDATE IMAGE
    # ======================================

    validation = validate_image_structure(image_bytes)

    if not validation["valid"]:

        return {
            "status": "warning",
            "title": "Image Validation Failed",
            "message": validation["error"],
            "action": "Check the image and upload a valid file."
        }

    image_format = validation["format"]

    width = validation["width"]
    height = validation["height"]

    frame_count = validation["frame_count"]

    # ======================================
    # METADATA
    # ======================================

    exif_data = inspect_exif(image_bytes)

    metadata_indicators = inspect_metadata_indicators(
        exif_data
    )

    try:
        with Image.open(BytesIO(image_bytes)) as img:
            metadata_present = bool(img.info)

    except Exception:
        metadata_present = False

    # ======================================
    # EXTRA DATA
    # ======================================

    trailing_warnings = inspect_trailing_data(
        image_bytes,
        image_format
    )

    embedded_files = detect_embedded_file_signatures(
        image_bytes
    )

    # ======================================
    # FILE HASH
    # ======================================

    file_hash = calculate_sha256(image_bytes)

    # ======================================
    # VIRUSTOTAL
    # ======================================

    reputation = check_hash_reputation(file_hash)

    # ======================================
    # DETAILS
    # ======================================

    details = {

        "format": image_format,

        "width": width,

        "height": height,

        "frame_count": frame_count,

        "file_size_bytes": len(image_bytes),

        "metadata_present": metadata_present,

        "exif_fields_found": len(exif_data),

        "sha256": file_hash,

        "additional_data_warnings": trailing_warnings,

        "embedded_files_detected": embedded_files,

        "metadata_security_indicators": metadata_indicators,

        "hash_reputation": reputation
    }

    # ======================================
    # FINAL SECURITY RESULT
    # ======================================

    if reputation["status"] == "malicious":

        title = "Known Malicious Hash Detected"

        message = (
            "VirusTotal reports malicious detections "
            "for this file hash."
        )

    elif reputation["status"] == "suspicious":

        title = "Suspicious Hash Detected"

        message = (
            "VirusTotal reports suspicious detections "
            "for this file hash."
        )

    elif trailing_warnings or embedded_files:

        title = "Additional Data Indicators Found"

        message = (
            "Unusual image boundary indicators were found. "
            "Further inspection is required."
        )

    else:

        title = "No Suspicious Indicators Found"

        message = (
            "The image passed the supported structure "
            "and additional-data checks."
        )

    return {

        "status": "success",

        "title": title,

        "message": message,

        "action": (
            "This scan cannot guarantee complete malware detection. "
            "An unavailable VirusTotal report does not mean the image is safe."
        ),

        "details": details,

        "exif_metadata": exif_data
    }
