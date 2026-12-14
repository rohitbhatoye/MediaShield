
import os
import re
import requests
from urllib.parse import urlparse
from dotenv import load_dotenv
from google_proto import decode_google_response

load_dotenv()

URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY")
GOOGLE_SAFE_BROWSING_KEY = os.getenv("GOOGLE_SAFE_BROWSING_KEY")


def analyze_link(url):
    url = url.strip()
    reasons = []
    sources = []
    score = 0
    matches = []

    if not url:
        return {
            "score": 0,
            "risk": "Invalid Input",
            "reasons": ["Please enter a URL."]
        }

    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.hostname or ""

    if not domain or "." not in domain:
        return {
            "score": 0,
            "risk": "Invalid URL",
            "reasons": ["The URL format appears invalid."]
        }

    if parsed.scheme.lower() == "http":
        score += 15
        reasons.append("The website uses HTTP instead of HTTPS.")

    if re.search(r"bit\.ly|tinyurl|t\.co|is\.gd|cutt\.ly", domain, re.I):
        score += 25
        reasons.append("The URL uses a link-shortening service.")

    if re.match(r"\d{1,3}(\.\d{1,3}){3}$", domain):
        score += 35
        reasons.append("The URL uses an IP address instead of a domain name.")

    if "@" in url:
        score += 25
        reasons.append("The URL contains an unusual @ symbol.")

    if domain.count("-") >= 3:
        score += 15
        reasons.append("The domain contains multiple hyphens.")

    # URLhaus API
    urlhaus_status = "not_checked"

    if URLHAUS_AUTH_KEY:
        try:
            response = requests.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url},
                headers={"Auth-Key": URLHAUS_AUTH_KEY},
                timeout=15
            )
            response.raise_for_status()
            data = response.json()

            urlhaus_status = data.get("query_status", "unexpected")
            sources.append("URLhaus")

            if urlhaus_status == "ok":
                matches.append("URLhaus: Known malware URL")
                reasons.append(
                    "URLhaus reports this URL as a known malware-distribution URL."
                )
            elif urlhaus_status == "no_results":
                reasons.append("URLhaus found no matching malware record.")
            else:
                urlhaus_status = "unexpected"

        except (requests.RequestException, ValueError) as e:
            print("URLHAUS API ERROR:", e)
            urlhaus_status = "error"

    # Google Safe Browsing v5 API
    google_status = "not_checked"

    if GOOGLE_SAFE_BROWSING_KEY:
        try:
            response = requests.get(
                "https://safebrowsing.googleapis.com/v5/urls:search",
                params={
                    "key": GOOGLE_SAFE_BROWSING_KEY,
                    "urls": url
                },
                timeout=15
            )
            response.raise_for_status()

            threats = decode_google_response(response.content)

            google_status = "ok"
            sources.append("Google Safe Browsing")

            if threats:
                for threat in threats:
                    matches.extend(threat.get("threat_types", []))

                reasons.append(
                    "Google Safe Browsing reports a known unsafe URL."
                )
            else:
                reasons.append(
                    "Google Safe Browsing found no matching threat record."
                )

        except requests.RequestException as e:
            print("GOOGLE API ERROR:", e)
            if e.response is not None:
                print("GOOGLE RESPONSE:", e.response.text)
            google_status = "error"

        except Exception as e:
            print("GOOGLE PROTOBUF ERROR:", e)
            google_status = "error"

    # Final result
    if matches:
        return {
            "score": 100,
            "risk": "Known Malicious URL",
            "reasons": reasons,
            "source": ", ".join(sources),
            "api_status": {
                "URLhaus": urlhaus_status,
                "Google Safe Browsing": google_status
            }
        }

    if urlhaus_status == "error" or google_status == "error":
        return {
            "score": min(score, 100),
            "risk": "Unable to Fully Verify",
            "reasons": reasons + [
                "One or more threat intelligence services could not be reached.",
                "A missing threat match does not guarantee safety."
            ],
            "source": ", ".join(sources) if sources else "None",
            "api_status": {
                "URLhaus": urlhaus_status,
                "Google Safe Browsing": google_status
            }
        }

    if not sources:
        return {
            "score": min(score, 100),
            "risk": "Unable to Verify",
            "reasons": ["No threat intelligence API is configured."]
        }

    if score >= 60:
        risk = "High Risk"
    elif score >= 30:
        risk = "Medium Risk"
    else:
        risk = "No Known Threat Match"

    if not reasons:
        reasons.append("No obvious suspicious URL patterns detected.")

    reasons.append(
        "No known threat match does not guarantee that this website is safe."
    )

    return {
        "score": min(score, 100),
        "risk": risk,
        "reasons": reasons,
        "source": ", ".join(sources),
        "api_status": {
            "URLhaus": urlhaus_status,
            "Google Safe Browsing": google_status
        }
    }
