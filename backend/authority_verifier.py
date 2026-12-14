
from urllib.parse import urlparse
import re


# ==========================================
# OFFICIAL AUTHORITY REGISTRY
# ==========================================

OFFICIAL_AUTHORITIES = {

    "RBI": {
        "name": "Reserve Bank of India",
        "domains": ["rbi.org.in"]
    },

    "SBI": {
        "name": "State Bank of India",
        "domains": ["sbi.bank.in", "onlinesbi.sbi"]
    },

    "PNB": {
        "name": "Punjab National Bank",
        "domains": ["pnb.bank.in"]
    },

    "TRAI": {
        "name": "Telecom Regulatory Authority of India",
        "domains": ["trai.gov.in"]
    },

    "NPCI": {
        "name": "National Payments Corporation of India",
        "domains": ["npci.org.in"]
    },

    "HDFC": {
        "name": "HDFC Bank",
        "domains": ["hdfc.bank.in"]
    },

    "ICICI": {
        "name": "ICICI Bank",
        "domains": ["icici.bank.in"]
    },

    "AXIS": {
        "name": "Axis Bank",
        "domains": ["axis.bank.in"]
    },

    "BOB": {
        "name": "Bank of Baroda",
        "domains": ["bankofbaroda.bank.in"]
    },

    "CANARA": {
        "name": "Canara Bank",
        "domains": ["canarabank.bank.in"]
    },

    "UNION": {
        "name": "Union Bank of India",
        "domains": ["unionbankofindia.bank.in"]
    },

    "BOI": {
        "name": "Bank of India",
        "domains": ["bankofindia.bank.in"]
    },

    "INDIAN": {
        "name": "Indian Bank",
        "domains": ["indianbank.bank.in"]
    },

    "CENTRAL": {
        "name": "Central Bank of India",
        "domains": ["centralbank.bank.in"]
    },

    "IDBI": {
        "name": "IDBI Bank",
        "domains": ["idbi.bank.in"]
    }
}


# ==========================================
# BANK COMPLAINT REGISTRY
# ==========================================

BANK_COMPLAINT_LINKS = {

    "SBI": {
        "name": "State Bank of India",
        "url": "https://sbi.bank.in/web/customer-care/addresses-and-helpline-nos-of-grievances-redressal-cell"
    },

    "PNB": {
        "name": "Punjab National Bank",
        "url": "https://pnb.bank.in/Lodge-Complaint.html"
    },

    "HDFC": {
        "name": "HDFC Bank",
        "url": "https://www.hdfc.bank.in/need-help/grievance-redressal"
    },

    "ICICI": {
        "name": "ICICI Bank",
        "url": "https://nli.icici.bank.in/NewRetailWeb/complaint.htm"
    },

    "AXIS": {
        "name": "Axis Bank",
        "url": "https://application.axis.bank.in/webforms/axis-support/index.aspx"
    },

    "BOB": {
        "name": "Bank of Baroda",
        "url": "https://bankofbaroda.bank.in/customer-support/grievance-redressal"
    },

    "CANARA": {
        "name": "Canara Bank",
        "url": "https://crmcpgrs.canarabank.bank.in"
    },

    "UNION": {
        "name": "Union Bank of India",
        "url": "https://www.unionbankofindia.bank.in/en/common/online-grievance-redressal"
    },

    "BOI": {
        "name": "Bank of India",
        "url": "https://grievances.bankofindia.bank.in:8443/OnlineGrievance.aspx"
    },

    "INDIAN": {
        "name": "Indian Bank",
        "url": "https://apps.indianbank.in/cgrc/frm_cgrs_cust_welcome_new_UA1.aspx"
    },

    "CENTRAL": {
        "name": "Central Bank of India",
        "url": "https://centralbank.bank.in/en/customer_care"
    },

    "IDBI": {
        "name": "IDBI Bank",
        "url": "https://crmsonline.idbi.bank.in/"
    }
}


# ==========================================
# VERIFY OFFICIAL DOMAIN
# ==========================================

def verify_official_domain(url, authority_key):

    authority_key = authority_key.upper().strip()

    authority = OFFICIAL_AUTHORITIES.get(authority_key)

    if not authority:
        return {
            "status": "unknown_authority",
            "message": "Authority not available in registry."
        }

    try:

        url = url.strip()

        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        hostname = urlparse(url).hostname

        if not hostname:
            raise ValueError("Invalid URL")

        hostname = hostname.lower().rstrip(".")

        for domain in authority["domains"]:

            if hostname == domain or hostname.endswith("." + domain):

                return {
                    "status": "official_domain_match",
                    "authority": authority["name"],
                    "domain": domain,
                    "message": "Domain matches the registered official domain."
                }

        return {
            "status": "domain_mismatch",
            "authority": authority["name"],
            "message": "Domain does not match the registered official domains."
        }

    except Exception:

        return {
            "status": "invalid_url",
            "message": "Invalid URL supplied."
        }


# ==========================================
# GET BANK COMPLAINT LINK
# ==========================================

def get_bank_complaint_link(bank_key):

    bank_key = bank_key.upper().strip()

    bank = BANK_COMPLAINT_LINKS.get(bank_key)

    if not bank:
        return {
            "status": "not_available",
            "message": "Complaint link is not available in the registry."
        }

    return {
        "status": "success",
        "bank": bank["name"],
        "complaint_url": bank["url"]
    }


# ==========================================
# RBI COMPLAINT PORTAL
# ==========================================

def get_rbi_complaint_link():

    return {
        "name": "RBI Complaint Management System",
        "url": "https://cms.rbi.org.in"
    }


# ==========================================
# IDENTIFY AUTHORITY FROM MESSAGE
# ==========================================

AUTHORITY_KEYWORDS = {

    "RBI": [
        "reserve bank of india",
        "rbi"
    ],

    "SBI": [
        "state bank of india",
        "sbi"
    ],

    "PNB": [
        "punjab national bank",
        "pnb"
    ],

    "HDFC": [
        "hdfc bank"
    ],

    "ICICI": [
        "icici bank",
        "icici"
    ],

    "AXIS": [
        "axis bank",
        "axis"
    ],

    "BOB": [
        "bank of baroda"
    ],

    "CANARA": [
        "canara bank"
    ],

    "UNION": [
        "union bank of india",
        "union bank"
    ],

    "CENTRAL": [
        "central bank of india"
    ],

    "BOI": [
        "bank of india"
    ],

    "INDIAN": [
        "indian bank"
    ],

    "IDBI": [
        "idbi bank",
        "idbi"
    ],

    "TRAI": [
        "telecom regulatory authority",
        "trai"
    ],

    "NPCI": [
        "national payments corporation",
        "npci"
    ]
}


def identify_authority(message):

    text = message.lower()

    matches = []

    for key, keywords in AUTHORITY_KEYWORDS.items():

        for keyword in keywords:

            pattern = rf"\b{re.escape(keyword)}\b"

            if re.search(pattern, text):

                matches.append({
                    "key": key,
                    "name": OFFICIAL_AUTHORITIES[key]["name"],
                    "keyword": keyword
                })

    if matches:

        # Prefer the most specific / longest matching name.
        best_match = max(
            matches,
            key=lambda item: len(item["keyword"])
        )

        return {
            "status": "identified",
            "key": best_match["key"],
            "name": best_match["name"]
        }

    return {
        "status": "not_identified",
        "message": "No supported authority identified."
    }
