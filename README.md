# 🛡️ MediaShield
### Scan • Detect • Stay Safe

MediaShield is a Python-based cybersecurity awareness and scanning application built with Streamlit. It helps users identify potentially suspicious links, messages, QR destinations and image-related security indicators through a simple interface.

## 🚀 Features

### 1. Link Scanner
- Checks URLs using URLhaus.
- Uses Google Safe Browsing for threat checks.
- Provides a security assessment.

### 2. Message Scanner
- Detects common phishing and scam indicators.
- Identifies suspicious urgency, KYC requests and requests for confidential information.
- Uses Gemini AI for additional message analysis.

### 3. Image Scanner
- Inspects image format, structure and metadata.
- Calculates SHA-256 file fingerprints.
- Supports hash reputation checks through VirusTotal.

### 4. QR & UPI Safety
- Analyses QR destinations.
- Checks UPI-related information for suspicious indicators.

### 5. Security Awareness
- Provides cybersecurity awareness information to help users recognise common online scams.

## 🧰 Technology Stack

- Python
- Streamlit
- OpenCV
- NumPy
- Pillow
- Google Gemini API
- URLhaus API
- Google Safe Browsing API
- VirusTotal API

## 📁 Project Structure

```text
MediaShield/
│
├── app.py
├── style.css
├── logo.png
├── requirements.txt
├── google_proto.py
│
└── backend/
    ├── apk_detector.py
    ├── authority_verifier.py
    ├── gemini_message_analyzer.py
    ├── image_scanner.py
    ├── link_detector.py
    ├── message_detector.py
    └── qr_upi_detector.py
```

## ⚙️ Run Locally

1. Clone the repository:

```bash
git clone https://github.com/rohitbhatoye/MediaShield.git
```

2. Open the project folder:

```bash
cd MediaShield
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Configure the required API keys using environment variables or Streamlit secrets.

5. Start the application:

```bash
python -m streamlit run app.py
```

## 🔐 Security & Privacy

- API keys should never be committed to GitHub.
- Keep `.env` and private configuration files out of version control.
- Scanner results are advisory and should not be treated as a guarantee that a file, link, message or QR destination is safe.

## 🌐 Deployment

MediaShield is deployed using Streamlit Community Cloud and its source code is hosted on GitHub.

**GitHub Repository:**  
https://github.com/rohitbhatoye/MediaShield

## ⚠️ Disclaimer

MediaShield is an educational cybersecurity assistance project. It helps identify potential security risks but does not guarantee complete detection of malware, phishing, fraud or other threats.

Always verify suspicious content through trusted official sources.

---

**MediaShield — Scan Smart. Stay Safe.**