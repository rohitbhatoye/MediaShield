
import streamlit as st
import cv2
import numpy as np
from PIL import Image
from pathlib import Path
from backend.image_scanner import calculate_sha256, check_hash_reputation
from backend.image_scanner import analyze_image

from backend.qr_upi_detector import analyze_qr_destination
from backend.message_detector import analyze_message
from backend.link_detector import analyze_link
LOGO_PATH = Path(__file__).resolve().parent / "logo.png"


# ==========================================
# PAGE CONFIGURATION
# ==========================================

LOGO_PATH = Path(__file__).resolve().parent / "logo.png"

st.set_page_config(
    page_title="MediaShield",
     page_icon="logo.png",
    layout="wide",
    initial_sidebar_state="expanded"
)
# ==========================================
# LOAD CSS
# ==========================================

def load_css():
    css_path = Path(__file__).resolve().parent / "style.css"

    try:
        css = css_path.read_text(encoding="utf-8")
        st.markdown(
            f"<style>{css}</style>",
            unsafe_allow_html=True
        )

    except FileNotFoundError:
        st.error(f"style.css not found: {css_path}")

    except Exception as e:
        st.error(f"CSS loading error: {e}")


load_css()
#
VIDEO_PATH = Path(__file__).resolve().parent / "cyber_background.mp4"

if VIDEO_PATH.exists():
    video_bytes = VIDEO_PATH.read_bytes()

    import base64
    video_base64 = base64.b64encode(video_bytes).decode("utf-8")

    st.markdown(
        f"""
        <div id="mediashield-main-video">
            <video autoplay muted loop playsinline>
                <source src="data:video/mp4;base64,{video_base64}" type="video/mp4">
            </video>
        </div>
        """,
        unsafe_allow_html=True
    )


# ==========================================
# NAVIGATION CONFIGURATION
# ==========================================

PAGES = [
    "Dashboard",
    "Link Scanner",
    "Message Scanner",
    "Image & QR Scanner",
    "Security Awareness"
]

if "page" not in st.session_state:
    st.session_state.page = "Dashboard"

if "page_history" not in st.session_state:
    st.session_state.page_history = ["Dashboard"]

if "history_index" not in st.session_state:
    st.session_state.history_index = 0

if "current_page" not in st.session_state:
    st.session_state.current_page = st.session_state.page

if "sidebar_open" not in st.session_state:
    st.session_state.sidebar_open = True

def track_page_change():

    new_page = st.session_state.page
    old_page = st.session_state.current_page

    if new_page != old_page:

        history = st.session_state.page_history
        index = st.session_state.history_index

        history = history[:index + 1]
        history.append(new_page)

        st.session_state.page_history = history
        st.session_state.history_index = len(history) - 1
        st.session_state.current_page = new_page


def go_back():

    if st.session_state.history_index > 0:

        st.session_state.history_index -= 1

        previous_page = st.session_state.page_history[
            st.session_state.history_index
        ]

        st.session_state.current_page = previous_page
        st.session_state.page = previous_page


def go_forward():

    if st.session_state.history_index < len(
        st.session_state.page_history
    ) - 1:

        st.session_state.history_index += 1

        next_page = st.session_state.page_history[
            st.session_state.history_index
        ]

        st.session_state.current_page = next_page
        st.session_state.page = next_page


# Dashboard card navigation

if "navigation" in st.session_state:

    selected_page = st.session_state.pop("navigation")

    if selected_page in PAGES:

        if selected_page != st.session_state.current_page:

            history = st.session_state.page_history
            index = st.session_state.history_index

            history = history[:index + 1]
            history.append(selected_page)

            st.session_state.page_history = history
            st.session_state.history_index = len(history) - 1
            st.session_state.current_page = selected_page

        st.session_state.page = selected_page


# ==========================================
# SECURITY REPORT
# ==========================================

def show_result(result):

    if not isinstance(result, dict):
        st.error("Unexpected scanner response.")
        return

    risk = result.get(
        "risk",
        result.get("result", "Analysis Complete")
    )

    score = result.get("score")

    st.markdown("---")
    st.markdown("### 🛡️ Security Report")

    if risk in [
        "High Risk",
        "Known Malicious URL"
    ]:

        st.error(f"🚨 {risk}")

    elif risk in [
        "Medium Risk",
        "Needs Verification",
        "Unable to Fully Verify",
        "Unable to Verify"
    ]:

        st.warning(f"⚠️ {risk}")

    else:

        st.success(f"✅ {risk}")

    if score is not None:

        try:
            score = min(max(int(score), 0), 100)

            st.metric(
                "Risk Score",
                f"{score}/100"
            )

            st.progress(score / 100)

        except (ValueError, TypeError):
            st.caption("Risk score unavailable.")

    reasons = result.get("reasons", [])

    if reasons:

        st.markdown("#### Risk Analysis")

        for reason in reasons:
            st.write("•", reason)

    source = result.get("source")

    if source:

        st.caption(
            f"Threat intelligence sources: {source}"
        )

    statuses = result.get("api_status")

    if isinstance(statuses, dict) and statuses:

        st.markdown("#### API Status")

        for name, status in statuses.items():

            st.write(
                f"**{name}:** {status}"
            )


# ==========================================
# SIDEBAR
# ==========================================


with st.sidebar:

   

    st.markdown("## MediaShield")

    logo = Image.open(LOGO_PATH).convert("RGBA")

    background = Image.new("RGBA", logo.size, "#07151A")
    background.alpha_composite(logo)

    logo = background.convert("RGB")

    st.image(logo, width=150)

    st.divider()
    page = st.radio(
        "Select Page",
        PAGES,
        key="page"
    )



# ==========================================
# FIXED BACK BUTTON
# ==========================================

st.markdown("""
<style>

/* Fix only the Back button */
.st-key-back_navigation {
    position: fixed !important;
    bottom: 10px !important;
    left: 95% !important;
    transform: translateX(-50%) !important;
    width: 50px !important;
    z-index: 999999 !important;
}

.st-key-back_navigation button {
    width: 90px !important;
    min-height: 45px !important;
    background: #d78989 !important;
    color: white !important;
    border: 1px solid #00FF66 !important;
    border-radius: 12px !important;
    font-weight: bold !important;
}

</style>
""", unsafe_allow_html=True)

st.button(
    "← Back",
    key="back_navigation",
    on_click=go_back,
    disabled=st.session_state.history_index == 0,
    type="secondary"
)


# ==========================================
# DASHBOARD
# ==========================================

if page == "Dashboard":

    st.markdown("""
        <div class="hero-section">
            <div class="hero-badge">🛡️ DIGITAL PROTECTION</div>
            <h1>Welcome to MediaShield</h1>
            <p>
MediaShield is a free online cybersecurity tool to scan suspicious links,
detect potential phishing messages, and analyze images and QR codes.
Protect yourself from online scams and digital threats.
</p>
            <div class="hero-caption">
    Free Online Cybersecurity | Link Scanner | Phishing Detection | Image & QR Safety
</div>
        </div>
    """, unsafe_allow_html=True)

    st.markdown("## Security Tools")
    st.caption("Choose a scanner to check potential digital threats.")

    col1, col2, col3 = st.columns(3, gap="large")

    with col1:
        with st.container(key="link_card", border=True):

            st.markdown("""
                <div class="tool-icon cyan-icon">↗</div>
                <div class="tool-tag">WEB PROTECTION</div>
                <h3>Link Scanner</h3>
                <p>Check suspicious website links against
                threat databases and security patterns.</p>
                <hr>
                <p>✓ URL threat detection<br>
                ✓ Website security checks<br>
                ✓ Threat intelligence</p>
            """, unsafe_allow_html=True)

            if st.button(
                "Open Link Scanner →",
                key="open_link",
                use_container_width=True
            ):
                st.session_state.navigation = "Link Scanner"
                st.rerun()

    with col2:
        with st.container(key="message_card", border=True):

            st.markdown("""
                <div class="tool-icon purple-icon">✉</div>
                <div class="tool-tag">MESSAGE PROTECTION</div>
                <h3>Message Scanner</h3>
                <p>Analyze suspicious banking, KYC and SMS
                messages to identify possible fraud.</p>
                <hr>
                <p>✓ AI message analysis<br>
                ✓ Fraud pattern detection<br>
                ✓ Official domain checks</p>
            """, unsafe_allow_html=True)

            if st.button(
                "Open Message Scanner →",
                key="open_message",
                use_container_width=True
            ):
                st.session_state.navigation = "Message Scanner"
                st.rerun()

    with col3:
        with st.container(key="qr_card", border=True):

            st.markdown("""
                <div class="tool-icon pink-icon">▦</div>
                <div class="tool-tag">IMAGE & QR PROTECTION</div>
                <h3>Image & QR Scanner</h3>
                <p>Upload images and QR codes to check
                for suspicious content and security risks.</p>
                <hr>
                <p>✓ Image upload<br>
                ✓ QR code scanning<br>
                ✓ Security analysis</p>
            """, unsafe_allow_html=True)

            if st.button(
                "Open Image & QR Scanner →",
                key="open_qr",
                use_container_width=True
            ):
                st.session_state.navigation = "Image & QR Scanner"
                st.rerun()

    st.markdown("<br>", unsafe_allow_html=True)

    st.markdown("""
        <div class="safety-panel">
            <div class="safety-icon">🔐</div>
            <div>
                <h3>Stay Safe Online</h3>
                <p>Never share OTP, UPI PIN, CVV or banking
                passwords. Always verify suspicious files and links.</p>
            </div>
        </div>
    """, unsafe_allow_html=True)


# ==========================================
# LINK SCANNER
# ==========================================

elif page == "Link Scanner":

    st.title("🔗 Link Security Scanner")

    st.write(
        "Check URLs using suspicious-pattern "
        "analysis and threat databases."
    )

    st.markdown("---")

    url = st.text_input(
        "Enter website URL",
        placeholder="https://example.com"
    )

    if st.button(
        "🔍 Scan Link",
        use_container_width=True
    ):

        if not url.strip():

            st.warning("Please enter a URL.")

        else:

            with st.spinner(
                "Checking URL against threat intelligence..."
            ):

                try:

                    result = analyze_link(url)
                    show_result(result)

                except Exception as e:

                    st.error(
                        "Link scanner encountered an unexpected error."
                    )

                    print("LINK SCANNER ERROR:", e)


# ==========================================
# MESSAGE SCANNER
# ==========================================

elif page == "Message Scanner":

    st.title("💬 Message Security Scanner")

    st.write(
        "Analyze suspicious bank, KYC and SMS messages."
    )

    st.markdown("---")

    message = st.text_area(
        "Paste suspicious message",
        placeholder="Paste the SMS or message here...",
        height=180
    )

    if st.button(
        "🔍 Analyze Message",
        use_container_width=True
    ):

        if not message.strip():

            st.warning("Please enter a message.")

        else:

            try:

                with st.spinner("Analyzing message..."):

                    result = analyze_message(message)

                show_result(result)

                # OFFICIAL AUTHORITY VERIFICATION

                authority = result.get("authority", {})
                complaint = result.get("complaint")

                st.markdown("---")
                st.subheader("🏛️ Authority Information")

                if authority.get("status") == "identified":

                    st.write(
                        "**Organisation:**",
                        authority.get("name")
                    )

                    st.info(
                        "Organisation identified. This does not verify "
                        "the sender or message."
                    )

                    if complaint:

                        st.markdown("---")
                        st.subheader("📩 Complaint Assistance")

                        if complaint.get("complaint_url"):

                            st.link_button(
                                "Open Bank Complaint Portal",
                                complaint["complaint_url"]
                            )

                        elif complaint.get("url"):

                            st.link_button(
                                "Open RBI Complaint Portal",
                                complaint["url"]
                            )

                else:

                    st.caption(
                        "No supported organisation identified."
                    )

                # OFFICIAL DOMAIN VERIFICATION

                domain_results = result.get(
                    "domain_verification", []
                )

                if domain_results:

                    st.markdown("---")
                    st.subheader("🌐 Official Domain Verification")

                    for item in domain_results:

                        st.write("URL:", item["url"])

                        verification = item["verification"]

                        if verification.get("status") == "official_domain_match":

                            st.success(
                                "Registered official domain match: "
                                + verification.get("domain", "")
                            )

                        elif verification.get("status") == "domain_mismatch":

                            st.error(
                                "Domain does not match the registered "
                                "official domains."
                            )

                        else:

                            st.warning(
                                verification.get(
                                    "message",
                                    "Unable to verify domain."
                                )
                            )

                # AUTOMATIC URL SECURITY CHECK

                link_results = result.get("links", [])

                if link_results:

                    st.markdown("---")
                    st.subheader("🔗 Link Security Check")

                    for item in link_results:

                        st.write("URL:", item["url"])

                        link_result = item["result"]

                        st.write(
                            "Risk:",
                            link_result.get("risk", "Unknown")
                        )

                        st.write(
                            "Score:",
                            link_result.get("score", "N/A")
                        )

                        for reason in link_result.get("reasons", []):
                            st.write("•", reason)

                        st.caption(
                            "Sources: "
                            + link_result.get("source", "Not available")
                        )

                else:

                    st.caption(
                        "No supported links found in this message."
                    )

                # GEMINI AI ANALYSIS

                gemini = result.get("gemini", {})

                st.markdown("---")
                st.subheader("🤖 Gemini AI Analysis")

                if gemini.get("status") == "success":

                    st.markdown(
                        gemini.get("analysis", "No analysis available.")
                    )

                else:

                    st.info(
                        "Gemini AI analysis is temporarily unavailable. "
                        "Showing rule-based detection results instead."
                    )

            except Exception as e:

                st.error(
                    "Message scanner encountered an unexpected error."
                )

                print("MESSAGE SCANNER ERROR:", e)



# ==========================================
# IMAGE & QR SCANNER
# ==========================================


elif page == "Image & QR Scanner":

    import html

    st.title("🖼️ Image & QR Security Scanner")
    st.caption("Upload a normal image or QR image for security inspection.")
    st.markdown("---")

    # ======================================
    # QR RESULT CARD
    # ======================================

    def display_simple_result(result):

        if not isinstance(result, dict):
            st.error("Unable to display scanner result.")
            return

        status = str(result.get("status", "unknown")).lower()

        themes = {
            "clear": ("#22C55E", "✓", "NO KNOWN THREAT FOUND"),
            "dangerous": ("#EF4444", "!", "DANGEROUS"),
            "suspicious": ("#EF4444", "!", "SECURITY WARNING"),
            "check": ("#F59E0B", "!", "NEEDS VERIFICATION"),
            "invalid": ("#EF4444", "×", "INVALID QR CONTENT"),
            "unknown": ("#A78BFA", "?", "UNKNOWN QR CONTENT")
        }

        color, symbol, label = themes.get(status, themes["unknown"])

        title = html.escape(str(result.get("title", "QR Scan Result")))
        message = html.escape(str(result.get("message", "")))
        action = html.escape(str(result.get("action", "")))
        destination = html.escape(str(result.get("destination", "")))

        destination_html = ""

        if destination:
            destination_html = f"""
            <div style="margin-top:12px;padding:12px;
                        background:rgba(255,255,255,0.05);
                        border-radius:10px;">
                <b style="color:#AAB6C8;">WEBSITE DESTINATION</b>
                <div style="color:white;word-break:break-word;">
                    {destination}
                </div>
            </div>
            """

        card = f"""
        <div style="padding:24px;margin:16px 0;
                    border-radius:16px;
                    border:1px solid {color};
                    border-left:6px solid {color};
                    background:rgba(255,255,255,0.04);
                    font-family:Arial,sans-serif;">

            <div style="color:{color};font-weight:900;
                        letter-spacing:2px;font-size:12px;">
                MEDIASHIELD SECURITY
            </div>

            <div style="color:{color};font-size:20px;
                        font-weight:900;margin-top:16px;">
                {symbol} {label}
            </div>

            <div style="color:white;font-size:19px;
                        font-weight:bold;margin-top:16px;">
                {title}
            </div>

            <div style="color:#D1D5DB;font-size:14px;
                        line-height:1.7;margin-top:10px;">
                {message}
            </div>

            {destination_html}

            <div style="margin-top:18px;padding:14px;
                        border-radius:10px;
                        background:rgba(255,255,255,0.05);">
                <div style="color:{color};font-weight:900;
                            font-size:12px;margin-bottom:8px;">
                    WHAT SHOULD YOU DO?
                </div>
                <div style="color:white;font-size:14px;
                            line-height:1.7;">
                    {action}
                </div>
            </div>
        </div>
        """

        st.html(card)

    # ======================================
    # VIRUSTOTAL DISPLAY
    # ======================================

    def display_reputation(reputation):

        status = reputation.get("status", "unknown")
        message = reputation.get("message", "Result unavailable.")

        if status == "malicious":
            st.error(message)
        elif status == "suspicious":
            st.warning(message)
        elif status == "no_known_detection":
            st.success(message)
        elif status == "not_found":
            st.info("No existing hash report found on VirusTotal.")
        else:
            st.info(message)

    # ======================================
    # SCAN TYPE
    # ======================================

    scan_type = st.radio(
        "Select Scan Type",
        ["Normal Image Scan", "QR Image Scan"],
        horizontal=True,
        key="media_scan_type"
    )

    # ======================================
    # IMAGE UPLOAD
    # ======================================

    uploaded_file = st.file_uploader(
        "Upload Image",
        type=["png", "jpg", "jpeg", "webp", "gif", "bmp", "tiff"],
        key="media_image_upload"
    )

    if uploaded_file is not None:

        image_bytes = uploaded_file.getvalue()

        st.image(
            image_bytes,
            caption="Uploaded Image",
            use_container_width=True
        )

        # ==================================
        # NORMAL IMAGE SCAN
        # ==================================

        if scan_type == "Normal Image Scan":

            if st.button("SCAN IMAGE", use_container_width=True,
                         key="scan_normal_image"):

                with st.spinner("Inspecting image..."):
                    image_result = analyze_image(image_bytes)

                if image_result.get("status") != "success":

                    st.error("IMAGE INSPECTION COULD NOT BE COMPLETED")
                    st.write(image_result.get("title", "Image Check Failed"))
                    st.write(image_result.get("message", ""))
                    st.info(image_result.get("action", ""))

                else:

                    details = image_result.get("details", {})
                    warnings = details.get("additional_data_warnings", [])
                    embedded_files = details.get("embedded_files_detected", [])
                    metadata_indicators = details.get(
                        "metadata_security_indicators", []
                    )
                    reputation = details.get("hash_reputation", {})
                    reputation_status = reputation.get("status", "unknown")

                    # BUILD SECURITY FINDINGS

                    findings = []

                    for warning in warnings:
                        findings.append(f"Additional data: {warning}")

                    for item in embedded_files:
                        findings.append(
                            f"Possible embedded {item.get('type', 'unknown')} "
                            f"signature at byte {item.get('position', 'N/A')}."
                        )

                    for item in metadata_indicators:
                        findings.append(
                            f"Metadata indicator '{item.get('indicator', 'unknown')}' "
                            f"found in field '{item.get('field', 'unknown')}'."
                        )

                    # ==================================
                    # 1. MAIN SECURITY VERDICT
                    # ==================================

                    st.markdown("---")
                    st.subheader("1. MAIN SECURITY RESULT")

                    if reputation_status == "malicious":
                        st.error(
                            "KNOWN MALICIOUS HASH DETECTED"
                        )
                        st.write(
                            "VirusTotal reports this image hash as malicious. "
                            "Do not treat this file as safe."
                        )

                    elif findings or reputation_status == "suspicious":
                        st.warning("SUSPICIOUS INDICATORS FOUND")
                        st.write(
                            "The inspection found indicators that need further review."
                        )

                    elif reputation_status in [
                        "api_error", "rate_limited",
                        "connection_error", "not_configured", "unknown"
                    ]:
                        st.warning("SECURITY CHECK INCOMPLETE")
                        st.write(
                            "No supported embedded-data indicators were found, "
                            "but hash reputation could not be fully checked."
                        )

                    else:
                        st.success("NO SUSPICIOUS INDICATORS FOUND")
                        st.write(
                            "No additional data, supported embedded file signatures "
                            "or suspicious metadata indicators were found in the "
                            "checks performed."
                        )

                    # ==================================
                    # 2. SECURITY FINDINGS
                    # ==================================

                    st.subheader("2. DETECTED SECURITY FINDINGS")

                    if findings:

                        for finding in findings:
                            st.warning(finding)

                    else:
                        st.success(
                            "No additional data or supported hidden file indicators detected."
                        )

                    # ==================================
                    # 3. RECOMMENDED ACTION
                    # ==================================

                    st.subheader("3. RECOMMENDED ACTION")

                    if reputation_status == "malicious":
                        st.error(
                            "Avoid opening or sharing this file. "
                            "Verify it using a trusted security process."
                        )

                    elif findings or reputation_status == "suspicious":
                        st.warning(
                            "Keep the image under review. These indicators "
                            "are not proof of malware."
                        )

                    elif reputation_status in [
                        "api_error", "rate_limited",
                        "connection_error", "not_configured", "unknown"
                    ]:
                        st.info(
                            "Some checks were unavailable. Do not interpret "
                            "this result as confirmation that the image is safe."
                        )

                    else:
                        st.info(
                            "No supported security indicators were found. "
                            "This does not guarantee that the image is malware-free."
                        )

                    # ==================================
                    # 4. VIRUSTOTAL
                    # ==================================

                    st.subheader("4. VIRUSTOTAL HASH REPUTATION")
                    display_reputation(reputation)

                    # ==================================
                    # 5. TECHNICAL DETAILS
                    # ==================================

                    st.subheader("5. TECHNICAL IMAGE DETAILS")

                    st.write("**Format:**", details.get("format", "N/A"))
                    st.write(
                        "**Dimensions:**",
                        f'{details.get("width", "N/A")} × '
                        f'{details.get("height", "N/A")}'
                    )
                    st.write(
                        "**File Size:**",
                        f'{details.get("file_size_bytes", "N/A")} bytes'
                    )
                    st.write(
                        "**EXIF Metadata:**",
                        "Present" if details.get("metadata_present") else "Not Present"
                    )
                    st.write(
                        "**EXIF Fields Found:**",
                        details.get("exif_fields_found", 0)
                    )

                    st.write("**SHA-256 Hash:**")
                    st.code(details.get("sha256", "N/A"))

                    st.caption(
                        "MediaShield performs supported image security checks. "
                        "These checks cannot guarantee complete malware detection."
                    )

        # ==================================
        # QR IMAGE SCAN
        # ==================================

        else:

            if st.button("SCAN QR IMAGE", use_container_width=True,
                         key="scan_qr_image"):

                try:

                    image_array = np.frombuffer(
                        image_bytes,
                        dtype=np.uint8
                    )

                    decoded_image = cv2.imdecode(
                        image_array,
                        cv2.IMREAD_COLOR
                    )

                    if decoded_image is None:
                        st.error("Unable to read this image.")

                    else:

                        detector = cv2.QRCodeDetector()

                        qr_data, points, _ = detector.detectAndDecode(
                            decoded_image
                        )

                        if not qr_data:
                            st.warning(
                                "No readable QR code found. Try a clearer image."
                            )

                        else:

                            with st.spinner("Inspecting QR content..."):
                                qr_result = analyze_qr_destination(qr_data)

                            file_hash = calculate_sha256(image_bytes)

                            with st.spinner("Checking QR image hash reputation..."):
                                reputation = check_hash_reputation(file_hash)

                            # ==================================
                            # 1. MAIN SECURITY RESULT
                            # ==================================

                            st.markdown("---")
                            st.subheader("1. MAIN SECURITY RESULT")

                            display_simple_result(qr_result)

                            # ==================================
                            # 2. QR CONTENT
                            # ==================================

                            st.subheader("2. DETECTED QR CONTENT")
                            st.code(qr_data)

                            # ==================================
                            # 3. RECOMMENDED ACTION
                            # ==================================

                            st.subheader("3. SECURITY ACTION")

                            qr_status = str(
                                qr_result.get("status", "unknown")
                            ).lower()

                            if qr_status in ["dangerous", "suspicious"]:
                                st.error(
                                    "Do not open the destination or follow "
                                    "instructions from this QR code."
                                )

                            elif qr_status in ["check", "unknown", "invalid"]:
                                st.warning(
                                    "Verify the QR destination independently "
                                    "before using it."
                                )

                            else:
                                st.info(
                                    "No known threat was identified by the "
                                    "supported QR content checks. Stay cautious."
                                )

                            # ==================================
                            # 4. VIRUSTOTAL
                            # ==================================

                            st.subheader("4. VIRUSTOTAL IMAGE HASH REPUTATION")
                            display_reputation(reputation)

                            # ==================================
                            # 5. TECHNICAL DETAILS
                            # ==================================

                            st.subheader("5. TECHNICAL IMAGE DETAILS")

                            st.write("**Image Format:**", uploaded_file.type)
                            st.write("**File Size:**", f"{len(image_bytes)} bytes")

                            st.write("**SHA-256 Hash:**")
                            st.code(file_hash)

                            st.caption(
                                "VirusTotal checks the QR image hash. "
                                "QR content analysis is a separate inspection. "
                                "Neither check guarantees complete malware detection."
                            )

                except Exception as error:

                    st.error("QR scanning could not be completed.")
                    print("QR SCAN ERROR:", error)

# ==========================================
# SECURITY AWARENESS CENTRE
# ==========================================

elif page == "Security Awareness":

    st.title("🛡️ Security Awareness Centre")
    st.write(
        "Learn how to identify online scams, protect your "
        "personal information and stay safe in the digital world."
    )

    st.markdown("---")

    st.subheader("🔐 1. Protect Your Personal Information")

    col1, col2 = st.columns(2, gap="large")

    with col1:
        with st.container(border=True):
            st.markdown("### 🔑 OTP & Banking Safety")
            st.write(
                "• Never share your OTP with anyone.\n\n"
                "• Never disclose your ATM PIN, CVV or passwords.\n\n"
                "• Banks do not need your OTP to receive money.\n\n"
                "• Contact your bank through its official channels."
            )

    with col2:
        with st.container(border=True):
            st.markdown("### 💳 UPI Payment Safety")
            st.write(
                "• Enter your UPI PIN only to authorise a payment.\n\n"
                "• You do not need a PIN to receive money.\n\n"
                "• Verify the receiver's name before paying.\n\n"
                "• Never approve an unknown payment request."
            )

    st.markdown("---")

    st.subheader("🌐 2. Identify Common Online Scams")

    with st.expander("🎣 Phishing Websites & Fake Links"):
        st.write(
            "Scammers create fake websites that imitate banks, "
            "government portals and popular services."
        )
        st.write(
            "**Warning signs:**\n"
            "- Misspelled website addresses.\n"
            "- Unexpected login or payment requests.\n"
            "- Messages creating urgency or fear.\n"
            "- Requests for OTP, passwords or banking details."
        )
        st.info(
            "Safety Tip: Open important websites by typing "
            "their official address yourself."
        )

    with st.expander("📩 Fake SMS, KYC & Banking Messages"):
        st.write(
            "Fraudulent messages may threaten account suspension, "
            "SIM blocking or expired KYC to pressure users."
        )
        st.write(
            "**Warning signs:**\n"
            "- Urgent account-blocking threats.\n"
            "- Unknown customer-care numbers.\n"
            "- Suspicious links and attachments.\n"
            "- Requests to install remote-access applications."
        )
        st.info(
            "Safety Tip: Verify messages directly with the "
            "official bank or service."
        )

    with st.expander("📱 QR Code & UPI Scams"):
        st.write(
            "A QR code can open a website, initiate a payment "
            "request or display other information."
        )
        st.write(
            "**Stay protected:**\n"
            "- Check the destination before opening it.\n"
            "- Never enter your UPI PIN to receive money.\n"
            "- Verify the payment amount and receiver.\n"
            "- Avoid scanning QR codes from unknown sources."
        )

    with st.expander("📂 Fake Apps & Suspicious Files"):
        st.write(
            "Fraudulent applications and files may request "
            "unnecessary permissions or expose personal information."
        )
        st.write(
            "**Stay protected:**\n"
            "- Download apps from trusted official stores.\n"
            "- Check the developer and app permissions.\n"
            "- Avoid unknown APK files and attachments.\n"
            "- Keep your operating system and apps updated."
        )

    st.markdown("---")

    st.subheader("🔒 3. Social Media Account Security")

    st.markdown("""
    - Use a different, strong password for every account.
    - Enable two-factor authentication (2FA).
    - Never share login verification codes.
    - Avoid unknown links in comments and direct messages.
    - Review active login sessions regularly.
    - Do not share sensitive personal information publicly.
    """)

    st.markdown("---")

    st.subheader("🚨 4. What To Do If You Face Online Financial Fraud")

    st.warning(
        "Act quickly. Contact your bank or payment provider "
        "immediately and report the incident."
    )

    st.markdown("""
    **India's official cybercrime reporting options:**

    1. Call **1930** for the National Cyber Crime Helpline.
    2. Visit the official portal: https://cybercrime.gov.in/
    3. Inform your bank or payment provider.
    4. Preserve transaction IDs, messages and relevant evidence.
    """)

    st.markdown("---")

    st.subheader("🧠 5. Test Your Cyber Safety Knowledge")

    questions = [
        {
            "question": "Someone asks for your OTP to receive money. What should you do?",
            "options": [
                "Share the OTP",
                "Reject the request",
                "Share only half the OTP"
            ],
            "answer": "Reject the request",
            "explanation": "An OTP should never be shared. You do not need an OTP to receive money."
        },
        {
            "question": "You receive a message threatening immediate bank account blocking through an unknown link. What should you do?",
            "options": [
                "Open the link immediately",
                "Verify through the official bank channel",
                "Enter your banking details"
            ],
            "answer": "Verify through the official bank channel",
            "explanation": "Urgent threats and unknown links are common phishing warning signs."
        },
        {
            "question": "When should you enter your UPI PIN?",
            "options": [
                "To receive money",
                "To claim a prize",
                "To authorise a payment"
            ],
            "answer": "To authorise a payment",
            "explanation": "Your UPI PIN authorises payments. Never enter it to receive money."
        },
        {
            "question": "What is a safer way to download an application?",
            "options": [
                "From an unknown link",
                "From a trusted official app store",
                "From a random message attachment"
            ],
            "answer": "From a trusted official app store",
            "explanation": "Use trusted sources and check the app developer and permissions."
        }
    ]

    if "awareness_answers" not in st.session_state:
        st.session_state.awareness_answers = {}

    for i, question in enumerate(questions):
        st.markdown(f"**Q{i + 1}. {question['question']}**")

        st.radio(
            "Choose your answer:",
            question["options"],
            key=f"awareness_q_{i}"
        )

    if st.button("Submit Quiz", use_container_width=True):

        score = 0

        for i, question in enumerate(questions):
            selected = st.session_state.get(f"awareness_q_{i}")

            if selected == question["answer"]:
                score += 1

        st.session_state.awareness_answers = {
            "score": score,
            "submitted": True
        }

    if st.session_state.get("awareness_answers", {}).get("submitted"):

        score = st.session_state.awareness_answers["score"]

        st.markdown("---")
        st.subheader("📊 Your Quiz Result")

        st.metric("Correct Answers", f"{score}/{len(questions)}")

        if score == len(questions):
            st.success("Excellent! You have strong cyber safety awareness.")
        elif score >= 2:
            st.info("Good effort! Review the explanations below.")
        else:
            st.warning("Keep learning. Review the safety tips above.")

        for i, question in enumerate(questions):
            st.write(f"**Q{i + 1}: {question['answer']}**")
            st.caption(question["explanation"])

    st.markdown("---")

    st.success(
        "Stay Alert. Think Before You Click. Stay Safe with MediaShield."
    )
st.markdown("""
<style>
footer,
footer *,
[data-testid="stFooter"],
[data-testid="stFooter"] *,
.viewerBadge_container__1QSob,
.viewerBadge_link__1S137,
a[href*="streamlit.io"] {
    display: none !important;
    visibility: hidden !important;
    height: 0 !important;
}

#MainMenu {
    display: none !important;
}
</style>
""", unsafe_allow_html=True)