
import os
import tempfile
from androguard.core.apk import APK

SENSITIVE_PERMISSIONS = {
    "android.permission.READ_SMS": "Can read SMS messages",
    "android.permission.RECEIVE_SMS": "Can receive SMS messages",
    "android.permission.SEND_SMS": "Can send SMS messages",
    "android.permission.READ_CONTACTS": "Can read contacts",
    "android.permission.RECORD_AUDIO": "Can access microphone",
    "android.permission.CAMERA": "Can access camera",
    "android.permission.READ_CALL_LOG": "Can read call history",
    "android.permission.READ_PHONE_STATE": "Can access phone state",
    "android.permission.ACCESS_FINE_LOCATION": "Can access precise location",
    "android.permission.ACCESS_COARSE_LOCATION": "Can access approximate location"
}


def analyze_apk(uploaded_file):
    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".apk"
        ) as temp_file:
            temp_file.write(uploaded_file.getvalue())
            temp_path = temp_file.name

        apk = APK(temp_path)

        permissions = apk.get_permissions() or []

        warnings = [
            SENSITIVE_PERMISSIONS[p]
            for p in permissions
            if p in SENSITIVE_PERMISSIONS
        ]

        return {
            "app_name": apk.get_app_name() or "Unknown",
            "package": apk.get_package() or "Unknown",
            "permissions": permissions,
            "sensitive_permissions": warnings,
            "risk": "Needs Review" if warnings else "No Listed Sensitive Permissions",
            "reasons": warnings or [
                "No permissions from this checker's sensitive list were found."
            ]
        }

    except Exception as error:
        return {
            "risk": "Analysis Failed",
            "reasons": [f"APK parsing error: {error}"]
        }

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)
