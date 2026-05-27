import hashlib
import hmac
import os
import secrets
import time

from dotenv import load_dotenv

try:
    from .events import SecurityEventHandler, SecurityEventType
except ImportError:
    from events import SecurityEventHandler, SecurityEventType

load_dotenv()


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


class MFAService:
    def __init__(self):
        self.enabled = env_bool("MFA_ENABLED", True)
        self.methods = self._parse_methods(os.getenv("MFA_METHODS", "email"))
        self.enrollment_message = os.getenv(
            "MFA_ENROLLMENT_MESSAGE",
            "Please enroll in multi-factor authentication."
        )
        self.events = SecurityEventHandler()

    def is_method_allowed(self, method: str) -> bool:
        return method in self.methods

    def requires_mfa(self, user_enrolled: bool) -> bool:
        return self.enabled and user_enrolled

    def enrollment_required_message(self) -> str:
        return self.enrollment_message

    def generate_challenge_code(self, length: int = 6) -> str:
        return "".join(secrets.choice("0123456789") for _ in range(length))

    def generate_totp_secret(self) -> str:
        return secrets.token_urlsafe(24)

    def generate_totp_code(self, secret: str, interval: int = 30, digits: int = 6) -> str:
        counter = int(time.time() // interval)
        digest = hmac.new(secret.encode("utf-8"), str(counter).encode("utf-8"), hashlib.sha256).hexdigest()
        return str(int(digest, 16))[-digits:].zfill(digits)

    def verify_code(self, expected_code: str, supplied_code: str, user_id: str | None = None) -> bool:
        success = hmac.compare_digest(str(expected_code), str(supplied_code))
        self.events.handle_event(
            SecurityEventType.MFA_SUCCESS if success else SecurityEventType.MFA_FAILED,
            user_id=user_id or "anonymous",
            resource_type="mfa",
            resource_id="challenge",
            success=success,
            message="MFA verification succeeded." if success else "MFA verification failed."
        )
        return success

    def verify_totp_code(self, secret: str, supplied_code: str, user_id: str | None = None) -> bool:
        if not self.is_method_allowed("authenticator_app"):
            return False

        expected_code = self.generate_totp_code(secret)
        return self.verify_code(expected_code, supplied_code, user_id)

    def record_enrollment(self, user_id: str, method: str):
        if not self.is_method_allowed(method):
            raise ValueError("MFA method is not allowed.")

        self.events.handle_event(
            SecurityEventType.MFA_ENROLLED,
            user_id=user_id,
            resource_type="mfa",
            resource_id=method,
            success=True,
            message=f"MFA enrolled using {method}."
        )

    def _parse_methods(self, raw_methods: str) -> set[str]:
        return {
            method.strip()
            for method in raw_methods.split(",")
            if method.strip()
        }
