import os

from dotenv import load_dotenv

try:
    from .encryption import EncryptionService
    from .sanitization import SanitizationService
    from .security_logger import SecurityLogger
except ImportError:
    from encryption import EncryptionService
    from sanitization import SanitizationService
    from security_logger import SecurityLogger

load_dotenv()


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


def env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)).split("#", 1)[0].strip())
    except ValueError:
        return default


class PersonalDataProtection:
    PERSONAL_FIELDS = {
        "email",
        "phone",
        "phone_number",
        "address",
        "postcode",
        "date_of_birth",
        "dob",
        "first_name",
        "last_name",
        "full_name",
        "profile",
        "profile_text",
        "bio",
    }

    def __init__(self, encryption_service: EncryptionService | None = None):
        self.enabled = env_bool("DATA_PROTECTION_ENABLED", True)
        self.protect_personal_data = env_bool("PROTECT_PERSONAL_DATA", True)
        self.encrypt_personal_data = env_bool("ENCRYPT_PERSONAL_DATA", True)
        self.store_raw_data = env_bool("STORE_RAW_DATA", False)
        self.max_profile_text_length = env_int("MAX_PROFILE_TEXT_LENGTH", 500)

        self.encryption_service = encryption_service
        self.sanitizer = SanitizationService()
        self.logger = SecurityLogger()

    def is_personal_field(self, field_name: str) -> bool:
        normalized_field = field_name.strip().lower()
        return normalized_field in self.PERSONAL_FIELDS

    def contains_personal_data(self, record: dict) -> bool:
        return any(self.is_personal_field(field_name) for field_name in record)

    def protect_record(self, record: dict) -> dict:
        if not self.enabled or not self.protect_personal_data:
            return dict(record)

        protected_record = {}

        for field_name, value in record.items():
            protected_record[field_name] = self.protect_field(field_name, value)

        return protected_record

    def protect_field(self, field_name: str, value):
        if value is None or not isinstance(value, str):
            return value

        value = self._minimize_field(field_name, value)
        sanitized_value = self.sanitizer.sanitize_input(value)

        if self.is_personal_field(field_name) and self.encrypt_personal_data:
            return self._encryption().encrypt_personal_value(sanitized_value)

        if self.store_raw_data:
            return value

        return sanitized_value

    def redact_record(self, record: dict) -> dict:
        redacted_record = {}

        for field_name, value in record.items():
            if self.is_personal_field(field_name):
                redacted_record[field_name] = self.redact_value(value)
            else:
                redacted_record[field_name] = value

        return redacted_record

    def redact_value(self, value):
        if value is None:
            return None
        return "[REDACTED_PERSONAL_DATA]"

    def _minimize_field(self, field_name: str, value: str) -> str:
        if field_name.strip().lower() in {"profile", "profile_text", "bio"}:
            return value[:self.max_profile_text_length]
        return value

    def _encryption(self) -> EncryptionService:
        if self.encryption_service is None:
            self.encryption_service = EncryptionService()
        return self.encryption_service
