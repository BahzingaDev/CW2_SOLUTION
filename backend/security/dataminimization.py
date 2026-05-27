import os

from dotenv import load_dotenv

try:
    from .dataprotection import PersonalDataProtection
    from .sanitization import SanitizationService
except ImportError:
    from dataprotection import PersonalDataProtection
    from sanitization import SanitizationService

load_dotenv()


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


def env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)).split("#", 1)[0].strip())
    except ValueError:
        return default


class DataMinimization:
    SENSITIVE_FIELD_NAMES = {
        "password",
        "password_hash",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "encryption_key",
        "api_key",
    }

    def __init__(self):
        self.store_raw_data = env_bool("STORE_RAW_DATA", False)
        self.max_note_content_length = env_int("MAX_NOTE_CONTENT_LENGTH", 2000)
        self.max_profile_text_length = env_int("MAX_PROFILE_TEXT_LENGTH", 500)
        self.data_protection = PersonalDataProtection()
        self.sanitizer = SanitizationService()

    def minimize_record(self, record: dict) -> dict:
        minimized_record = {}

        for field_name, value in record.items():
            if self._should_drop_field(field_name):
                continue

            minimized_record[field_name] = self.minimize_field(field_name, value)

        return minimized_record

    def minimize_field(self, field_name: str, value):
        if value is None or not isinstance(value, str):
            return value

        normalized_field = field_name.strip().lower()

        if normalized_field in {"content", "note_content"}:
            value = value[:self.max_note_content_length]

        if normalized_field in {"profile", "profile_text", "bio"}:
            value = value[:self.max_profile_text_length]

        if self.store_raw_data:
            return value

        return self.sanitizer.sanitize_input(value)

    def prepare_for_storage(self, record: dict) -> dict:
        minimized_record = self.minimize_record(record)
        return self.data_protection.protect_record(minimized_record)

    def _should_drop_field(self, field_name: str) -> bool:
        if self.store_raw_data:
            return False

        return field_name.strip().lower() in self.SENSITIVE_FIELD_NAMES
