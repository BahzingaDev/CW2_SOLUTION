import os

from dotenv import load_dotenv

try:
    from .dataprotection import PersonalDataProtection
    from .events import SecurityEventHandler, SecurityEventType
except ImportError:
    from dataprotection import PersonalDataProtection
    from events import SecurityEventHandler, SecurityEventType

load_dotenv()


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


class ExportControl:
    SENSITIVE_EXPORT_FIELDS = {
        "content",
        "content_encrypted",
        "note_content",
        "user_id",
        "password_hash",
        "mfa_secret",
    }

    def __init__(self, data_protection: PersonalDataProtection | None = None):
        self.allow_sensitive_data_export = env_bool("ALLOW_SENSITIVE_DATA_EXPORT", False)
        self.data_protection = data_protection or PersonalDataProtection()
        self.events = SecurityEventHandler()

    def prepare_export(
        self,
        records: list[dict],
        user_id: str | None = None,
        resource_type: str = "data_export",
        export_id: str = "unknown",
    ) -> list[dict]:
        contains_sensitive_data = self.contains_sensitive_data(records)

        self.events.handle_event(
            SecurityEventType.EXPORT_ATTEMPTED,
            user_id=user_id or "anonymous",
            resource_type=resource_type,
            resource_id=export_id,
            success=not contains_sensitive_data or self.allow_sensitive_data_export,
            message="Sensitive data export attempted." if contains_sensitive_data else "Data export attempted.",
        )

        if contains_sensitive_data and not self.allow_sensitive_data_export:
            self.events.handle_event(
                SecurityEventType.EXPORT_BLOCKED,
                user_id=user_id or "anonymous",
                resource_type=resource_type,
                resource_id=export_id,
                success=False,
                message="Sensitive data export blocked by configuration.",
            )
            raise PermissionError("Sensitive data export is disabled.")

        if contains_sensitive_data:
            return [self.redact_sensitive_record(record) for record in records]

        return [dict(record) for record in records]

    def contains_sensitive_data(self, records: list[dict]) -> bool:
        return any(
            self.data_protection.contains_personal_data(record)
            or any(self.is_sensitive_export_field(field_name) for field_name in record)
            for record in records
        )

    def redact_sensitive_record(self, record: dict) -> dict:
        redacted_record = self.data_protection.redact_record(record)

        for field_name in record:
            if self.is_sensitive_export_field(field_name):
                redacted_record[field_name] = "[REDACTED_SENSITIVE_DATA]"

        return redacted_record

    def is_sensitive_export_field(self, field_name: str) -> bool:
        return field_name.strip().lower() in self.SENSITIVE_EXPORT_FIELDS
