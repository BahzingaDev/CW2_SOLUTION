import os
from enum import Enum
from datetime import datetime, timezone

from dotenv import load_dotenv

try:
    from .auditlogging import AuditLogger
    from .security_logger import SecurityLogger
except ImportError:
    from auditlogging import AuditLogger
    from security_logger import SecurityLogger

load_dotenv()

def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"

# -----------------------------------------------------------------------------------------

# Audit logging implementation

# -----------------------------------------------------------------------------------------

class SecurityEventType(Enum):
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILED = "LOGIN_FAILED"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"

    ACCESS_GRANTED = "ACCESS_GRANTED"
    ACCESS_DENIED = "ACCESS_DENIED"

    NOTE_CREATED = "NOTE_CREATED"
    NOTE_VIEWED = "NOTE_VIEWED"
    NOTE_UPDATED = "NOTE_UPDATED"
    NOTE_DELETED = "NOTE_DELETED"

    PASSWORD_CHANGED = "PASSWORD_CHANGED"
    PASSWORD_REUSE_ATTEMPT = "PASSWORD_REUSE_ATTEMPT"

    MFA_ENROLLED = "MFA_ENROLLED"
    MFA_SUCCESS = "MFA_SUCCESS"
    MFA_FAILED = "MFA_FAILED"

    EXPORT_ATTEMPTED = "EXPORT_ATTEMPTED"
    EXPORT_BLOCKED = "EXPORT_BLOCKED"
    SENSITIVE_DATA_ACCESSED = "SENSITIVE_DATA_ACCESSED"

    RETENTION_CLEANUP_COMPLETED = "RETENTION_CLEANUP_COMPLETED"

    SECURITY_ALERT = "SECURITY_ALERT"


class SecurityEventHandler:
    def __init__(self):
        self.audit_logger = AuditLogger()
        self.security_logger = SecurityLogger()

        self.audit_data_access = env_bool("AUDIT_DATA_ACCESS", True)
        self.audit_data_changes = env_bool("AUDIT_DATA_CHANGES", True)
        self.audit_failed_data_access = env_bool("AUDIT_FAILED_DATA_ACCESS", True)
        self.security_alerts_enabled = env_bool("ENABLE_SECURITY_ALERTS", True)


    def handle_event(
            self,
            event_type: SecurityEventType,
            user_id: str | None = None,
            resource_type: str | None = None,
            resource_id: str | None = None,
            success: bool = True,
            message: str = "",
    ):
        
        timestamp = datetime.now(timezone.utc).isoformat()

        event = {
            "timestamp": timestamp,
            "event_type": event_type.value,
            "user_id": user_id,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "success": success,
            "message": message,
        }

        self._route_event(event)

    def _route_event(self, event: dict):
        event_type = event["event_type"]

        if event_type in {
            SecurityEventType.LOGIN_SUCCESS.value,
            SecurityEventType.NOTE_VIEWED.value,
            SecurityEventType.ACCESS_GRANTED.value,
            SecurityEventType.EXPORT_ATTEMPTED.value,
            SecurityEventType.SENSITIVE_DATA_ACCESSED.value,
        }:
            self._audit_access(event)

        elif event_type in {
            SecurityEventType.NOTE_CREATED.value,
            SecurityEventType.NOTE_UPDATED.value,
            SecurityEventType.NOTE_DELETED.value,
            SecurityEventType.PASSWORD_CHANGED.value,
            SecurityEventType.MFA_ENROLLED.value,
            SecurityEventType.RETENTION_CLEANUP_COMPLETED.value,
        }:
            self._audit_change(event)

        elif event_type in {
            SecurityEventType.LOGIN_FAILED.value,
            SecurityEventType.ACCESS_DENIED.value,
            SecurityEventType.EXPORT_BLOCKED.value,
            SecurityEventType.PASSWORD_REUSE_ATTEMPT.value,
            SecurityEventType.SECURITY_ALERT.value,
            SecurityEventType.ACCOUNT_LOCKED.value,
            SecurityEventType.MFA_FAILED.value,
        }:
            self._security_alert(event)
            self._audit_failed_access(event)

        elif event_type == SecurityEventType.MFA_SUCCESS.value:
            self._audit_access(event)

    def _audit_access(self, event: dict):
        if not self.audit_data_access:
            return

        self.audit_logger.log_access(
            resource_type=event["resource_type"] or "unknown",
            resource_id=event["resource_id"] or "unknown",
            success=event["success"],
        )

    def _audit_change(self, event: dict):
        if not self.audit_data_changes:
            return

        self.audit_logger.log_change(
            resource_type=event["resource_type"] or "unknown",
            resource_id=event["resource_id"] or "unknown",
            action=event["event_type"],
            success=event["success"],
        )

    def _audit_failed_access(self, event: dict):
        if not self.audit_failed_data_access:
            return

        self.audit_logger.log_access(
            resource_type=event["resource_type"] or "unknown",
            resource_id=event["resource_id"] or "unknown",
            success=False,
        )

    def _security_alert(self, event: dict):
        if not self.security_alerts_enabled:
            return

        self.security_logger.log_security_alert(
            alert_type=event["event_type"],
            alert_message=self._format_event_message(event),
        )

    def _format_event_message(self, event: dict) -> str:
        return (
            f"user={event['user_id'] or 'anonymous'} "
            f"resource_type={event['resource_type'] or 'unknown'} "
            f"resource_id={event['resource_id'] or 'unknown'} "
            f"success={event['success']} "
            f"message={event['message'] or 'Security event occurred.'}"
        )
