import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

try:
    from .events import SecurityEventHandler, SecurityEventType
except ImportError:
    from events import SecurityEventHandler, SecurityEventType

load_dotenv()


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


def env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)).split("#", 1)[0].strip())
    except ValueError:
        return default


class RetentionPolicy:
    def __init__(self):
        self.enabled = env_bool("DATA_RETENTION_ENABLED", True)
        self.note_retention_days = env_int("NOTE_RETENTION_PERIOD", 365)
        self.security_log_retention_days = env_int("SECURITY_LOG_RETENTION_PERIOD", 180)
        self.error_log_retention_days = env_int("ERROR_LOG_RETENTION_PERIOD", 180)
        self.security_log_path = os.getenv("LOG_ALERT_FILE_PATH", "security_alerts.log")
        self.error_log_path = os.getenv("LOG_FILE_PATH", "error.log")
        self.events = SecurityEventHandler()

    def filter_retained_records(self, records: list[dict], date_field: str = "created_at") -> list[dict]:
        if not self.enabled:
            return records

        cutoff = datetime.now(timezone.utc) - timedelta(days=self.note_retention_days)
        return [
            record
            for record in records
            if self._parse_datetime(record.get(date_field)) >= cutoff
        ]

    def expired_records(self, records: list[dict], date_field: str = "created_at") -> list[dict]:
        if not self.enabled:
            return []

        cutoff = datetime.now(timezone.utc) - timedelta(days=self.note_retention_days)
        return [
            record
            for record in records
            if self._parse_datetime(record.get(date_field)) < cutoff
        ]

    def should_delete_record(self, record: dict, date_field: str = "created_at") -> bool:
        if not self.enabled:
            return False

        cutoff = datetime.now(timezone.utc) - timedelta(days=self.note_retention_days)
        return self._parse_datetime(record.get(date_field)) < cutoff

    def cleanup_log_files(self) -> list[str]:
        if not self.enabled:
            return []

        deleted_files = []
        deleted_files.extend(self._delete_old_matching_logs(self.security_log_path, self.security_log_retention_days))
        deleted_files.extend(self._delete_old_matching_logs(self.error_log_path, self.error_log_retention_days))

        self.events.handle_event(
            SecurityEventType.RETENTION_CLEANUP_COMPLETED,
            resource_type="retention",
            resource_id="logs",
            success=True,
            message=f"Deleted {len(deleted_files)} expired log file(s)."
        )

        return deleted_files

    def _delete_old_matching_logs(self, log_path: str, retention_days: int) -> list[str]:
        path = Path(log_path)
        directory = path.parent if path.parent != Path("") else Path(".")

        if not directory.exists():
            return []

        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        deleted_files = []

        for candidate in directory.glob(f"{path.name}*"):
            modified_at = datetime.fromtimestamp(candidate.stat().st_mtime, timezone.utc)
            if candidate.is_file() and modified_at < cutoff:
                try:
                    candidate.unlink()
                    deleted_files.append(str(candidate))
                except OSError:
                    continue

        return deleted_files

    def _parse_datetime(self, value) -> datetime:
        if isinstance(value, datetime):
            if value.tzinfo is None:
                return value.replace(tzinfo=timezone.utc)
            return value

        if isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    return parsed.replace(tzinfo=timezone.utc)
                return parsed
            except ValueError:
                return datetime.now(timezone.utc)

        return datetime.now(timezone.utc)
