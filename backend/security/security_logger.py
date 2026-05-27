from datetime import datetime, timezone
import os
import re

from dotenv import load_dotenv

load_dotenv()


def _env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"

# -----------------------------------------------------------------------------------------

# Security alert handling

# -----------------------------------------------------------------------------------------

class SecurityLogger:
    def __init__(self):

        # Load configuration from environment variables
        self.log_errors = _env_bool("LOG_ERRORS")
        self.log_error_level = os.getenv("LOG_ERROR_LEVEL", "ERROR").strip().upper()
        self.log_file_path = os.getenv("LOG_FILE_PATH", "error.log")

        self.security_alerts_enabled = _env_bool("ENABLE_SECURITY_ALERTS")
        self.log_security_alerts = _env_bool("LOG_SECURITY_ALERTS")
        self.log_alert_level = os.getenv("LOG_ALERT_LEVEL", "WARNING").strip().upper()
        self.log_alert_file_path = os.getenv("LOG_ALERT_FILE_PATH", "security_alerts.log")

        self.mask_sensitive_data = _env_bool("MASK_SENSITIVE_DATA_IN_LOGS", True)
        self.sanitize_log_output = _env_bool("SANITIZE_LOG_OUTPUT", True)
        self.redact_emails = _env_bool("REDACT_EMAILS_IN_LOGS", True)
        self.redact_tokens = _env_bool("REDACT_TOKENS_IN_LOGS", True)
        self.redact_passwords = _env_bool("REDACT_PASSWORDS_IN_LOGS", True)
        self.redact_encryption_keys = _env_bool("REDACT_ENCRYPTION_KEYS_IN_LOGS", True)

    # The log_error method takes an error type and an error message as parameters. If error logging is enabled, it calls the _write_log method to write the error details to the specified log file with the configured log level. The log_security_alert method takes an alert type and an alert message as parameters. If security alerts are enabled and logging of security alerts is enabled, it calls the _write_log method to write the alert details to the specified alert log file with the configured alert log level. The _write_log method constructs a log entry with a timestamp, log level, event type, and message, and appends it to the specified log file. It also ensures that the directory for the log file exists before writing.
    def log_error(self, error_type: str, error_message: str):
        if self.log_errors:
            self._write_log(self.log_file_path, self.log_error_level, error_type, error_message)

    # The log_security_alert method takes an alert type and an alert message as parameters. If security alerts are enabled and logging of security alerts is enabled, it calls the _write_log method to write the alert details to the specified alert log file with the configured alert log level. The _write_log method constructs a log entry with a timestamp, log level, event type, and message, and appends it to the specified log file. It also ensures that the directory for the log file exists before writing.
    def log_security_alert(self, alert_type: str, alert_message: str):
        if self.security_alerts_enabled and self.log_security_alerts:
            self._write_log(self.log_alert_file_path, self.log_alert_level, alert_type, alert_message)

    # The _write_log method constructs a log entry with a timestamp, log level, event type, and message, and appends it to the specified log file. It also ensures that the directory for the log file exists before writing.
    def _write_log(self, file_path: str, level: str, event_type: str, message: str):
        timestamp = datetime.now(timezone.utc).isoformat()
        safe_message = self._protect_log_message(message)
        log_entry = f"{timestamp} [{level}] {event_type}: {safe_message}\n"

        try:
            log_directory = os.path.dirname(file_path)
            if log_directory:
                os.makedirs(log_directory, exist_ok=True)

            with open(file_path, "a", encoding="utf-8") as log_file:
                log_file.write(log_entry)
        except OSError:
            pass

    def _protect_log_message(self, message: str) -> str:
        safe_message = str(message)

        if self.sanitize_log_output:
            safe_message = re.sub(r"<[^>]*>", "", safe_message)

        if not self.mask_sensitive_data:
            return safe_message

        if self.redact_emails:
            safe_message = re.sub(
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                "[REDACTED_EMAIL]",
                safe_message
            )

        if self.redact_tokens:
            safe_message = re.sub(
                r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
                "[REDACTED_TOKEN]",
                safe_message
            )
            safe_message = re.sub(
                r"\b[A-Za-z0-9_-]{32,}\b",
                "[REDACTED_TOKEN]",
                safe_message
            )

        if self.redact_passwords:
            safe_message = re.sub(
                r"(?i)(password|passwd|pwd)\s*[:=]\s*[^,\s]+",
                r"\1=[REDACTED_PASSWORD]",
                safe_message
            )

        if self.redact_encryption_keys:
            safe_message = re.sub(
                r"(?i)(encryption[_-]?key|secret[_-]?key|fernet[_-]?key|key)\s*[:=]\s*[^,\s]+",
                r"\1=[REDACTED_KEY]",
                safe_message
            )

        return safe_message
