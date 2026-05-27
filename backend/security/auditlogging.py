import os
from datetime import datetime, timezone

from dotenv import load_dotenv
from flask_jwt_extended import get_jwt_identity

load_dotenv()

def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"

# -----------------------------------------------------------------------------------------

# Audit logging implementation

# -----------------------------------------------------------------------------------------

class AuditLogger:
    def __init__(self):
        self.audit_data_access = env_bool("AUDIT_DATA_ACCESS", True)
        self.audit_data_changes = env_bool("AUDIT_DATA_CHANGES", True)
        self.audit_failed_data_access = env_bool("AUDIT_FAILED_DATA_ACCESS", True)

        self.audit_log_file_path = os.getenv("AUDIT_LOG_FILE_PATH", "audit.log")

    def log_access(self, resource_type: str, resource_id: str, success: bool = True):
        if success and not self.audit_data_access:
            return
        
        if not success and not self.audit_failed_data_access:
            return
        
        self._write_log(
            action="ACCESS",
            resource_type=resource_type,
            resource_id=resource_id,
            success=success,
        )

    def log_change(self, resource_type: str, resource_id: str, action: str, success: bool = True):
        if not self.audit_data_changes:
            return
        
        self._write_log(
            action=action.upper(),
            resource_type=resource_type,
            resource_id=resource_id,
            success=success
        )

    def _write_log(self, action: str, resource_type: str, resource_id: str, success: bool):
        timestamp = datetime.now(timezone.utc).isoformat()
        user_id = self.current_user_id()

        log_entry = (
            f"{timestamp} "
            f"user={user_id} "
            f"action={action} "
            f"resource_type={resource_type} "
            f"resource_id={resource_id} "
            f"success={success}\n"
        )

        try:
            log_directory = os.path.dirname(self.audit_log_file_path)

            if log_directory:
                os.makedirs(log_directory, exist_ok=True)

            with open(self.audit_log_file_path, "a", encoding="utf-8") as log_file:
                log_file.write(log_entry)
        except OSError:
            pass

    def current_user_id(self):
        try:
            return get_jwt_identity() or "anonymous"
        except Exception:
            return "anonymous"
