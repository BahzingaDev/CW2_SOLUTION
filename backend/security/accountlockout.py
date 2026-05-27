import os
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv

load_dotenv()

def env_int(name: str, default: int = 0) -> int:
    try:
        return int(os.getenv(name, str(default)).split("#", 1)[0].strip())
    except ValueError:
        return default

# -----------------------------------------------------------------------------------------

# Account lockout implementation

# -----------------------------------------------------------------------------------------

class AccountLockoutManager:
    def __init__(self):
        self.threshold = env_int("ACCOUNT_LOCKOUT_THRESHOLD", 5)
        self.duration_minutes = env_int("ACCOUNT_LOCKOUT_DURATION", 15)
        self.message = os.getenv("ACCOUNT_LOCKOUT_MESSAGE", "Your account has been locked due to multiple failed login attempts. Please try again later.")

        # In-production, this would be stored in a database or cache
        self.failed_attempts = {}

    def record_failed_attempt(self, user_id: str):
        record = self.failed_attempts.get(user_id, {"count": 0, "lockout_time": None})
        record["count"] += 1

        if record["count"] >= self.threshold:
            record["lockout_time"] = datetime.now(timezone.utc) + timedelta(minutes=self.duration_minutes)
            
        self.failed_attempts[user_id] = record

    def clear_failed_attempts(self, user_id: str):
        if user_id in self.failed_attempts:
            del self.failed_attempts[user_id]

    def is_account_locked(self, user_id: str) -> bool:
        record = self.failed_attempts.get(user_id)
        if not record:
            return False
        
        lockout_time = record.get("lockout_time")
        if lockout_time and datetime.now(timezone.utc) < lockout_time:
            return True
        
        return False
    
    def get_lockout_message(self) -> str:
        return self.message
