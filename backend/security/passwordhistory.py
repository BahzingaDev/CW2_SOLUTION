import os

from dotenv import load_dotenv

try:
    from .events import SecurityEventHandler, SecurityEventType
    from .hashing import PasswordHash
except ImportError:
    from events import SecurityEventHandler, SecurityEventType
    from hashing import PasswordHash

load_dotenv()


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


class PasswordHistory:
    def __init__(self, password_hasher: PasswordHash | None = None):
        self.store_password_history = env_bool("STORE_PASSWORD_HISTORY", False)
        self.password_hasher = password_hasher or PasswordHash()
        self.events = SecurityEventHandler()

    def should_store_history(self) -> bool:
        return self.store_password_history

    def check_reuse(self, user_id: str, new_password: str, previous_hashes: list[str]) -> bool:
        if not self.store_password_history:
            return False

        reused = any(
            self.password_hasher.verify(new_password, previous_hash)
            for previous_hash in previous_hashes
        )

        if reused:
            self.events.handle_event(
                SecurityEventType.PASSWORD_REUSE_ATTEMPT,
                user_id=user_id,
                resource_type="password",
                resource_id="history",
                success=False,
                message="User attempted to reuse a previous password."
            )

        return reused

    def add_current_password_hash(self, current_hash: str, previous_hashes: list[str]) -> list[str]:
        if not self.store_password_history:
            return []

        return [current_hash, *previous_hashes]
