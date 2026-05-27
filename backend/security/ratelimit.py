import os

from dotenv import load_dotenv
from flask import jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

load_dotenv()

# -----------------------------------------------------------------------------------------

# Rate limit implementation and handling

# -----------------------------------------------------------------------------------------

def _env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


def _env_limit_threshold(name: str, default: str = "20 per minute") -> str:
    value = os.getenv(name, default).split("#", 1)[0].strip()
    if not value:
        return default
    if any(unit in value.lower() for unit in ("second", "minute", "hour", "day")):
        return value
    return f"{value} per minute"


# - Rate limit class
class RateLimitSecurity:
    def __init__(self, app):
        self.enabled = _env_bool("RATE_LIMITING", True)
        self.threshold = _env_limit_threshold("RATE_LIMIT_THRESHOLD")
        self.message = os.getenv(
            "RATE_LIMIT_MESSAGE",
            "Rate limit exceeded. Please try again later."
        )

        self.limiter = Limiter(
            key_func=get_remote_address,
            app=app if self.enabled else None,
            default_limits=[self.threshold] if self.enabled else [],
            headers_enabled=True,
            on_breach=self.handle_rate_limit_exceeded
        )

    def init_app(self, app):
        if self.enabled:
            self.limiter.init_app(app)
            app.register_error_handler(429, self.handle_rate_limit_exceeded)

    def limit(self, limit=None):
        if not self.enabled:
            return lambda f: f  # No-op decorator if rate limiting is disabled
        return self.limiter.limit(limit or self.threshold)
    
    def handle_rate_limit_exceeded(self, error=None):
        return jsonify({
            "error_type": "RATE_LIMIT_EXCEEDED",
            "error_message": self.message
        }), 429
