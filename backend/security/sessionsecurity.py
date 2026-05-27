import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()

def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"

def env_int(name: str, default: int = 0) -> int:
    try:
        return int(os.getenv(name, str(default)).split("#", 1)[0].strip())
    except ValueError:
        return default

# -----------------------------------------------------------------------------------------

# Account lockout implementation

# -----------------------------------------------------------------------------------------

class SessionSecurity:
    def __init__(self):
        self.session_timeout_minutes = env_int("SESSION_TIMEOUT", 30)
        self.session_cookie_secure = env_bool("SESSION_COOKIE_SECURE", True)
        self.session_cookie_http_only = env_bool("SESSION_COOKIE_HTTPONLY", True)
        self.session_cookie_same_site = os.getenv("SESSION_COOKIE_SAMESITE", "Strict").strip('"')

    def init_app(self, app):
        app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=self.session_timeout_minutes)

        app.config["SESSION_COOKIE_SECURE"] = self.session_cookie_secure
        app.config["SESSION_COOKIE_HTTPONLY"] = self.session_cookie_http_only
        app.config["SESSION_COOKIE_SAMESITE"] = self.session_cookie_same_site
