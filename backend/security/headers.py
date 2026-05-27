import os
from dotenv import load_dotenv
load_dotenv()

def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"

# -----------------------------------------------------------------------------------------

# Security headers implementation and handling

# -----------------------------------------------------------------------------------------

class SecurityHeaders:
    def __init__(self):
        self.enabled = env_bool("SECURITY_HEADERS", True)
        self.header_config = os.getenv("SECURITY_HEADERS_CONFIG", "")
        self.headers = self._parse_headers(self.header_config)

    def init_app(self, app):
        if not self.enabled:
            return
        
        @app.after_request
        def apply_security_headers(response):
            for header, value in self.headers.items():
                response.headers[header] = value
            return response
        
    def _parse_headers(self, config: str) -> dict:
        headers = {}

        for item in config.split(";"):
            item = item.strip()
            if not item or ":" not in item:
                continue

            header, value = item.split(":", 1)
            headers[header.strip()] = value.strip()

        return headers
