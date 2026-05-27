import os
import bleach

from dotenv import load_dotenv
load_dotenv()

def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"

# -----------------------------------------------------------------------------------------

# Input sanitization implementation and handling

# -----------------------------------------------------------------------------------------

class SanitizationService:
    def __init__(self):
        self.xss_prevention = env_bool("XSS_PREVENTION", True)
        self.sanitize_user_input = env_bool("SANITIZE_USER_INPUT", True)
        self.sanitize_displayed_data = env_bool("SANITIZE_DISPLAYED_DATA", True)
        self.sanitize_log_output = env_bool("SANITIZE_LOG_OUTPUT", True)
        self.sanitization_strict = env_bool("SANITIZATION_STRICT", True)

    def sanitize_input(self, input_data: str) -> str:
        if input_data is None:
            return ""
        
        input_data = input_data.strip()

        if not self.sanitize_user_input or not self.xss_prevention:
            return input_data
        
        return bleach.clean(input_data, tags=[], attributes={}, strip=True)
    
    def sanitize_display(self, display_data: str) -> str:
        if display_data is None:
            return ""
        if not self.sanitize_displayed_data or not self.xss_prevention:
            return display_data.strip()
        return bleach.clean(display_data.strip(), tags=[], attributes={}, strip=True)
    
    def sanitize_log(self, log_data: str) -> str:
        if log_data is None:
            return ""
        if not self.sanitize_log_output:
            return log_data.strip()
        return bleach.clean(log_data.strip(), tags=[], attributes={}, strip=True)
    
    def sanitize_note_title(self, title: str) -> str:
        if not self.sanitization_strict:
            return title.strip()
        
        return self.sanitize_input(title)
    
    def sanitize_note_content(self, content: str) -> str:
        if not self.sanitization_strict:
            return content.strip()
        
        return self.sanitize_input(content)
    
    def changed_by_sanitization(self, original: str, sanitized: str) -> bool:
        return original.strip() != sanitized.strip()
