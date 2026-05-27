import os

from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

try:
    from .security_logger import SecurityLogger
except ImportError:
    from security_logger import SecurityLogger

load_dotenv()


def _env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


def _configured_error_message(error_message: str) -> str:
    if _env_bool("ERROR_FEEDBACK") or _env_bool("DISCLOSE_ERROR_DETAILS"):
        return error_message

    return os.getenv(
        "GENERIC_ERROR_MESSAGE",
        "An internal error occurred. Please contact the administrator."
    )


def _configured_alert_message(alert_message: str) -> str:
    if _env_bool("ALERT_FEEDBACK") or _env_bool("DISCLOSE_ERROR_DETAILS"):
        return alert_message

    return os.getenv(
        "GENERIC_ALERT_MESSAGE",
        "An unexpected error occurred. Please contact the administrator."
    )


class EncryptionService:
    def __init__(self, key: bytes | str | None = None):
        self.logger = SecurityLogger()
        self.encrypt_note_content = _env_bool("ENCRYPT_NOTE_CONTENT", True)
        self.encrypt_personal_data = _env_bool("ENCRYPT_PERSONAL_DATA", True)
        self.key_rotation_interval = os.getenv("ENCRYPTION_KEY_ROTATION_INTERVAL", "90").split("#", 1)[0].strip()
        encryption_key = key if key is not None else os.getenv("ENCRYPTION_KEY")

        try:
            if not encryption_key or encryption_key == "your-encryption-key-here":
                raise ValueError("A valid Fernet ENCRYPTION_KEY is required.")
            if isinstance(encryption_key, str):
                encryption_key = encryption_key.encode("utf-8")
            self.fernet = Fernet(encryption_key)
        except (TypeError, ValueError) as error:
            self.logger.log_error("ENCRYPTION_KEY_INVALID", str(error))
            raise ValueError(_configured_error_message("Invalid encryption key.")) from error

    @staticmethod
    def generate_key() -> str:
        return Fernet.generate_key().decode('utf-8')
    
    def encrypt(self, data: str) -> str:
        if not self.encrypt_note_content:
            return data

        try:
            return self.fernet.encrypt(data.encode('utf-8')).decode('utf-8')
        except (AttributeError, TypeError, ValueError) as error:
            self.logger.log_error("ENCRYPTION_FAILED", str(error))
            raise ValueError(_configured_error_message("Encryption failed.")) from error
    
    def decrypt(self, token: str) -> str:
        if not self.encrypt_note_content:
            return token

        try:
            return self.fernet.decrypt(token.encode('utf-8')).decode('utf-8')
        except InvalidToken as error:
            self.logger.log_security_alert(
                "INVALID_ENCRYPTION_TOKEN",
                "Failed decryption attempt with an invalid token."
            )
            raise ValueError(_configured_alert_message("Invalid or corrupted encrypted value.")) from error
        except (AttributeError, TypeError, ValueError) as error:
            self.logger.log_error("DECRYPTION_FAILED", str(error))
            raise ValueError(_configured_error_message("Decryption failed.")) from error

    def encrypt_personal_value(self, data: str) -> str:
        if not self.encrypt_personal_data:
            return data
        return self.encrypt(data)

    def decrypt_personal_value(self, token: str) -> str:
        if not self.encrypt_personal_data:
            return token
        return self.decrypt(token)
