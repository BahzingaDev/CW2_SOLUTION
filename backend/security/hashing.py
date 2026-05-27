import os

import bcrypt
from dotenv import load_dotenv

try:
    from .security_logger import SecurityLogger
except ImportError:
    from security_logger import SecurityLogger

load_dotenv()

# -----------------------------------------------------------------------------------------

# Password hashing

# -----------------------------------------------------------------------------------------

def _env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)).split("#", 1)[0].strip())
    except ValueError:
        return default


def _configured_error_message(error_message: str) -> str:
    if _env_bool("ERROR_FEEDBACK") or _env_bool("DISCLOSE_ERROR_DETAILS"):
        return error_message

    return os.getenv(
        "GENERIC_ERROR_MESSAGE",
        "An internal error occurred. Please contact the administrator."
    )


# The PasswordHash class provides methods for hashing and verifying passwords using bcrypt. The hash method takes a plaintext password, generates a salt, and returns the hashed password as a string. If hashing fails due to an invalid input type or value, it logs the error and raises a ValueError with a configured error message. The verify method takes a plaintext password and a hashed password, checks if they match, and returns True or False accordingly. If verification fails due to an invalid hash format, it logs a security alert and returns False. If verification fails due to an invalid input type or value, it logs the error and raises a ValueError with a configured error message.
class PasswordHash:
    def __init__(self, rounds: int | None = None):
        self.hash_passwords = _env_bool("HASH_PASSWORDS", True)
        self.hash_security_tokens = _env_bool("HASH_SECURITY_TOKENS", True)
        self.rounds = rounds if rounds is not None else _env_int("PASSWORD_HASH_ROUNDS", 12)
        self.logger = SecurityLogger()

    # The hash method takes a plaintext password, generates a salt, and returns the hashed password as a string. If hashing fails due to an invalid input type or value, it logs the error and raises a ValueError with a configured error message. The verify method takes a plaintext password and a hashed password, checks if they match, and returns True or False accordingly. If verification fails due to an invalid hash format, it logs a security alert and returns False. If verification fails due to an invalid input type or value, it logs the error and raises a ValueError with a configured error message.
    def hash(self, password: str) -> str:
        if not self.hash_passwords:
            self.logger.log_security_alert(
                "PASSWORD_HASHING_DISABLED",
                "Password hashing is disabled by configuration."
            )
            raise ValueError(_configured_error_message("Password hashing is disabled."))

        try:
            password_bytes = password.encode('utf-8')
            salt = bcrypt.gensalt(rounds=self.rounds)
            hashed = bcrypt.hashpw(password_bytes, salt)
            return hashed.decode('utf-8')
        except (AttributeError, TypeError, ValueError) as error:
            self.logger.log_error("PASSWORD_HASH_FAILED", str(error))
            raise ValueError(_configured_error_message("Password hashing failed.")) from error

    def hash_security_token(self, token: str) -> str:
        if not self.hash_security_tokens:
            self.logger.log_security_alert(
                "SECURITY_TOKEN_HASHING_DISABLED",
                "Security token hashing is disabled by configuration."
            )
            raise ValueError(_configured_error_message("Security token hashing is disabled."))

        return self.hash(token)
    
    # The verify method takes a plaintext password and a hashed password, checks if they match, and returns True or False accordingly. If verification fails due to an invalid hash format, it logs a security alert and returns False. If verification fails due to an invalid input type or value, it logs the error and raises a ValueError with a configured error message.
    def verify(self, password: str, hashed: str) -> bool:
        try:
            password_bytes = password.encode('utf-8')
            hashed_bytes = hashed.encode('utf-8')
            return bcrypt.checkpw(password_bytes, hashed_bytes)
        except ValueError as error:
            self.logger.log_security_alert(
                "INVALID_PASSWORD_HASH",
                "Password verification failed because the stored hash was invalid."
            )
            self.logger.log_error("PASSWORD_VERIFY_FAILED", str(error))
            return False
        except (AttributeError, TypeError) as error:
            self.logger.log_error("PASSWORD_VERIFY_FAILED", str(error))
            raise ValueError(_configured_error_message("Password verification failed.")) from error
