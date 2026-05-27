import os
import bleach
import re

from dotenv import load_dotenv
from pydantic import BaseModel, Field, EmailStr, field_validator

try:
    from .security_logger import SecurityLogger
except ImportError:
    from security_logger import SecurityLogger

load_dotenv()


def _env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)).split("#", 1)[0].strip())
    except ValueError:
        return default


def _configured_security_message(feedback_name: str, message_name: str, default_message: str) -> str:
    if _env_bool(feedback_name) or _env_bool("DISCLOSE_ERROR_DETAILS"):
        return os.getenv(message_name, default_message)

    return os.getenv(
        "GENERIC_ALERT_MESSAGE",
        "An unexpected error occurred. Please contact the administrator."
    )


def _input_validation_message(default_message: str) -> str:
    if _env_bool("ERROR_FEEDBACK") or _env_bool("DISCLOSE_ERROR_DETAILS"):
        return default_message

    return os.getenv(
        "INPUT_VALIDATION_ERROR_MESSAGE",
        "Invalid input. Please check your input and try again."
    )


def _log_security_alert(alert_type: str, alert_message: str):
    SecurityLogger().log_security_alert(alert_type, alert_message)


PASSWORD_MIN_LENGTH = _env_int("PASSWORD_MIN_LENGTH", 8)
PASSWORD_POLICY_VIOLATION = os.getenv(
    "PASSWORD_POLICY_VIOLATION",
    "Your password does not meet the password policy requirements."
)
INPUT_VALIDATION_STRICT = _env_bool("INPUT_VALIDATION_STRICT", True)
SQL_INJECTION_PREVENTION = _env_bool("SQL_INJECTION_PREVENTION", True)
XSS_PREVENTION = _env_bool("XSS_PREVENTION", True)

SQL_INJECTION_PATTERN = re.compile(
    r"(--|/\*|\*/|;|\b(union|select|insert|update|delete|drop|alter|create|exec|execute)\b)",
    re.IGNORECASE
)

# -----------------------------------------------------------------------------------------

# Input validation and sanitisation schemas for user registration, login, and note creation. The RegisterSchema includes validation for email format and password strength, ensuring that passwords meet specific criteria for security. The LoginSchema validates the email format and password length. The NoteSchema validates the title and content of notes, ensuring they are of appropriate length and sanitises the input to prevent XSS attacks by stripping any HTML tags or attributes.

# -----------------------------------------------------------------------------------------

# The RegisterSchema class defines the expected structure for user registration data, including an email field that must be a valid email address and a password field that must be between 8 and 128 characters long. The validate_password_strength method checks that the password contains at least one uppercase letter, one lowercase letter, one digit, and one special character. The LoginSchema class defines the expected structure for user login data, with similar validation for the email and password fields. The NoteSchema class defines the expected structure for note creation data, with a title field that must be between 1 and 100 characters long and a content field that must be between 1 and 2000 characters long. The sanitise_text method is used to clean the title and content fields by removing any HTML tags or attributes to prevent XSS attacks.
class RegisterSchema(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator('password')
    def validate_password_strength(cls, value):
        if len(value) < PASSWORD_MIN_LENGTH:
            _log_security_alert("PASSWORD_POLICY_VIOLATION", "Registration password below minimum length.")
            raise ValueError(_input_validation_message(PASSWORD_POLICY_VIOLATION))
        if _env_bool("PASSWORD_REQUIRE_UPPERCASE", True) and not re.search(r'[A-Z]', value):
            _log_security_alert("PASSWORD_POLICY_VIOLATION", "Registration password missing uppercase character.")
            raise ValueError(_input_validation_message(PASSWORD_POLICY_VIOLATION))
        if _env_bool("PASSWORD_REQUIRE_LOWERCASE", True) and not re.search(r'[a-z]', value):
            _log_security_alert("PASSWORD_POLICY_VIOLATION", "Registration password missing lowercase character.")
            raise ValueError(_input_validation_message(PASSWORD_POLICY_VIOLATION))
        if _env_bool("PASSWORD_REQUIRE_NUMBERS", True) and not re.search(r'[0-9]', value):
            _log_security_alert("PASSWORD_POLICY_VIOLATION", "Registration password missing number.")
            raise ValueError(_input_validation_message(PASSWORD_POLICY_VIOLATION))
        if _env_bool("PASSWORD_REQUIRE_SPECIAL_CHARACTERS", True) and not re.search(r'[!@#$%^&*(),.?":{}|<>]', value):
            _log_security_alert("PASSWORD_POLICY_VIOLATION", "Registration password missing special character.")
            raise ValueError(_input_validation_message(PASSWORD_POLICY_VIOLATION))
        return value
    
# The LoginSchema class defines the expected structure for user login data, with similar validation for the email and password fields. The NoteSchema class defines the expected structure for note creation data, with a title field that must be between 1 and 100 characters long and a content field that must be between 1 and 2000 characters long. The sanitise_text method is used to clean the title and content fields by removing any HTML tags or attributes to prevent XSS attacks.
class LoginSchema(BaseModel):
    email: EmailStr
    password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=128)

# The NoteSchema class defines the expected structure for note creation data, with a title field that must be between 1 and 100 characters long and a content field that must be between 1 and 2000 characters long. The sanitise_text method is used to clean the title and content fields by removing any HTML tags or attributes to prevent XSS attacks.
class NoteSchema(BaseModel):
    title: str = Field(min_length=1, max_length=100)
    content: str = Field(min_length=1, max_length=_env_int("MAX_NOTE_CONTENT_LENGTH", 2000))

    @field_validator("title", "content")
    @classmethod
    def sanitise_text(cls, value):
        if SQL_INJECTION_PREVENTION and SQL_INJECTION_PATTERN.search(value):
            _log_security_alert(
                "SQL_INJECTION_ATTEMPT",
                "Potential SQL injection pattern detected during input validation."
            )
            raise ValueError(_configured_security_message(
                "SQL_INJECTION_FEEDBACK",
                "SQL_INJECTION_ERROR_MESSAGE",
                "Invalid input. Please check your input and try again."
            ))

        if not XSS_PREVENTION:
            return value.strip()

        cleaned_value = bleach.clean(
            value.strip(),
            tags=[],
            attributes={},
            strip=True
        )

        if INPUT_VALIDATION_STRICT and cleaned_value != value.strip():
            _log_security_alert(
                "XSS_ATTEMPT",
                "Potential XSS content detected during input validation."
            )
            raise ValueError(_configured_security_message(
                "XSS_FEEDBACK",
                "XSS_ERROR_MESSAGE",
                "Invalid input. Please check your input and try again."
            ))

        return cleaned_value
