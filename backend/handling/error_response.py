from dotenv import load_dotenv
import os

from flask import jsonify, redirect

try:
    from ..security.security_logger import SecurityLogger
except ImportError:
    from security_logger import SecurityLogger

load_dotenv()


def _env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"


# Enumeration of error types for consistent error handling across the application
class ErrorType:
    # - Generic errors
    PASSWORD_INVALID = "PASSWORD_INVALID"
    USERNAME_INVALID = "USERNAME_INVALID"
    EMAIL_INVALID = "EMAIL_INVALID"
    USER_ALREADY_EXISTS = "USER_ALREADY_EXISTS"
    NOTE_CREATION_FAILED = "NOTE_CREATION_FAILED"
    NOTE_RETRIEVAL_FAILED = "NOTE_RETRIEVAL_FAILED"

    # - Authentication and authorization errors
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"

    # - Validation errors
    VALIDATION_ERROR = "VALIDATION_ERROR"

    # - Internal server errors
    INTERNAL_SERVER_ERROR = "INTERNAL_SERVER_ERROR"

    # - Database errors
    DATABASE_ERROR = "DATABASE_ERROR"

    # - External service errors
    EXTERNAL_SERVICE_ERROR = "EXTERNAL_SERVICE_ERROR"

    # - Rate limiting errors
    RATE_LIMIT_EXCEEDED = "RATE_LIMIT_EXCEEDED"

    # - Session errors
    SESSION_EXPIRED = "SESSION_EXPIRED"
    INVALID_SESSION = "INVALID_SESSION"

    # - Input errors
    INVALID_INPUT = "INVALID_INPUT"

    # - Not found errors
    NOT_FOUND = "NOT_FOUND"

    # - Conflict errors
    CONFLICT = "CONFLICT"

    # - Timeout errors
    TIMEOUT = "TIMEOUT"


# -----------------------------------------------------------------------------------------

# Error response handling

# -----------------------------------------------------------------------------------------

# Obtains user-facing error handling responses based on environment variables and error type
class ErrorResponse:
    def __init__(self, error_type: str, error_message: str, status_code: int = 400):
        self.disclose_error_details = _env_bool("DISCLOSE_ERROR_DETAILS")
        self.error_feedback = _env_bool("ERROR_FEEDBACK")
        self.error_redirect_url = os.getenv("ERROR_REDIRECT_URL", "/error")
        self.generic_error_message = os.getenv(
            "GENERIC_ERROR_MESSAGE",
            "An internal error occurred. Please contact the administrator."
        )
        self.error_type = error_type
        self.original_error_message = error_message
        self.status_code = status_code
        self.logger = SecurityLogger()
        self.error_message = (
            error_message
            if self.error_feedback or self.disclose_error_details
            else self.generic_error_message
        )

    def to_dict(self):
        return {
            "error_type": self.error_type,
            "error_message": self.error_message
        }
    
    def to_response(self):
        self.log_error()

        if not self.error_feedback and not self.disclose_error_details and self.error_redirect_url:
            return redirect(self.error_redirect_url)

        return jsonify(self.to_dict()), self.status_code
        
    def log_error(self):
        self.logger.log_error(self.error_type, self.original_error_message)
            
        
