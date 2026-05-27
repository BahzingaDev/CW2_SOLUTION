from functools import wraps
import os
from dotenv import load_dotenv
from flask import jsonify, redirect
from flask_jwt_extended import get_jwt, get_jwt_identity, verify_jwt_in_request

try:
    from .events import SecurityEventHandler, SecurityEventType
except ImportError:
    from events import SecurityEventHandler, SecurityEventType

load_dotenv()

def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() == "true"

# -----------------------------------------------------------------------------------------

# Access control implementation

# -----------------------------------------------------------------------------------------

class AccessControl:
    def __init__(self):
        self.enabled = env_bool("ACCESS_CONTROL", True)
        self.require_auth_for_notes = env_bool("REQUIRE_AUTH_FOR_NOTES", True)
        self.require_owner_for_note_access = env_bool("REQUIRE_OWNER_FOR_NOTE_ACCESS", True)
        self.allow_admin_data_access = env_bool("ALLOW_ADMIN_DATA_ACCESS", False)

        self.error_message = os.getenv(
            "ACCESS_CONTROL_ERROR_MESSAGE",
            "You do not have permission to access this resource."
        )

        self.redirect_url = os.getenv("ACCESS_CONTROL_REDIRECT_URL", "/login")
        self.rules = self._parse_rules(os.getenv("ACCESS_CONTROL_RULES", ""))
        self.events = SecurityEventHandler()

    def require_auth(self):
        def decorator(route):
            @wraps(route)
            def wrapper(*args, **kwargs):
                if not self.enabled:
                    return route(*args, **kwargs)

                try:
                    verify_jwt_in_request()
                except Exception:
                    self._record_access_denied("anonymous", "route", route.__name__, "Authentication required.")
                    return self._deny(self.error_message, 401)
                
                self._record_access_granted(get_jwt_identity(), "route", route.__name__)
                return route(*args, **kwargs)
            
            return wrapper
        return decorator
    
    def require_permission(self, permission: str):
        def decorator(route):
            @wraps(route)
            def wrapper(*args, **kwargs):
                if not self.enabled:
                    return route(*args, **kwargs)

                try:
                    verify_jwt_in_request()
                    claims = get_jwt()
                    role = claims.get("role", "user")
                    user_id = get_jwt_identity()
                except Exception:
                    self._record_access_denied("anonymous", "route", route.__name__, "Authentication required.")
                    return self._deny(self.error_message, 401)
                
                allowed_permissions = self.rules.get(role, [])

                if permission not in allowed_permissions:
                    self._record_access_denied(
                        user_id,
                        "route",
                        route.__name__,
                        f"Missing permission: {permission}"
                    )
                    return self._deny(self.error_message, 403)
                
                self._record_access_granted(user_id, "route", route.__name__)
                return route(*args, **kwargs)
            return wrapper
        return decorator
    
    def require_note_owner(self, get_note_owner_id):
        def decorator(route):
            @wraps(route)
            def wrapper(*args, **kwargs):
                if not self.enabled or not self.require_owner_for_note_access:
                    return route(*args, **kwargs)

                try:
                    verify_jwt_in_request()
                    claims = get_jwt()
                    user_id = get_jwt_identity()
                    role = claims.get("role", "user")
                except Exception:
                    self._record_access_denied("anonymous", "note", kwargs.get("note_id", "unknown"), "Authentication required.")
                    return self._deny(self.error_message, 401)

                if role == "admin" and self.allow_admin_data_access:
                    return route(*args, **kwargs)

                note_owner_id = get_note_owner_id(*args, **kwargs)
                if str(user_id) != str(note_owner_id):
                    self._record_access_denied(
                        user_id,
                        "note",
                        kwargs.get("note_id", "unknown"),
                        "User does not own this note."
                    )
                    return self._deny(self.error_message, 403)
                
                self._record_access_granted(user_id, "note", kwargs.get("note_id", "unknown"))
                return route(*args, **kwargs)
            return wrapper
        return decorator
    
    def _parse_rules(self, config: str) -> dict:
        rules = {}
        for item in config.split(";"):
            item = item.strip()
            if not item or ":" not in item:
                continue

            role, permissions = item.split(":", 1)
            rules[role.strip()] = [perm.strip() for perm in permissions.split(",") if perm.strip()]
        
        return rules
    
    def _deny(self, message: str, status_code: int):
        if env_bool("ERROR_FEEDBACK") or env_bool("DISCLOSE_ERROR_DETAILS"):
            return jsonify({
                "error_type": "ACCESS_DENIED",
                "error_message": message
            }), status_code

        return redirect(self.redirect_url)

    def _record_access_granted(self, user_id: str | None, resource_type: str, resource_id: str):
        self.events.handle_event(
            SecurityEventType.ACCESS_GRANTED,
            user_id=str(user_id or "anonymous"),
            resource_type=resource_type,
            resource_id=str(resource_id),
            success=True,
            message="Access granted."
        )

    def _record_access_denied(self, user_id: str | None, resource_type: str, resource_id: str, message: str):
        self.events.handle_event(
            SecurityEventType.ACCESS_DENIED,
            user_id=str(user_id or "anonymous"),
            resource_type=resource_type,
            resource_id=str(resource_id),
            success=False,
            message=message
        )
