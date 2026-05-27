from flask import Blueprint, request, jsonify
from flask_jwt_extended import create_access_token, get_jwt_identity
from flask_jwt_extended import jwt_required
from pydantic import ValidationError

from backend.security.validation import RegisterSchema, LoginSchema
from backend.security.hashing import PasswordHash
from backend.security.accountlockout import AccountLockoutManager
from backend.security.events import SecurityEventHandler, SecurityEventType
from backend.security.mfa import MFAService
from backend.security.passwordhistory import PasswordHistory

from backend.data.users import (
    create_user,
    get_user_by_email,
    get_user_by_id,
    user_exists_by_email,
    record_failed_login_attempt,
    clear_failed_login_attempts,
    is_account_locked,
    update_mfa_settings,
    update_user_password,
)
from backend.data.password_history import (
    add_password_history,
    get_password_hashes_for_user,
)

auth_bp = Blueprint("auth", __name__)

hasher = PasswordHash()
lockout_manager = AccountLockoutManager()
events = SecurityEventHandler()
mfa_service = MFAService()
password_history = PasswordHistory(hasher)

# -----------------------------------------------------------------------------------------

# Authentication routing

# -----------------------------------------------------------------------------------------

@auth_bp.route("/register", methods=["POST"])
def register():
    try:
        data = RegisterSchema(**request.get_json())
    except ValidationError:
        events.handle_event(
            event_type=SecurityEventType.SECURITY_ALERT,
            resource_type="user",
            resource_id="registration",
            success=False,
            message="Registration validation failed."
        )
        return jsonify({"message": "Invalid registration details"}), 400

    if user_exists_by_email(data.email):
        events.handle_event(
            event_type=SecurityEventType.SECURITY_ALERT,
            resource_type="user",
            resource_id=data.email,
            success=False,
            message="Registration attempted with an existing email."
        )
        return jsonify({"message": "Email already registered"}), 400
    
    password_hash = hasher.hash(data.password)
    user = create_user(email=data.email, password_hash=password_hash)

    events.handle_event(
        event_type=SecurityEventType.ACCESS_GRANTED,
        user_id=str(user.id),
        resource_type="user",
        resource_id=str(user.id),
        success=True,
        message="User registered successfully"
    )

    return jsonify({"message": "User registered successfully"}), 201

@auth_bp.route("/login", methods=["POST"])
def login():
    try:
        data = LoginSchema(**request.get_json())
    except ValidationError:
        events.handle_event(
            event_type=SecurityEventType.LOGIN_FAILED,
            resource_type="user",
            resource_id="login",
            success=False,
            message="Login validation failed."
        )
        return jsonify({"message": "Invalid email or password"}), 401

    user = get_user_by_email(data.email)

    if not user:
        events.handle_event(
            event_type=SecurityEventType.LOGIN_FAILED,
            user_id=None,
            resource_type="user",
            resource_id=data.email,
            success=False,
            message="Login failed - email not found"
        )
        return jsonify({"message": "Invalid email or password"}), 401
    
    if is_account_locked(user):
        events.handle_event(
            event_type=SecurityEventType.ACCOUNT_LOCKED,
            user_id=str(user.id),
            resource_type="user",
            resource_id=str(user.id),
            success=False,
            message="Login failed - account locked"
        )
        locked_until = user.account_locked_until.isoformat() if user.account_locked_until else None
        return jsonify({
            "message": lockout_manager.get_lockout_message(),
            "locked_until": locked_until,
        }), 403
    
    if not hasher.verify(data.password, user.password_hash):
        record_failed_login_attempt(
            user=user,
            lockout_threshold=lockout_manager.threshold,
            lockout_duration_minutes=lockout_manager.duration_minutes
        )

        events.handle_event(
            event_type=SecurityEventType.LOGIN_FAILED,
            user_id=str(user.id),
            resource_type="user",
            resource_id=str(user.id),
            success=False,
            message="Login failed - incorrect password"
        )

        return jsonify({"message": "Invalid email or password"}), 401
    
    lockout_manager.clear_failed_attempts(user.id)
    clear_failed_login_attempts(user)

    token = create_access_token(
        identity=str(user.id),
        additional_claims={"role": user.role}
    )

    events.handle_event(
        event_type=SecurityEventType.LOGIN_SUCCESS,
        user_id=str(user.id),
        resource_type="user",
        resource_id=str(user.id),
        success=True,
        message="Login successful"
    )

    return jsonify({"token": token}), 200


@auth_bp.route("/password", methods=["PUT"])
@jwt_required()
def change_password():
    user_id = int(get_jwt_identity())
    user = get_user_by_id(user_id)
    payload = request.get_json() or {}
    current_password = payload.get("current_password", "")
    new_password = payload.get("new_password", "")

    if not user or not hasher.verify(current_password, user.password_hash):
        events.handle_event(
            event_type=SecurityEventType.SECURITY_ALERT,
            user_id=str(user_id),
            resource_type="password",
            resource_id="change",
            success=False,
            message="Password change failed because the current password was invalid."
        )
        return jsonify({"message": "Current password is incorrect"}), 400

    try:
        RegisterSchema(email=user.email, password=new_password)
    except ValidationError:
        return jsonify({"message": "New password does not meet the password policy"}), 400

    previous_hashes = get_password_hashes_for_user(user_id)
    if password_history.check_reuse(str(user_id), new_password, previous_hashes):
        return jsonify({"message": "You cannot reuse a previous password"}), 400

    if password_history.should_store_history():
        add_password_history(user_id, user.password_hash)

    update_user_password(user, hasher.hash(new_password))
    events.handle_event(
        event_type=SecurityEventType.PASSWORD_CHANGED,
        user_id=str(user_id),
        resource_type="password",
        resource_id="change",
        success=True,
        message="Password changed."
    )
    return jsonify({"message": "Password changed"}), 200


@auth_bp.route("/mfa/enroll", methods=["POST"])
@jwt_required()
def enroll_mfa():
    user_id = int(get_jwt_identity())
    user = get_user_by_id(user_id)
    payload = request.get_json() or {}
    method = payload.get("method", "authenticator_app")

    if not user:
        return jsonify({"message": "User not found"}), 404

    if not mfa_service.is_method_allowed(method):
        return jsonify({"message": "MFA method is not allowed"}), 400

    secret = mfa_service.generate_totp_secret()
    update_mfa_settings(user, True, method, secret)
    mfa_service.record_enrollment(str(user.id), method)

    return jsonify({
        "message": "MFA enrolled",
        "method": method,
        "secret": secret,
        "current_code": mfa_service.generate_totp_code(secret),
    }), 200


@auth_bp.route("/mfa/verify", methods=["POST"])
@jwt_required()
def verify_mfa():
    user_id = int(get_jwt_identity())
    user = get_user_by_id(user_id)
    payload = request.get_json() or {}
    code = payload.get("code", "")

    if not user or not user.mfa_enabled or not user.mfa_secret:
        return jsonify({"message": "MFA is not enrolled"}), 400

    if not mfa_service.verify_totp_code(user.mfa_secret, code, str(user.id)):
        return jsonify({"message": "Invalid MFA code"}), 400

    return jsonify({"message": "MFA verified"}), 200
