from backend.data.models import db, User
from datetime import datetime, timedelta, timezone

# -----------------------------------------------------------------------------------------

# User account helpers implementation

# -----------------------------------------------------------------------------------------


# Check if user exists by email or ID, and retrieve user by email or ID
def get_user_by_email(email: str) -> User:
    return User.query.filter_by(email=email).first()

def get_user_by_id(user_id: int) -> User:
    return User.query.get(user_id)

def user_exists_by_email(email: str) -> bool:
    return User.query.filter_by(email=email).first() is not None

def user_exists_by_id(user_id: int) -> bool:
    return User.query.get(user_id) is not None


# Create a new user with email, password hash, and role (default "user")
def create_user(email: str, password_hash: str, role: str = "user", username: str | None = None) -> User:
    user = User(
        username=username or email.split("@", 1)[0],
        email=email,
        password_hash=password_hash,
        role=role,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )

    db.session.add(user)
    db.session.commit()

    return user


# Update user's password hash and updated_at timestamp
def update_user_password(user: User, new_password_hash: str) -> User:
    user.password_hash = new_password_hash
    user.updated_at = datetime.now(timezone.utc)

    db.session.commit()

    return user


# Update failed login attempts and account lockout status
def record_failed_login_attempt(user: User, lockout_threshold: int, lockout_duration_minutes: int) -> User:
    user.failed_login_attempts += 1

    if user.failed_login_attempts >= lockout_threshold:
        user.account_locked_until = datetime.now(timezone.utc) + timedelta(minutes=lockout_duration_minutes)

    db.session.commit()
    return user


# Clear failed login attempts and unlock account
def clear_failed_login_attempts(user: User) -> User:
    user.failed_login_attempts = 0
    user.account_locked_until = None

    db.session.commit()
    return user


# Check if account is currently locked
def is_account_locked(user: User) -> bool:
    locked_until = _as_utc(user.account_locked_until)

    if locked_until and datetime.now(timezone.utc) < locked_until:
        return True

    if locked_until:
        clear_failed_login_attempts(user)

    return False


def _as_utc(value):
    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


# Enable or disable MFA for a user
def update_mfa_settings(
    user: User,
    enabled: bool,
    method: str | None = None,
    secret: str | None = None,
) -> User:
    user.mfa_enabled = enabled
    user.mfa_method = method
    user.mfa_secret = secret
    user.updated_at = datetime.now(timezone.utc)

    db.session.commit()

    return user


# Update user role
def update_user_role(user: User, role: str) -> User:
    user.role = role
    user.updated_at = datetime.now(timezone.utc)

    db.session.commit()

    return user


# Delete user account
def delete_user(user: User) -> None:
    db.session.delete(user)
    db.session.commit()
