from datetime import datetime, timezone

from backend.data.models import PasswordHistory, db


def get_password_history_for_user(user_id: int) -> list[PasswordHistory]:
    return PasswordHistory.query.filter_by(user_id=user_id).order_by(
        PasswordHistory.created_at.desc()
    ).all()


def get_password_hashes_for_user(user_id: int) -> list[str]:
    return [
        history.password_hash
        for history in get_password_history_for_user(user_id)
    ]


def add_password_history(user_id: int, password_hash: str) -> PasswordHistory:
    history = PasswordHistory(
        user_id=user_id,
        password_hash=password_hash,
        created_at=datetime.now(timezone.utc),
    )
    db.session.add(history)
    db.session.commit()
    return history
