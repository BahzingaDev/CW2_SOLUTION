from backend.data.models import db, Note
from datetime import datetime, timezone

# -----------------------------------------------------------------------------------------

# Notes  helpers implementation

# -----------------------------------------------------------------------------------------

def create_note(user_id: int, title: str, encrypted_content: str):
    from backend.data.models import Note

    note = Note(
        title=title,
        content=encrypted_content,
        user_id=user_id,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )

    db.session.add(note)
    db.session.commit()

    return note


def get_note_by_id(note_id: int):
    from backend.data.models import Note

    return Note.query.get(note_id)
    


def get_notes_for_user(user_id: int):
    from backend.data.models import Note

    return Note.query.filter_by(user_id=user_id).all()


def get_note_for_user(note_id: int, user_id: int):
    from backend.data.models import Note

    return Note.query.filter_by(id=note_id, user_id=user_id).first()


def update_note(note: Note, title: str | None = None, encrypted_content: str | None = None) -> Note:
    if title is not None:
        note.title = title

    if encrypted_content is not None:
        note.content = encrypted_content

    note.updated_at = datetime.now(timezone.utc)

    db.session.commit()

    return note


def delete_note(note: Note):
    db.session.delete(note)
    db.session.commit()


def delete_notes_older_than(cutoff_datetime) -> int:
    deleted_count = Note.query.filter(
        Note.created_at < cutoff_datetime
    ).delete()

    db.session.commit()

    return deleted_count
