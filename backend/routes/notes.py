from flask import Blueprint, request, jsonify
from flask_jwt_extended import get_jwt_identity
from pydantic import ValidationError

from backend.security.accesscontrol import AccessControl
from backend.security.validation import NoteSchema
from backend.security.encryption import EncryptionService
from backend.security.events import SecurityEventHandler, SecurityEventType
from backend.security.dataminimization import DataMinimization

from backend.data.notes import (
    create_note,
    get_notes_for_user,
    get_note_for_user,
    update_note,
    delete_note,
)

notes_bp = Blueprint("notes", __name__)

access = AccessControl()
events = SecurityEventHandler()
minimizer = DataMinimization()


def encryption_service() -> EncryptionService:
    return EncryptionService()

# -----------------------------------------------------------------------------------------

# Notes routing

# -----------------------------------------------------------------------------------------

@notes_bp.route("/notes", methods=["POST"])
@access.require_auth()
@access.require_permission("write")
def create_note_route():
    user_id = get_jwt_identity()
    try:
        data = NoteSchema(**request.json)
    except ValidationError:
        events.handle_event(
            SecurityEventType.ACCESS_DENIED,
            user_id=str(user_id),
            resource_type="note",
            resource_id="new",
            success=False,
            message="Note creation validation failed.",
        )
        return jsonify({"error": "Invalid note data"}), 400

    minimized_note = minimizer.minimize_record({
        "title": data.title,
        "content": data.content,
    })
    encryption = encryption_service()
    encrypted_content = encryption.encrypt(minimized_note["content"])

    note = create_note(
        user_id=int(user_id),
        title=minimized_note["title"],
        encrypted_content=encrypted_content,
    )

    events.handle_event(
        SecurityEventType.NOTE_CREATED,
        user_id=str(user_id),
        resource_type="note",
        resource_id=str(note.id),
        success=True,
        message="Note created.",
    )

    return jsonify({"id": note.id, "title": note.title}), 201


@notes_bp.route("/notes", methods=["GET"])
@access.require_auth()
@access.require_permission("read")
def list_notes_route():
    user_id = get_jwt_identity()
    notes = get_notes_for_user(int(user_id))
    encryption = encryption_service()

    return jsonify([
        {
            "id": note.id,
            "title": note.title,
            "content": encryption.decrypt(note.content),
        }
        for note in notes
    ]), 200


@notes_bp.route("/notes/<int:note_id>", methods=["GET"])
@access.require_auth()
@access.require_permission("read")
def get_note_route(note_id):
    user_id = get_jwt_identity()
    note = get_note_for_user(note_id, int(user_id))

    if not note:
        events.handle_event(
            SecurityEventType.ACCESS_DENIED,
            user_id=str(user_id),
            resource_type="note",
            resource_id=str(note_id),
            success=False,
            message="Note not found or not owned by user.",
        )
        return jsonify({"error": "Note not found"}), 404

    events.handle_event(
        SecurityEventType.NOTE_VIEWED,
        user_id=str(user_id),
        resource_type="note",
        resource_id=str(note.id),
        success=True,
        message="Note viewed.",
    )

    encryption = encryption_service()

    return jsonify({
        "id": note.id,
        "title": note.title,
        "content": encryption.decrypt(note.content),
    }), 200


@notes_bp.route("/notes/<int:note_id>", methods=["PUT"])
@access.require_auth()
@access.require_permission("write")
def update_note_route(note_id):
    user_id = get_jwt_identity()
    note = get_note_for_user(note_id, int(user_id))

    if not note:
        events.handle_event(
            SecurityEventType.ACCESS_DENIED,
            user_id=str(user_id),
            resource_type="note",
            resource_id=str(note_id),
            success=False,
            message="Note update denied because note was not found or not owned by user.",
        )
        return jsonify({"error": "Note not found"}), 404

    try:
        data = NoteSchema(**request.json)
    except ValidationError:
        events.handle_event(
            SecurityEventType.ACCESS_DENIED,
            user_id=str(user_id),
            resource_type="note",
            resource_id=str(note_id),
            success=False,
            message="Note update validation failed.",
        )
        return jsonify({"error": "Invalid note data"}), 400

    minimized_note = minimizer.minimize_record({
        "title": data.title,
        "content": data.content,
    })
    encryption = encryption_service()
    encrypted_content = encryption.encrypt(minimized_note["content"])

    note = update_note(
        note,
        title=minimized_note["title"],
        encrypted_content=encrypted_content,
    )

    events.handle_event(
        SecurityEventType.NOTE_UPDATED,
        user_id=str(user_id),
        resource_type="note",
        resource_id=str(note.id),
        success=True,
        message="Note updated.",
    )

    return jsonify({"id": note.id, "title": note.title}), 200


@notes_bp.route("/notes/<int:note_id>", methods=["DELETE"])
@access.require_auth()
@access.require_permission("write")
def delete_note_route(note_id):
    user_id = get_jwt_identity()
    note = get_note_for_user(note_id, int(user_id))

    if not note:
        events.handle_event(
            SecurityEventType.ACCESS_DENIED,
            user_id=str(user_id),
            resource_type="note",
            resource_id=str(note_id),
            success=False,
            message="Note deletion denied because note was not found or not owned by user.",
        )
        return jsonify({"error": "Note not found"}), 404

    delete_note(note)

    events.handle_event(
        SecurityEventType.NOTE_DELETED,
        user_id=str(user_id),
        resource_type="note",
        resource_id=str(note_id),
        success=True,
        message="Note deleted.",
    )

    return jsonify({"message": "Note deleted"}), 200
