from flask import Blueprint, jsonify
from flask_jwt_extended import get_jwt_identity

from backend.security.accesscontrol import AccessControl
from backend.security.exportcontrol import ExportControl
from backend.data.notes import get_notes_for_user

export_bp = Blueprint("export", __name__)

access = AccessControl()
export_control = ExportControl()

# -----------------------------------------------------------------------------------------

# Export routing

# -----------------------------------------------------------------------------------------

@export_bp.route("/export/notes", methods=["GET"])
@access.require_auth()
@access.require_permission("read")
def export_notes():
    user_id = get_jwt_identity()
    notes = get_notes_for_user(int(user_id))

    records = [
        {
            "id": note.id,
            "title": note.title,
            "content": note.content,
            "user_id": note.user_id,
        }
        for note in notes
    ]

    try:
        export_records = export_control.prepare_export(
            records,
            user_id=str(user_id),
            resource_type="notes",
            export_id=f"user-{user_id}",
        )
    except PermissionError:
        return jsonify({"error": "Sensitive data export is disabled"}), 403

    return jsonify(export_records), 200
