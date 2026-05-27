import os
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, send_from_directory
from flask_jwt_extended import JWTManager

from backend.data.models import db
from backend.routes.auth import auth_bp
from backend.routes.export import export_bp
from backend.routes.notes import notes_bp
from backend.security.headers import SecurityHeaders
from backend.security.ratelimit import RateLimitSecurity
from backend.security.sessionsecurity import SessionSecurity

load_dotenv()


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(_app_config())

    db.init_app(app)
    JWTManager(app)

    SessionSecurity().init_app(app)
    SecurityHeaders().init_app(app)
    RateLimitSecurity(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(notes_bp)
    app.register_blueprint(export_bp)

    @app.get("/health")
    def health_check():
        return jsonify({"status": "ok"}), 200

    @app.get("/")
    def frontend_index():
        frontend_path = _frontend_dist_path()
        if frontend_path.exists():
            return send_from_directory(frontend_path, "index.html")
        return send_from_directory(_frontend_path(), "index.html")

    @app.get("/assets/<path:filename>")
    def frontend_dist_assets(filename):
        return send_from_directory(_frontend_dist_path() / "assets", filename)

    @app.get("/frontend/<path:filename>")
    def frontend_assets(filename):
        return send_from_directory(_frontend_path(), filename)

    with app.app_context():
        db.create_all()

    return app


def _app_config() -> dict:
    instance_path = Path(__file__).resolve().parent / "instance"
    instance_path.mkdir(exist_ok=True)
    database_uri = _database_uri(instance_path)

    return {
        "SECRET_KEY": os.getenv("SECRET_KEY", "dev-secret-change-me"),
        "JWT_SECRET_KEY": os.getenv("JWT_SECRET_KEY", "dev-jwt-secret-change-me"),
        "SQLALCHEMY_DATABASE_URI": database_uri,
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
    }


def _database_uri(instance_path: Path) -> str:
    configured_uri = os.getenv("SQLALCHEMY_DATABASE_URI")

    if not configured_uri:
        return f"sqlite:///{instance_path / 'secure_notes.db'}"

    if configured_uri.startswith("sqlite:///") and not configured_uri.startswith("sqlite:////"):
        relative_path = configured_uri.replace("sqlite:///", "", 1)
        database_path = Path(relative_path)
        if not database_path.is_absolute():
            database_path = Path.cwd() / database_path
        database_path.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{database_path}"

    return configured_uri


def _frontend_path() -> Path:
    return Path(__file__).resolve().parent.parent / "frontend"


def _frontend_dist_path() -> Path:
    return _frontend_path() / "dist"


app = create_app()


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")
