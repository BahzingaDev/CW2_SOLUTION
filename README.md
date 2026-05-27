# Secure Notes

A secure notes web application built with Flask, Flask-SQLAlchemy, JWT authentication, and a Vite + Bootstrap 5 frontend.

## Features

- Account registration and login
- Password hashing with bcrypt
- JWT-protected note routes
- Role-based access control
- Per-user note ownership checks
- Account lockout after repeated failed logins
- Input validation with Pydantic
- SQL injection and XSS detection
- Fernet encryption for note content
- Security headers
- Rate limiting
- Audit, error, and security-alert logs
- Password change
- Demo MFA enrollment and verification
- Sensitive export blocking

## Local Setup

Create and activate a Python virtual environment, then install backend dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Install frontend dependencies:

```powershell
cd frontend
npm install
cd ..
```

Create local environment config:

```powershell
Copy-Item .env.example .env
```

Generate a Fernet key and place it in `.env` as `ENCRYPTION_KEY`:

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Run the backend:

```powershell
python -m backend.app
```

Run the frontend in another terminal:

```powershell
cd frontend
npm run dev
```

Open:

```text
http://127.0.0.1:5173/
```

## Logs

Local logs are written to:

```text
backend/logs/app_errors.log
backend/logs/app_security_alerts.log
backend/logs/audit.log
```

These files are ignored by Git.

## GitHub Actions

The CI workflow installs Python and Node dependencies, compiles backend Python files, builds the Vite frontend, and runs a Flask app smoke check.

