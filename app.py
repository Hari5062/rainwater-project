from __future__ import annotations

import hashlib
import hmac
import base64
import binascii
import html
import io
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import unicodedata
import urllib.error
import urllib.request
from contextlib import contextmanager, asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field


ROOT = Path(__file__).resolve().parent
HTML_PATH = ROOT / "index.html"
if not HTML_PATH.exists():
    HTML_PATH = ROOT / "Rainwater Harvesting Feasibility & Awareness Tool.html"

SESSION_COOKIE = "rainwise_session"
CSRF_COOKIE = "rainwise_csrf"
SESSION_DAYS = 14
PASSWORD_ITERATIONS = 310_000
MAX_JSON_BYTES = 12_000_000
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
LOGIN_LOCK = threading.Lock()
LOGIN_FAILURES: dict[str, list[datetime]] = {}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def timestamp(value: datetime | None = None) -> str:
    return (value or utc_now()).isoformat(timespec="seconds")


def token_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def password_hash(password: str, salt: bytes | None = None) -> str:
    actual_salt = salt or secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), actual_salt, PASSWORD_ITERATIONS
    )
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${actual_salt.hex()}${derived.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, rounds, salt_hex, digest_hex = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        derived = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds)
        )
        return hmac.compare_digest(derived.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


class Database:
    def __init__(self) -> None:
        self.url = os.getenv("DATABASE_URL", "").strip()
        self.sqlite_path = os.getenv("RAINWISE_DB_PATH", str(ROOT / "rainwise.db"))
        self.is_postgres = self.url.startswith(("postgres://", "postgresql://"))

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self.is_postgres:
            import psycopg
            from psycopg.rows import dict_row

            conn = psycopg.connect(self.url, row_factory=dict_row)
        else:
            conn = sqlite3.connect(self.sqlite_path, timeout=10)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 10000")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def execute(self, conn: Any, query: str, params: tuple[Any, ...] = ()) -> Any:
        if self.is_postgres:
            query = query.replace("?", "%s")
        return conn.execute(query, params)

    def initialize(self) -> None:
        statements = [
            """CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
                display_name TEXT NOT NULL DEFAULT '', locale TEXT NOT NULL DEFAULT 'en',
                preferences TEXT NOT NULL DEFAULT '{}', role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                disabled_at TEXT
            )""",
            """CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                csrf_hash TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS calculation_history (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
                inputs TEXT NOT NULL, results TEXT NOT NULL, created_at TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS maintenance_reminders (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
                title TEXT NOT NULL, due_date TEXT NOT NULL, completed_at TEXT,
                created_at TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS login_attempts (
                id TEXT PRIMARY KEY, subject_hash TEXT NOT NULL, attempted_at TEXT NOT NULL,
                succeeded INTEGER NOT NULL DEFAULT 0
            )""",
            """CREATE TABLE IF NOT EXISTS admin_audit (
                id TEXT PRIMARY KEY, actor_id TEXT NOT NULL REFERENCES users(id),
                action TEXT NOT NULL, target_id TEXT, created_at TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS ai_requests (
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                task TEXT NOT NULL, created_at TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS platform_settings (
                key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id)",
            "CREATE INDEX IF NOT EXISTS projects_user_idx ON projects(user_id, updated_at)",
            "CREATE INDEX IF NOT EXISTS history_user_idx ON calculation_history(user_id, created_at)",
            "CREATE INDEX IF NOT EXISTS reminders_user_idx ON maintenance_reminders(user_id, due_date)",
            "CREATE INDEX IF NOT EXISTS login_subject_idx ON login_attempts(subject_hash, attempted_at)",
            "CREATE INDEX IF NOT EXISTS ai_user_idx ON ai_requests(user_id, task, created_at)",
            "CREATE UNIQUE INDEX IF NOT EXISTS one_admin_idx ON users(role) WHERE role = 'admin'",
        ]
        with self.connection() as conn:
            for statement in statements:
                self.execute(conn, statement)


db = Database()


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.initialize()
    yield


app = FastAPI(title="RainWise API", version="1.0.0", lifespan=lifespan)


def set_session_cookies(response: Response, session_token: str, csrf_token: str) -> None:
    secure = os.getenv("COOKIE_SECURE", "true").lower() not in {"0", "false", "no"}
    response.set_cookie(
        SESSION_COOKIE,
        session_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        max_age=SESSION_DAYS * 24 * 60 * 60,
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf_token,
        httponly=False,
        secure=secure,
        samesite="lax",
        max_age=SESSION_DAYS * 24 * 60 * 60,
        path="/",
    )


def clear_session_cookies(response: Response) -> None:
    secure = os.getenv("COOKIE_SECURE", "true").lower() not in {"0", "false", "no"}
    response.delete_cookie(SESSION_COOKIE, path="/", secure=secure, httponly=True, samesite="lax")
    response.delete_cookie(CSRF_COOKIE, path="/", secure=secure, httponly=False, samesite="lax")


@app.middleware("http")
async def secure_requests(request: Request, call_next):
    length = request.headers.get("content-length")
    limit = MAX_JSON_BYTES if request.url.path == "/api/roof/analyze" else 1_000_000
    if length and length.isdigit() and int(length) > limit:
        return JSONResponse({"detail": "Request body exceeds the upload limit."}, status_code=413)

    if request.url.path.startswith("/api/") and request.method in UNSAFE_METHODS:
        origin = request.headers.get("origin")
        host = request.headers.get("host")
        if origin and host:
            from urllib.parse import urlsplit

            if urlsplit(origin).netloc.lower() != host.lower():
                return JSONResponse({"detail": "Cross-origin requests are not allowed."}, status_code=403)
        cookie_token = request.cookies.get(CSRF_COOKIE, "")
        header_token = request.headers.get("x-csrf-token", "")
        if not cookie_token or not header_token or not hmac.compare_digest(cookie_token, header_token):
            return JSONResponse({"detail": "CSRF token is missing or invalid. Refresh and retry."}, status_code=403)

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(self)")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


class Credentials(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=12, max_length=256)
    email: str | None = Field(default=None, max_length=320)


class ProfileUpdate(BaseModel):
    display_name: str | None = Field(default=None, max_length=80)
    locale: str | None = Field(default=None, pattern=r"^(en|kn)$")
    preferences: dict[str, Any] | None = None


class ProjectInput(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    data: dict[str, Any]


class CalculationInput(BaseModel):
    project_id: str | None = None
    inputs: dict[str, Any]
    results: dict[str, Any]


class ReminderInput(BaseModel):
    project_id: str | None = None
    title: str = Field(min_length=1, max_length=160)
    due_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")


class ReminderUpdate(BaseModel):
    completed: bool


class AdminBootstrap(BaseModel):
    token: str = Field(min_length=16, max_length=512)


class UserStatusUpdate(BaseModel):
    disabled: bool


class EducationItem(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(min_length=1, max_length=2000)


class PlatformConfigUpdate(BaseModel):
    rainfall_mm: dict[str, float]
    cost_rates: dict[str, float]
    educational_content: list[EducationItem] = Field(max_length=10)


class AssistantInput(BaseModel):
    message: str = Field(min_length=1, max_length=2500)
    locale: str = Field(default="en", pattern=r"^(en|kn)$")
    project_summary: dict[str, Any] | None = None


class RoofScanInput(BaseModel):
    image_data: str = Field(min_length=100, max_length=11_200_100)
    locale: str = Field(default="en", pattern=r"^(en|kn)$")


class ReportInput(BaseModel):
    title: str = Field(default="RainWise feasibility report", max_length=120)
    project_name: str | None = Field(default=None, max_length=100)
    inputs: dict[str, Any]
    results: dict[str, Any]


def get_db() -> Database:
    return db


def default_platform_config() -> dict[str, Any]:
    return {
        "rainfall_mm": {
            "Arsikere": 650,
            "Bengaluru": 970,
            "Mysuru": 785,
            "Hubballi": 840,
            "Mangaluru": 3500,
            "Chennai": 1400,
            "Mumbai": 2400,
            "Delhi": 790,
            "Hyderabad": 800,
        },
        "cost_rates": {
            "tank_per_litre": 8,
            "filter_base": 5000,
            "filter_per_100m2": 500,
            "pipes_per_m2": 80,
            "civil_base": 12000,
            "civil_overflow_step": 1500,
            "labour_fraction": 0.25,
            "annual_maintenance_fraction": 0.04,
        },
        "educational_content": [],
    }


def read_platform_config() -> dict[str, Any]:
    config = default_platform_config()
    with db.connection() as conn:
        row = db.execute(conn, "SELECT value FROM platform_settings WHERE key = ?", ("platform_config",)).fetchone()
    if row:
        saved = json.loads(row["value"])
        config.update(saved)
    return config


def current_user(request: Request, database: Database = Depends(get_db)) -> dict[str, Any]:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    now = timestamp()
    with database.connection() as conn:
        row = database.execute(
            conn,
            """SELECT u.id, u.username, u.email, u.display_name, u.locale, u.preferences, u.role,
                      u.disabled_at, s.csrf_hash, s.token_hash
               FROM sessions s JOIN users u ON u.id = s.user_id
               WHERE s.token_hash = ? AND s.expires_at > ?""",
            (token_digest(token), now),
        ).fetchone()
        if not row or row["disabled_at"]:
            raise HTTPException(status_code=401, detail="Session expired. Sign in again.")
        if request.method in UNSAFE_METHODS:
            supplied = request.headers.get("x-csrf-token", "")
            if not supplied or not hmac.compare_digest(token_digest(supplied), row["csrf_hash"]):
                raise HTTPException(status_code=403, detail="CSRF token does not match your session.")
        return dict(row)


def admin_user(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Administrator access is required.")
    return user


def check_password_policy(password: str) -> None:
    if len(password) < 12:
        raise HTTPException(status_code=422, detail="Use a password with at least 12 characters.")
    if password.strip() != password:
        raise HTTPException(status_code=422, detail="Password cannot start or end with whitespace.")


def _failure_subject(username: str, request: Request) -> str:
    ip = request.client.host if request.client else "unknown"
    return token_digest(f"{username.casefold()}|{ip}")


def check_login_rate(subject: str, database: Database) -> None:
    cutoff = timestamp(utc_now() - timedelta(minutes=15))
    with database.connection() as conn:
        database.execute(conn, "DELETE FROM login_attempts WHERE attempted_at < ?", (cutoff,))
        row = database.execute(
            conn,
            "SELECT COUNT(*) AS failures FROM login_attempts WHERE subject_hash = ? AND succeeded = 0 AND attempted_at >= ?",
            (subject, cutoff),
        ).fetchone()
    if row and row["failures"] >= 10:
        raise HTTPException(status_code=429, detail="Too many sign-in attempts. Try again in 15 minutes.")


def record_login(subject: str, succeeded: bool, database: Database) -> None:
    with database.connection() as conn:
        database.execute(
            conn,
            "INSERT INTO login_attempts (id, subject_hash, attempted_at, succeeded) VALUES (?, ?, ?, ?)",
            (str(uuid4()), subject, timestamp(), int(succeeded)),
        )


def create_session(response: Response, user_id: str, database: Database) -> str:
    token = secrets.token_urlsafe(40)
    csrf = secrets.token_urlsafe(32)
    now = utc_now()
    with database.connection() as conn:
        database.execute(
            conn,
            "INSERT INTO sessions (token_hash, user_id, csrf_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
            (
                token_digest(token),
                user_id,
                token_digest(csrf),
                timestamp(now + timedelta(days=SESSION_DAYS)),
                timestamp(now),
            ),
        )
    set_session_cookies(response, token, csrf)
    return csrf


def user_payload(row: dict[str, Any]) -> dict[str, Any]:
    try:
        preferences = json.loads(row["preferences"])
    except (TypeError, json.JSONDecodeError):
        preferences = {}
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "display_name": row["display_name"],
        "locale": row["locale"],
        "preferences": preferences,
        "role": row["role"],
        "created_at": row.get("created_at"),
    }


def project_payload(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "data": json.loads(row["data"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def ensure_owned_project(project_id: str | None, user_id: str, database: Database) -> None:
    if project_id is None:
        return
    with database.connection() as conn:
        found = database.execute(
            conn, "SELECT id FROM projects WHERE id = ? AND user_id = ?", (project_id, user_id)
        ).fetchone()
    if not found:
        raise HTTPException(status_code=404, detail="Project not found.")


def enforce_ai_limit(user_id: str, task: str, limit: int) -> None:
    cutoff = timestamp(utc_now() - timedelta(hours=1))
    with db.connection() as conn:
        count = db.execute(
            conn,
            "SELECT COUNT(*) AS n FROM ai_requests WHERE user_id = ? AND task = ? AND created_at >= ?",
            (user_id, task, cutoff),
        ).fetchone()["n"]
        if count >= limit:
            raise HTTPException(status_code=429, detail=f"AI {task} limit reached. Try again in an hour.")
        db.execute(
            conn,
            "INSERT INTO ai_requests (id, user_id, task, created_at) VALUES (?, ?, ?, ?)",
            (str(uuid4()), user_id, task, timestamp()),
        )


@app.get("/")
def home():
    if not HTML_PATH.is_file():
        raise HTTPException(status_code=500, detail="The RainWise website file is missing.")
    return FileResponse(HTML_PATH, media_type="text/html")


@app.get("/api/health")
def health():
    try:
        with db.connection() as conn:
            db.execute(conn, "SELECT 1")
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Database is unavailable.") from exc
    return {"ok": True, "service": "rainwise"}


@app.get("/api/config")
def public_config():
    return read_platform_config()


@app.get("/api/csrf")
def get_csrf(request: Request, response: Response):
    session_token = request.cookies.get(SESSION_COOKIE)
    csrf = secrets.token_urlsafe(32)
    if session_token:
        with db.connection() as conn:
            changed = db.execute(
                conn,
                "UPDATE sessions SET csrf_hash = ? WHERE token_hash = ? AND expires_at > ?",
                (token_digest(csrf), token_digest(session_token), timestamp()),
            ).rowcount
        if changed:
            response.set_cookie(
                CSRF_COOKIE,
                csrf,
                httponly=False,
                secure=os.getenv("COOKIE_SECURE", "true").lower() not in {"0", "false", "no"},
                samesite="lax",
                max_age=SESSION_DAYS * 24 * 60 * 60,
                path="/",
            )
            return {"csrf_token": csrf}
    response.set_cookie(
        CSRF_COOKIE,
        csrf,
        httponly=False,
        secure=os.getenv("COOKIE_SECURE", "true").lower() not in {"0", "false", "no"},
        samesite="lax",
        max_age=3600,
        path="/",
    )
    return {"csrf_token": csrf}


@app.post("/api/auth/register", status_code=201)
def register(payload: Credentials, response: Response):
    username = payload.username.strip().casefold()
    email = (payload.email or "").strip().casefold()
    if not USERNAME_RE.fullmatch(username):
        raise HTTPException(status_code=422, detail="Username must be 3–32 letters, numbers, dots, dashes, or underscores.")
    if not email or not EMAIL_RE.fullmatch(email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    check_password_policy(payload.password)
    user_id = str(uuid4())
    now = timestamp()
    try:
        with db.connection() as conn:
            db.execute(
                conn,
                """INSERT INTO users (id, username, email, password_hash, display_name, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (user_id, username, email, password_hash(payload.password), username, now, now),
            )
    except Exception as exc:
        if "unique" in str(exc).casefold() or "duplicate" in str(exc).casefold():
            raise HTTPException(status_code=409, detail="That username or email is already registered.") from exc
        raise
    csrf_token = create_session(response, user_id, db)
    return {"user": {"id": user_id, "username": username, "email": email, "role": "user"}, "csrf_token": csrf_token}


@app.post("/api/auth/login")
def login(payload: Credentials, request: Request, response: Response):
    username = payload.username.strip()
    subject = _failure_subject(username, request)
    check_login_rate(subject, db)
    with db.connection() as conn:
        row = db.execute(
            conn,
            "SELECT id, username, email, password_hash, role, disabled_at FROM users WHERE lower(username) = lower(?)",
            (username,),
        ).fetchone()
    valid = bool(row and not row["disabled_at"] and verify_password(payload.password, row["password_hash"]))
    record_login(subject, valid, db)
    if not valid:
        raise HTTPException(status_code=401, detail="Username or password is incorrect.")
    csrf_token = create_session(response, row["id"], db)
    return {"user": {"id": row["id"], "username": row["username"], "email": row["email"], "role": row["role"]}, "csrf_token": csrf_token}


@app.post("/api/auth/logout")
def logout(response: Response, user: dict[str, Any] = Depends(current_user)):
    with db.connection() as conn:
        db.execute(conn, "DELETE FROM sessions WHERE token_hash = ?", (user["token_hash"],))
    clear_session_cookies(response)
    return {"ok": True}


@app.get("/api/me")
def get_profile(user: dict[str, Any] = Depends(current_user)):
    with db.connection() as conn:
        row = db.execute(
            conn,
            "SELECT id, username, email, display_name, locale, preferences, role, created_at FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()
    return {"user": user_payload(dict(row))}


@app.get("/api/session")
def get_session(request: Request):
    try:
        user = current_user(request, db)
    except HTTPException as exc:
        if exc.status_code == 401:
            return {"user": None}
        raise
    with db.connection() as conn:
        row = db.execute(
            conn,
            "SELECT id, username, email, display_name, locale, preferences, role, created_at FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()
    return {"user": user_payload(dict(row))}


@app.patch("/api/me")
def update_profile(payload: ProfileUpdate, user: dict[str, Any] = Depends(current_user)):
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(status_code=400, detail="No profile fields were provided.")
    allowed = {"display_name", "locale", "preferences"}
    if not set(updates).issubset(allowed):
        raise HTTPException(status_code=422, detail="Unsupported profile field.")
    values = []
    assignments = []
    for key, value in updates.items():
        assignments.append(f"{key} = ?")
        values.append(json.dumps(value, separators=(",", ":")) if key == "preferences" else value)
    assignments.append("updated_at = ?")
    values.extend([timestamp(), user["id"]])
    with db.connection() as conn:
        db.execute(conn, f"UPDATE users SET {', '.join(assignments)} WHERE id = ?", tuple(values))
    return get_profile(user)


@app.get("/api/projects")
def list_projects(user: dict[str, Any] = Depends(current_user)):
    with db.connection() as conn:
        rows = db.execute(
            conn,
            "SELECT id, name, data, created_at, updated_at FROM projects WHERE user_id = ? ORDER BY updated_at DESC LIMIT 100",
            (user["id"],),
        ).fetchall()
    return {"projects": [project_payload(dict(row)) for row in rows]}


@app.post("/api/projects", status_code=201)
def create_project(payload: ProjectInput, user: dict[str, Any] = Depends(current_user)):
    if len(json.dumps(payload.data, separators=(",", ":"))) > 64_000:
        raise HTTPException(status_code=413, detail="Project data exceeds the 64 KB limit.")
    project_id = str(uuid4())
    now = timestamp()
    with db.connection() as conn:
        count = db.execute(conn, "SELECT COUNT(*) AS n FROM projects WHERE user_id = ?", (user["id"],)).fetchone()["n"]
        if count >= 100:
            raise HTTPException(status_code=409, detail="Project limit reached (100). Delete a project before adding another.")
        db.execute(
            conn,
            "INSERT INTO projects (id, user_id, name, data, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (project_id, user["id"], payload.name.strip(), json.dumps(payload.data, separators=(",", ":")), now, now),
        )
    return {"project": {"id": project_id, "name": payload.name.strip(), "data": payload.data, "created_at": now, "updated_at": now}}


@app.put("/api/projects/{project_id}")
def update_project(project_id: str, payload: ProjectInput, user: dict[str, Any] = Depends(current_user)):
    if len(json.dumps(payload.data, separators=(",", ":"))) > 64_000:
        raise HTTPException(status_code=413, detail="Project data exceeds the 64 KB limit.")
    now = timestamp()
    with db.connection() as conn:
        changed = db.execute(
            conn,
            "UPDATE projects SET name = ?, data = ?, updated_at = ? WHERE id = ? AND user_id = ?",
            (payload.name.strip(), json.dumps(payload.data, separators=(",", ":")), now, project_id, user["id"]),
        ).rowcount
    if not changed:
        raise HTTPException(status_code=404, detail="Project not found.")
    return {"ok": True}


@app.delete("/api/projects/{project_id}")
def delete_project(project_id: str, user: dict[str, Any] = Depends(current_user)):
    with db.connection() as conn:
        changed = db.execute(conn, "DELETE FROM projects WHERE id = ? AND user_id = ?", (project_id, user["id"])).rowcount
    if not changed:
        raise HTTPException(status_code=404, detail="Project not found.")
    return {"ok": True}


@app.get("/api/history")
def list_history(user: dict[str, Any] = Depends(current_user)):
    with db.connection() as conn:
        rows = db.execute(
            conn,
            """SELECT h.id, h.project_id, p.name AS project_name, h.inputs, h.results, h.created_at
               FROM calculation_history h LEFT JOIN projects p ON p.id = h.project_id
               WHERE h.user_id = ? ORDER BY h.created_at DESC LIMIT 100""",
            (user["id"],),
        ).fetchall()
    return {
        "history": [
            {
                "id": row["id"],
                "project_id": row["project_id"],
                "project_name": row["project_name"],
                "inputs": json.loads(row["inputs"]),
                "results": json.loads(row["results"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]
    }


@app.post("/api/history", status_code=201)
def save_calculation(payload: CalculationInput, user: dict[str, Any] = Depends(current_user)):
    ensure_owned_project(payload.project_id, user["id"], db)
    if len(json.dumps([payload.inputs, payload.results], separators=(",", ":"))) > 64_000:
        raise HTTPException(status_code=413, detail="Calculation record exceeds the 64 KB limit.")
    history_id = str(uuid4())
    now = timestamp()
    with db.connection() as conn:
        db.execute(
            conn,
            """INSERT INTO calculation_history (id, user_id, project_id, inputs, results, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                history_id,
                user["id"],
                payload.project_id,
                json.dumps(payload.inputs, separators=(",", ":")),
                json.dumps(payload.results, separators=(",", ":")),
                now,
            ),
        )
    return {"id": history_id, "created_at": now}


@app.post("/api/reports/feasibility.pdf")
def feasibility_pdf(payload: ReportInput, _: dict[str, Any] = Depends(current_user)):
    if len(json.dumps([payload.inputs, payload.results], separators=(",", ":"))) > 64_000:
        raise HTTPException(status_code=413, detail="Report data exceeds the 64 KB limit.")
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    output = io.BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=payload.title,
        author="RainWise",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="RainWiseTitle", parent=styles["Title"], alignment=TA_LEFT, textColor=colors.HexColor("#0c536d")))
    def safe_pdf_text(value: Any) -> str:
        normalized = unicodedata.normalize("NFKD", str(value)).replace("₹", "INR").replace("–", "-").replace("—", "-")
        return normalized.encode("ascii", "replace").decode("ascii")

    story = [Paragraph(html.escape(safe_pdf_text(payload.title)), styles["RainWiseTitle"])]
    if payload.project_name:
        story.append(Paragraph(f"Project: {html.escape(safe_pdf_text(payload.project_name))}", styles["Heading2"]))
    story.append(Paragraph(f"Generated {timestamp()} (UTC)", styles["Normal"]))
    story.append(Spacer(1, 8 * mm))

    for heading, values in (("Property and system inputs", payload.inputs), ("Feasibility results", payload.results)):
        story.append(Paragraph(heading, styles["Heading2"]))
        table_rows = []
        for key, value in list(values.items())[:40]:
            label = html.escape(safe_pdf_text(key).replace("_", " ").strip().title())
            text = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
            text = html.escape(safe_pdf_text(text[:500])).replace("\n", "<br/>")
            table_rows.append([Paragraph(f"<b>{label}</b>", styles["BodyText"]), Paragraph(text, styles["BodyText"])])
        table = Table(table_rows, colWidths=[52 * mm, 112 * mm], repeatRows=0)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eaf3f6")),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#b9cdd5")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.extend([table, Spacer(1, 6 * mm)])
    story.append(Paragraph(
        "Estimates are screening-level only. Confirm rainfall, roof dimensions, structural capacity, costs, "
        "ground conditions and water quality with qualified local professionals before construction or drinking use.",
        styles["Italic"],
    ))
    document.build(story)
    output.seek(0)
    filename = re.sub(r"[^a-zA-Z0-9_-]+", "-", payload.project_name or "rainwise-feasibility").strip("-").lower()
    return StreamingResponse(
        output,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename or "rainwise-feasibility"}.pdf"'},
    )


@app.get("/api/reminders")
def list_reminders(user: dict[str, Any] = Depends(current_user)):
    with db.connection() as conn:
        rows = db.execute(
            conn,
            """SELECT id, project_id, title, due_date, completed_at, created_at
               FROM maintenance_reminders WHERE user_id = ? ORDER BY completed_at IS NOT NULL, due_date LIMIT 100""",
            (user["id"],),
        ).fetchall()
    return {"reminders": [dict(row) for row in rows]}


@app.post("/api/reminders", status_code=201)
def create_reminder(payload: ReminderInput, user: dict[str, Any] = Depends(current_user)):
    ensure_owned_project(payload.project_id, user["id"], db)
    reminder_id = str(uuid4())
    now = timestamp()
    with db.connection() as conn:
        db.execute(
            conn,
            """INSERT INTO maintenance_reminders (id, user_id, project_id, title, due_date, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (reminder_id, user["id"], payload.project_id, payload.title.strip(), payload.due_date, now),
        )
    return {"id": reminder_id, "created_at": now}


@app.patch("/api/reminders/{reminder_id}")
def update_reminder(reminder_id: str, payload: ReminderUpdate, user: dict[str, Any] = Depends(current_user)):
    completed_at = timestamp() if payload.completed else None
    with db.connection() as conn:
        changed = db.execute(
            conn,
            "UPDATE maintenance_reminders SET completed_at = ? WHERE id = ? AND user_id = ?",
            (completed_at, reminder_id, user["id"]),
        ).rowcount
    if not changed:
        raise HTTPException(status_code=404, detail="Reminder not found.")
    return {"ok": True}


@app.post("/api/admin/claim")
def claim_admin(payload: AdminBootstrap, user: dict[str, Any] = Depends(current_user)):
    expected = os.getenv("ADMIN_BOOTSTRAP_TOKEN", "")
    if not expected or not hmac.compare_digest(payload.token, expected):
        raise HTTPException(status_code=403, detail="Admin bootstrap token is invalid or not configured.")
    try:
        with db.connection() as conn:
            admin_count = db.execute(conn, "SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").fetchone()["n"]
            if admin_count:
                raise HTTPException(status_code=409, detail="An administrator has already been created.")
            db.execute(conn, "UPDATE users SET role = 'admin', updated_at = ? WHERE id = ?", (timestamp(), user["id"]))
            db.execute(
                conn,
                "INSERT INTO admin_audit (id, actor_id, action, target_id, created_at) VALUES (?, ?, ?, ?, ?)",
                (str(uuid4()), user["id"], "claim_admin", user["id"], timestamp()),
            )
    except Exception as exc:
        if "one_admin_idx" in str(exc) or "unique" in str(exc).casefold():
            raise HTTPException(status_code=409, detail="An administrator has already been created.") from exc
        raise
    return {"ok": True, "role": "admin"}


@app.get("/api/admin/overview")
def admin_overview(_: dict[str, Any] = Depends(admin_user)):
    with db.connection() as conn:
        users = db.execute(conn, "SELECT COUNT(*) AS n FROM users").fetchone()["n"]
        projects = db.execute(conn, "SELECT COUNT(*) AS n FROM projects").fetchone()["n"]
        calculations = db.execute(conn, "SELECT COUNT(*) AS n FROM calculation_history").fetchone()["n"]
        reminders = db.execute(conn, "SELECT COUNT(*) AS n FROM maintenance_reminders").fetchone()["n"]
        ai_requests = db.execute(conn, "SELECT COUNT(*) AS n FROM ai_requests").fetchone()["n"]
    return {"users": users, "projects": projects, "calculations": calculations, "reminders": reminders, "ai_requests": ai_requests}


@app.get("/api/admin/users")
def admin_list_users(_: dict[str, Any] = Depends(admin_user)):
    with db.connection() as conn:
        rows = db.execute(
            conn,
            "SELECT id, username, email, role, disabled_at, created_at FROM users ORDER BY created_at DESC LIMIT 500",
        ).fetchall()
    return {"users": [dict(row) for row in rows]}


@app.get("/api/admin/config")
def admin_get_config(_: dict[str, Any] = Depends(admin_user)):
    return read_platform_config()


@app.put("/api/admin/config")
def admin_update_config(payload: PlatformConfigUpdate, actor: dict[str, Any] = Depends(admin_user)):
    defaults = default_platform_config()
    unknown_cities = set(payload.rainfall_mm) - set(defaults["rainfall_mm"])
    unknown_rates = set(payload.cost_rates) - set(defaults["cost_rates"])
    if unknown_cities or unknown_rates:
        raise HTTPException(status_code=422, detail="Configuration contains unsupported city or cost-rate keys.")
    if any(not math.isfinite(value) or not 0 <= value <= 20_000 for value in payload.rainfall_mm.values()):
        raise HTTPException(status_code=422, detail="Annual rainfall values must be between 0 and 20,000 mm.")
    if any(not math.isfinite(value) or not 0 <= value <= 1_000_000 for value in payload.cost_rates.values()):
        raise HTTPException(status_code=422, detail="Cost rates must be between 0 and 1,000,000.")
    config = defaults
    config["rainfall_mm"].update(payload.rainfall_mm)
    config["cost_rates"].update(payload.cost_rates)
    config["educational_content"] = [item.model_dump() for item in payload.educational_content]
    with db.connection() as conn:
        db.execute(
            conn,
            """INSERT INTO platform_settings (key, value, updated_at) VALUES (?, ?, ?)
               ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
            ("platform_config", json.dumps(config, ensure_ascii=False, separators=(",", ":")), timestamp()),
        )
        db.execute(
            conn,
            "INSERT INTO admin_audit (id, actor_id, action, target_id, created_at) VALUES (?, ?, ?, ?, ?)",
            (str(uuid4()), actor["id"], "update_platform_config", None, timestamp()),
        )
    return config


@app.patch("/api/admin/users/{target_id}")
def admin_set_user_status(
    target_id: str,
    payload: UserStatusUpdate,
    actor: dict[str, Any] = Depends(admin_user),
):
    if target_id == actor["id"]:
        raise HTTPException(status_code=400, detail="Administrators cannot disable their own account.")
    with db.connection() as conn:
        target = db.execute(conn, "SELECT id, role FROM users WHERE id = ?", (target_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="User not found.")
        if target["role"] == "admin":
            raise HTTPException(status_code=400, detail="Administrator accounts cannot be disabled here.")
        disabled_at = timestamp() if payload.disabled else None
        db.execute(conn, "UPDATE users SET disabled_at = ?, updated_at = ? WHERE id = ?", (disabled_at, timestamp(), target_id))
        if payload.disabled:
            db.execute(conn, "DELETE FROM sessions WHERE user_id = ?", (target_id,))
        db.execute(
            conn,
            "INSERT INTO admin_audit (id, actor_id, action, target_id, created_at) VALUES (?, ?, ?, ?, ?)",
            (str(uuid4()), actor["id"], "disable_user" if payload.disabled else "enable_user", target_id, timestamp()),
        )
    return {"ok": True}


def call_ai_provider(messages: list[dict[str, Any]], *, max_tokens: int = 1000) -> str:
    api_key = os.getenv("AI_API_KEY", "").strip()
    if not api_key:
        raise HTTPException(status_code=503, detail="AI features are not configured. Set AI_API_KEY on the server.")
    endpoint = os.getenv("AI_CHAT_COMPLETIONS_URL", "https://api.openai.com/v1/chat/completions").strip()
    model = os.getenv("AI_MODEL", "").strip()
    if not model:
        raise HTTPException(status_code=503, detail="AI features are not configured. Set AI_MODEL on the server.")
    body = json.dumps({"model": model, "messages": messages, "max_tokens": max_tokens}).encode("utf-8")
    request = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=45) as result:
            response = json.loads(result.read(2_000_000))
    except urllib.error.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"AI provider returned HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=502, detail="AI provider could not be reached or returned invalid data.") from exc
    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise HTTPException(status_code=502, detail="AI provider response did not contain a usable answer.") from exc
    if not isinstance(content, str) or not content.strip():
        raise HTTPException(status_code=502, detail="AI provider returned an empty answer.")
    return content.strip()


@app.post("/api/assistant")
def assistant(payload: AssistantInput, user: dict[str, Any] = Depends(current_user)):
    enforce_ai_limit(user["id"], "assistant", 20)
    language = "Kannada" if payload.locale == "kn" else "English"
    summary = json.dumps(payload.project_summary or {}, ensure_ascii=False)[:5000]
    answer = call_ai_provider(
        [
            {
                "role": "system",
                "content": (
                    "You are RainWise, an educational rainwater-harvesting assistant. "
                    "Use concise, practical language. Distinguish estimates from measured facts. "
                    "Never claim untreated roof runoff is safe to drink; recommend testing and treatment. "
                    "Do not give structural or public-health guarantees. Answer in " + language + "."
                ),
            },
            {"role": "user", "content": f"Project context: {summary}\n\nQuestion: {payload.message}"},
        ],
        max_tokens=900,
    )
    return {"answer": answer, "provider": os.getenv("AI_MODEL", "")}


@app.post("/api/roof/analyze")
def analyze_roof(payload: RoofScanInput, user: dict[str, Any] = Depends(current_user)):
    match = re.fullmatch(r"data:(image/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)", payload.image_data)
    if not match:
        raise HTTPException(status_code=422, detail="Upload a JPEG, PNG, or WebP roof image.")
    media_type, encoded = match.groups()
    if len(encoded) > 11_200_000:
        raise HTTPException(status_code=413, detail="Roof image exceeds the 8 MB limit.")
    try:
        image_bytes = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Roof image data is invalid.") from exc
    if len(image_bytes) > 8 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Roof image exceeds the 8 MB limit.")
    signatures = {
        "image/jpeg": image_bytes.startswith(b"\xff\xd8\xff"),
        "image/png": image_bytes.startswith(b"\x89PNG\r\n\x1a\n"),
        "image/webp": len(image_bytes) >= 12 and image_bytes[:4] == b"RIFF" and image_bytes[8:12] == b"WEBP",
    }
    if not signatures[media_type]:
        raise HTTPException(status_code=422, detail="Image content does not match its file type.")
    enforce_ai_limit(user["id"], "roof_scan", 5)
    language = "Kannada" if payload.locale == "kn" else "English"
    answer = call_ai_provider(
        [
            {
                "role": "system",
                "content": (
                    "Analyze the user-provided rooftop photograph for rainwater harvesting. "
                    "Respond in " + language + " as JSON with keys: visible_roof_types, boundary_observations, "
                    "obstructions, suitability (low|medium|high|uncertain), approximate_area_m2 "
                    "(number or null), slope_observation, confidence (low|medium|high), limitations, next_steps. "
                    "Do not invent dimensions, identify a location, or claim survey-grade measurements. "
                    "State that image estimates require on-site verification."
                ),
            },
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Estimate visible roof properties and harvesting suitability."},
                    {"type": "image_url", "image_url": {"url": payload.image_data}},
                ],
            },
        ],
        max_tokens=1200,
    )
    return {"analysis": answer, "model": os.getenv("AI_MODEL", ""), "image_saved": False}


@app.get("/api/admin/status")
def admin_status():
    with db.connection() as conn:
        count = db.execute(conn, "SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").fetchone()["n"]
    return {"admin_configured": bool(count)}


@app.exception_handler(sqlite3.IntegrityError)
async def sqlite_integrity_error(_: Request, exc: sqlite3.IntegrityError):
    return JSONResponse(status_code=409, content={"detail": "The requested record conflicts with existing data."})
