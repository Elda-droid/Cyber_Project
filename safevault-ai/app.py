"""
SafeVault AI — Flask password manager with Fernet encryption and session auth.
Run: flask --app app run  |  or: python app.py
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
import sqlite3
import string
from datetime import timedelta
from functools import wraps
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# -----------------------------------------------------------------------------
# App configuration
# -----------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "database.db"

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SAFEVAULT_SECRET_KEY", "dev-change-me-in-production")
app.config["DATABASE"] = str(DATABASE_PATH)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)


def _fernet_from_secret(secret: str) -> Fernet:
    """Derive a stable Fernet key from the app secret (32 bytes, url-safe base64)."""
    digest = hashlib.sha256(secret.encode("utf-8")).digest()
    key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


fernet = _fernet_from_secret(app.config["SECRET_KEY"])


# -----------------------------------------------------------------------------
# Database helpers
# -----------------------------------------------------------------------------
def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Create tables if they do not exist."""
    db = sqlite3.connect(DATABASE_PATH)
    try:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vault (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                website TEXT NOT NULL,
                email TEXT NOT NULL,
                encrypted_password TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'General',
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users (id)
            );
            """
        )
        db.commit()
    finally:
        db.close()


# -----------------------------------------------------------------------------
# Auth decorators
# -----------------------------------------------------------------------------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("user_id") is None:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def validate_username(username: str) -> tuple[bool, str]:
    if not username or len(username) < 3:
        return False, "Username must be at least 3 characters."
    if len(username) > 64:
        return False, "Username is too long."
    if not re.match(r"^[a-zA-Z0-9_]+$", username):
        return False, "Username may only contain letters, numbers, and underscores."
    return True, ""


def validate_password_plain(plain: str) -> tuple[bool, str]:
    if not plain or len(plain) < 8:
        return False, "Password must be at least 8 characters."
    if len(plain) > 256:
        return False, "Password is too long."
    return True, ""


# -----------------------------------------------------------------------------
# Password strength analyzer
# -----------------------------------------------------------------------------
def analyze_password_strength(password: str) -> dict:
    """
    Score password quality and return level + human-readable recommendations.
    Returns: score (0-100), level (Weak/Medium/Strong), recommendations (list).
    """
    score = 0
    recs: list[str] = []

    length = len(password)
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    # Length contribution
    if length >= 16:
        score += 30
    elif length >= 12:
        score += 25
    elif length >= 8:
        score += 15
    else:
        score += max(0, length * 2)
        recs.append("Use longer passwords (12+ characters recommended).")

    if has_lower:
        score += 15
    else:
        recs.append("Add lowercase letters.")

    if has_upper:
        score += 15
    else:
        recs.append("Add uppercase letters.")

    if has_digit:
        score += 15
    else:
        recs.append("Add numbers.")

    if has_symbol:
        score += 15
    else:
        recs.append("Add symbols (!@#$%^&* etc.).")

    # Penalize predictable patterns slightly
    if password.lower() in {"password", "12345678", "qwerty123"}:
        score = min(score, 25)
        recs.append("Avoid common dictionary passwords.")

    score = max(0, min(100, score))

    if score < 45:
        level = "Weak"
        if not recs:
            recs = ["Strengthen your password using the tips above."]
    elif score < 75:
        level = "Medium"
        if not recs:
            recs = ["Use longer passwords and more character types."]
    else:
        level = "Strong"
        recs = ["Excellent password — rotate periodically and never reuse it."]

    return {"score": score, "level": level, "recommendations": recs}


# -----------------------------------------------------------------------------
# AI-style security tips (deterministic from user context; no external API)
# -----------------------------------------------------------------------------
def ai_security_recommendations(username: str, vault_count: int, avg_strength: int) -> list[str]:
    """Return curated, context-aware security tips for the dashboard."""
    tips = [
        "Enable multi-factor authentication on every account that supports it.",
        "Use a unique password for each site — your vault makes this practical.",
        "Review breach news quarterly and rotate credentials for affected services.",
        "Never store master credentials or Fernet keys in public repositories.",
    ]
    if vault_count == 0:
        tips.insert(0, f"Welcome, {username}! Add your first entry to start building safer habits.")
    elif vault_count < 5:
        tips.insert(0, "Consider migrating high-value accounts (email, banking) into the vault first.")
    if avg_strength < 60:
        tips.insert(0, "Some stored passwords look medium or weak — use the generator and update them.")
    if avg_strength >= 80:
        tips.insert(0, "Great average strength — keep using random generation for new sign-ups.")
    return tips[:6]


# -----------------------------------------------------------------------------
# Password generator
# -----------------------------------------------------------------------------
def generate_strong_password(length: int = 20) -> str:
    """Generate a cryptographically strong password with letters, digits, and symbols."""
    length = max(12, min(int(length), 64))
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+?"
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        analysis = analyze_password_strength(candidate)
        if analysis["level"] == "Strong":
            return candidate


# -----------------------------------------------------------------------------
# Vault crypto
# -----------------------------------------------------------------------------
def encrypt_secret(plain: str) -> str:
    return fernet.encrypt(plain.encode("utf-8")).decode("utf-8")


def decrypt_secret(token: str) -> str:
    try:
        return fernet.decrypt(token.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return "[decryption failed — key may have changed]"


# -----------------------------------------------------------------------------
# Routes — public
# -----------------------------------------------------------------------------
@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        ok_user, msg_user = validate_username(username)
        if not ok_user:
            flash(msg_user, "danger")
            return render_template("register.html")

        ok_pass, msg_pass = validate_password_plain(password)
        if not ok_pass:
            flash(msg_pass, "danger")
            return render_template("register.html")

        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("register.html")

        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, generate_password_hash(password)),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("That username is already taken.", "danger")
            return render_template("register.html")

        flash("Account created — you can log in now.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        db = get_db()
        row = db.execute(
            "SELECT id, username, password FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if row is None or not check_password_hash(row["password"], password):
            flash("Invalid username or password.", "danger")
            return render_template("login.html")

        session.clear()
        session.permanent = True
        session["user_id"] = row["id"]
        session["username"] = row["username"]
        flash("Signed in successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


# -----------------------------------------------------------------------------
# Routes — protected
# -----------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    uid = session["user_id"]
    count = db.execute(
        "SELECT COUNT(*) AS c FROM vault WHERE user_id = ?", (uid,)
    ).fetchone()["c"]

    recent_rows = db.execute(
        """
        SELECT id, website, email, encrypted_password, category, created_at
        FROM vault
        WHERE user_id = ?
        ORDER BY datetime(created_at) DESC
        LIMIT 5
        """,
        (uid,),
    ).fetchall()

    recent = []
    for r in recent_rows:
        plain = decrypt_secret(r["encrypted_password"])
        st = analyze_password_strength(plain)
        recent.append(
            {
                "id": r["id"],
                "website": r["website"],
                "email": r["email"],
                "category": r["category"],
                "created_at": r["created_at"],
                "strength": st,
            }
        )

    # Average strength over up to 50 newest entries (balances accuracy vs. work)
    sample_rows = db.execute(
        """
        SELECT encrypted_password
        FROM vault
        WHERE user_id = ?
        ORDER BY datetime(created_at) DESC
        LIMIT 50
        """,
        (uid,),
    ).fetchall()
    strengths = [
        analyze_password_strength(decrypt_secret(r["encrypted_password"]))["score"]
        for r in sample_rows
    ]
    avg_strength = int(sum(strengths) / len(strengths)) if strengths else 0

    if count == 0:
        overall = {
            "score": 0,
            "level": "N/A",
            "recommendations": ["Add passwords to see your vault security score."],
        }
    elif avg_strength >= 75:
        overall = {
            "score": avg_strength,
            "level": "Strong",
            "recommendations": ["Excellent average strength across your vault sample."],
        }
    elif avg_strength >= 45:
        overall = {
            "score": avg_strength,
            "level": "Medium",
            "recommendations": ["Improve weaker entries using the generator."],
        }
    else:
        overall = {
            "score": avg_strength,
            "level": "Weak",
            "recommendations": ["Prioritize updating low-scoring credentials."],
        }

    tips = ai_security_recommendations(session.get("username", "user"), count, avg_strength)

    return render_template(
        "dashboard.html",
        vault_count=count,
        overall_strength=overall,
        recent_passwords=recent,
        ai_tips=tips,
    )


@app.route("/vault", methods=["GET", "POST"])
@login_required
def vault():
    db = get_db()
    uid = session["user_id"]

    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            website = (request.form.get("website") or "").strip()
            email = (request.form.get("email") or "").strip()
            pwd = request.form.get("password") or ""
            category = (request.form.get("category") or "General").strip() or "General"

            if not website or len(website) > 200:
                flash("Please enter a valid website or title.", "danger")
            elif not email or len(email) > 200:
                flash("Please enter a valid email or username field.", "danger")
            elif not pwd:
                flash("Password cannot be empty.", "danger")
            else:
                enc = encrypt_secret(pwd)
                db.execute(
                    """
                    INSERT INTO vault (user_id, website, email, encrypted_password, category)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (uid, website, email, enc, category[:64]),
                )
                db.commit()
                flash("Credential saved securely.", "success")

        elif action == "delete":
            entry_id = request.form.get("entry_id")
            if entry_id and entry_id.isdigit():
                cur = db.execute(
                    "DELETE FROM vault WHERE id = ? AND user_id = ?",
                    (int(entry_id), uid),
                )
                db.commit()
                if cur.rowcount:
                    flash("Entry removed.", "info")
                else:
                    flash("Entry not found.", "warning")

        return redirect(url_for("vault"))

    rows = db.execute(
        """
        SELECT id, website, email, encrypted_password, category, created_at
        FROM vault
        WHERE user_id = ?
        ORDER BY datetime(created_at) DESC
        """,
        (uid,),
    ).fetchall()

    entries = []
    for r in rows:
        plain = decrypt_secret(r["encrypted_password"])
        entries.append(
            {
                "id": r["id"],
                "website": r["website"],
                "email": r["email"],
                "password": plain,
                "category": r["category"],
                "created_at": r["created_at"],
                "analysis": analyze_password_strength(plain),
            }
        )

    categories = sorted({e["category"] for e in entries}) if entries else ["General"]

    return render_template("vault.html", entries=entries, categories=categories)


@app.route("/generator", methods=["GET", "POST"])
@login_required
def generator():
    generated = None
    analysis = None
    if request.method == "POST":
        try:
            length = int(request.form.get("length") or 20)
        except ValueError:
            length = 20
        generated = generate_strong_password(length)
        analysis = analyze_password_strength(generated)

    return render_template("generator.html", generated=generated, analysis=analysis)


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        flash("Demo app: profile settings are display-only. Change SECRET_KEY in production.", "info")
        return redirect(url_for("settings"))
    return render_template("settings.html")


# -----------------------------------------------------------------------------
# CLI entry
# -----------------------------------------------------------------------------
@app.cli.command("init-db")
def init_db_command():
    """Flask CLI: flask --app app init-db"""
    init_db()
    print("Initialized database at", DATABASE_PATH)


# Create SQLite schema on startup (safe for `flask run` and `python app.py`)
init_db()

if __name__ == "__main__":
    app.run(debug=True)
