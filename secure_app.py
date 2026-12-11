"""
secure_app.py - the "AFTER" application (secure authentication).

Same portal, same users. Each weakness from insecure_app.py is fixed with
a named defense from Lecture 6 and the OWASP Authentication Cheat Sheet:

  1. HASHED PASSWORDS (something you know, stored safely)
     Passwords are kept as salted PBKDF2-SHA256 hashes and checked with
     werkzeug's check_password_hash. The plain password is never stored.

  2. NO USER ENUMERATION
     Both failure cases return the SAME generic message, and a dummy hash
     check runs even when the user does not exist, so the response time
     does not reveal whether the username was valid.

  3. BRUTE-FORCE PROTECTION (passwords can be guessed - Lecture 6)
     After 5 failed attempts the account is locked for 30 seconds
     (rate limiting + temporary lockout). This turns a fast online guess
     into something far too slow to be useful.

  4. STRONG, RANDOM SESSION ID
     The session id is 32 random bytes from secrets.token_urlsafe, so it
     cannot be guessed or predicted.

  5. SESSION REGENERATION ON LOGIN (stops session fixation)
     Any id the browser had before login is thrown away and a brand new id
     is issued only after successful authentication. The cookie is set
     HttpOnly and SameSite=Lax so client-side scripts cannot read it and
     it is not sent on cross-site requests.

  6. MULTI-FACTOR AUTHENTICATION (something you have)
     After the password step, the user must enter the 6-digit TOTP code
     from their authenticator app. A stolen password alone is not enough.
     (This is the practical modern form of the challenge-response idea in
     Lecture 6: a fresh value the attacker cannot replay.)

Listens on 127.0.0.1:5002
"""

import logging
import os
import secrets
import sqlite3
import time

from flask import Flask, make_response, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import totp
from db_setup import BASE_DIR, create_secure, secure_db_path

MODE = "secure"
DB_PATH = secure_db_path()

MAX_FAILS = 5            # Defense 3: attempts before lockout
LOCK_SECONDS = 30       # Defense 3: how long the lock lasts

# A throwaway hash. Checking a password against this takes the same time as
# checking a real one, so a missing user and a wrong password look identical.
DUMMY_HASH = generate_password_hash("dummy-password", method="pbkdf2:sha256:600000")

# ---- logging ----------------------------------------------------------
LOG_DIR = os.path.join(BASE_DIR, "logs")
os.makedirs(LOG_DIR, exist_ok=True)
log = logging.getLogger("auth")
log.setLevel(logging.INFO)
_h = logging.FileHandler(os.path.join(LOG_DIR, "auth.log"), encoding="utf-8")
_h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
log.addHandler(_h)

app = Flask(__name__)

# Server-side session store. Value: {"user":..., "step":...}.
# step "password_ok" means the first factor passed and we are waiting for
# the TOTP code; step "authenticated" means both factors passed.
sessions = {}


def new_session_id():
    return secrets.token_urlsafe(32)        # Defense 4: unguessable


def current_session():
    return sessions.get(request.cookies.get("sid"))


def set_sid_cookie(resp, sid):
    # Defense 5: HttpOnly + SameSite. (Secure=True would be added over HTTPS.)
    resp.set_cookie("sid", sid, httponly=True, samesite="Lax")
    return resp


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/")
def index():
    s = current_session()
    user = s["user"] if s and s.get("step") == "authenticated" else None
    return render_template("index.html", mode=MODE, user=user)


@app.route("/login", methods=["GET", "POST"])
def login():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = get_db()
        row = conn.execute(
            """SELECT id, username, password_hash, failed_count, locked_until
               FROM users WHERE username = ?""",
            (username,),
        ).fetchone()

        now = time.time()
        # Defense 3: if locked, refuse before checking the password.
        if row and row["locked_until"] > now:
            wait = int(row["locked_until"] - now) + 1
            log.warning("Login blocked (locked) user=%s ip=%s", username, request.remote_addr)
            message = f"Too many attempts. Try again in {wait} seconds."
            return render_template("login.html", mode=MODE, message=message, mfa=False)

        # Defense 1 + 2: always run a hash check (dummy if no user) so timing
        # and the message are the same whether or not the user exists.
        stored = row["password_hash"] if row else DUMMY_HASH
        password_ok = check_password_hash(stored, password)

        if row and password_ok:
            conn.execute(
                "UPDATE users SET failed_count = 0, locked_until = 0 WHERE id = ?",
                (row["id"],),
            )
            conn.commit()
            # Defense 5: drop any old session id, issue a fresh one.
            old = request.cookies.get("sid")
            sessions.pop(old, None)
            sid = new_session_id()
            # Defense 6: first factor done, now wait for the TOTP code.
            sessions[sid] = {"user": username, "step": "password_ok"}
            log.info("Password OK, awaiting MFA user=%s ip=%s", username, request.remote_addr)
            return set_sid_cookie(make_response(redirect(url_for("mfa"))), sid)

        # Failed: count it, and lock the account if over the limit.
        if row:
            fails = row["failed_count"] + 1
            locked = now + LOCK_SECONDS if fails >= MAX_FAILS else 0
            conn.execute(
                "UPDATE users SET failed_count = ?, locked_until = ? WHERE id = ?",
                (0 if locked else fails, locked, row["id"]),
            )
            conn.commit()
            if locked:
                log.warning("Account locked user=%s ip=%s", username, request.remote_addr)
        log.warning("Failed login user=%s ip=%s", username, request.remote_addr)
        # Defense 2: identical message for both failure reasons.
        message = "Invalid username, password or the account is locked."

    return render_template("login.html", mode=MODE, message=message, mfa=False)


@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    s = current_session()
    if not s or s.get("step") not in ("password_ok", "authenticated"):
        return redirect(url_for("login"))
    if s.get("step") == "authenticated":
        return redirect(url_for("members"))

    message = None
    if request.method == "POST":
        code = request.form.get("code", "")
        row = get_db().execute(
            "SELECT totp_secret FROM users WHERE username = ?", (s["user"],)
        ).fetchone()
        # Defense 6: the second factor must match the current TOTP code.
        if row and totp.verify(row["totp_secret"], code):
            s["step"] = "authenticated"
            log.info("MFA OK, login complete user=%s", s["user"])
            return redirect(url_for("members"))
        log.warning("MFA failed user=%s ip=%s", s["user"], request.remote_addr)
        message = "Incorrect code. Check your authenticator app."

    return render_template("login.html", mode=MODE, message=message, mfa=True)


@app.route("/members")
def members():
    s = current_session()
    if not s or s.get("step") != "authenticated":
        return redirect(url_for("login"))
    row = get_db().execute(
        "SELECT role FROM users WHERE username = ?", (s["user"],)
    ).fetchone()
    sid = request.cookies.get("sid")
    return render_template(
        "members.html", mode=MODE, user=s["user"], role=row["role"],
        sid=sid[:12] + "..." if sid else None,
    )


@app.route("/logout")
def logout():
    sessions.pop(request.cookies.get("sid"), None)
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie("sid")
    return resp


if __name__ == "__main__":
    create_secure(DB_PATH)
    print("SECURE app on http://127.0.0.1:5002")
    app.run(host="127.0.0.1", port=5002, debug=False)
