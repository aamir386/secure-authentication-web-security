"""
insecure_app.py - the "BEFORE" application (weak authentication).

A small portal with a login page and a members-only page. It shows five
common authentication weaknesses, all from Lecture 6:

  1. Passwords stored and checked in PLAIN TEXT.
  2. DIFFERENT error messages for "no such user" and "wrong password",
     which lets an attacker discover valid usernames (user enumeration).
  3. NO brute-force protection: unlimited login attempts, as fast as you like.
  4. PREDICTABLE session id: a simple counter (1, 2, 3, ...). Anyone can
     guess another user's session and hijack it.
  5. SESSION FIXATION: the app keeps whatever session id the browser sends,
     even across login, so an attacker can fix a victim's session id in
     advance and then ride it once the victim logs in.

There is also no second factor: the password alone is enough.

!!! Lab use only. Listens on 127.0.0.1:5001 !!!
"""

import sqlite3

from flask import Flask, make_response, redirect, render_template, request, url_for

from db_setup import create_insecure, insecure_db_path

MODE = "insecure"
DB_PATH = insecure_db_path()

app = Flask(__name__)

# ---- an intentionally bad session store -------------------------------
# sessions maps session_id -> username. The id is a counter, so the next
# id is always predictable.
sessions = {}
_counter = {"n": 0}


def new_session_id():
    _counter["n"] += 1
    return str(_counter["n"])        # WEAK: "1", "2", "3", ...


def current_user():
    return sessions.get(request.cookies.get("sid"))


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/")
def index():
    return render_template("index.html", mode=MODE, user=current_user())


@app.route("/login", methods=["GET", "POST"])
def login():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        row = get_db().execute(
            "SELECT username, password, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        # WEAKNESS 2: the two failures say different things.
        if row is None:
            message = "No account with that username."          # enumeration!
        elif row["password"] != password:                        # plain compare
            message = "Wrong password for that user."            # enumeration!
        else:
            # WEAKNESS 5 (fixation): reuse the id the browser already sent,
            # if any, instead of making a fresh one on login.
            sid = request.cookies.get("sid") or new_session_id()
            sessions[sid] = username
            resp = make_response(redirect(url_for("members")))
            resp.set_cookie("sid", sid)                          # no HttpOnly etc.
            return resp

    return render_template("login.html", mode=MODE, message=message, mfa=False)


@app.route("/members")
def members():
    user = current_user()
    if not user:
        return redirect(url_for("login"))
    row = get_db().execute(
        "SELECT username, role FROM users WHERE username = ?", (user,)
    ).fetchone()
    return render_template(
        "members.html", mode=MODE, user=user, role=row["role"],
        sid=request.cookies.get("sid"),
    )


@app.route("/logout")
def logout():
    sid = request.cookies.get("sid")
    sessions.pop(sid, None)
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie("sid")
    return resp


if __name__ == "__main__":
    create_insecure(DB_PATH)
    print("INSECURE app on http://127.0.0.1:5001  (lab use only)")
    app.run(host="127.0.0.1", port=5001, debug=False)
