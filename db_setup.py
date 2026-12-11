"""
db_setup.py - creates the two SQLite databases for the authentication lab.

Both databases hold the SAME users. The difference is HOW the secrets are
stored, which is the whole point of the before/after comparison:

  insecure.db
    - password stored as PLAIN TEXT
    - no salt, no hash
    - if this file leaks, every password is readable instantly

  secure.db
    - password stored as a SALTED PBKDF2 hash (werkzeug, ships with Flask)
    - each user also has a TOTP secret for the second factor (MFA)
    - if this file leaks, the hashes still have to be cracked one by one,
      and strong passwords stay safe

Run directly to (re)create both:
    python db_setup.py
"""

import os
import sqlite3

from werkzeug.security import generate_password_hash

import totp

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")

# (username, password, role)
# Note: "sara" has a weak, common password on purpose, to show that even a
# correct hash cannot save a password that is in every wordlist.
USERS = [
    ("admin", "Tr0ub4dour&3xplore", "admin"),
    ("ahmed", "Winter-Sunset-92", "student"),
    ("sara", "password123", "student"),    # deliberately weak
    ("omar", "Qz7!mParkLight", "staff"),
]


def insecure_db_path():
    return os.path.join(DATA_DIR, "insecure.db")


def secure_db_path():
    return os.path.join(DATA_DIR, "secure.db")


def _fresh(db_path):
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    if os.path.exists(db_path):
        os.remove(db_path)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def create_insecure(db_path):
    conn = _fresh(db_path)
    conn.execute(
        """CREATE TABLE users (
               id       INTEGER PRIMARY KEY AUTOINCREMENT,
               username TEXT UNIQUE NOT NULL,
               password TEXT NOT NULL,   -- PLAIN TEXT (the weakness)
               role     TEXT NOT NULL
           )"""
    )
    for username, password, role in USERS:
        conn.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (username, password, role),
        )
    conn.commit()
    conn.close()


def create_secure(db_path):
    conn = _fresh(db_path)
    conn.execute(
        """CREATE TABLE users (
               id            INTEGER PRIMARY KEY AUTOINCREMENT,
               username      TEXT UNIQUE NOT NULL,
               password_hash TEXT NOT NULL,   -- salted PBKDF2 hash
               totp_secret   TEXT NOT NULL,   -- second factor (MFA)
               role          TEXT NOT NULL,
               failed_count  INTEGER NOT NULL DEFAULT 0,  -- for lockout
               locked_until  REAL    NOT NULL DEFAULT 0   -- unix time
           )"""
    )
    for username, password, role in USERS:
        conn.execute(
            """INSERT INTO users (username, password_hash, totp_secret, role)
               VALUES (?, ?, ?, ?)""",
            (
                username,
                # PBKDF2-SHA256 with a per-user random salt, 600k iterations.
                generate_password_hash(password, method="pbkdf2:sha256:600000"),
                totp.new_secret(),
                role,
            ),
        )
    conn.commit()
    conn.close()


if __name__ == "__main__":
    create_insecure(insecure_db_path())
    create_secure(secure_db_path())
    print("Created", insecure_db_path(), "(plain-text passwords)")
    print("Created", secure_db_path(), "(salted hashes + TOTP)")
