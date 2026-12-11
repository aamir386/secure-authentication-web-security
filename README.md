# Secure Authentication Lab (CCY4104 Web Security, 12th Project)

A small Python/Flask member portal, built twice, to show weak vs. secure authentication.

| App | File | Port | What it shows |
|-----|------|------|---------------|
| Insecure (before) | `insecure_app.py` | 5001 | Plain-text passwords, user enumeration, no brute-force limit, predictable sessions, session fixation, no 2FA. All 6 attacks work. |
| Secure (after) | `secure_app.py` | 5002 | Salted PBKDF2 hashing, generic errors + constant time, lockout, random sessions regenerated on login (HttpOnly/SameSite), TOTP MFA, logging. 5 of 6 attacks blocked; the 6th only cracks a deliberately weak password offline and still can't log in (MFA). |

`attack.py` runs six classic authentication attacks against an app and reports what happened. `totp.py` is a self-contained RFC 6238 one-time-password module (standard library only).

> Lab use only. Both apps listen on `127.0.0.1`. Never point `attack.py` at a real or third-party website.

## Requirements
- Python 3.10+
- `pip install -r requirements.txt` (Flask and requests)

## How to run (Windows, macOS or Linux)
```bash
python -m venv .venv
.venv\Scripts\activate          # Windows   (source .venv/bin/activate on macOS/Linux)
pip install -r requirements.txt

python insecure_app.py           # terminal 1 -> http://127.0.0.1:5001
python secure_app.py             # terminal 2 -> http://127.0.0.1:5002
python attack.py                 # terminal 3 -> attacks both apps
```
Each app recreates its database in `data/` on start, so every demo begins clean. The secure app writes events to `logs/auth.log`.

## Lab accounts
| Username | Password | Note |
|----------|----------|------|
| admin | Tr0ub4dour&3xplore | strong |
| ahmed | Winter-Sunset-92 | strong |
| sara | password123 | weak on purpose (crackable) |
| omar | Qz7!mParkLight | strong |

## The second factor (MFA)
The secure app requires a 6-digit TOTP code after the password. The `attack.py` legitimate-login check computes the code automatically from the stored secret, so you can demo end to end without a phone. To use a real authenticator app, read a user's `totp_secret` from `data/secure.db` and add it with `totp.otpauth_uri(...)` as a QR code.

## The six attacks (attack.py)
1. Offline password cracking after a database leak
2. Online brute-force / password guessing
3. Username enumeration
4. Session-id prediction
5. Session fixation
6. Reaching the members area with a stolen password (no second factor)

## Defenses (secure_app.py)
1. **Salted password hashing** - PBKDF2-SHA256, 600k iterations (werkzeug).
2. **Generic error + constant time** - same message and timing for every failure (dummy hash check).
3. **Rate limiting + lockout** - 5 failures lock the account for 30 seconds.
4. **Strong random session id** - `secrets.token_urlsafe(32)`.
5. **Session regeneration on login** - old id discarded, cookie set HttpOnly + SameSite=Lax.
6. **Multi-factor authentication** - TOTP second factor (`totp.py`).

## Files
```
db_setup.py        builds both databases (plain-text vs salted hash + TOTP secret)
insecure_app.py    BEFORE: the six weaknesses
secure_app.py      AFTER: the six defenses, each commented
totp.py            RFC 6238 TOTP, standard library only
attack.py          the six attacks + a legitimate-login check
templates/         shared HTML pages (red = insecure, green = secure)
```
