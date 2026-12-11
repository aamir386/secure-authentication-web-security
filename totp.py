"""
totp.py - a tiny, self-contained TOTP implementation (RFC 6238).

TOTP = Time-based One-Time Password. It is the 6-digit code that apps like
Google Authenticator or Microsoft Authenticator show and refresh every 30
seconds. It is the "something you have" second factor in Lecture 6.

How it works (short version):
  * The server and the phone share a secret key (set up once).
  * Both take the current time, divided into 30-second steps.
  * Both compute HMAC-SHA1(secret, time_step) and fold it into a 6-digit
    number. Because they share the secret and the clock, they get the
    same number, without ever sending the secret again.

I wrote it with only the Python standard library so the project needs no
extra package to run. It is compatible with normal authenticator apps.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time


def new_secret():
    """Create a new random Base32 secret for one user."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def _code_for_counter(secret_b32, counter):
    """The core HOTP calculation for one time-step counter."""
    # Base32 secrets may be stored without padding; add it back.
    padded = secret_b32 + "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)                 # 8-byte counter
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F                        # dynamic truncation
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % 1_000_000:06d}"               # 6 digits


def now_code(secret_b32, period=30):
    """The code valid right now (used by the attack script's demo)."""
    return _code_for_counter(secret_b32, int(time.time()) // period)


def verify(secret_b32, code, period=30, window=1):
    """
    True if `code` matches the current step (or +/- `window` steps, to
    allow a small clock difference). Uses a constant-time compare.
    """
    if not code or not code.isdigit():
        return False
    counter = int(time.time()) // period
    for drift in range(-window, window + 1):
        expected = _code_for_counter(secret_b32, counter + drift)
        if hmac.compare_digest(expected, code):
            return True
    return False


def otpauth_uri(secret_b32, username, issuer="SecureAuthLab"):
    """The otpauth:// URI you can turn into a QR code for an authenticator."""
    return (
        f"otpauth://totp/{issuer}:{username}"
        f"?secret={secret_b32}&issuer={issuer}&period=30&digits=6"
    )
