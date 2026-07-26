"""
=================================================================================
 AutoSec AI — core/auth.py
 Developed by Hadi_X_Hacker | Powered by AutoSec AI Core
 License: MIT — see LICENSE.md
=================================================================================

DEEP LOGIC
----------
Two jobs, both done with Python's STANDARD LIBRARY ONLY (hashlib, hmac,
secrets) — deliberately avoiding bcrypt/argon2 third-party packages. Not
because they're worse (they're actually stronger for password hashing) but
because they're Rust/C-extension based and are exactly what broke your
Termux install earlier. PBKDF2-HMAC-SHA256 via `hashlib.pbkdf2_hmac` is
built into every Python 3 install, is still an approved, non-broken KDF
(NIST SP 800-63B lists it as acceptable), and needs zero compilation.
If you later deploy to a normal Linux server (not a phone), swapping to
bcrypt/argon2 is a drop-in replacement for `hash_password`/`verify_password`.

1. PASSWORD HASHING (never store plaintext, never use raw SHA256 alone —
   that's crackable at billions/sec on a GPU with no per-user salt).
   - Random 16-byte salt per user (`secrets.token_bytes`), stored alongside
     the hash (`salt:hash` format) — no rainbow table can be precomputed
     against distinct salts.
   - 200,000 PBKDF2 iterations — deliberately slow (~100ms) so brute-forcing
     a stolen hash database is expensive even for critical data like this.

2. SESSION COOKIES (not JWT-in-localStorage — deliberately)
   - Session token = `user_id:expiry:signature`, HMAC-signed with a server
     secret (`SESSION_SECRET`). Client never sees or can forge the
     signature without the secret.
   - Delivered as an httpOnly, SameSite=Lax cookie — JavaScript on the page
     literally cannot read it (defends against XSS token theft), and
     SameSite blocks it being sent on cross-site requests (defends against
     a large class of CSRF).
   - Stateless: no server-side session store needed to verify a cookie,
     just re-check the HMAC. Simpler ops than JWT for the same guarantees
     at this scale, and doesn't drag in a JWT library dependency.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

SESSION_SECRET = os.environ.get("AUTOSEC_SESSION_SECRET")
if not SESSION_SECRET:
    # Dev fallback ONLY — every real deployment must set this env var to a
    # long random value, or sessions become forgeable/won't survive restarts
    # consistently across multiple server processes.
    SESSION_SECRET = secrets.token_hex(32)
    print("[auth] WARNING: AUTOSEC_SESSION_SECRET not set — using an ephemeral "
          "random secret for this process only. Set it explicitly in production, "
          "e.g.: export AUTOSEC_SESSION_SECRET=$(openssl rand -hex 32)")

PBKDF2_ITERATIONS = 200_000
SESSION_TTL_SECONDS = 60 * 60 * 24 * 14  # 14 days


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #
def hash_password(plain_password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{salt.hex()}:{derived.hex()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    try:
        salt_hex, hash_hex = stored_hash.split(":")
    except ValueError:
        return False
    salt = bytes.fromhex(salt_hex)
    derived = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    # constant-time comparison — prevents timing attacks on the hash check
    return hmac.compare_digest(derived.hex(), hash_hex)


# --------------------------------------------------------------------------- #
# Signed session tokens
# --------------------------------------------------------------------------- #
def create_session_token(user_id: str) -> str:
    expiry = int(time.time()) + SESSION_TTL_SECONDS
    payload = f"{user_id}:{expiry}"
    signature = hmac.new(SESSION_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{signature}"


def verify_session_token(token: str) -> str | None:
    """Returns user_id if valid and not expired, else None."""
    try:
        user_id, expiry_str, signature = token.split(":")
        expiry = int(expiry_str)
    except (ValueError, AttributeError):
        return None

    payload = f"{user_id}:{expiry}"
    expected_signature = hmac.new(SESSION_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(expected_signature, signature):
        return None
    if time.time() > expiry:
        return None
    return user_id


def is_valid_email(email: str) -> bool:
    """Minimal sanity check — not a full RFC 5322 validator, just guards obvious junk."""
    return bool(email) and "@" in email and "." in email.split("@")[-1] and len(email) < 255


def is_valid_password(password: str) -> tuple[bool, str]:
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
    if len(password) > 128:
        return False, "Password is too long."
    return True, ""
