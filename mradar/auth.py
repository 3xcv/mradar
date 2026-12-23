"""Analyst accounts: PBKDF2 passwords, lockout, sessions with CSRF tokens (same design as Keystone)."""
import hashlib
import hmac
import secrets

from .db import now

ITERATIONS = 600_000          # OWASP 2023 guidance for PBKDF2-HMAC-SHA256
MAX_FAILED = 5
LOCKOUT_SECONDS = 15 * 60
SESSION_SECONDS = 8 * 3600
COMMON = {"password", "password1", "password123", "123456789012", "qwertyuiop", "welcome123", "letmein123",
          "changeme123", "iloveyou123", "admin1234567", "p@ssw0rd1234", "mradarmradarmradar"}


class PolicyError(ValueError):
    pass


def hash_password(password, iterations=None):
    iterations = iterations or ITERATIONS
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        algo, iterations, salt, digest = stored.split("$")
    except ValueError:
        return False
    if algo != "pbkdf2_sha256":
        return False
    test = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations))
    return hmac.compare_digest(test.hex(), digest)


def check_policy(password, username=""):
    """Length over complexity, a blocklist and no username (NIST SP 800-63B)."""
    if len(password) < 12:
        raise PolicyError("Use at least 12 characters.")
    if password.lower() in COMMON:
        raise PolicyError("That password is on a list of common passwords.")
    if username and username.lower() in password.lower():
        raise PolicyError("The password must not contain the username.")


def create_user(conn, username, name, password, role="analyst", check=True):
    if check:
        check_policy(password, username)
    cur = conn.execute("INSERT INTO users (username, name, role, password) VALUES (?, ?, ?, ?)",
                       (username, name, role, hash_password(password)))
    conn.commit()
    return cur.lastrowid


_DUMMY = None     # a real hash, so unknown usernames take as long to reject as wrong passwords


def login(conn, username, password):
    """Return (user, None) or (None, reason). The reason goes to the auth log, never to the browser."""
    global _DUMMY
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    t = now()
    if user is None:
        _DUMMY = _DUMMY or hash_password(secrets.token_hex(8))
        verify_password(password, _DUMMY)
        return None, "unknown_user"
    if not user["active"]:
        return None, "account_disabled"
    if user["locked_until"] > t:
        return None, "account_locked"
    if not verify_password(password, user["password"]):
        failed = user["failed"] + 1
        locked = t + LOCKOUT_SECONDS if failed >= MAX_FAILED else 0
        conn.execute("UPDATE users SET failed = ?, locked_until = ? WHERE id = ?", (0 if locked else failed, locked, user["id"]))
        conn.commit()
        return None, "account_locked" if locked else "wrong_password"
    conn.execute("UPDATE users SET failed = 0, locked_until = 0 WHERE id = ?", (user["id"],))
    conn.commit()
    return user, None


def _sha(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(conn, user_id):
    token = secrets.token_urlsafe(32)
    conn.execute("DELETE FROM sessions WHERE expires < ?", (now(),))
    conn.execute("INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
                 (_sha(token), user_id, secrets.token_urlsafe(24), now(), now() + SESSION_SECONDS))
    conn.commit()
    return token


def get_session(conn, token):
    if not token:
        return None
    return conn.execute("SELECT s.csrf, u.* FROM sessions s JOIN users u ON u.id = s.user_id "
                        "WHERE s.token_hash = ? AND s.expires > ? AND u.active = 1", (_sha(token), now())).fetchone()


def end_session(conn, token):
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_sha(token or ""),))
    conn.commit()
