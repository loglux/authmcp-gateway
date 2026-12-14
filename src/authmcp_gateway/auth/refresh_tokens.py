"""Refresh tokens: stored as hashes, rotated on every OAuth refresh.

The tokens that descend from one sign-in form a family. Each is bound to the
client and the audience of that sign-in. Using a token that was already
exchanged, after a short grace for parallel refreshes, ends the whole family:
two parties hold it, and there is no telling which one is the owner.
"""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from ..db import get_db
from .jwt_handler import decode_token_unsafe

#: How long a just-exchanged token is still taken. A client that sends two
#: refreshes at once must not lose its sign-in for it.
ROTATION_GRACE = timedelta(seconds=60)

_COLUMNS = ("client_id", "audience", "family_id", "rotated_at")


class TokenReused(Exception):
    """A refresh token was presented again after its grace period."""


def add_columns(cursor: Any) -> None:
    """Migration for databases created before rotation."""
    # The access tokens of each family, so that ending a sign-in cuts them too
    cursor.execute(
        "CREATE TABLE IF NOT EXISTS session_tokens ("
        "family_id TEXT NOT NULL, jti TEXT NOT NULL, expires_at TIMESTAMP NOT NULL)"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_session_tokens_family ON session_tokens(family_id)"
    )
    cursor.execute("PRAGMA table_info(refresh_tokens)")
    present = {row[1] for row in cursor.fetchall()}
    for column in _COLUMNS:
        if column not in present:
            cursor.execute(f"ALTER TABLE refresh_tokens ADD COLUMN {column} TEXT")


def save(
    db_path: str,
    user_id: int,
    token_hash: str,
    expires_at: datetime,
    client_id: Optional[str] = None,
    audience: Optional[str] = None,
    family_id: Optional[str] = None,
    access_token: Optional[str] = None,
) -> None:
    """Store a new refresh token; without ``family_id`` it starts a family.

    ``access_token`` is the one issued with it.
    """
    with get_db(db_path) as conn:
        conn.execute(
            "INSERT INTO refresh_tokens "
            "(user_id, token_hash, expires_at, client_id, audience, family_id) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                user_id,
                token_hash,
                expires_at.isoformat(),
                client_id,
                audience,
                family_id or str(uuid.uuid4()),
            ),
        )
    if access_token:
        link_access(db_path, token_hash, access_token)


def link_access(db_path: str, token_hash: str, access_token: str) -> None:
    """Note that ``access_token`` belongs to the sign-in of this refresh token."""
    claims = decode_token_unsafe(access_token)
    expires_at = datetime.fromtimestamp(claims["exp"], tz=timezone.utc)
    with get_db(db_path) as conn:
        conn.execute(
            "UPDATE refresh_tokens SET family_id = ? WHERE token_hash = ? AND family_id IS NULL",
            (str(uuid.uuid4()), token_hash),
        )
        conn.execute(
            "INSERT INTO session_tokens (family_id, jti, expires_at) "
            "SELECT family_id, ?, ? FROM refresh_tokens WHERE token_hash = ?",
            (claims["jti"], expires_at.isoformat(), token_hash),
        )
        conn.execute(
            "DELETE FROM session_tokens WHERE expires_at <= ?",
            (datetime.now(timezone.utc).isoformat(),),
        )


def find(db_path: str, token_hash: str) -> Optional[Dict[str, Any]]:
    """The stored record of an unexpired token, revoked or not."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM refresh_tokens WHERE token_hash = ? AND expires_at > ?",
            (token_hash, datetime.now(timezone.utc).isoformat()),
        ).fetchone()
    return dict(row) if row else None


def exchange(db_path: str, record: Dict[str, Any]) -> Optional[str]:
    """Spend a token that is about to be replaced.

    Returns:
        The family the replacement belongs to, or None if the token was revoked.

    Raises:
        TokenReused: If it was exchanged before the grace period; the family is
            revoked first.
    """
    now = datetime.now(timezone.utc)
    family_id = record.get("family_id") or str(uuid.uuid4())

    if record["revoked"]:
        rotated_at = record.get("rotated_at")
        if not rotated_at:
            return None
        if now - datetime.fromisoformat(rotated_at) > ROTATION_GRACE:
            revoke_family(db_path, record["token_hash"])
            raise TokenReused()
        return family_id

    with get_db(db_path) as conn:
        conn.execute(
            "UPDATE refresh_tokens SET revoked = 1, rotated_at = ?, family_id = ? "
            "WHERE id = ? AND revoked = 0",
            (now.isoformat(), family_id, record["id"]),
        )
    return family_id


def revoke_family(db_path: str, token_hash: str) -> None:
    """Revoke a token and everything that came from the same sign-in.

    Clearing ``rotated_at`` closes the grace period too.
    """
    with get_db(db_path) as conn:
        conn.execute(
            "UPDATE refresh_tokens SET revoked = 1, rotated_at = NULL "
            "WHERE token_hash = ? OR family_id = "
            "(SELECT family_id FROM refresh_tokens WHERE token_hash = ?)",
            (token_hash, token_hash),
        )


#: A sign-in's identifier; rows from before families stand for themselves.
_SESSION = "COALESCE(family_id, 'token-' || id)"


def list_sessions(db_path: str) -> List[Dict[str, Any]]:
    """Sign-ins that can still be renewed, the most recently used first."""
    now = datetime.now(timezone.utc).isoformat()
    with get_db(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT {_SESSION} AS id, user_id, client_id, audience,
                   MAX(created_at) AS renewed_at, MAX(expires_at) AS expires_at
            FROM refresh_tokens
            WHERE revoked = 0 AND expires_at > ?
            GROUP BY 1
            ORDER BY renewed_at DESC
            """,
            (now,),
        ).fetchall()
        sessions = [dict(row) for row in rows]
        for session in sessions:
            first = conn.execute(
                f"SELECT MIN(created_at) FROM refresh_tokens WHERE {_SESSION} = ?",
                (session["id"],),
            ).fetchone()[0]
            user = conn.execute(
                "SELECT username FROM users WHERE id = ?", (session["user_id"],)
            ).fetchone()
            tracked = conn.execute(
                "SELECT COUNT(*) FROM session_tokens WHERE family_id = ?", (session["id"],)
            ).fetchone()[0]
            session["signed_in_at"] = first
            session["username"] = user[0] if user else None
            # False: an access token issued earlier lives on until it expires
            session["cuts_access"] = tracked > 0
    return sessions


def end_session(db_path: str, session_id: str) -> bool:
    """Revoke a sign-in: no renewal, and its access tokens stop working now.

    Returns:
        False if there is no such live sign-in.
    """
    now = datetime.now(timezone.utc).isoformat()
    with get_db(db_path) as conn:
        live = conn.execute(
            f"SELECT COUNT(*) FROM refresh_tokens "
            f"WHERE {_SESSION} = ? AND revoked = 0 AND expires_at > ?",
            (session_id, now),
        ).fetchone()[0]
        if not live:
            return False
        conn.execute(
            f"UPDATE refresh_tokens SET revoked = 1, rotated_at = NULL WHERE {_SESSION} = ?",
            (session_id,),
        )
        conn.execute(
            "INSERT OR IGNORE INTO token_blacklist (token_jti, expires_at) "
            "SELECT jti, expires_at FROM session_tokens WHERE family_id = ? AND expires_at > ?",
            (session_id, now),
        )
        conn.execute("DELETE FROM session_tokens WHERE family_id = ?", (session_id,))
    return True
