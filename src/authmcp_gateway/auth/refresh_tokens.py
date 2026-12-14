"""Refresh tokens: stored as hashes, rotated on every OAuth refresh.

The tokens that descend from one sign-in form a family. Each is bound to the
client and the audience of that sign-in. Using a token that was already
exchanged, after a short grace for parallel refreshes, ends the whole family:
two parties hold it, and there is no telling which one is the owner.
"""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from ..db import get_db

#: How long a just-exchanged token is still taken. A client that sends two
#: refreshes at once must not lose its sign-in for it.
ROTATION_GRACE = timedelta(seconds=60)

_COLUMNS = ("client_id", "audience", "family_id", "rotated_at")


class TokenReused(Exception):
    """A refresh token was presented again after its grace period."""


def add_columns(cursor: Any) -> None:
    """Migration for databases created before rotation."""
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
) -> None:
    """Store a new refresh token; without ``family_id`` it starts a family."""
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
