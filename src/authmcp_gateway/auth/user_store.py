"""SQLite database operations for user authentication."""

import hashlib
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, cast

# Unified DB context manager — re-exported for backward compatibility
from authmcp_gateway.db import get_db as get_db_connection  # noqa: F401

# File-based logging setup
from authmcp_gateway.logging_config import (
    log_auth_event_to_file,
    setup_file_logger,
)

# Module logger for application-level error reporting (separate from the
# file-based auth-event audit log).
logger = logging.getLogger(__name__)

# Global loggers (initialized on first use)
_auth_logger = None


def get_auth_logger():
    """Get or create auth logger."""
    global _auth_logger
    if _auth_logger is None:
        log_file = Path("data/logs/auth.log")
        _auth_logger = setup_file_logger("auth_events", log_file)
    return _auth_logger


def init_database(db_path: str):
    """Initialize database with schema.

    Args:
        db_path: Path to SQLite database file
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()

        # Users table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                full_name TEXT,
                is_active BOOLEAN DEFAULT 1,
                is_superuser BOOLEAN DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login_at TIMESTAMP
            )
        """)

        # Refresh tokens table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS refresh_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT UNIQUE NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                revoked BOOLEAN DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)

        # User access tokens (single active token per user)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_access_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE NOT NULL,
                access_token TEXT NOT NULL,
                token_jti TEXT UNIQUE NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)

        # Admin access tokens (single active token per user for admin panel)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS admin_access_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE NOT NULL,
                access_token TEXT NOT NULL,
                token_jti TEXT UNIQUE NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)

        # Token blacklist table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS token_blacklist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_jti TEXT UNIQUE NOT NULL,
                expires_at TIMESTAMP NOT NULL,
                blacklisted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Auth audit log table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS auth_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                user_id INTEGER,
                username TEXT,
                ip_address TEXT,
                user_agent TEXT,
                success BOOLEAN DEFAULT 1,
                details TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
            )
        """)

        # Create indexes for performance
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id ON refresh_tokens(user_id)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_refresh_tokens_token_hash ON refresh_tokens(token_hash)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_user_access_tokens_user_id ON user_access_tokens(user_id)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_user_access_tokens_token_jti ON user_access_tokens(token_jti)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_admin_access_tokens_user_id ON admin_access_tokens(user_id)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_admin_access_tokens_token_jti ON admin_access_tokens(token_jti)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_token_blacklist_jti ON token_blacklist(token_jti)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_auth_audit_log_user_id ON auth_audit_log(user_id)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_auth_audit_log_timestamp ON auth_audit_log(timestamp)
        """)

        # Security events table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                user_id INTEGER,
                username TEXT,
                ip_address TEXT,
                endpoint TEXT,
                method TEXT,
                details TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
            )
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_events_severity ON security_events(severity)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events(timestamp)
        """)

        # MCP requests log table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS mcp_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                mcp_server_id INTEGER,
                method TEXT NOT NULL,
                tool_name TEXT,
                success BOOLEAN NOT NULL,
                error_message TEXT,
                response_time_ms INTEGER,
                ip_address TEXT,
                client_id TEXT,
                client_name TEXT,
                user_agent TEXT,
                request_id TEXT,
                path TEXT,
                event_kind TEXT,
                is_suspicious BOOLEAN DEFAULT 0,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
                FOREIGN KEY (mcp_server_id) REFERENCES mcp_servers(id) ON DELETE SET NULL
            )
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_mcp_requests_user_id ON mcp_requests(user_id)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_mcp_requests_server_id ON mcp_requests(mcp_server_id)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_mcp_requests_timestamp ON mcp_requests(timestamp)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_mcp_requests_suspicious ON mcp_requests(is_suspicious)
        """)

        # Ensure new MCP request columns exist for older DBs
        try:
            cursor.execute("PRAGMA table_info(mcp_requests)")
            existing_cols = {row[1] for row in cursor.fetchall()}
            new_cols = {
                "client_id": "TEXT",
                "client_name": "TEXT",
                "user_agent": "TEXT",
                "request_id": "TEXT",
                "path": "TEXT",
                "event_kind": "TEXT",
                "protocol_version": "TEXT",
            }
            for col, col_type in new_cols.items():
                if col not in existing_cols:
                    cursor.execute(f"ALTER TABLE mcp_requests ADD COLUMN {col} {col_type}")
        except Exception as e:
            logger = get_auth_logger()
            logger.warning(f"Failed to ensure mcp_requests columns: {e}")

        # OAuth clients (Dynamic Client Registration)
        try:
            from .client_store import init_oauth_clients_table

            init_oauth_clients_table(db_path)
        except Exception as e:
            logger = get_auth_logger()
            logger.error(f"Failed to initialize oauth_clients table: {e}")

        # A2 migration: scrub any plaintext JWTs that older builds persisted
        # to the access_token column. Single-session enforcement only needs
        # (token_jti, expires_at), so we never want the full token at rest.
        # New writes already store "" via upsert_user_access_token /
        # upsert_admin_access_token; this clears legacy rows in-place.
        try:
            cursor.execute(
                "UPDATE user_access_tokens SET access_token = '' "
                "WHERE access_token IS NOT NULL AND access_token != ''"
            )
            user_cleared = cursor.rowcount
            cursor.execute(
                "UPDATE admin_access_tokens SET access_token = '' "
                "WHERE access_token IS NOT NULL AND access_token != ''"
            )
            admin_cleared = cursor.rowcount
            if user_cleared or admin_cleared:
                get_auth_logger().info(
                    "Scrubbed plaintext JWTs from access_token columns " "(user=%d, admin=%d)",
                    user_cleared,
                    admin_cleared,
                )
        except sqlite3.Error as e:
            get_auth_logger().error(f"Failed to scrub plaintext access_token columns: {e}")


def create_user(
    db_path: str,
    username: str,
    email: str,
    password_hash: str,
    full_name: Optional[str] = None,
    is_superuser: bool = False,
) -> int:
    """Create a new user.

    Args:
        db_path: Path to SQLite database file
        username: Unique username
        email: Unique email address
        password_hash: Bcrypt hashed password
        full_name: Optional full name
        is_superuser: Whether user has superuser privileges

    Returns:
        int: User ID of created user

    Raises:
        sqlite3.IntegrityError: If username or email already exists
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO users (username, email, password_hash, full_name, is_superuser)
            VALUES (?, ?, ?, ?, ?)
            """,
            (username, email, password_hash, full_name, is_superuser),
        )
        return cast(int, cursor.lastrowid)


def get_user_by_username(db_path: str, username: str) -> Optional[Dict[str, Any]]:
    """Get user by username.

    Args:
        db_path: Path to SQLite database file
        username: Username to look up

    Returns:
        Optional[Dict[str, Any]]: User data as dictionary, or None if not found
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        return dict(row) if row else None


def get_user_by_id(db_path: str, user_id: int) -> Optional[Dict[str, Any]]:
    """Get user by ID.

    Args:
        db_path: Path to SQLite database file
        user_id: User ID to look up

    Returns:
        Optional[Dict[str, Any]]: User data as dictionary, or None if not found
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        return dict(row) if row else None


def get_active_user(db_path: str, user_id: int) -> Optional[Dict[str, Any]]:
    """The user a token may still act for.

    A token stays signed and unexpired after its user is disabled or deleted,
    so every place that accepts one asks here.

    Returns:
        The user, or None if there is no such user or the account is disabled.
    """
    user = get_user_by_id(db_path, user_id)
    return user if user and user["is_active"] else None


def update_last_login(db_path: str, user_id: int):
    """Update last_login_at timestamp for user.

    Args:
        db_path: Path to SQLite database file
        user_id: User ID to update
    """
    now = datetime.now(timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, user_id))


def update_user_password_hash(db_path: str, user_id: int, password_hash: str) -> None:
    """Update stored password hash for a user (used for hash migration)."""
    now = datetime.now(timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE users
            SET password_hash = ?, updated_at = ?
            WHERE id = ?
            """,
            (password_hash, now, user_id),
        )


def try_upgrade_password_hash(
    db_path: str,
    user_id: int,
    upgraded_hash: Optional[str],
    username: str,
) -> None:
    """Best-effort password-hash upgrade after a successful login.

    `verify_password_with_rehash` returns a non-None ``upgraded_hash`` when
    the stored bcrypt cost is below the current target. Persist it if so;
    silently log on DB failure since the user is already authenticated and
    the next login will retry the upgrade.

    Args:
        db_path: SQLite database path.
        user_id: ID of the authenticated user.
        upgraded_hash: New hash from ``verify_password_with_rehash`` (may be
            ``None`` — in which case this function does nothing).
        username: For the log line; not used in the SQL.
    """
    if not upgraded_hash:
        return
    try:
        update_user_password_hash(db_path, user_id, upgraded_hash)
    except sqlite3.Error:
        logger.exception("Failed to upgrade password hash for user '%s'", username)


def save_refresh_token(db_path: str, user_id: int, token_hash: str, expires_at: datetime):
    """Save refresh token hash.

    Args:
        db_path: Path to SQLite database file
        user_id: User ID
        token_hash: SHA256 hash of refresh token
        expires_at: Token expiration datetime
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO refresh_tokens (user_id, token_hash, expires_at)
            VALUES (?, ?, ?)
            """,
            (user_id, token_hash, expires_at.isoformat()),
        )


def verify_refresh_token(db_path: str, token_hash: str) -> Optional[int]:
    """Verify refresh token and return user_id.

    Args:
        db_path: Path to SQLite database file
        token_hash: SHA256 hash of refresh token

    Returns:
        Optional[int]: User ID if token is valid and not expired/revoked, None otherwise
    """
    now = datetime.now(timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT user_id FROM refresh_tokens
            WHERE token_hash = ?
            AND expires_at > ?
            AND revoked = 0
            """,
            (token_hash, now),
        )
        row = cursor.fetchone()
        return row["user_id"] if row else None


def revoke_refresh_token(db_path: str, token_hash: str):
    """Revoke refresh token.

    Args:
        db_path: Path to SQLite database file
        token_hash: SHA256 hash of refresh token
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?", (token_hash,))


def revoke_all_user_tokens(db_path: str, user_id: int):
    """Revoke all refresh tokens for a user.

    Args:
        db_path: Path to SQLite database file
        user_id: User ID
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", (user_id,))


def blacklist_token(db_path: str, token_jti: str, expires_at: datetime):
    """Add token to blacklist.

    Args:
        db_path: Path to SQLite database file
        token_jti: JWT ID (jti claim)
        expires_at: Token expiration datetime
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR IGNORE INTO token_blacklist (token_jti, expires_at)
            VALUES (?, ?)
            """,
            (token_jti, expires_at.isoformat()),
        )


def is_token_blacklisted(db_path: str, token_jti: str) -> bool:
    """Check if token is blacklisted.

    Args:
        db_path: Path to SQLite database file
        token_jti: JWT ID (jti claim)

    Returns:
        bool: True if token is blacklisted, False otherwise
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM token_blacklist WHERE token_jti = ?", (token_jti,))
        return cursor.fetchone() is not None


def cleanup_expired_tokens(db_path: str):
    """Delete expired tokens and blacklist entries.

    Args:
        db_path: Path to SQLite database file
    """
    now = datetime.now(timezone.utc).isoformat()
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()

        # Delete expired refresh tokens
        cursor.execute("DELETE FROM refresh_tokens WHERE expires_at <= ?", (now,))

        # Delete expired blacklist entries
        cursor.execute("DELETE FROM token_blacklist WHERE expires_at <= ?", (now,))


def log_auth_event(
    db_path: str,
    event_type: str,
    user_id: Optional[int] = None,
    username: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    success: bool = True,
    details: Optional[str] = None,
):
    """Log authentication event to database.

    Args:
        db_path: Path to SQLite database
        event_type: Type of event (e.g., "login", "logout", "token_refresh", "failed_login")
        user_id: Optional user ID
        username: Optional username (useful when user_id not available)
        ip_address: Optional client IP address
        user_agent: Optional client user agent
        success: Whether the event was successful
        details: Optional additional details
    """
    try:
        from datetime import datetime, timezone

        with get_db_connection(db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO auth_audit_log (
                    event_type, user_id, username, ip_address,
                    user_agent, success, details, timestamp
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_type,
                    user_id,
                    username,
                    ip_address,
                    user_agent,
                    success,
                    details,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

        # Also log to file for debugging (optional)
        logger = get_auth_logger()
        log_auth_event_to_file(
            logger=logger,
            event_type=event_type,
            user_id=user_id,
            username=username,
            ip_address=ip_address,
            user_agent=user_agent,
            success=success,
            details=details,
        )

    except Exception as e:
        # Fallback to file logging if database fails
        import logging

        logging.error(f"Failed to log auth event to database: {e}")
        logger = get_auth_logger()
        log_auth_event_to_file(
            logger=logger,
            event_type=event_type,
            user_id=user_id,
            username=username,
            ip_address=ip_address,
            user_agent=user_agent,
            success=success,
            details=details,
        )


def hash_token(token: str) -> str:
    """Hash a token using SHA256.

    Args:
        token: Token to hash

    Returns:
        str: Hex digest of SHA256 hash
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_user_access_token(db_path: str, user_id: int) -> Optional[Dict[str, Any]]:
    """Get the stored access token metadata for a user, if any."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT token_jti, expires_at FROM user_access_tokens WHERE user_id = ?", (user_id,)
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def get_admin_access_token(db_path: str, user_id: int) -> Optional[Dict[str, Any]]:
    """Get the stored admin access token metadata for a user, if any."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT token_jti, expires_at FROM admin_access_tokens WHERE user_id = ?", (user_id,)
        )
        row = cursor.fetchone()
        return dict(row) if row else None


def upsert_user_access_token(
    db_path: str, user_id: int, access_token: str, token_jti: str, expires_at: datetime
) -> None:
    """Insert or update the single active access token for a user."""
    expires_value = expires_at.isoformat()
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO user_access_tokens (user_id, access_token, token_jti, expires_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                access_token = excluded.access_token,
                token_jti = excluded.token_jti,
                expires_at = excluded.expires_at,
                updated_at = CURRENT_TIMESTAMP
            """,
            (user_id, "", token_jti, expires_value),
        )


def upsert_admin_access_token(
    db_path: str, user_id: int, access_token: str, token_jti: str, expires_at: datetime
) -> None:
    """Insert or update the single active admin access token for a user."""
    expires_value = expires_at.isoformat()
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO admin_access_tokens (user_id, access_token, token_jti, expires_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                access_token = excluded.access_token,
                token_jti = excluded.token_jti,
                expires_at = excluded.expires_at,
                updated_at = CURRENT_TIMESTAMP
            """,
            (user_id, "", token_jti, expires_value),
        )


def get_current_user_token_jti(db_path: str, user_id: int) -> Optional[str]:
    """Return the current token JTI for a user, if set."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT token_jti FROM user_access_tokens WHERE user_id = ?", (user_id,))
        row = cursor.fetchone()
        return row["token_jti"] if row else None


def get_current_admin_token_jti(db_path: str, user_id: int) -> Optional[str]:
    """Return the current admin token JTI for a user, if set."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT token_jti FROM admin_access_tokens WHERE user_id = ?", (user_id,))
        row = cursor.fetchone()
        return row["token_jti"] if row else None


def get_all_users(db_path: str) -> list[Dict[str, Any]]:
    """Get all users from the database.

    Args:
        db_path: Path to SQLite database file

    Returns:
        list: List of user dictionaries
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, username, email, full_name, is_active, is_superuser,
                   created_at, updated_at, last_login_at
            FROM users
            ORDER BY created_at DESC
            """)
        return [dict(row) for row in cursor.fetchall()]


def get_auth_logs(
    db_path: str, event_type: Optional[str] = None, limit: int = 100
) -> list[Dict[str, Any]]:
    """Get authentication logs.

    Args:
        db_path: Path to SQLite database file
        event_type: Optional filter by event type
        limit: Maximum number of logs to return

    Returns:
        list: List of log entry dictionaries
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()

        if event_type:
            cursor.execute(
                """
                SELECT id, event_type, user_id, username, ip_address, user_agent,
                       success, details, timestamp as created_at
                FROM auth_audit_log
                WHERE event_type = ?
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (event_type, limit),
            )
        else:
            cursor.execute(
                """
                SELECT id, event_type, user_id, username, ip_address, user_agent,
                       success, details, timestamp as created_at
                FROM auth_audit_log
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            )

        return [dict(row) for row in cursor.fetchall()]


def update_user_status(db_path: str, user_id: int, is_active: bool):
    """Update user active status.

    Args:
        db_path: Path to SQLite database file
        user_id: User ID to update
        is_active: New active status
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE users
            SET is_active = ?, updated_at = ?
            WHERE id = ?
            """,
            (is_active, datetime.now(timezone.utc).isoformat(), user_id),
        )


def make_user_superuser(db_path: str, user_id: int):
    """Make user a superuser.

    Args:
        db_path: Path to SQLite database file
        user_id: User ID to promote
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE users
            SET is_superuser = 1, updated_at = ?
            WHERE id = ?
            """,
            (datetime.now(timezone.utc).isoformat(), user_id),
        )


def delete_user(db_path: str, user_id: int) -> bool:
    """Delete user from database.

    Args:
        db_path: Path to SQLite database file
        user_id: User ID to delete

    Returns:
        bool: True if user was deleted, False if user not found
    """
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()

        # Check if user exists
        cursor.execute("SELECT id FROM users WHERE id = ?", (user_id,))
        if not cursor.fetchone():
            return False

        # Delete user (CASCADE will delete related records)
        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))

        return True
