"""What every place that takes a user name and password does the same way.

The API login, the password grant, the OAuth consent form, the admin panel and the
account page each answer in their own format, but limiting attempts, checking the
password and writing the audit record happen here.
"""

import logging
from dataclasses import dataclass
from typing import Any, Dict, Optional

from starlette.requests import Request

from authmcp_gateway.config import AppConfig
from authmcp_gateway.rate_limiter import get_rate_limiter
from authmcp_gateway.utils import get_request_ip

from .password import verify_password_with_rehash
from .user_store import get_user_by_username, log_auth_event, try_upgrade_password_hash

logger = logging.getLogger(__name__)

INVALID = "invalid"
DISABLED = "disabled"


@dataclass(frozen=True)
class PasswordCheck:
    """Outcome of checking a user name and password.

    Attributes:
        user: The account with that name, empty if there is none
        problem: None, INVALID (no such user or wrong password) or DISABLED
            (right password, disabled account)
    """

    user: Dict[str, Any]
    problem: Optional[str]


def check_password(db_path: str, username: str, password: str) -> PasswordCheck:
    """Check a user name and password.

    Nothing about the account (its state or role) may be told to the caller of a
    sign-in before this has found the password right.

    Args:
        db_path: Path to SQLite database file
        username: Name as typed
        password: Password as typed

    Returns:
        The account and what, if anything, stands in the way
    """
    user = get_user_by_username(db_path, username)
    if not user:
        return PasswordCheck({}, INVALID)
    password_ok, upgraded_hash = verify_password_with_rehash(password, user["password_hash"])
    if not password_ok:
        return PasswordCheck(user, INVALID)
    try_upgrade_password_hash(db_path, user["id"], upgraded_hash, username)
    return PasswordCheck(user, None if user["is_active"] else DISABLED)


def retry_after(
    config: AppConfig,
    request: Request,
    bucket: str,
    limit: Optional[int] = None,
    window: Optional[int] = None,
) -> Optional[int]:
    """Count an attempt from this address against a limit.

    Args:
        config: Application configuration
        request: The attempt
        bucket: Which door is being tried; each has its own counter
        limit: Attempts per window, the sign-in limit by default
        window: Window in seconds, the sign-in window by default

    Returns:
        Seconds to wait if the limit is exceeded, otherwise None
    """
    if not config.rate_limit.enabled:
        return None
    client_ip = get_request_ip(request) or "unknown"
    allowed, seconds = get_rate_limiter().check_limit(
        identifier=f"{bucket}:{client_ip}",
        limit=config.rate_limit.login_limit if limit is None else limit,
        window=config.rate_limit.login_window if window is None else window,
        ip_address=client_ip,
    )
    if allowed:
        return None
    logger.warning(f"Rate limit exceeded for {bucket} from {client_ip}")
    return seconds


def record_auth_event(
    db_path: str,
    request: Request,
    event_type: str,
    username: Optional[str],
    details: str,
    user: Optional[Dict[str, Any]] = None,
    success: bool = False,
) -> None:
    """Write what a request did to the audit log, with the caller's address and browser.

    Args:
        db_path: Path to SQLite database file
        request: The request
        event_type: What kind of event
        username: Name as typed, if any
        details: What happened
        user: The account, when known
        success: Whether the caller was let in
    """
    log_auth_event(
        db_path=db_path,
        event_type=event_type,
        user_id=user["id"] if user else None,
        username=username,
        ip_address=get_request_ip(request),
        user_agent=request.headers.get("user-agent"),
        success=success,
        details=details,
    )
