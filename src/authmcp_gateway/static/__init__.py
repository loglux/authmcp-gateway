import hashlib
import re
from pathlib import Path

STATIC_DIR = Path(__file__).parent
_ASSET = re.compile(r"""(?<=["'])/static/([\w.-]+\.(?:css|js))(?=["'])""")


def version_assets(html: str) -> str:
    """Add each stylesheet's and script's content hash to its address.

    Static files are cached as immutable, so an unchanged address would keep an
    upgraded gateway drawing its pages with the files of the previous version.

    Args:
        html: A page about to be sent

    Returns:
        The page with "/static/name?v=<hash>" addresses
    """

    def versioned(match: re.Match[str]) -> str:
        try:
            content = (STATIC_DIR / match.group(1)).read_bytes()
        except OSError:
            return match.group(0)
        return f"{match.group(0)}?v={hashlib.sha256(content).hexdigest()[:12]}"

    return _ASSET.sub(versioned, html)
