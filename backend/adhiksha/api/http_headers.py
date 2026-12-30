"""Safe HTTP header helpers (RFC 5987 Content-Disposition preventing CRLF/quote injection)."""

from __future__ import annotations

import re
from typing import Literal
from urllib.parse import quote

_CONTROL_AND_UNSAFE_RE = re.compile(r'[\x00-\x1f\x7f"\\/;]')


def safe_content_disposition(
    disposition: Literal["inline", "attachment"],
    filename: str,
) -> str:
    """Build an RFC 6266 / RFC 5987 safe Content-Disposition header value."""
    # Strip path segments and any CR/LF, control chars, quotes, or backslashes.
    base = filename.replace("\\", "/").split("/")[-1]
    base = base.strip() or "artifact.bin"
    ascii_fallback = _CONTROL_AND_UNSAFE_RE.sub("_", base).encode("ascii", errors="ignore").decode("ascii").strip()
    if not ascii_fallback:
        ascii_fallback = "artifact.bin"
    utf8_encoded = quote(base.replace("\r", "").replace("\n", ""), safe="")
    return f"{disposition}; filename=\"{ascii_fallback}\"; filename*=UTF-8''{utf8_encoded}"
