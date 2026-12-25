"""Helpers for Google Drive source URLs.

API keys must never be stored in tracked source files.  Source URLs are kept
without a ``key=`` query parameter; the configured GOOGLE_DRIVE_API_KEY is
injected at runtime when a URL is fetched.
"""

import os
import urllib.parse

_DRIVE_FILES_HOSTS = {"www.googleapis.com", "googleapis.com"}


def sanitize_google_drive_url(url: str, api_key: str | None = None) -> str:
    """Strip embedded Google API keys from Drive URLs and apply the env key.

    Only Google Drive v3 file endpoints are modified.  Other URLs are returned
    unchanged.  Any pre-existing ``key`` parameter is always removed so a key
    committed to a feed can never be used or propagated.
    """
    if not isinstance(url, str) or not url.strip():
        return url
    value = url.strip()
    try:
        parsed = urllib.parse.urlsplit(value)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return value
    if host not in _DRIVE_FILES_HOSTS or not parsed.path.startswith("/drive/v3/files/"):
        return value

    file_id = parsed.path[len("/drive/v3/files/"):].strip("/")
    if api_key is None:
        api_key = os.environ.get("GOOGLE_DRIVE_API_KEY", "")
    key = (api_key or "").strip()

    if key:
        query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        query = [(name, item) for name, item in query if name.lower() != "key"]
        query.append(("key", key))
        return urllib.parse.urlunsplit((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            urllib.parse.urlencode(query),
            parsed.fragment,
        ))

    # Public Drive files can be downloaded without an API key; use the
    # user-content endpoint when GOOGLE_DRIVE_API_KEY is not configured.
    if not file_id or "/" in file_id:
        return value
    public_query = urllib.parse.urlencode({
        "id": file_id,
        "export": "download",
        "confirm": "t",
    })
    return urllib.parse.urlunsplit((
        "https",
        "drive.usercontent.google.com",
        "/download",
        public_query,
        parsed.fragment,
    ))
