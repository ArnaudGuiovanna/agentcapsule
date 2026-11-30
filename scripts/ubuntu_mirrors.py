"""HTTPS mirrors of the signed Ubuntu amd64 archive used by build jobs."""

import re
from urllib.parse import urlsplit


ARCHIVE = "https://archive.ubuntu.com/ubuntu"
MIRRORS = (
    "https://mirror.math.princeton.edu/pub/ubuntu",
    "https://ftp.fau.de/ubuntu",
    "https://mirrors.mit.edu/ubuntu",
    "https://azure.archive.ubuntu.com/ubuntu",
    ARCHIVE,
)


def is_pool_url(url):
    """Whether this is a canonical package-pool URL on an approved HTTPS archive."""
    parsed = urlsplit(url)
    if parsed.query or parsed.fragment or not re.fullmatch(r"[A-Za-z0-9._+~/-]+", parsed.path):
        return False
    if any(part in {".", "..", ""} for part in parsed.path[1:].split("/")):
        return False
    return any(url.startswith(base + "/pool/") for base in (*MIRRORS, "https://security.ubuntu.com/ubuntu"))
