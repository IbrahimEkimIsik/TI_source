import ipaddress
import re
from typing import Literal
from urllib.parse import urlparse

InputType = Literal["ip", "hash", "domain", "url"]

_HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def detect(value: str) -> InputType:
    value = value.strip()

    # URL — has a scheme (http/https/ftp) or contains a path component
    parsed = urlparse(value)
    if parsed.scheme in ("http", "https", "ftp") and parsed.netloc:
        return "url"

    # Strip port before IP check
    ip_candidate = value.split(":")[0] if ":" in value and not value.count(":") > 1 else value
    try:
        ipaddress.ip_address(ip_candidate)
        return "ip"
    except ValueError:
        pass

    # Hash (MD5=32, SHA1=40, SHA256=64)
    if _HASH_RE.match(value):
        return "hash"

    # Domain
    if _DOMAIN_RE.match(value):
        return "domain"

    raise ValueError(f"Cannot determine input type for: {value!r}")
