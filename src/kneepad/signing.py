"""Key files and domain-separated signatures for policies, approvals and exports."""

from __future__ import annotations

import hashlib
import os
import re
from typing import Tuple

from . import ed25519

PRIVATE_PREFIX = "kneepad-ed25519-private:"
PUBLIC_PREFIX = "kneepad-ed25519-public:"
_BIN = getattr(os, "O_BINARY", 0)


class BadKey(ValueError):
    """A key file or key string is missing or malformed."""


def key_id(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()[:16]


def parse_public(text: str) -> bytes:
    t = text.strip()
    if t.startswith(PUBLIC_PREFIX):
        t = t[len(PUBLIC_PREFIX):]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", t):
        raise BadKey("a public key looks like kneepad-ed25519-public:<64 hex characters>")
    return bytes.fromhex(t)


def load_public(value: str) -> bytes:
    """A public key given as text or as the path of a .pub file."""
    try:
        return parse_public(value)
    except BadKey:
        try:
            with open(value, encoding="ascii") as fh:
                return parse_public(fh.read())
        except (OSError, UnicodeDecodeError) as exc:
            raise BadKey(f"{value}: not a public key, and not a readable key file ({exc})") from None


def load_private(path: str) -> bytes:
    try:
        with open(path, encoding="ascii") as fh:
            t = fh.read().strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise BadKey(f"cannot read the private key {path}: {exc}") from None
    if not t.startswith(PRIVATE_PREFIX) or not re.fullmatch(r"[0-9a-f]{64}", t[len(PRIVATE_PREFIX):]):
        raise BadKey(f"{path} is not a Kneepad private key")
    return bytes.fromhex(t[len(PRIVATE_PREFIX):])


def generate(path: str) -> Tuple[str, str]:
    """Write PATH (private, 0600) and PATH.pub. Never overwrites. Returns (public key text, key id)."""
    seed = ed25519.generate_seed()
    pub = ed25519.public_key(seed)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BIN, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(PRIVATE_PREFIX + seed.hex() + "\n")
    if os.name == "nt":
        from . import winacl
        winacl.tighten_if_exposed(path, False)
    text = PUBLIC_PREFIX + pub.hex()
    with open(path + ".pub", "w", encoding="ascii") as fh:
        fh.write(text + "\n")
    return text, key_id(pub)


def sign(domain: str, seed: bytes, payload: bytes) -> str:
    """The domain keeps a signature made for one purpose (an approval) from being accepted for another (a policy)."""
    return ed25519.sign(seed, domain.encode("ascii") + b"\n" + payload).hex()


def verify(domain: str, public: bytes, payload: bytes, sig_hex: str) -> bool:
    if not isinstance(sig_hex, str) or not re.fullmatch(r"[0-9a-f]{128}", sig_hex):
        return False
    return ed25519.verify(public, domain.encode("ascii") + b"\n" + payload, bytes.fromhex(sig_hex))
