"""MAC address → vendor lookup (offline).

Uses netaddr's bundled IEEE OUI registry, so no network is needed. Also flags
randomized/private MACs (phones, laptops, modern Apple/Android devices), which
have no real vendor to look up.
"""

from __future__ import annotations

from netaddr import EUI
from netaddr.core import NotRegisteredError


def normalize_mac(mac: str) -> str | None:
    """Pad unpadded octets ('a8:96:9:f6:e:f') and accept '-' separators (Windows)."""
    parts = (mac or "").strip().lower().replace("-", ":").split(":")
    if len(parts) != 6:
        return None
    try:
        return ":".join(f"{int(p, 16):02x}" for p in parts)
    except ValueError:
        return None


def is_randomized(mac: str) -> bool:
    """True if the locally-administered bit is set (a randomized/private MAC)."""
    try:
        first = int(mac.split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first & 0x02)


def vendor_for_mac(mac: str) -> str:
    norm = normalize_mac(mac)
    if not norm:
        return "unknown"
    if is_randomized(norm):
        return "randomized (phone/laptop)"
    try:
        return str(EUI(norm).oui.registration().org)
    except (NotRegisteredError, Exception):  # noqa: BLE001
        return "unknown"
