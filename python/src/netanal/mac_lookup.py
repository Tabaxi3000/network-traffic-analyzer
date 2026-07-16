"""
mac_lookup.py

MAC address OUI (Organizationally Unique Identifier) manufacturer lookup

Resolves the vendor that manufactured a network interface from the first
three bytes of its MAC address. A small built-in table of common vendors
ships with the tool so lookups work out of the box; a full IEEE OUI
registry (oui.txt) or a simple ``PREFIX,Vendor`` CSV can be loaded at
runtime to extend coverage. Results are cached so repeated lookups of the
same address are effectively free.

Key exports:
  normalize_oui() - Extract the uppercase 6-hex-digit OUI prefix from a MAC
  lookup_manufacturer() - Resolve a MAC to a vendor name using the active database
  load_oui_file() - Parse an IEEE oui.txt or CSV file into a prefix->vendor dict
  register_oui_database() - Merge additional prefix->vendor entries into the active database
  get_oui_database() - Return the active prefix->vendor mapping

Connects to:
  output.py - annotates streamed packets with the source vendor when known
  main.py - loads a user-supplied OUI database via the capture command
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

UNKNOWN_VENDOR = "Unknown"

# A small starter set of well-known OUI prefixes. This is intentionally
# tiny; call register_oui_database() with load_oui_file() output to get
# full IEEE coverage.
_BUILTIN_OUI: dict[str, str] = {
    "A483E7": "Apple, Inc.",
    "001422": "Dell Inc.",
    "F0F61C": "Apple, Inc.",
    "3C0754": "Apple, Inc.",
    "001A11": "Google, Inc.",
    "3C5AB4": "Google, Inc.",
    "001B63": "Apple, Inc.",
    "000C29": "VMware, Inc.",
    "005056": "VMware, Inc.",
    "080027": "PCS Systemtechnik GmbH (VirtualBox)",
    "0050F2": "Microsoft Corporation",
    "B827EB": "Raspberry Pi Foundation",
    "DCA632": "Raspberry Pi Trading Ltd",
    "001D0F": "TP-Link Technologies",
    "00259C": "Cisco-Linksys, LLC",
    "0018E7": "Netgear",
    "FCFBFB": "Cisco Systems, Inc.",
    "00000C": "Cisco Systems, Inc.",
    "D4CA6D": "Routerboard.com (MikroTik)",
    "525400": "QEMU/KVM Virtual NIC",
}

_HEX_RE = re.compile(r"[0-9A-Fa-f]")

# The active database; starts as a copy of the built-in table.
_active_db: dict[str, str] = dict(_BUILTIN_OUI)


def normalize_oui(mac_address: str) -> str | None:
    """
    Return the uppercase 6-hex-digit OUI prefix of a MAC address

    Accepts colon-, hyphen-, or dot-separated MACs (and bare hex). Returns
    None when the input does not contain at least three octets of hex.
    """
    if not mac_address:
        return None
    hex_digits = "".join(_HEX_RE.findall(mac_address))
    if len(hex_digits) < 6:
        return None
    return hex_digits[:6].upper()


def _lookup_in(oui: str | None, database: dict[str, str]) -> str:
    """
    Resolve an OUI prefix against a specific database
    """
    if oui is None:
        return UNKNOWN_VENDOR
    return database.get(oui, UNKNOWN_VENDOR)


@lru_cache(maxsize=4096)
def lookup_manufacturer(mac_address: str) -> str:
    """
    Resolve a MAC address to a manufacturer name using the active database

    Returns ``"Unknown"`` when the OUI is not present. Results are cached,
    so register any custom database before performing lookups (or call
    lookup_manufacturer.cache_clear() after registering).
    """
    return _lookup_in(normalize_oui(mac_address), _active_db)


def register_oui_database(
    entries: dict[str, str],
    *,
    replace: bool = False,
) -> None:
    """
    Merge additional prefix->vendor entries into the active database

    Prefixes are normalized to uppercase, separator-free hex. When replace
    is True the built-in entries are discarded first. The lookup cache is
    cleared so subsequent lookups see the new data.
    """
    global _active_db
    if replace:
        _active_db = {}
    for prefix, vendor in entries.items():
        normalized = normalize_oui(prefix) if ":" in prefix or "-" in prefix else None
        key = normalized or "".join(_HEX_RE.findall(prefix))[:6].upper()
        if len(key) == 6:
            _active_db[key] = vendor
    lookup_manufacturer.cache_clear()


def get_oui_database() -> dict[str, str]:
    """
    Return a copy of the active prefix->vendor mapping
    """
    return dict(_active_db)


def load_oui_file(path: Path) -> dict[str, str]:
    """
    Parse an OUI database file into a prefix->vendor mapping

    Supports two formats:
      * IEEE oui.txt lines, e.g. ``A4-83-E7   (hex)\\tApple, Inc.``
      * Simple CSV lines, e.g. ``A483E7,Apple, Inc.``

    Unparseable lines are skipped.
    """
    database: dict[str, str] = {}
    text = path.read_text(encoding="utf-8", errors="replace")

    for line in text.splitlines():
        vendor: str | None = None
        prefix: str | None = None

        if "(hex)" in line:
            # IEEE format: "A4-83-E7   (hex)\t\tApple, Inc."
            left, _, right = line.partition("(hex)")
            prefix = normalize_oui(left.strip())
            vendor = right.strip()
        elif "(base 16)" in line:
            # IEEE companion line; the "(hex)" line already carried it
            continue
        elif "," in line:
            # CSV format: "A483E7,Apple, Inc."
            raw_prefix, _, raw_vendor = line.partition(",")
            hex_only = "".join(_HEX_RE.findall(raw_prefix))
            if len(hex_only) >= 6:
                prefix = hex_only[:6].upper()
                vendor = raw_vendor.strip()

        if prefix and len(prefix) == 6 and vendor:
            database[prefix] = vendor

    return database


__all__ = [
    "UNKNOWN_VENDOR",
    "get_oui_database",
    "load_oui_file",
    "lookup_manufacturer",
    "normalize_oui",
    "register_oui_database",
]
