"""
ioc_parser.py

Reads indicators of compromise (IOCs) from a text file and works out what
type each one is: IPv4 or IPv6 address, URL, email address, domain, or file
hash (MD5, SHA-1, SHA-256). Later steps use the type to decide which
threat-intel service to ask about each IOC.

Usage:
    python ioc_parser.py iocs.txt
"""

import ipaddress
import re
import sys
from pathlib import Path

# Hash type is decided by length: MD5 is 32 hex characters, SHA-1 is 40 and SHA-256 is 64.
HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}

HEX_PATTERN = re.compile(r"^[A-Fa-f0-9]+$")
URL_PATTERN = re.compile(r"^(https?|ftp)://", re.IGNORECASE)
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+$")
# Labels of letters, digits and hyphens joined by dots, ending in a 2+ letter top-level domain.
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)


def refang(value):
    """Turn a defanged IOC back into its real form."""
    # Threat reports often "defang" IOCs (hxxp://evil[.]com) so nobody clicks them by accident.
    # The checks below need the real form, so I undo the common defanging styles here.
    value = value.strip()
    value = re.sub(r"^hxxp", "http", value, flags=re.IGNORECASE)
    for defanged, real in (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":"), ("[@]", "@")):
        value = value.replace(defanged, real)
    return value


def classify(value):
    """Return the IOC type for one value, or 'unknown' if nothing matches."""
    # An IP address is the easiest thing to confirm, and Python's ipaddress module does it
    # properly (it rejects things like 999.1.1.1), so that check comes first.
    try:
        ip = ipaddress.ip_address(value)
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass

    if URL_PATTERN.match(value):
        return "url"

    # For an email, the part after the @ also has to be a real-looking domain.
    if EMAIL_PATTERN.match(value) and DOMAIN_PATTERN.match(value.split("@")[1]):
        return "email"

    # A hash is pure hex with one of the known lengths, so a 32-character hex string is MD5.
    if HEX_PATTERN.match(value) and len(value) in HASH_LENGTHS:
        return HASH_LENGTHS[len(value)]

    if DOMAIN_PATTERN.match(value):
        return "domain"

    return "unknown"


def load_iocs(path):
    """Read IOCs from a file, skipping blank lines, comments and duplicates."""
    iocs = []
    seen = set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        # Blank lines and lines starting with # are notes for people, not IOCs.
        if not line or line.startswith("#"):
            continue
        value = refang(line)
        # The same IOC often shows up twice in a report; looking it up twice would waste API calls.
        if value.lower() in seen:
            continue
        seen.add(value.lower())
        iocs.append({"value": value, "type": classify(value)})
    return iocs


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "iocs.txt"
    if not Path(path).exists():
        sys.exit(f"File not found: {path}")

    iocs = load_iocs(path)
    print(f"{'TYPE':<8} VALUE")
    print("-" * 60)
    for ioc in iocs:
        print(f"{ioc['type']:<8} {ioc['value']}")

    unknown = sum(1 for ioc in iocs if ioc["type"] == "unknown")
    print("-" * 60)
    print(f"{len(iocs)} IOCs loaded, {unknown} unrecognised")


if __name__ == "__main__":
    main()
