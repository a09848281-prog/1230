import ipaddress
import re


ARP_LINE = re.compile(
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s+"
    r"(?P<mac>(?:[0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2})"
)


def parse_arp_neighbors(text: str) -> list[dict[str, str]]:
    """Parse IPv4/MAC entries from Windows arp output."""
    found: dict[str, dict[str, str]] = {}
    for line in text.splitlines():
        match = ARP_LINE.search(line)
        if not match:
            continue
        ip = match.group("ip")
        try:
            ipaddress.IPv4Address(ip)
        except ipaddress.AddressValueError:
            continue
        mac = match.group("mac").replace("-", ":").lower()
        if mac == "ff:ff:ff:ff:ff:ff":
            continue
        found[ip] = {"ip": ip, "mac": mac}
    return sorted(found.values(), key=lambda row: ipaddress.IPv4Address(row["ip"]))


def format_bytes(value: int | float) -> str:
    amount = max(0.0, float(value))
    units = ("B", "KB", "MB", "GB", "TB")
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            return f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{amount:.1f} TB"


def quota_exceeded(used_bytes: int, quota_mb: float) -> bool:
    if quota_mb <= 0:
        return False
    return used_bytes >= int(quota_mb * 1024 * 1024)
