import pytest

from core import format_bytes, parse_arp_neighbors, quota_exceeded
from awareness import build_training_email
from security_lab import audit_private_web_url, require_private_ip


def test_invalid_arp_rows_are_ignored():
    rows = parse_arp_neighbors("""
    999.999.1.1 aa-bb-cc-dd-ee-ff dynamic
    192.168.1.4 ff-ff-ff-ff-ff-ff static
    192.168.1.5 02-aa-bb-cc-dd-ee-ff dynamic
    """)
    assert rows == [{"ip": "192.168.1.5", "mac": "02:aa:bb:cc:dd:ee:ff"}]


def test_byte_format_and_quota_boundaries():
    assert format_bytes(-1) == "0.0 B"
    assert format_bytes(1024 ** 4) == "1.0 TB"
    assert quota_exceeded(1024 * 1024, 1) is True
    assert quota_exceeded(1024 * 1024 - 1, 1) is False


def test_remote_web_audit_is_rejected_before_request():
    with pytest.raises(ValueError):
        audit_private_web_url("https://8.8.8.8/")


def test_email_header_injection_is_rejected():
    with pytest.raises(ValueError):
        build_training_email("person@example.test\nBcc: victim@example.test",
                             "http://127.0.0.1:1234/demo")


def test_public_ip_not_allowed_for_private_lab():
    with pytest.raises(ValueError):
        require_private_ip("1.1.1.1")
