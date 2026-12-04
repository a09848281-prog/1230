import pytest

from security_lab import (
    password_strength, require_private_ip, scan_private_tcp_ports,
    toy_dictionary_demo,
)


def test_private_ip_gate():
    assert require_private_ip("192.168.1.25") == "192.168.1.25"
    assert require_private_ip("127.0.0.1") == "127.0.0.1"
    with pytest.raises(ValueError):
        require_private_ip("8.8.8.8")


def test_scan_limits_ports_and_private_target():
    with pytest.raises(ValueError):
        scan_private_tcp_ports("8.8.8.8")
    with pytest.raises(ValueError):
        scan_private_tcp_ports("127.0.0.1", ports=range(1, 40))


def test_password_strength_does_not_expose_input():
    weak = password_strength("password")
    strong = password_strength("AnExampleLong-UniquePhrase-2026")
    assert weak["score"] < strong["score"]
    assert "password" not in repr(weak)


def test_toy_dictionary_demo_only_matches_embedded_training_words():
    assert toy_dictionary_demo("password")["matched"] is True
    assert toy_dictionary_demo("unique-unlisted-example-2026")["matched"] is False
    with pytest.raises(ValueError):
        toy_dictionary_demo("")


def test_loopback_scan_returns_ordered_port_results():
    result = scan_private_tcp_ports("127.0.0.1", ports=[1, 2, 3], timeout=0.1)
    assert [row["port"] for row in result] == [1, 2, 3]
    assert all(row["state"] in {"open", "closed", "filtered_or_unreachable"} for row in result)
