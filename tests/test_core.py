from core import format_bytes, parse_arp_neighbors, quota_exceeded


def test_parse_arp_neighbors():
    sample = """
    Interface: 192.168.137.1 --- 0x8
      Internet Address      Physical Address      Type
      192.168.137.2         aa-bb-cc-dd-ee-ff     dynamic
      192.168.137.3         11:22:33:44:55:66     static
    """
    result = parse_arp_neighbors(sample)
    assert result == [
        {"ip": "192.168.137.2", "mac": "aa:bb:cc:dd:ee:ff"},
        {"ip": "192.168.137.3", "mac": "11:22:33:44:55:66"},
    ]


def test_format_bytes():
    assert format_bytes(1024) == "1.0 KB"
    assert format_bytes(0) == "0.0 B"


def test_quota_exceeded():
    assert quota_exceeded(1024 * 1024, 1)
    assert not quota_exceeded(500, 1)
    assert not quota_exceeded(99999999, 0)
