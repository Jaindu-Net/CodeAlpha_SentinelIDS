"""Safety tests ensuring attack simulator refuses any external/public target."""

from __future__ import annotations

import pytest

from scripts.simulate_attacks import UnsafeTargetError, validate_lab_target


def test_validate_lab_target_allows_only_loopback_and_private() -> None:
    assert validate_lab_target("127.0.0.1") == "127.0.0.1"
    assert validate_lab_target("192.168.56.101") == "192.168.56.101"
    assert validate_lab_target("10.0.0.5") == "10.0.0.5"

    for unsafe in ("8.8.8.8", "1.1.1.1", "example.com", "0.0.0.0", "224.0.0.1"):
        with pytest.raises(UnsafeTargetError):
            validate_lab_target(unsafe)
