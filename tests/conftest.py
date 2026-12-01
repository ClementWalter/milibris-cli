"""Keeps every test away from the real config file and the real vault broker."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))
import milibris_cli  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_config(monkeypatch, tmp_path):
    """Config under tmp_path and no broker, unless a test installs a stub one."""
    config = tmp_path / "config" / "config.json"
    monkeypatch.setattr(milibris_cli, "CONFIG_PATH", config)
    monkeypatch.setattr(milibris_cli, "PENDING_PATH", config.with_suffix(".pending"))
    monkeypatch.setattr(milibris_cli, "broker_helper", lambda: str(tmp_path / "no-broker"))
    return config
