#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#     "pytest==9.1.1",
#     "click==8.5.0",
#     "curl_cffi==0.17.0",
#     "beautifulsoup4==4.15.0",
#     "lxml==6.1.3",
#     "markdownify==1.2.3",
#     "pycryptodome==4.2.0",
# ]
#
# [tool.uv]
# exclude-newer = "2026-10-27T00:00:00Z"
# ///
"""Tests for the vault contract: where kiosk sessions are read from and saved to,
and the auth-status / auth-sync / whoami commands. No network, no real vault."""

import json
import stat
import sys
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parent.parent))
import milibris_cli  # noqa: E402

HOST = "digital.example.fr"
COOKIE = "digitalWebKioskSessionKey"
SAVED = {"sessions": {HOST: {"cookie": COOKIE, "value": "saved-key"}}}
BROWSER_ROW = {"browser": "chrome", "host": HOST, "name": COOKIE, "value": "browser-key"}


def write_local(config: Path, cfg: dict) -> None:
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(json.dumps(cfg))


class StubResponse:
    def __init__(self, text: str, status_code: int = 200):
        self.text = text
        self.status_code = status_code


@pytest.fixture
def no_browser(monkeypatch):
    monkeypatch.delenv("MILIBRIS_HOST", raising=False)
    monkeypatch.setattr(milibris_cli, "browser_cookies", lambda *a, **k: [])


@pytest.fixture
def browser(monkeypatch):
    monkeypatch.delenv("MILIBRIS_HOST", raising=False)
    monkeypatch.setattr(milibris_cli, "browser_cookies", lambda *a, **k: [dict(BROWSER_ROW)])


@pytest.fixture
def stub_broker(monkeypatch, tmp_path):
    """A `claudine-secret` stand-in that records argv and stdin, then answers `reply`."""
    record = tmp_path / "broker-call.json"
    script = tmp_path / "claudine-secret"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"open({str(record)!r}, 'w').write(json.dumps({{'argv': sys.argv[1:], 'stdin': sys.stdin.read()}}))\n"
        "print(json.dumps({'source': 'vault', 'pending': False}))\n"
    )
    script.chmod(0o700)
    monkeypatch.setattr(milibris_cli, "broker_helper", lambda: str(script))
    return record


# -- load_config ------------------------------------------------------------ #
def test_load_prefers_a_pending_local_save_over_the_vault(isolated_config, monkeypatch):
    write_local(isolated_config, {"host": "local.example.fr"})
    milibris_cli.PENDING_PATH.touch()
    monkeypatch.setattr(milibris_cli, "auth_broker", lambda *a: {"host": "vault.example.fr"})
    assert milibris_cli.load_config()["host"] == "local.example.fr"


def test_load_reads_the_vault_first(isolated_config, monkeypatch):
    write_local(isolated_config, {"host": "local.example.fr"})
    monkeypatch.setattr(milibris_cli, "auth_broker", lambda *a: {"host": "vault.example.fr"})
    assert milibris_cli.load_config()["host"] == "vault.example.fr"


def test_load_falls_back_to_the_local_copy_without_a_vault(isolated_config):
    write_local(isolated_config, {"host": "local.example.fr"})
    assert milibris_cli.load_config()["host"] == "local.example.fr"


# -- save_config ------------------------------------------------------------ #
def test_save_writes_an_owner_only_file(isolated_config):
    milibris_cli.save_config(SAVED)
    assert stat.S_IMODE(isolated_config.stat().st_mode) == 0o600


def test_save_without_a_broker_leaves_no_pending_marker(isolated_config):
    milibris_cli.save_config(SAVED)
    assert not milibris_cli.PENDING_PATH.exists()


def test_save_never_calls_the_broker(isolated_config, stub_broker):
    milibris_cli.save_config(SAVED)
    assert not stub_broker.exists()


def test_save_leaves_the_pending_marker_when_a_vault_exists(isolated_config, stub_broker):
    milibris_cli.save_config(SAVED)
    assert milibris_cli.PENDING_PATH.exists()


def test_auth_sync_sends_the_session_on_stdin(isolated_config, stub_broker):
    write_local(isolated_config, SAVED)
    CliRunner().invoke(milibris_cli.cli, ["auth-sync"])
    assert json.loads(json.loads(stub_broker.read_text())["stdin"]) == SAVED


def test_auth_sync_argv_carries_no_session(isolated_config, stub_broker):
    write_local(isolated_config, SAVED)
    CliRunner().invoke(milibris_cli.cli, ["auth-sync"])
    assert json.loads(stub_broker.read_text())["argv"] == ["auth", "save", "milibris"]


# -- Kiosk session source --------------------------------------------------- #
def test_kiosk_uses_the_saved_session_without_a_browser(isolated_config, no_browser):
    write_local(isolated_config, SAVED)
    assert milibris_cli.Kiosk(HOST).session_key == "saved-key"


def test_kiosk_prefers_the_browser_session(isolated_config, browser):
    write_local(isolated_config, SAVED)
    assert milibris_cli.Kiosk(HOST).source == "browser"


def test_kiosk_without_any_session_names_auth_sync(no_browser):
    with pytest.raises(click.ClickException) as exc:
        milibris_cli.Kiosk(HOST)
    assert "milibris auth-sync" in exc.value.message


def test_resolve_host_picks_the_only_saved_session(isolated_config, no_browser):
    write_local(isolated_config, SAVED)
    assert milibris_cli.resolve_host(None) == HOST


def test_signed_in_browser_session_is_saved(isolated_config, browser, monkeypatch):
    monkeypatch.setattr(milibris_cli.requests, "request",
                        lambda *a, **k: StubResponse("authenticated: true"))
    milibris_cli.Kiosk(HOST).request("GET", "/")
    assert json.loads(isolated_config.read_text())["sessions"][HOST]["value"] == "browser-key"


def test_signed_in_browser_session_is_not_pushed_to_the_vault(isolated_config, browser, stub_broker, monkeypatch):
    monkeypatch.setattr(milibris_cli, "load_config", milibris_cli._local_config)
    monkeypatch.setattr(milibris_cli.requests, "request",
                        lambda *a, **k: StubResponse("authenticated: true"))
    milibris_cli.Kiosk(HOST).request("GET", "/")
    assert not stub_broker.exists()


def test_signed_in_browser_session_is_marked_pending_when_a_vault_exists(isolated_config, browser, stub_broker, monkeypatch):
    monkeypatch.setattr(milibris_cli, "load_config", milibris_cli._local_config)
    monkeypatch.setattr(milibris_cli.requests, "request",
                        lambda *a, **k: StubResponse("authenticated: true"))
    milibris_cli.Kiosk(HOST).request("GET", "/")
    assert milibris_cli.PENDING_PATH.exists()


def test_signed_out_browser_session_is_not_saved(isolated_config, browser, monkeypatch):
    monkeypatch.setattr(milibris_cli.requests, "request",
                        lambda *a, **k: StubResponse("authenticated: false"))
    milibris_cli.Kiosk(HOST).request("GET", "/")
    assert not isolated_config.exists()


def test_rejected_saved_session_names_the_fix(isolated_config, no_browser, monkeypatch):
    write_local(isolated_config, SAVED)
    monkeypatch.setattr(milibris_cli.requests, "request", lambda *a, **k: StubResponse("", 403))
    with pytest.raises(click.ClickException) as exc:
        milibris_cli.Kiosk(HOST).request("GET", "/library")
    assert "milibris auth-sync" in exc.value.message


# -- commands --------------------------------------------------------------- #
def test_whoami_with_an_expired_saved_session_exits_1(isolated_config, no_browser, monkeypatch):
    write_local(isolated_config, SAVED)
    monkeypatch.setattr(milibris_cli.requests, "request",
                        lambda *a, **k: StubResponse("authenticated: false"))
    result = CliRunner().invoke(milibris_cli.cli, ["whoami", "--json"])
    assert result.exit_code == 1


def test_whoami_with_an_expired_saved_session_names_auth_sync(isolated_config, no_browser, monkeypatch):
    write_local(isolated_config, SAVED)
    monkeypatch.setattr(milibris_cli.requests, "request",
                        lambda *a, **k: StubResponse("authenticated: false"))
    result = CliRunner().invoke(milibris_cli.cli, ["whoami", "--json"])
    assert "milibris auth-sync" in result.output


def test_whoami_reports_the_saved_source(isolated_config, no_browser, monkeypatch):
    write_local(isolated_config, SAVED)
    monkeypatch.setattr(milibris_cli.requests, "request",
                        lambda *a, **k: StubResponse("authenticated: true"))
    result = CliRunner().invoke(milibris_cli.cli, ["whoami", "--json"])
    assert json.loads(result.output)["source"] == "saved"


def test_auth_status_never_prints_the_session(isolated_config):
    write_local(isolated_config, SAVED)
    result = CliRunner().invoke(milibris_cli.cli, ["auth-status", "--json"])
    assert "saved-key" not in result.output


def test_auth_status_lists_the_saved_hosts(isolated_config):
    write_local(isolated_config, SAVED)
    result = CliRunner().invoke(milibris_cli.cli, ["auth-status", "--json"])
    assert json.loads(result.output)["hosts"] == [HOST]


def test_auth_status_reports_a_pending_sync(isolated_config):
    write_local(isolated_config, SAVED)
    milibris_cli.PENDING_PATH.touch()
    result = CliRunner().invoke(milibris_cli.cli, ["auth-status", "--json"])
    assert json.loads(result.output)["pending"] is True


def test_auth_sync_exits_3_while_pending(isolated_config, monkeypatch):
    write_local(isolated_config, SAVED)
    monkeypatch.setattr(milibris_cli, "auth_broker", lambda *a: {"source": "pending", "pending": True})
    result = CliRunner().invoke(milibris_cli.cli, ["auth-sync"])
    assert result.exit_code == 3


def test_auth_sync_clears_the_pending_marker(isolated_config, stub_broker):
    write_local(isolated_config, SAVED)
    milibris_cli.PENDING_PATH.touch()
    CliRunner().invoke(milibris_cli.cli, ["auth-sync"])
    assert not milibris_cli.PENDING_PATH.exists()


def test_auth_sync_without_a_local_session_fails(isolated_config):
    result = CliRunner().invoke(milibris_cli.cli, ["auth-sync"])
    assert result.exit_code == 1


def test_kiosks_lists_a_saved_session(isolated_config, no_browser):
    write_local(isolated_config, SAVED)
    result = CliRunner().invoke(milibris_cli.cli, ["kiosks", "--json"])
    assert json.loads(result.output) == [{"browser": "saved", "host": HOST, "name": COOKIE}]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
