"""Tests for the config writer behind ``/frihet setup --write``.

Until this existed, ``/frihet setup`` only PRINTED the ``mcp_servers``
block for the user to copy by hand. The plugin's own README documents a
trap in that hand-edit: Hermes reads ``cfg["auth"]`` as a *string*, so
``auth: {type: oauth}`` silently connects with no auth and spins on 401s.
A guidance surface that leaves the error-prone step to the user produces
broken installs.

These tests pin the writer's contract:
  * it writes to the path it was given (an earlier version called
    Hermes's ``save_config()``, which writes to the ACTIVE ``HERMES_HOME``
    config — it reported success while the requested path was untouched);
  * it preserves every other key in the file;
  * it emits ``auth`` as the STRING ``"oauth"`` / ``"api_key"``, never a
    nested mapping;
  * it never writes a credential — only the block naming where the
    credential comes from;
  * it is idempotent (a second write reports "unchanged").

Pure stdlib + a tiny fixture, matching the rest of the suite.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

spec = importlib.util.spec_from_file_location("frihet", ROOT / "frihet.py")
assert spec and spec.loader
frihet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frihet)


def _config(tmp_path: Path, body: str = "") -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(body, encoding="utf-8")
    return path


def test_write_creates_the_block_at_the_requested_path(tmp_path):
    """The regression: the writer must touch the path it was given."""
    path = _config(tmp_path)
    report = frihet.write_mcp_server_block(config_path=str(path))
    assert report["ok"] is True
    assert report["written"] is True
    assert report["action"] == "created"
    assert path.is_file()
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert data["mcp_servers"]["frihet"]["url"] == "https://mcp.frihet.io/mcp"


def test_write_preserves_every_other_key(tmp_path):
    body = "model:\n  default: some/model\nplugins:\n  enabled:\n  - google\n"
    path = _config(tmp_path, body)
    frihet.write_mcp_server_block(config_path=str(path))
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert data["model"] == {"default": "some/model"}
    assert data["plugins"] == {"enabled": ["google"]}


def test_auth_is_the_string_not_a_nested_mapping(tmp_path):
    """The plugin's own README trap: ``auth`` must be a string, or Hermes
    connects with no auth and spins on 401s."""
    path = _config(tmp_path)
    frihet.write_mcp_server_block(config_path=str(path), auth_mode="oauth")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    block = data["mcp_servers"]["frihet"]
    assert block["auth"] == "oauth"
    assert isinstance(block["auth"], str)
    assert block["oauth"] == {"flow": "browser"}


def test_api_key_mode_writes_the_env_reference_not_a_secret(tmp_path):
    path = _config(tmp_path)
    frihet.write_mcp_server_block(config_path=str(path), auth_mode="api_key")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    block = data["mcp_servers"]["frihet"]
    assert block["auth"] == "api_key"
    # A REFERENCE to the env var — never a literal key.
    assert block["env"] == {"FRIHET_API_KEY": "${FRIHET_API_KEY}"}
    assert "fri_" not in json.dumps(block)


def test_no_credential_is_ever_written(tmp_path):
    """Even with a key configured, the block must not contain it."""
    path = _config(tmp_path)
    frihet.write_mcp_server_block(config_path=str(path), auth_mode="api_key")
    text = path.read_text(encoding="utf-8")
    assert "fri_" not in text


def test_write_is_idempotent(tmp_path):
    path = _config(tmp_path)
    first = frihet.write_mcp_server_block(config_path=str(path))
    second = frihet.write_mcp_server_block(config_path=str(path))
    assert first["written"] is True
    assert second["written"] is False
    assert second["action"] == "unchanged"


def test_write_updates_an_existing_block(tmp_path):
    path = _config(
        tmp_path,
        "mcp_servers:\n  frihet:\n    url: https://old.example/mcp\n    auth: oauth\n",
    )
    report = frihet.write_mcp_server_block(config_path=str(path))
    assert report["action"] == "updated"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert data["mcp_servers"]["frihet"]["url"] == "https://mcp.frihet.io/mcp"


def test_invalid_auth_mode_is_refused(tmp_path):
    path = _config(tmp_path)
    report = frihet.write_mcp_server_block(config_path=str(path), auth_mode="nonsense")
    assert report["ok"] is False
    assert report["error"] == "invalid_auth_mode"
    # Nothing was written.
    assert "mcp_servers" not in (path.read_text(encoding="utf-8"))


def test_write_failure_is_reported_not_raised(tmp_path):
    """A failure must surface as a report, never crash the slash command."""
    path = _config(tmp_path)

    def _boom(_path, _servers):
        raise OSError("disk full")

    report = frihet.write_mcp_server_block(config_path=str(path), writer=_boom)
    assert report["ok"] is False
    assert report["error"] == "config_write_failed"
    assert "hint" in report


def test_setup_write_config_flag_writes_the_block(tmp_path, monkeypatch):
    """``/frihet setup --write`` must actually write, and plain
    ``/frihet setup`` must NOT (no surprise mutation of the user's config)."""
    path = _config(tmp_path)
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))

    plain = frihet.setup(config_writer=lambda p, s: None)
    assert plain["config_written"] is None

    written = frihet.setup(
        write_config=True, config_writer=lambda p, s: open(p, "w").write("x")
    )
    assert written["config_written"] is not None
    assert written["config_written"]["ok"] is True


def test_setup_auto_picks_api_key_when_oauth_is_refused(tmp_path, monkeypatch):
    """Writing an OAuth block while the server refuses new grants would
    produce a config that looks right and cannot connect. The mode is
    chosen from the probe, not hardcoded."""
    path = _config(tmp_path)
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))

    calls = []

    def _writer(p, servers):
        calls.append(servers)
        import yaml as _yaml

        _yaml.safe_dump({"mcp_servers": servers}, open(p, "w"))

    monkeypatch.setattr(
        frihet, "probe_oauth_authorization", lambda **_kw: {"oauth_authorization_available": False}
    )
    report = frihet.setup(write_config=True, config_writer=_writer)

    assert report["config_written"]["auth_mode_written"] == "api_key"
    assert report["config_written"]["auth_mode_was_automatic"] is True
    assert calls[0]["frihet"]["auth"] == "api_key"
    assert calls[0]["frihet"]["env"] == {"FRIHET_API_KEY": "${FRIHET_API_KEY}"}


def test_setup_auto_keeps_oauth_when_refusal_is_unknown(tmp_path, monkeypatch):
    """"Could not tell" is not "broken" — keep the server's normal mode."""
    path = _config(tmp_path)
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))

    calls = []

    def _writer(p, servers):
        calls.append(servers)

    monkeypatch.setattr(
        frihet, "probe_oauth_authorization", lambda **_kw: {"oauth_authorization_available": None}
    )
    report = frihet.setup(write_config=True, config_writer=_writer)

    assert report["config_written"]["auth_mode_written"] == "oauth"
    assert report["config_written"]["auth_mode_was_automatic"] is True


def test_setup_explicit_api_key_overrides_the_probe(tmp_path, monkeypatch):
    """An explicit ``--api-key`` must win over the automatic choice."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    calls = []

    def _writer(p, servers):
        calls.append(servers)

    monkeypatch.setattr(
        frihet, "probe_oauth_authorization", lambda **_kw: {"oauth_authorization_available": True}
    )
    report = frihet.setup(write_config=True, auth_mode="api_key", config_writer=_writer)

    assert report["config_written"]["auth_mode_written"] == "api_key"
    assert report["config_written"]["auth_mode_was_automatic"] is False
