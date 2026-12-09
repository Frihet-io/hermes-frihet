"""Tests for secret resolution in :func:`frihet.api_key`.

Hermes does NOT put a stored credential into ``os.environ``. It keeps
secrets in the profile's *secret scope* and resolves ``${FRIHET_API_KEY}``
placeholders from there when it builds the MCP connection (see
``tools/mcp/transport.py`` ``_interpolate_env_vars`` → ``agent.secret_scope
.get_secret``).

Reading only ``os.environ`` therefore made the plugin report "no key
configured" for a profile that HAD one — and ``/frihet status`` and
``/frihet setup`` then told the user to create a key they already had.

These tests pin the resolution order: secret scope first (that is where
Hermes actually keeps it), environment second (a plain shell export).

Pure stdlib + a tiny fixture, matching the rest of the suite.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

spec = importlib.util.spec_from_file_location("frihet", ROOT / "frihet.py")
assert spec and spec.loader
frihet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frihet)


class _FakeSecretScope:
    """Stand-in for ``agent.secret_scope`` with a controllable value."""

    def __init__(self, value):
        self.value = value
        self.calls = 0

    def get_secret_str(self, name, default=""):
        self.calls += 1
        if name != "FRIHET_API_KEY":
            return default
        return self.value


def _install_fake_scope(monkeypatch, value):
    """Make ``agent.secret_scope.get_secret_str`` resolve to *value*.

    ``agent.secret_scope`` may not be importable in a bare test
    environment, so we install a stub module under that name and remove
    it afterwards.
    """
    import types

    fake = _FakeSecretScope(value)
    module = types.ModuleType("agent.secret_scope")
    setattr(module, "get_secret_str", fake.get_secret_str)
    agent_pkg = sys.modules.get("agent")
    if agent_pkg is None:
        agent_pkg = types.ModuleType("agent")
        sys.modules["agent"] = agent_pkg
    old = sys.modules.get("agent.secret_scope")
    sys.modules["agent.secret_scope"] = module
    monkeypatch.setattr(agent_pkg, "secret_scope", module, raising=False)
    return fake, old


def test_api_key_reads_the_secret_scope_first(monkeypatch):
    """The regression: a key in the secret scope must be visible."""
    monkeypatch.delenv("FRIHET_API_KEY", raising=False)
    _install_fake_scope(monkeypatch, "fri_scopeOnly1234567890")

    assert frihet.api_key() == "fri_scopeOnly1234567890"


def test_status_reports_api_key_configured_from_the_secret_scope(monkeypatch, tmp_path):
    """``/frihet status`` must not tell the user to create a key they have."""
    monkeypatch.delenv("FRIHET_API_KEY", raising=False)
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    _install_fake_scope(monkeypatch, "fri_scopeOnly1234567890")

    assert frihet.status()["auth"]["api_key_configured"] is True


def test_setup_reports_the_key_present_from_the_secret_scope(monkeypatch, tmp_path):
    monkeypatch.delenv("FRIHET_API_KEY", raising=False)
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    _install_fake_scope(monkeypatch, "fri_scopeOnly1234567890")

    assert frihet.setup()["current_api_key_present"] is True


def test_api_key_falls_back_to_the_environment(monkeypatch):
    """A plain shell export must still work."""
    monkeypatch.setenv("FRIHET_API_KEY", "fri_envOnly1234567890")
    _install_fake_scope(monkeypatch, "")

    assert frihet.api_key() == "fri_envOnly1234567890"


def test_api_key_is_empty_when_neither_source_has_a_key(monkeypatch):
    monkeypatch.delenv("FRIHET_API_KEY", raising=False)
    _install_fake_scope(monkeypatch, "")

    assert frihet.api_key() == ""


def test_api_key_survives_a_broken_secret_scope(monkeypatch):
    """A missing or broken ``agent.secret_scope`` must not break the
    plugin — the environment fallback still applies."""
    monkeypatch.setenv("FRIHET_API_KEY", "fri_envOnly1234567890")

    import types

    module = types.ModuleType("agent.secret_scope")

    def _boom(name, default=""):
        raise RuntimeError("secret scope unavailable")

    setattr(module, "get_secret_str", _boom)
    agent_pkg = sys.modules.get("agent")
    if agent_pkg is None:
        agent_pkg = types.ModuleType("agent")
        sys.modules["agent"] = agent_pkg
    monkeypatch.setattr(agent_pkg, "secret_scope", module, raising=False)
    sys.modules["agent.secret_scope"] = module

    assert frihet.api_key() == "fri_envOnly1234567890"
