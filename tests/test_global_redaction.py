"""Tests for the global redaction-pattern registration.

Frihet API keys are ``fri_`` + an opaque body. Hermes' built-in secret
patterns cover the ``sk-``/``ghp_``/``xox*`` families but not ``fri_``,
so before this change a key that reached any tool output, log line or
transcript OUTSIDE this plugin's own ``redact()`` helpers was unmasked.

The plugin now registers its key pattern with Hermes' global secret
matcher. These tests pin that contract: the registration happens, it uses
the SAME pattern as the plugin's own redaction rules (single source of
truth), and a failure to register never breaks plugin load.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

spec = importlib.util.spec_from_file_location("frihet", ROOT / "frihet.py")
assert spec and spec.loader
frihet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frihet)


class _Ctx:
    """Minimal PluginContext stand-in that records what was registered."""

    def __init__(self, raise_on_register: bool = False):
        self.registered_patterns: list[str] = []
        self._raise = raise_on_register

    def register_redaction_patterns(self, patterns):
        if self._raise:
            raise RuntimeError("redaction registry unavailable")
        self.registered_patterns.extend(patterns)
        return len(patterns)

    def register_skill(self, *args, **kwargs):
        return None

    def register_hook(self, *args, **kwargs):
        return None

    def register_command(self, *args, **kwargs):
        return None


def _load_plugin_module():
    """Load the plugin's ``__init__.py`` as a module (it is not a package
    here, so we load it by path like the other tests do)."""
    spec_ = importlib.util.spec_from_file_location("frihet_plugin_init", ROOT / "__init__.py")
    assert spec_ and spec_.loader
    module = importlib.util.module_from_spec(spec_)
    sys.modules["frihet_plugin_init"] = module
    spec_.loader.exec_module(module)
    return module


def test_api_key_pattern_matches_a_real_frihet_key():
    key = "fri_abcdef1234567890XYZ"
    assert re.search(frihet.API_KEY_PATTERN, key)


def test_api_key_pattern_does_not_match_short_noise():
    assert not re.search(frihet.API_KEY_PATTERN, "fri_short")


def test_local_redaction_rule_uses_the_shared_pattern():
    """One source of truth: the local rule and the global registration
    must not drift apart."""
    rule_patterns = [p.pattern for p, _ in frihet._REDACT_RULES]
    assert frihet.API_KEY_PATTERN in rule_patterns


def test_plugin_registers_the_key_pattern_globally():
    module = _load_plugin_module()
    ctx = _Ctx()
    module.register(ctx)
    assert frihet.API_KEY_PATTERN in ctx.registered_patterns


def test_registration_failure_never_breaks_plugin_load():
    """A broken redaction registry must not stop the plugin from loading —
    the safety hook is the thing that matters most."""
    module = _load_plugin_module()
    ctx = _Ctx(raise_on_register=True)
    module.register(ctx)  # must not raise
    # The hook was still registered: the safety gate survives.
    assert module._pre_tool_call("mcp__frihet__delete_invoice") is not None
    # And a foreign tool still passes straight through.
    assert module._pre_tool_call("mcp__other__delete_invoice") is None
