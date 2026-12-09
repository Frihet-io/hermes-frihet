"""Tests for the OAuth-authorization probe.

Frihet's authorization server can refuse to issue NEW OAuth grants while
the MCP endpoint stays perfectly healthy. That refusal is a server-side
policy decision (``temporarily_unavailable``), categorically different
from "your token expired" and from "the endpoint is down".

Before this probe existed, ``/frihet setup`` recommended
``hermes mcp login frihet`` unconditionally, so a user following the
guidance hit an opaque dead end with no indication that the primary path
was server-blocked. These tests pin the contract that the refusal is
detected, reported as its own error class, and changes the recommended
path to the Bearer API key.

Pure stdlib, matching the rest of the suite.
"""

from __future__ import annotations

import email.message
import importlib.util
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

spec = importlib.util.spec_from_file_location("frihet", ROOT / "frihet.py")
assert spec and spec.loader
frihet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frihet)


class FakeResponse:
    def __init__(self, body: bytes = b"", status: int = 200):
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _BodyHTTPError(urllib.error.HTTPError):
    """An HTTPError that also carries a response body, like the real one.

    ``urllib.error.HTTPError`` takes (url, code, msg, hdrs, fp). The real
    object exposes ``read()`` because it wraps a file pointer; this stub
    reproduces that surface so the plugin's ``exc.read()`` path is
    exercised as it is in production.
    """

    def __init__(self, code: int, body: bytes):
        super().__init__(
            "https://mcp.frihet.io/authorize", code, "err", email.message.Message(), None
        )
        self._body = body

    def read(self, n: int = -1) -> bytes:
        return self._body


REFUSAL_BODY = json.dumps(
    {
        "error": "temporarily_unavailable",
        "error_description": (
            "New OAuth connections to the general Frihet MCP are temporarily "
            "unavailable. No permissions have been granted."
        ),
    }
).encode("utf-8")


# ─── The refusal parser ──────────────────────────────────────────────────────


def test_parse_oauth_refusal_reads_code_and_description():
    code, description = frihet._parse_oauth_refusal(REFUSAL_BODY.decode())
    assert code == "temporarily_unavailable"
    assert "temporarily unavailable" in description


def test_parse_oauth_refusal_ignores_non_json():
    assert frihet._parse_oauth_refusal("<html>nope</html>") == (None, None)


def test_parse_oauth_refusal_ignores_empty_body():
    assert frihet._parse_oauth_refusal("") == (None, None)


def test_parse_oauth_refusal_ignores_json_without_error_fields():
    assert frihet._parse_oauth_refusal(json.dumps({"ok": True})) == (None, None)


# ─── The probe ───────────────────────────────────────────────────────────────


def test_probe_reports_refusal_as_its_own_error_class():
    """A 503 refusing new grants must NOT be reported as a generic error."""
    def opener(request, timeout=None):
        raise _BodyHTTPError(503, REFUSAL_BODY)

    report = frihet.probe_oauth_authorization(opener=opener)
    assert report["oauth_authorization_available"] is False
    assert report["oauth_refusal_code"] == "temporarily_unavailable"
    assert "temporarily unavailable" in report["oauth_refusal_description"]
    # The hint must point at the API-key path, not at OAuth.
    assert "api-key" in report["hint"]
    # The hint must make clear this is the server's policy, not the
    # user's credential hygiene.
    assert "server-side policy refusal" in report["hint"]
    assert "not a problem with your credentials" in report["hint"]


def test_probe_reports_available_when_authorization_endpoint_answers():
    def opener(request, timeout=None):
        return FakeResponse(b"{}", status=200)

    report = frihet.probe_oauth_authorization(opener=opener)
    assert report["oauth_authorization_available"] is True
    assert report["oauth_refusal_code"] is None


def test_probe_is_unknown_when_authorization_endpoint_unreachable():
    """Unreachable is NOT evidence of refusal — we must not overstate."""
    def opener(request, timeout=None):
        raise urllib.error.URLError("no route to host")

    report = frihet.probe_oauth_authorization(opener=opener)
    assert report["oauth_authorization_available"] is None
    assert report["oauth_refusal_code"] is None


def test_probe_is_unknown_on_http_error_without_oauth_body():
    """A 500 with no OAuth error document says nothing about grants."""
    def opener(request, timeout=None):
        raise _BodyHTTPError(500, b"<html>gateway error</html>")

    report = frihet.probe_oauth_authorization(opener=opener)
    assert report["oauth_authorization_available"] is None


def test_probe_never_sends_credentials():
    """The probe is unauthenticated — it must not carry an Authorization header."""
    captured: dict[str, Any] = {}

    def opener(request, timeout=None):
        captured["authorization"] = request.headers.get("Authorization")
        captured["url"] = request.full_url
        return FakeResponse(b"{}", status=200)

    frihet.probe_oauth_authorization(opener=opener)
    assert captured["authorization"] is None
    assert captured["url"].startswith("https://mcp.frihet.io/authorize")


def test_probe_targets_the_authorize_endpoint_not_the_mcp_endpoint():
    """The MCP path is ``/mcp``; the authorization endpoint is ``/authorize``."""
    captured: dict[str, Any] = {}

    def opener(request, timeout=None):
        captured["url"] = request.full_url
        return FakeResponse(b"{}", status=200)

    frihet.probe_oauth_authorization(url="https://mcp.frihet.io/mcp", opener=opener)
    assert captured["url"] == "https://mcp.frihet.io/authorize"


def test_probe_handles_malformed_url():
    report = frihet.probe_oauth_authorization(url="not-a-url")
    assert report["oauth_authorization_available"] is None
    assert "hint" in report


# ─── setup() reacts to the refusal ──────────────────────────────────────────


def test_setup_recommends_api_key_when_oauth_is_refused(monkeypatch):
    """The headline fix: guidance must not point at a server-blocked path."""
    monkeypatch.delenv("FRIHET_API_KEY", raising=False)

    def opener(request, timeout=None):
        # The MCP endpoint answers normally; the authorize endpoint refuses.
        if "/authorize" in request.full_url:
            raise _BodyHTTPError(503, REFUSAL_BODY)
        return FakeResponse(json.dumps({"result": {"serverInfo": {"name": "frihet"}}}).encode(), status=200)

    report = frihet.setup(opener=opener)
    assert report["oauth_authorization_available"] is False
    assert report["oauth_refusal_code"] == "temporarily_unavailable"
    # The API-key path is the recommendation now.
    assert "hermes auth add frihet --type api-key" in report["next_step"]
    # It must not push the user into the blocked OAuth flow.
    assert "hermes mcp login frihet" not in report["next_step"]


def test_setup_recommends_oauth_when_authorization_is_available(monkeypatch):
    monkeypatch.delenv("FRIHET_API_KEY", raising=False)

    def opener(request, timeout=None):
        return FakeResponse(json.dumps({"result": {"serverInfo": {"name": "frihet"}}}).encode(), status=200)

    report = frihet.setup(opener=opener)
    assert report["oauth_authorization_available"] is True
    assert "hermes mcp login frihet" in report["next_step"]


def test_setup_always_mentions_the_allowlist_grant(monkeypatch):
    """Without the grant, Hermes refuses the plugin's MCP calls."""
    monkeypatch.delenv("FRIHET_API_KEY", raising=False)

    def opener(request, timeout=None):
        return FakeResponse(json.dumps({"result": {"serverInfo": {"name": "frihet"}}}).encode(), status=200)

    report = frihet.setup(opener=opener)
    assert "plugins.entries.frihet.mcp_allowlist" in report["next_step"]


# ─── doctor() surfaces the refusal ──────────────────────────────────────────


def test_doctor_reports_oauth_refusal_state(monkeypatch, tmp_path):
    """The doctor must distinguish "server refuses new grants" from
    "your token is bad" — otherwise the user hunts a credential problem
    that does not exist."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.delenv("FRIHET_API_KEY", raising=False)

    def opener(request, timeout=None):
        if "/authorize" in request.full_url:
            raise _BodyHTTPError(503, REFUSAL_BODY)
        return FakeResponse(json.dumps({"result": {"serverInfo": {"name": "frihet"}}}).encode(), status=200)

    report = frihet.doctor(opener=opener)
    assert report["states"]["oauth_authorization_available"] is False
    assert report["oauth_probe"]["oauth_refusal_code"] == "temporarily_unavailable"


def test_doctor_umbrella_is_not_ok_when_oauth_refused(monkeypatch, tmp_path):
    """An explicit refusal is a real blocker for the umbrella."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.delenv("FRIHET_API_KEY", raising=False)

    def opener(request, timeout=None):
        if "/authorize" in request.full_url:
            raise _BodyHTTPError(503, REFUSAL_BODY)
        return FakeResponse(json.dumps({"result": {"serverInfo": {"name": "frihet"}}}).encode(), status=200)

    report = frihet.doctor(opener=opener)
    assert report["ok"] is False


def test_doctor_umbrella_survives_unknown_oauth_state(monkeypatch, tmp_path):
    """We could not reach /authorize — that is NOT proof of a problem, so
    it must not sink the umbrella on its own.

    The fixture below is otherwise fully healthy (config block present,
    native MCP call succeeds). The only difference between the two runs is
    the authorization endpoint, so the umbrella comparison isolates the
    OAuth state exactly.
    """
    hermes_home = tmp_path / "hermes-healthy"
    hermes_home.mkdir(parents=True)
    (hermes_home / "config.yaml").write_text(
        "mcp_servers:\n  frihet:\n    url: https://mcp.frihet.io/mcp\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    class _Ctx:
        def call_mcp(self, server, tool, arguments, timeout=None):
            return {"ok": True, "result": {"invoices": []}}

    healthy_body = json.dumps({"result": {"serverInfo": {"name": "frihet"}}}).encode()

    def opener_ok(request, timeout=None):
        return FakeResponse(healthy_body, status=200)

    def opener_unreachable_auth(request, timeout=None):
        if "/authorize" in request.full_url:
            raise urllib.error.URLError("no route to host")
        return FakeResponse(healthy_body, status=200)

    ok_report = frihet.doctor(ctx=_Ctx(), opener=opener_ok)
    assert ok_report["states"]["oauth_authorization_available"] is True
    assert ok_report["ok"] is True

    unknown_report = frihet.doctor(ctx=_Ctx(), opener=opener_unreachable_auth)
    assert unknown_report["states"]["oauth_authorization_available"] is None
    # Every other state is identical and healthy — the umbrella must stay
    # True, because "we could not tell" is not "broken".
    assert unknown_report["ok"] is True


def test_doctor_umbrella_fails_when_oauth_explicitly_refused(monkeypatch, tmp_path):
    """An explicit server-side refusal IS a blocker."""
    hermes_home = tmp_path / "hermes-refused"
    hermes_home.mkdir(parents=True)
    (hermes_home / "config.yaml").write_text(
        "mcp_servers:\n  frihet:\n    url: https://mcp.frihet.io/mcp\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    class _Ctx:
        def call_mcp(self, server, tool, arguments, timeout=None):
            return {"ok": True, "result": {"invoices": []}}

    healthy_body = json.dumps({"result": {"serverInfo": {"name": "frihet"}}}).encode()

    def opener_refused(request, timeout=None):
        if "/authorize" in request.full_url:
            raise _BodyHTTPError(503, REFUSAL_BODY)
        return FakeResponse(healthy_body, status=200)

    report = frihet.doctor(ctx=_Ctx(), opener=opener_refused)
    # Everything else is healthy...
    assert report["states"]["authenticated"] is True
    assert report["states"]["tools_available"] is True
    assert report["states"]["mcp_configured_in_hermes"] == "configured"
    # ...but the refusal blocks the umbrella, because no fresh OAuth
    # grant can be obtained right now.
    assert report["states"]["oauth_authorization_available"] is False
    assert report["ok"] is False
