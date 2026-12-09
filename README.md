# hermes-frihet

> **Official Hermes Agent integration for Frihet.**
> Discoverability, setup, diagnostics, and operating guidance for the Frihet MCP.
> **Zero duplicated tools** — the canonical Frihet MCP surface
> stays in [`@frihet/mcp-server`](https://www.npmjs.com/package/@frihet/mcp-server)
> and the remote endpoint [`https://mcp.frihet.io/mcp`](https://mcp.frihet.io/mcp).

[![License: MIT](https://img.shields.io/badge/license-MIT-171717)](LICENSE)
[![Hermes](https://img.shields.io/badge/Hermes-Agent-18181b)](https://hermes-agent.nousresearch.com/)
[![MCP endpoint](https://img.shields.io/badge/MCP-https%3A%2Fmcp.frihet.io%2Fmcp-4A90D9)](https://mcp.frihet.io/mcp)
[![Frihet docs](https://img.shields.io/badge/docs-frihet.io-171717)](https://docs.frihet.io/)

---

## What this plugin is

Hermes Agent is an open-source agent framework by [Nous Research](https://nousresearch.com/).
Frihet is an official business-management platform. This plugin is the
**discoverability + operating layer** between them.

The plugin does **not** re-implement any of the Frihet MCP operations. It
adds three things on top of the canonical MCP:

1. **`/frihet` slash command** with four sub-actions: `status`, `setup`, `doctor`, `brief`.
2. **`pre_tool_call` hook** that flags Frihet writes whose names imply irreversibility
   (send, markPaid, registerVerifactu, delete, …) so downstream policy or the
   model can pause and require human confirmation.
3. **Bundled skill** (`skills/frihet/SKILL.md`) that teaches Hermes the Frihet
   operating contract: read-before-write, draft-first, Idempotency-Key,
   redaction, Frihet-server authority for workspace/scopes/roles/resources.

The actual data operations flow through the canonical Frihet MCP, which
Hermes already speaks natively (`hermes mcp add` / `mcp_servers.frihet` block).

## Install

### From the Hermes plugin catalog (recommended)

```bash
hermes plugins search frihet
hermes plugins install frihet
```

The installer clones this repo at the exact SHA pinned in the catalog entry
and drops it under `~/.hermes/plugins/frihet/`.

### Manual install

```bash
git clone https://github.com/Frihet-io/hermes-frihet.git \
  ~/.hermes/plugins/frihet
```

Restart Hermes or start a new chat (`/reset`) so the loader picks it up.

## Configure

### Let the plugin write the block for you

`/frihet setup` prints the `mcp_servers.frihet` block. To have it written
into your config instead of copying it by hand:

```
/frihet setup --write              # picks the mode that can actually work
/frihet setup --write --api-key    # force the API key path
```

The mode is chosen from a live probe of Frihet's authorization server.
Today it refuses new OAuth grants, so the automatic choice writes the
**API key** block — writing an OAuth block that cannot connect would be
worse than not writing anything.

This writes **only** the block that says *where* the credential comes
from — never a credential. The write is atomic and preserves every other
key in `config.yaml`.

> **Trap:** Hermes reads `auth` as a **string**, not a mapping. `auth: oauth`
> is correct; `auth: {type: oauth}` silently connects with no auth and
> spins on 401s. The plugin always writes the string form.

### Configure by hand



Add a Frihet API key (generate one at <https://app.frihet.io/settings/api>)
and the MCP server block. The plugin's `.env.example` ships the canonical
values:

```bash
cp ~/.hermes/plugins/frihet/.env.example ~/.hermes/plugins/frihet/.env
# Edit the new .env and paste your key.
```

Or add the MCP server block to `~/.hermes/config.yaml`:

```yaml
mcp_servers:
  frihet:
    url: https://mcp.frihet.io/mcp
    auth: oauth                # ← MUST be the string "oauth", NOT a dict.
    oauth:
      flow: browser            # browser PKCE (default) or "device"
    trust: untrusted           # Frihet is a third-party MCP; default to untrusted
    # Alternatively, for unattended callers:
    # auth: api_key
    # env:
    #   FRIHET_API_KEY: ${FRIHET_API_KEY}
```

Finally, grant the plugin access to the MCP server. Hermes refuses a
plugin's MCP call without this per-server grant, and the failure reads as
"not authenticated" rather than "not permitted":

```bash
hermes config set plugins.entries.frihet.mcp_allowlist '[frihet]'
```

### When Frihet refuses new OAuth connections

Frihet's authorization server can refuse to issue **new** OAuth grants
while the MCP endpoint itself stays healthy. It answers with HTTP 503 and
`{"error": "temporarily_unavailable"}`. This is a server-side policy
decision, not a problem with your credentials — retrying the browser
login will not help.

`/frihet setup` and `/frihet doctor` both probe the authorization
endpoint and report it as its own state, so you get told which path is
actually open instead of being sent into a dead end:

```json
{
  "oauth_authorization_available": false,
  "oauth_refusal_code": "temporarily_unavailable",
  "oauth_refusal_description": "New OAuth connections to the general Frihet MCP are temporarily unavailable."
}
```

When that is the case, use the Bearer API key path:

```bash
hermes auth add frihet --type api-key
```

and point the server block at it (`auth: api_key` plus
`env.FRIHET_API_KEY: ${FRIHET_API_KEY}`). The key is generated at
<https://app.frihet.io/settings/api> and starts with `fri_`.

> ⚠ **Trap to avoid.** Hermes v0.21.5 reads `cfg["auth"]` as a *string*
> (`"oauth"` or `"api_key"`), not as a nested mapping. Writing
> `auth: {type: oauth, flow: browser}` — which is what `hermes config
> set mcp_servers.frihet.auth.type oauth` produces — silently makes the
> client connect with no auth and the MCP server's 401 retries spin
> forever as a "Connecting…" panel. If you copy this config verbatim
> it works; if you wire it via the granular `config set` keys you must
> end with `hermes config set mcp_servers.frihet.auth oauth` (string),
> not a sub-dict.

> The plugin itself never stores your API key. Strings matching
> `fri_<24+ chars>`, `Bearer …`, or any `token|secret|api_key|password:
> <value>` shape are redacted by the `status()`, `setup()`, `doctor()`,
> and `redact()` helpers before they reach slash-command output. The
> `pre_tool_call` hook does NOT redact — it only classifies and
> escalates; the redaction contract lives in the helper functions, not
> in the hook.

## Use

In any Hermes chat session:

```text
/frihet status    # local snapshot — no network
/frihet setup     # prints host-level auth guidance; does NOT accept credentials
/frihet doctor    # live MCP handshake — reports four explicit states
/frihet brief     # read-only Daily/Weekly Operational Business Brief
```

`/frihet setup` no longer accepts a candidate API key. Passing one in chat
would land it in the slash-command transcript. Use `hermes mcp login frihet`
(OAuth/PKCE) or `hermes auth add frihet` (unattended API key) instead —
those are the host-level auth surfaces, and they leave no plugin transcript
behind.

`/frihet doctor` reports four states side by side rather than a single
`connected` flag, because those four states are NOT the same thing:

| State | Type | Means |
|-------|------|-------|
| `endpoint_reachable` | bool | The network handshake landed on a server (HTTP 2xx/4xx/5xx). |
| `mcp_configured_in_hermes` | tri-state | A `mcp_servers.frihet` block exists in `$HERMES_HOME/config.yaml`. `"configured"` / `"missing"` / `"unknown"` (the last when the file is unreadable). |
| `authenticated` | tri-state | The server accepted the credential we presented. `True`/`False`/`"unknown"`. Anonymous 200 is reachable but NOT authenticated. |
| `tools_available` | tri-state | The `initialize` response carries a populated `serverInfo` and parses as MCP. |

An anonymous HTTP 200 is reachable but NOT authenticated. The umbrella
`ok` flips True only when every state is `True` or `"configured"`. We
deliberately do NOT use `api_key_present` as a synonym for
`mcp_configured_in_hermes`: an OAuth-first flow has no env var at all,
so conflating the two would be a known false negative.

Then run `/frihet brief` or ask Hermes:

```text
¿Qué debería revisar hoy en mi negocio y por qué?
```

`/frihet brief` orchestrates read-only MCP calls (`get_business_context`,
`list_invoices`, `list_quotes`, `list_expenses`, `list_clients`,
`list_client_activities`) and returns a structured operational brief:
- **Overdue & upcoming invoice maturities** (strictly separating issued fiscal receivables from unissued `draft` invoices)
- **Expiring / expired sent quotes** needing commercial follow-up
- **Expenses to review** (missing vendor/category or marked `taxDeductible: false`, treated as a valid state to confirm rather than an error)
- **CRM follow-ups** for clients with open overdue exposure
- **Prioritized suggested actions (`P1`/`P2`/`P3`)** with `human_approval_required: true` and `auto_executed: false`
- **Explicit coverage (`complete` vs `partial`)** and `known_unknowns` (no bank treasury inferred without bank transaction reads)

Or ask Hermes:

```
show me my overdue invoices from the last 30 days
```

Hermes will:

1. Resolve `mcp__frihet__list_invoices` (provided by the canonical MCP).
2. Filter by status and due date on the Hermes side, or pass the filter
   through to the MCP tool.
3. Render the result.

The bundled skill guides every read/write to honour the Frihet operating
contract. Irreversible writes escalate to Hermes's human approval gate
via the `pre_tool_call` hook (`{"action": "approve", ...}`) — Hermes
prompts the user before the tool runs. Reads and draft-writes pass
through; the model sees the skill and pauses to show totals before
sending anything. The hook is fail-closed: any Frihet MCP operation
that the classifier does not recognise also escalates.

## Safety contract (summary)

The full version lives in [`skills/frihet/SKILL.md`](skills/frihet/SKILL.md).
The non-negotiables:

- **Read before write.** Confirm the target exists before mutating it.
- **Draft first (when the operation supports drafts).** `createInvoice`,
  `createQuote`, `createCreditNote` default to `status: "draft"`. Show
  totals, hand back. **`createPayment` is NOT draft-capable** — it is
  classified as **irreversible** by the plugin's `pre_tool_call` hook
  and always escalates to human approval before it lands.
- **Honour `Idempotency-Key`.** Reuse on retry-with-same-intent;
  generate a new one for a different business reason. Never retry blindly.
- **Reconcile before retry on ambiguity.** If a write returned
  `idempotency_pending`, `unknown_status`, a 5xx, or a timeout,
  **read the record by the key you used** before retrying.
- **No secrets in the model context.** The `pre_tool_call` hook redacts
  `fri_…`, `Bearer …`, and `Authorization:` lines.
- **Frihet is the authority.** Workspace, scopes, roles, and resources
  belong to Frihet. Don't invent rows that contradict it.

## Disclosure

Before installing, please note:

- The plugin makes outbound HTTPS calls to `https://mcp.frihet.io/mcp`
  when you run `/frihet doctor` or any Frihet MCP tool. No other
  third-party endpoints are contacted.
- `/frihet setup` validates a candidate key against the canonical
  endpoint, but does **not** persist the value — that's your job, in
  the Hermes secret directory.
- The plugin does not run background processes, does not write to any
  file outside the plugin directory, and does not auto-update itself.

## Development

The plugin is stdlib-only by design — zero runtime dependencies keeps the
catalog admission floor uncontested and the install footprint minimal.

```bash
# Run the test suite.
python -m pytest -q

# Smoke-load the plugin via the official Hermes loader
# (skipped if hermes_cli is not importable in this env).
python -m pytest -q tests/test_plugin_discovery.py

# Build the wheel.
python -m build

# Validate the manifest against the current Hermes admission rules.
hermes plugins validate ~/.hermes/plugins/frihet --install-deps
```

## Compatibility

- **Hermes Agent:** `>=0.21.5` (declared in `plugin.yaml` as `requires_hermes`).
- **Python:** Hermes Agent currently `we *only* support 3.14` per its
  `pyproject.toml` (the `>=3.11,<3.15` range is only so older installs can
  run the updater and reach 3.14). CI runs the authoritative job on 3.14
  and a non-blocking smoke on 3.11/3.12/3.13.
- **Frihet MCP protocol:** `2025-06-18` (forward-compatible with later minor).

## Catalog status & upstream Connectors candidate

Two separate upstream surfaces exist in `NousResearch/hermes-agent` and must not be conflated:

1. **Hermes Plugin Catalog (`tier: community`, maintained by Frihet — merged):**
   - `catalog/frihet.yaml` is merged in `NousResearch/hermes-agent#135038` and updated to `v0.2.1` in `NousResearch/hermes-agent#144210`.
   - Installable today via `hermes plugins install frihet`.
   - Community-tier integration maintained by Frihet (`trust: untrusted` default for third-party MCPs); listing in the community catalog does not imply endorsement by Nous Research.
2. **Hermes Connectors UI / `optional-mcps` (`NousResearch/hermes-agent#134790` — open):**
   - `upstream/frihet-mcp-manifest.yaml` — modelled on `optional-mcps/linear/manifest.yaml`, declares native MCP OAuth 2.1 + PKCE, no third-party provider, and 39 read-only `default_enabled` tools.
   - Upstream PR `NousResearch/hermes-agent#134790` (landing at `optional-mcps/frihet/manifest.yaml` for **Capabilities → Connectors**) remains **open** pending upstream review.

## License

[MIT](LICENSE) © 2026 Frihet-io.