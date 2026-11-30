# [INV-07] Hosted Remote MCP Trust Boundary Contracts & Probes

Defends against misconfigured hosted connector manifests, misleading "end-to-end encrypted" overclaims for the hosted remote MCP tier (`https://mcp.notibuddy.app/mcp`), silent documentation drift from the security test matrix, and observable OAuth/authentication regressions on the live hosted endpoint. Section A runs offline on every CI run to verify repository manifests and disclosures; Section B is an opt-in live black-box HTTP/OAuth guardrail probe gated on `NOTIBUDDY_LIVE_HOSTED_TEST=1`.

## Quick run

Offline contract verification (default, runs in CI):

```bash
npx tsx test/security/07-hosted-mcp-boundary.test.ts
```

Offline contracts + opt-in live black-box guardrail probe against `https://mcp.notibuddy.app/mcp`:

```bash
NOTIBUDDY_LIVE_HOSTED_TEST=1 npx tsx test/security/07-hosted-mcp-boundary.test.ts
```

## What is verified

| ID | Threat / Attack | Invariant Proven | Source Under Test |
| --- | --- | --- | --- |
| `[INV-07.1]` | Tampered or misconfigured directory plugin manifest redirects cloud MCP hosts to non-HTTPS URLs, injects credentials/query params, or executes local `stdio` commands. | `plugins/claude-code/notibuddy-directory/.mcp.json` exposes strictly the `"notibuddy"` server with exact keys `["type", "url"]`, `type: "http"`, exact URL `https://mcp.notibuddy.app/mcp` (empty username, password, search, hash), and zero `command`/`args`/`env` fields. | [`.mcp.json`](../../plugins/claude-code/notibuddy-directory/.mcp.json) |
| `[INV-07.2]` | Users assume the hosted remote MCP connector has identical zero-knowledge properties to the local desktop client or attempt to collect secrets through it. | Published directory README, root README, and `SECURITY.md` all disclose (a) transient in-memory plaintext handling with per-connection keys encrypted at rest and unlocked per verified OAuth token, (b) strict E2EE requires the local desktop client, and (c) `type: "secret"` / `fieldType: "secret"` is disabled on the hosted connector. | [`notibuddy-directory/README.md`](../../plugins/claude-code/notibuddy-directory/README.md), [`README.md`](../../README.md), [`SECURITY.md`](../../SECURITY.md) |
| `[INV-07.3]` | Directory plugin skills, references, or metadata accidentally market the hosted remote MCP connector as "end-to-end encrypted". | Every text/Markdown/JSON/YAML file under `plugins/claude-code/notibuddy-directory/**` only mentions E2EE to direct strict-E2EE users to the local desktop client; `plugin-src/skills/notibuddy/references/screens.md` strictly scopes E2EE to local sessions and distinguishes hosted connector-to-device encryption. | [`plugins/claude-code/notibuddy-directory/`](../../plugins/claude-code/notibuddy-directory/), [`screens.md`](../../plugin-src/skills/notibuddy/references/screens.md) |
| `[INV-07.4]` | `SECURITY.md` Threat-to-Test Verification Matrix drifts from the test suite or drops honest non-goal disclosures. | `SECURITY.md` maps `[INV-01]`..`[INV-08]` to all 8 numbered `test/security/*.test.ts` files and includes an explicit "What this suite does NOT prove" section covering closed-source Apple binaries and `https://mcp.notibuddy.app/mcp`. | [`SECURITY.md`](../../SECURITY.md) |
| `[INV-07.4b]` | Audit docs, sibling guides, or README live CI check-run badges silently drift out of sync with `.github/workflows/security-invariants.yml`. | `AUDIT.md` exists and links all 8 sibling guides plus `formal/`; every `test/security/0X-*.test.ts` has a non-empty sibling `0X-*.md` guide; `SECURITY.md` links `AUDIT.md` and all 8 guides; and every `nameFilter=` badge URL in `README.md` matches an exact `INV-01..INV-08` CI job name in `security-invariants.yml`. | [`AUDIT.md`](../../AUDIT.md), [`README.md`](../../README.md), [`SECURITY.md`](../../SECURITY.md), [`security-invariants.yml`](../../.github/workflows/security-invariants.yml) |
| `[INV-07.5]` | *(Opt-in live probe, `NOTIBUDDY_LIVE_HOSTED_TEST=1`)* Unauthenticated callers invoke hosted MCP tools or elicit stack traces, internal paths, or key material. | Unauthenticated `POST https://mcp.notibuddy.app/mcp` (`initialize`) fails closed with HTTP `401`, a `Bearer` `WWW-Authenticate` OAuth challenge, and zero JS stack traces, `node_modules/` paths, or private key markers. | Live endpoint (`https://mcp.notibuddy.app/mcp`) |
| `[INV-07.6]` | *(Opt-in live probe, `NOTIBUDDY_LIVE_HOSTED_TEST=1`)* Hosted OAuth discovery downgrades endpoints to cleartext HTTP, drops PKCE `S256`, or omits token revocation. | `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server` advertise HTTPS-only `issuer`, `authorization_endpoint`, `token_endpoint`, and `revocation_endpoint`, and include `"S256"` in `code_challenge_methods_supported`. | Live endpoint (`https://mcp.notibuddy.app`) |

## How the test works

- **Explicit separation of offline contracts vs. live probes:** Section A (`[INV-07.1]`–`[INV-07.4b]`) runs unconditionally in offline CI and asserts only repository manifests, published trust-boundary disclosures, and CI badge/doc synchronization, labeled explicitly as *not* testing live server internals.
- **Sentence-level E2EE auditing:** `[INV-07.3]` walks every `.md`, `.json`, `.txt`, `.yml`, and `.yaml` file under `plugins/claude-code/notibuddy-directory/` and inspects every sentence matching `end-to-end encrypt*` or `e2ee`, failing on any unqualified claim.
- **Clean CI skip for live probes:** Section B (`[INV-07.5]`–`[INV-07.6]`) skips cleanly unless `NOTIBUDDY_LIVE_HOSTED_TEST=1`, uses `redirect: 'manual'` / `redirect: 'error'` and 15 s timeouts, and performs strictly unauthenticated read-only/rejection checks.

## What this suite does NOT prove

- **Hosted server internals & runtime enforcement:** Neither Section A (offline file contracts) nor Section B (unauthenticated black-box probes) inspects the closed-source hosted MCP server codebase, verifies how keys are encrypted at rest, proves transient-only memory retention, or tests authenticated `type: "secret"` rejection on the live server.
- **Continuous production availability or configuration stability:** Section B is point-in-time and skipped by default in offline CI; it only reflects the live deployment state when explicitly invoked with `NOTIBUDDY_LIVE_HOSTED_TEST=1`.
- **Cloud MCP host privacy:** Once a cloud/web/mobile MCP host connects to `https://mcp.notibuddy.app/mcp`, that host and its LLM provider observe tool inputs and outputs within their own trust boundary.

---

[← Back to AUDIT.md](../../AUDIT.md) · [SECURITY.md](../../SECURITY.md) · [Test source](./07-hosted-mcp-boundary.test.ts)
