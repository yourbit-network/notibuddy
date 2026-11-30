# Security policy

Report suspected vulnerabilities privately using [GitHub's private report form](https://github.com/yourbit-network/notibuddy/security/advisories/new), or email **contact@notibuddy.app**. Do not open a public issue for an unpatched vulnerability.

Include the affected package version, operating system, impact, and a minimal reproduction using synthetic credentials. Do not send live pairing bundles, tokens, private keys, your `.notibuddy` directory, private messages, or unrelated personal information. We will coordinate investigation and disclosure with you; response times are not guaranteed.

Security fixes target the latest published `notibuddy` release. Older releases are not maintained separately. Check the [release notes](CHANGELOG.md) before upgrading.

## If a credential was exposed

Removing a Git commit or issue does not invalidate a credential. Disconnect the affected computer on the phone, remove the exposed local profile, and pair again with a fresh sender identity. Revoke any exposed npm, GitHub, or other service credentials at that service. Contact us privately if you need help identifying the affected connection.

## Trust boundaries

The public package contains the CLI, MCP server, protocol implementation, and synthetic tests. The iOS app and relay live in a separate private repository. Encryption does not protect messages from a compromised paired computer or phone. Notification visibility depends on the request's privacy settings and the user's iOS settings.

The Apple app stores its software encryption key in Keychain and uses Secure Enclave signing where available, with a software-key implementation otherwise. The CLI stores software private keys in its local private files; it does not provide a hardware-keystore guarantee. Valid signatures establish the paired key identity, not hardware attestation or biometric authentication. The relay can read routing, timing, size and service-usage metadata even when content is encrypted.

### Local desktop client vs. hosted remote MCP

NotiBuddy offers two deployment tiers with distinct cryptographic trust boundaries:

- **Local desktop client (`nb` CLI / local `stdio` `nb mcp`):** Provides true end-to-end encryption from your computer to your paired Apple device. Sender signing keys remain in local private files under `~/.notibuddy`, and neither the hosted relay nor APNs ever sees request or reply plaintext.
- **Hosted remote MCP (`https://mcp.notibuddy.app/mcp`):** Optional convenience tier for cloud, web, and mobile MCP hosts over HTTPS using OAuth 2.1 with PKCE (`S256`). Per-connection private keys are stored encrypted at rest and decrypted only in memory using the caller's verified OAuth token, while payloads between the hosted connector and your paired Apple device remain HPKE-encrypted. However, because the hosted connector processes plaintext transiently in memory, users who require strict end-to-end encryption should use the local desktop client.

### Bespoke screen skeleton metadata

When registering an inline bespoke screen (`screen.template`), the client strips all user strings and semantic identifiers before sending the structural skeleton to the certifier (`POST /v2/templates`), keeping labels, values, diffs, and replies encrypted. Structural layout rules and numeric/boolean form defaults — specifically `stepper` `min`/`max`/`defaultInt`, `toggle` `defaultBool`, and `picker` `defaultOptionIndex`, alongside block structure, checklist/picker counts, action roles, `requireBio`, and `enabledWhen` predicates — are part of the structural skeleton validated by the certifier.

### `type: "secret"` fields and LLM context

On local desktop sessions, `type: "secret"` / `fieldType: "secret"` form fields mask entry on the paired iPhone and remain HPKE-encrypted in transit to your local client, but once decrypted and returned as a tool response, the secret value enters the calling agent or LLM context. On the hosted remote MCP connector (`https://mcp.notibuddy.app/mcp`), `type: "secret"` and `fieldType: "secret"` are intentionally disabled.

Local pre-push checks, CI secret scans, and GitHub push protection are complementary controls. Automated scanners cannot identify every secret. Never include live credentials in fixtures, reports, pull requests, or workflow logs.

## Security invariants verification

This repository includes a dedicated security-invariants test suite (`test/security/`) that exercises the compiled CLI (`dist/cli.js`), MCP server (`dist/mcp-entry.js`), protocol cryptography, local storage, file inbox, and manifest contracts against an active hostile loopback relay and real child-process egress interception. For a neutral architectural map, complete outbound network and local disk surface index, and 2-minute local verification playbook, start with [AUDIT.md](AUDIT.md).

### How to run

```bash
npm run build && npm run test:security
```

To run the formal verification chunk with Dafny 4.11.0 required (failing instead of skipping solver checks if `dafny` is not installed):

```bash
NOTIBUDDY_REQUIRE_DAFNY=1 npm run verify:formal
```

Offline runs and CI skip live network probes against production infrastructure. To also run the opt-in black-box guardrail probe against `https://mcp.notibuddy.app/mcp`:

```bash
NOTIBUDDY_LIVE_HOSTED_TEST=1 npm run test:security
```

### Threat-to-Test Verification Matrix

| Invariant ID | Audit Chunk | Threat Category & Verified Invariants |
| --- | --- | --- |
| `[INV-01]` | [Guide](test/security/01-wire-confidentiality.md) · [`test/security/01-wire-confidentiality.test.ts`](test/security/01-wire-confidentiality.test.ts) | **End-to-End Wire Confidentiality** — Runtime canary proofs across spawned `dist/mcp-entry.js` (`stdio`) and `dist/cli.js hook` for every primitive (`notify`, `ask` approval/text/form+`secret`, `diff`, built-in & bespoke `screen`, `activity`, `files`, `nb hook`); zero canary leakage on HTTP/WS wire or stderr; `POST /v2/templates` string/ID stripping and production TA key pinning; unauthenticated `GET /templates/:id`; zero-network `dry_run: true`. |
| `[INV-02]` | [Guide](test/security/02-hostile-relay-integrity.md) · [`test/security/02-hostile-relay-integrity.test.ts`](test/security/02-hostile-relay-integrity.test.ts) | **Hostile Relay MITM & Fail-Closed Integrity** — Forged signatures, bit-flipped ciphertexts, cross-request reply replay, cross-device spoofing, expired/future replies, `requires_auth`/`requireBio` auth-downgrade; v2 group roster MITM (rogue companion, generation rollback, Watch scope enforcement); screen attestation/settlement tampering, TA key purpose confusion, hostile auto-repair downgrade, `mode: 'strict'`; `409 CREDENTIAL_ROTATED` validation & epoch rollback; `SenderStream` WebSocket signed upgrades & verified-HTTP-only resolution. |
| `[INV-03]` | [Guide](test/security/03-routing-hook-and-gate-policy.md) · [`test/security/03-routing-hook-and-gate-policy.test.ts`](test/security/03-routing-hook-and-gate-policy.test.ts) | **MCP Routing Isolation, `draft_id`, `nb hook` & `nb gate` Policy** — `--to` pinning, `--allow-to` allowlist snapshotting, `--client` ambiguity & mid-session rebind/re-pair hijack refusal; `draft_id` single-use consumption, tamper/downgrade (`requires_auth`, `sensitive`, `to`) refusal, 8-draft FIFO cap; `nb hook` BiDi/ANSI escaping, `tool_input.description` omission, oversize passthrough, schema/debug privacy, fail-closed verdicts; `nb gate` deterministic exit codes (`0`/`1`/`2`/`3`). |
| `[INV-04]` | [Guide](test/security/04-pairing-and-invitation-security.md) · [`test/security/04-pairing-and-invitation-security.test.ts`](test/security/04-pairing-and-invitation-security.test.ts) | **Pairing & First-Use Invitation Hardening** — Off-curve/compressed/non-canonical P-256 keys, `deviceId` mismatch, strict unknown-field rejection, HTTPS relay enforcement (`firstUse` rejecting `localhost`); `firstUse` invitation binding, TTL (`<= 600s`) and clock-skew (`<= 120s`) bounds; multi-code `extractSetupCode` rejection; re-pair protocol/generation downgrade & identity hijack refusal. |
| `[INV-05]` | [Guide](test/security/05-local-storage-files-and-egress.md) · [`test/security/05-local-storage-files-and-egress.test.ts`](test/security/05-local-storage-files-and-egress.test.ts) | **Local Disk Privacy, File Safety & Zero-Telemetry Egress** — `NOTIBUDDY_HOME` private permissions (`0700`/`0600` on POSIX), zero plaintext in `pending/` (including `sensitive: true` `ActivitySession`) and `hooks/events.jsonl`; `FileInbox` path traversal, `receipt.json` collision, manifest/digest/size/symlink (`O_NOFOLLOW`) and retry tamper checks; `ScreenTemplateStore` symlink & tampering detection; HTTP `302` redirect & non-HTTPS downgrade refusal; child-process `--import` egress-allowlist proof (`NOTIBUDDY_NO_UPDATE_CHECK=1` and anonymous npm check). |
| `[INV-06]` | [Guide](test/security/06-independent-crypto-verification.md) · [`test/security/06-independent-crypto-verification.test.ts`](test/security/06-independent-crypto-verification.test.ts) | **Independent Crypto Verification & Cross-Platform Vectors** — Spec-reconstructed `PROTOCOL.md` signing/AAD inputs verified with raw `node:crypto` (`ieee-p1363`) without calling internal input builders; DER signature rejection, non-canonical base64url, ciphertext/tag/AAD bit-flips, semantic security; verification of all 7 checked-in cross-platform protocol vectors in `test-vectors/` (including Swift interop vectors). |
| `[INV-07]` | [Guide](test/security/07-hosted-mcp-boundary.md) · [`test/security/07-hosted-mcp-boundary.test.ts`](test/security/07-hosted-mcp-boundary.test.ts) | **Hosted Remote MCP Documentation Contracts & Opt-In Live Guardrails** — Offline documentation & manifest contract checks (HTTPS-only `https://mcp.notibuddy.app/mcp`, local-vs-hosted E2EE disclosure, `secret` field guardrail disclosure, zero E2EE overclaims, audit-doc & README CI badge anti-drift); opt-in live black-box probe (`NOTIBUDDY_LIVE_HOSTED_TEST=1`) verifying `401` unauthenticated rejection and OAuth 2.1 PKCE `S256` discovery metadata. |
| `[INV-08]` | [Guide](test/security/08-formal-verification.md) · [`test/security/08-formal-verification.test.ts`](test/security/08-formal-verification.test.ts) & [`formal/`](formal/) | **Public Formal Verification (Dafny 4.11.0)** — Machine-checked proofs (93 verified obligations) across all finite event traces for four policy state machines ([`approval_gate.dfy`](formal/approval_gate.dfy), [`group_roster.dfy`](formal/group_roster.dfy), [`credential_monotonicity.dfy`](formal/credential_monotonicity.dfy), [`draft_policy.dfy`](formal/draft_policy.dfy)); zero trusted escape hatches (`assume`, `{:axiom}`, `{:verify false}`, `{:extern}`, `dafny audit` stdout/stderr inspection, `--no-verify` CI ban); 19 adversarial mutation tests proving non-vacuity; independent model-to-TypeScript conformance checks. |

### What this suite proves / What it does NOT prove

- **What this suite proves:** That the open-source `notibuddy` CLI, MCP server, protocol cryptography, local storage, file inbox, routing/gate/hook policies, and generated plugin/documentation manifests enforce every invariant above against an active adversarial relay, tampered local files, hostile inputs, and real child-process network interception across Linux, macOS, and Windows. In addition, `[INV-08]` proves with Dafny 4.11.0 (see [how we use formal verification](https://notibuddy.app/blog/ai-formal-verification-went-mainstream-for-me)) that the four modeled policy state machines preserve their safety invariants across all finite event traces and match the compiled TypeScript implementations across exhaustive state/input sweeps.
- **What this suite does NOT prove:** The Dafny models in `formal/` verify pure policy transitions across all finite traces; they do not formally verify real cryptography, runtime decoders, disk I/O, or network boundaries (those layers are verified by `[INV-01]`–`[INV-06]`). Nor does this suite audit or verify closed-source binaries or live server deployments outside this repository — specifically the compiled iOS/iPadOS/watchOS App Store binary, the live hosted relay (`https://notibuddy.app`), or the live hosted remote MCP server deployment (`https://mcp.notibuddy.app/mcp`) beyond observable black-box HTTP/OAuth responses (when `NOTIBUDDY_LIVE_HOSTED_TEST=1` is explicitly enabled). It also cannot defend against a compromised local computer, a compromised paired Apple device, or an MCP host / LLM logging decrypted tool inputs or responses.
