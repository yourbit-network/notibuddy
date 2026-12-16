<p align="center">
  <a href="https://notibuddy.app">
    <img src="https://notibuddy.app/logo.svg" width="72" height="72" alt="NotiBuddy" />
  </a>
</p>

<h1 align="center">NotiBuddy</h1>

<p align="center">
  <strong>Review code, answer questions, and approve running tasks from your iPhone or iPad. Receive notifications and follow Live Activities on Apple Watch.</strong><br />
  Use the local CLI or local MCP for end-to-end encryption between your computer and paired devices. Hosted MCP connects cloud apps through a bridge that split-wraps connection keys and processes content only in memory during an active in-flight request.
</p>

<p align="center">
  <a href="https://notibuddy.app/go/app-store/mcp-readme"><img src="https://img.shields.io/badge/App_Store-iPhone%2C_iPad_%26_Watch-0D96F6?logo=apple&logoColor=white" alt="Download NotiBuddy on the App Store" /></a>
  <a href="https://claude.ai/directory/notibuddy"><img src="https://img.shields.io/badge/Claude_Directory-NotiBuddy-D97757" alt="NotiBuddy in the Anthropic Claude Directory" /></a>
  <a href="https://chatgpt.com/plugins/plugin_asdk_app_6b0886f1ed708191b0b905ff0a525385"><img src="https://img.shields.io/badge/ChatGPT_Plugins-NotiBuddy-10A37F" alt="NotiBuddy in the ChatGPT Plugin Directory" /></a>
  <a href="https://www.npmjs.com/package/notibuddy"><img src="https://img.shields.io/npm/v/notibuddy?color=CB3837&logo=npm&logoColor=white" alt="npm version" /></a>
  <a href="https://github.com/yourbit-network/notibuddy/actions/workflows/security-invariants.yml"><img src="https://github.com/yourbit-network/notibuddy/actions/workflows/security-invariants.yml/badge.svg" alt="Security Invariants" /></a>
  <a href="https://github.com/yourbit-network/notibuddy/blob/main/PROTOCOL.md"><img src="https://img.shields.io/badge/Protocol-v1-10B981" alt="Protocol v1" /></a>
  <a href="https://github.com/yourbit-network/notibuddy/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-3B82F6" alt="MIT License" /></a>
  <a href="https://mcptry.com/servers/io.github.yourbit-network/notibuddy"><img src="https://mcptry.com/badge/io.github.yourbit-network/notibuddy" alt="mcptry" /></a>
</p>

<p align="center">
  <a href="https://notibuddy.app">Website</a> ·
  <a href="https://notibuddy.app/setup">Setup &amp; QR</a> ·
  <a href="https://claude.ai/directory/notibuddy">Claude Directory</a> ·
  <a href="https://chatgpt.com/plugins/plugin_asdk_app_6b0886f1ed708191b0b905ff0a525385">ChatGPT Plugin</a> ·
  <a href="https://notibuddy.app/claude-code">Claude Code</a> ·
  <a href="https://notibuddy.app/cursor">Cursor</a> ·
  <a href="https://notibuddy.app/codex">Codex</a> ·
  <a href="https://notibuddy.app/antigravity">Antigravity</a> ·
  <a href="https://notibuddy.app/github-actions">GitHub Actions</a> ·
  <a href="https://github.com/yourbit-network/notibuddy/blob/main/PROTOCOL.md">Protocol</a> ·
  <a href="https://github.com/yourbit-network/notibuddy/blob/main/SECURITY.md">Security</a> ·
  <a href="https://github.com/yourbit-network/notibuddy/blob/main/AUDIT.md">Audit</a> ·
  <a href="https://github.com/yourbit-network/notibuddy/tree/main/formal">Dafny Proofs</a>
</p>

<p align="center">
  <a href="https://notibuddy.app/#demos">
    <img src="https://notibuddy.app/images/demos/v1/mobile/00-notibuddy-overview.gif" width="520" height="520" alt="Animated walkthrough of NotiBuddy running Custom Native Screens, Face ID deploy gates, inline code diffs, and structured forms on iPhone" />
  </a>
  <br />
  <sub><em>4-in-1 walkthrough: Custom Native Screens, Face ID deploy gates, inline code diffs, and structured forms — <a href="https://notibuddy.app/#demos">watch all interactive demos on notibuddy.app →</a></em></sub>
</p>

This repository contains the open-source MIT computer client (`notibuddy`, `nb`, and `notibuddy-mcp` on [npm](https://www.npmjs.com/package/notibuddy)), official coding-agent plugins, and [Protocol v1](https://github.com/yourbit-network/notibuddy/blob/main/PROTOCOL.md) specification from **Yourbit, LLC**.

## How the local client works

```text
Agent / CLI / CI                      iPhone / iPad / Watch
+---------------+  HPKE (RFC 9180) +  +-------------------+
| nb / MCP      |  Sender P-256 sig   | NotiBuddy app     |
| ~/.notibuddy  |---> Hosted Relay -->| Keychain HPKE key |
| verifies sig  |          \--APNs--->| P-256 sig + opt.  |
| & fail-closed |<--- Hosted Relay <--| device-owner auth |
+---------------+  HPKE (ephemeral) + +-------------------+
                   Device P-256 sig
```

1. Your agent, CLI, or CI runner seals a request with HPKE (RFC 9180), signs it with its P-256 sender key, and sends ciphertext through the hosted relay.
2. Your paired device decrypts the request. iPhone and iPad display full Custom Native Screens, diffs, forms, and approval prompts; Apple Watch supports notifications, replies, and Live Activities. Replies are signed with the device's P-256 key.
3. The local client verifies the phone's signature and fails closed: only a verified `resolved` reply matching the approving action (plus `authenticated: true` when requested) counts as approval.

> **Content-blind relay:** Neither the relay nor APNs can read prompts, choices, diffs, files, or replies. The relay does observe routing metadata (device and sender key IDs, primitive types, timestamps, sizes, delivery status, APNs tokens, and IP addresses) and validates/caches stripped structural skeletons (`tpl_<sha256>`) for custom screens.

> **Verify it yourself:** Security claims are backed by [8 live security-invariant suites](https://github.com/yourbit-network/notibuddy#live-security-invariants) (wire confidentiality, hostile-relay integrity, zero-telemetry egress, and [4 Dafny 4.11 formal models](https://github.com/yourbit-network/notibuddy/tree/main/formal)). Start with [AUDIT.md](https://github.com/yourbit-network/notibuddy/blob/main/AUDIT.md) or run `npm run test:security` offline.

## Quick start

### 1. Get the Apple companion app

Install [NotiBuddy on the App Store](https://notibuddy.app/go/app-store/mcp-readme) for iPhone and iPad (iOS 17+) and Apple Watch (watchOS 10+). On desktop, you can scan the QR code at [notibuddy.app/setup](https://notibuddy.app/setup).

### 2a. Connect with Hosted MCP

Add NotiBuddy directly from the **[Claude Directory](https://claude.ai/directory/notibuddy)** or the **[ChatGPT & Codex Plugin Directory](https://chatgpt.com/plugins/plugin_asdk_app_6b0886f1ed708191b0b905ff0a525385)**, or add **`https://mcp.notibuddy.app/mcp`** to any MCP client ([setup-cloud.md](https://notibuddy.app/setup-cloud.md) · [auth.md](https://notibuddy.app/auth.md)). Enter its **8-character pairing code** (such as `K7M9-P4QX`) in **NotiBuddy → Connect → Add a connection (or + Add)** under **Connect an AI agent** and approve on your device. No local CLI installation is required.

The Hosted MCP Bridge split-wraps per-connection keys with your AI app's token (zero message content is stored at rest) and processes notifications and replies only in memory during an active in-flight request; the NotiBuddy relay cannot read this content. For keys stored on your computer, use the local setup below.

*AI agent environment router:* [notibuddy.app/connect.md](https://notibuddy.app/connect.md) ([setup-local.md](https://notibuddy.app/setup-local.md) · [setup-cloud.md](https://notibuddy.app/setup-cloud.md) · [setup-ci.md](https://notibuddy.app/setup-ci.md)).

### 2b. Install and pair the local CLI

Install `nb`, `notibuddy`, and `notibuddy-mcp` via Homebrew (recommended if you use agent hooks or shell gates), or run directly with `npx -y`:

```bash
# Homebrew (macOS & Linux):
brew install yourbit-network/tap/notibuddy

# Or global npm install:
npm install -g notibuddy@0.4.8
```

In the remaining examples, `nb` is shorthand for the installed `nb` binary (or `npx -y notibuddy@0.4.8`).

In the NotiBuddy iOS app, open **Connect → Add a connection (or + Add) → Pair a computer or CLI → Create setup code → Share Setup**. Transfer the private setup bundle to your computer, then run the pairing command in your own Terminal so the secret never enters shell history:

```bash
# macOS (after copying the private setup bundle; on Linux/Windows omit "pbpaste |" and paste into stdin):
pbpaste | npx -y notibuddy@0.4.8 pair --to personal
# Verify relay connectivity and phone approval:
npx -y notibuddy@0.4.8 doctor --to personal
```

> **Keep setup strings private:** Anyone holding an unused `nbpair1.…` setup code can race to connect first within its 10-minute automatic window. Never paste pairing strings into an AI chat, terminal history, or repository.

### 3. Send your first alert and approval gate

When only one destination is paired, everyday CLI commands (`notify`, `gate`, `activity`, `files`, `doctor`) select it automatically if `--to` is omitted.

```bash
# One-way alert:
nb notify "Build finished" --sender "Build monitor" --message "All checks passed."

# Fail-closed gate (exits 0 only on verified Approve + device-owner auth):
nb gate "Deploy v1.2 to production?" --requires-auth && ./deploy.sh
```

## Connect your agent

| Client | Setup | Guide |
| --- | --- | --- |
| **Claude (Web, Desktop & iOS)** | Add from the official [Claude Directory](https://claude.ai/directory/notibuddy) (Hosted MCP) or add local `stdio` MCP JSON below | [notibuddy.app/claude-code](https://notibuddy.app/claude-code) |
| **Claude Code** | `/plugin install notibuddy --marketplace yourbit-network/notibuddy`<br />Optional `PermissionRequest` hook: `/plugin install notibuddy-hooks --marketplace yourbit-network/notibuddy` | [notibuddy.app/claude-code](https://notibuddy.app/claude-code) |
| **ChatGPT & Codex** | Add from the official [ChatGPT & Codex Directory](https://chatgpt.com/plugins/plugin_asdk_app_6b0886f1ed708191b0b905ff0a525385) (Hosted MCP), or in Codex CLI: `codex plugin marketplace add yourbit-network/notibuddy` then `codex plugin add notibuddy@notibuddy` | [notibuddy.app/codex](https://notibuddy.app/codex) |
| **Cursor** | Load plugin directory [`plugins/cursor/notibuddy`](https://github.com/yourbit-network/notibuddy/tree/main/plugins/cursor/notibuddy) or add stdio MCP JSON below | [notibuddy.app/cursor](https://notibuddy.app/cursor) |
| **Antigravity** | Load plugin directory [`plugins/antigravity/notibuddy`](https://github.com/yourbit-network/notibuddy/tree/main/plugins/antigravity/notibuddy) or add stdio MCP JSON below | [notibuddy.app/antigravity](https://notibuddy.app/antigravity) |
| **GitHub Actions & scripts** | Use `nb gate --requires-auth` with fail-closed exit codes | [github-actions](https://notibuddy.app/github-actions) · [scripts](https://notibuddy.app/scripts) |

### Manual local `stdio` MCP configuration

Using `--client <id>` starts cleanly before pairing, routes automatically when one phone is paired, and refuses ambiguity if you add a second phone until you bind it with `nb bind --client <id> --to <alias>`:

```json
{
  "mcpServers": {
    "notibuddy": {
      "command": "npx",
      "args": ["-y", "notibuddy@0.4.8", "mcp", "--client", "claude-desktop"]
    }
  }
}
```

<details>
<summary>Static destination pinning (--to / --allow-to) and Homebrew binary config</summary>

Pin an MCP server to one fixed destination (tools cannot choose another phone) or an explicit allowlist:

```json
{
  "mcpServers": {
    "notibuddy": {
      "command": "npx",
      "args": ["-y", "notibuddy@0.4.8", "mcp", "--to", "personal", "--sender", "Coding assistant"]
    }
  }
}
```

If you installed via Homebrew (`brew install yourbit-network/tap/notibuddy`), you can invoke `"command": "notibuddy-mcp"` directly with `"args": ["--to", "personal", "--sender", "Coding assistant"]`. Updating the package version in MCP config does not require re-pairing or new keys.

</details>

## What you can send

### Custom Native Screens (0.4.0+)

Render native iOS screens directly from JSON using 12 composable blocks (`vstack`, `card`, `divider`, `heading`, `text`, `badge`, `alert`, `kpiStrip`, `keyValueList`, `checklist`, `diffViewer`, `formField`) and 8 built-in layouts (`db_migration_approval`, `incident_triage`, `code_review_form`, `kpi_status_card`, `action_checklist`, `parameter_tuning_form`, `deployment_gate`, `multi_choice_audit`), or register a custom template:

```bash
nb screen register template.json --to personal
nb notify "Promote v2.4.1 to production" --to personal --screen deploy-screen.json --wait 55
```

The relay validates and caches only the stripped structural template (`tpl_<sha256>`), while your text, metrics, diffs, and replies stay end-to-end encrypted. Do not combine `--screen` / `screen` with `message`, `options`, `fields`, `input_placeholder`, `diff`, or `resume_id`.

### Fail-closed approval gates (`nb gate`)

Use `nb gate` in shell scripts, deploy wrappers, and GitHub Actions instead of parsing JSON from `nb notify`. It loops across 55-second relay wait windows on one signed request ID up to `--timeout` (default 600s):

```bash
nb gate "Deploy v2.4.1 to production?" --requires-auth --timeout 600 && ./deploy.sh
```

| Exit code | Meaning |
| --- | --- |
| `0` | Approved (verified `resolved` reply matching `--approve`, or lowercase `approve` for `--diff`, plus `authenticated: true` when `--requires-auth` is set) |
| `1` | Operational or configuration error (no human decision: pairing, network, quota `402`, device error) |
| `2` | Rejected (human decline, missing required device-owner authentication, or unexpected action) |
| `3` | Expired or deadline reached without a reply |
| `130` / `143` | Interrupted (`SIGINT` / `SIGTERM`) |

> **Approval contract:** Continue only after a verified `resolved` response (`status === "resolved"` proves cryptographic P-256 device signature & request binding) whose `decoded.action.id` matches the expected approving action ID on screens (`answer.action` for non-screen `options`, or lowercase `approve` for diffs, not the displayed "Apply" button label) and whose `answer.authenticated === true` whenever `requires_auth` or `requireBio` was requested. When redeeming a `draft_id` from `dry_run: true`, visible content (`title`, `presentation`, `screen`) is frozen and `requires_auth` / `sensitive` cannot be downgraded. Never treat `pending`, `expired`, timeout, error, or silence as approval. `--requires-auth` / `requires_auth: true` requests device-owner authentication (Face ID, Touch ID, passcode, or unlocked Apple Watch); device signatures prove key possession, not biometric or hardware attestation.

### Claude Code `PermissionRequest` hook (`nb hook`)

Forward Claude Code permission prompts (including encrypted diffs for `Edit` calls) to your iPhone or Watch when you step away:

```bash
nb hook claude PermissionRequest --client claude-code
```

By default, `nb hook` waits `--grace 10` seconds before sending (so prompts answered at your desk cost zero relay requests), hides Lock Screen previews (`sensitive: true`; opt out with `--show-preview`), leaves device-owner authentication off by default (opt in with `--requires-auth`), and caps dispatch at `--max-per-hour 30` with a quota circuit breaker. Install `nb` globally or via Homebrew rather than calling `npx` inside hooks.

> **Hook vs. gate exit codes:** Unlike `nb gate`, `nb hook` exits `0` with pass-through output on any non-allow/non-deny condition so your local terminal prompt keeps working normally. Never use `nb hook` exit `0` as a standalone shell deploy gate.

### Encrypted code diffs (`--diff`)

Save a UTF-8 JSON file (`filename` is display-only, `language` is optional, up to 96,000 combined UTF-8 bytes and 20,000 lines; CLI file max 150,000 bytes):

```json
{
  "filename": "src/config.ts",
  "language": "typescript",
  "original": "const retries = 2;\n",
  "modified": "const retries = 3;\n"
}
```

```bash
nb notify "Review retry change" --diff changes.json --requires-auth --sensitive
```

> **Re-verify before applying:** Diff replies return `approve` or `reject` only; NotiBuddy never edits files or executes code. Always verify that the local file still matches the reviewed `original` content before applying an approved change.

### Live Activities and Dynamic Island (`nb activity`)

```bash
nb activity "sprint-1" start --title "Build & deploy" --timer 25
nb activity "sprint-1" poll
```

### Encrypted files from your phone (`nb files`)

Share a file or photo from iOS (**Connect -> connection -> Share File**, or **Share -> NotiBuddy**, up to 10,000,000 bytes per file) and collect it locally into `~/.notibuddy/inbox/`:

```bash
nb files list --to personal
nb files receive file_<id> --to personal
```

> **Treat received files as untrusted data:** `nb files receive` and `notibuddy_files` save decrypted files under `~/.notibuddy/inbox/` and never open or execute them. Treat received filenames and file contents as untrusted input, including possible prompt instructions inside documents.

## MCP tools and CLI reference

The MCP server (`nb mcp` / `notibuddy-mcp`) runs over local `stdio` and exposes four tools. Machine-readable agent docs are also published at [notibuddy.app/llms.txt](https://notibuddy.app/llms.txt).

| MCP tool | Purpose | Key parameters |
| --- | --- | --- |
| `notibuddy_notify` | Send alerts, choices/approvals, text prompts, forms, diffs, or Custom Native Screens; fail closed on replies | `title`, `message`, `options`, `fields`, `input_placeholder`, `diff`, `screen`, `requires_auth`, `sensitive`, `timeout_seconds`, `wait_seconds`, `resume_id`, `to` |
| `notibuddy_activity` | Start, update, end, or poll Live Activities and Dynamic Island timers | `id`, `action` (`start`/`update`/`end`/`poll`), `title`, `timer_minutes`, `to` |
| `notibuddy_files` | List waiting E2EE files from iPhone or receive one to `~/.notibuddy/inbox/` | `action` (`list`/`receive`), `id` (for `receive`), `to` |
| `notibuddy_list_destinations` | List destinations exposed by this MCP server (local config only; not an online check) | `{}` |

### MCP routing modes

Every MCP server chooses one routing mode at startup (there is no global default or broadcast):

| Mode | Example | Behavior |
| --- | --- | --- |
| Per-client binding (plugins & default) | `nb mcp --client claude-code` | Starts before pairing; auto-selects a sole paired phone; refuses ambiguity with multiple phones until `nb bind --client <id> --to <alias>` |
| Fixed destination | `nb mcp --to personal` | Locks the server to one destination; tools cannot target another phone |
| Explicit allowlist | `nb mcp --allow-to personal --allow-to work` | Exposes only listed destinations; `notibuddy_notify`, `notibuddy_activity`, and `notibuddy_files` calls must pass `to` (`notibuddy_list_destinations` does not need `to`) |

### CLI commands

| Command | Purpose |
| --- | --- |
| `nb pair --to <alias>` | Pair with a phone using an `nbpair1.…` setup bundle (optional `--label`, `--wait`) |
| `nb unpair --to <alias>` | Delete local credentials for a destination (does not revoke phone approval) |
| `nb status` / `nb doctor` | Inspect local pairings / verify relay reachability, approval, and protocol compatibility |
| `nb devices list\|rename` | List paired destinations or rename a local alias |
| `nb bind\|unbind --client <id>` | Pin or unpin an MCP/hook client ID to a destination alias |
| `nb notify` / `nb screen register` | Send alerts, prompts, diffs, forms, or Custom Native Screens; pre-register custom templates |
| `nb gate` | Fail-closed approval loop returning deterministic CI/shell exit codes (`0`/`1`/`2`/`3`/`130`/`143`) |
| `nb hook` | Agent hook bridge (e.g., `nb hook claude PermissionRequest`) |
| `nb activity` | Manage Live Activities (`start`, `update`, `end`, `poll`) |
| `nb files list\|receive` | List or decrypt files shared from your phone (`--to` or `--pairing`) |
| `nb mcp` | Start the local `stdio` MCP server |

## Security model

NotiBuddy encrypts payloads end-to-end between your computer and your paired Apple device, while stating its exact boundaries plainly:

1. **HPKE (RFC 9180):** Requests use `DHKEM(P-256, HKDF-SHA256)` + `AES-256-GCM` for the addressed device. The Apple app stores its separate HPKE decryption private key in Keychain (a software key, not Secure Enclave).
2. **Device ECDSA P-256 signatures:** Replies are signed with P-256 device keys (Secure Enclave when available, Keychain-protected software key otherwise). A valid signature proves possession of the paired key; it does not attest hardware storage or user authentication. Protected requests enforce `authenticated: true`.
3. **Out-of-band pairing:** Public keys and device fingerprints are exchanged via HMAC-SHA256-verified `nbpair1.…` setup bundles.
4. **Metadata and screen skeletons:** The hosted relay and APNs never see plaintext prompts, choices, diffs, files, or replies, but observe routing identities, primitive types, timestamps, sizes, delivery status, usage metadata, APNs tokens, IP addresses, and stripped custom-screen structural templates (`tpl_<sha256>`), including structural numeric/boolean form defaults (`stepper` `min`/`max`/`defaultInt`, `toggle` `defaultBool`, `picker` `defaultOptionIndex`).
5. **Local credentials, revocation, and sender labels:** The CLI stores software keys under `~/.notibuddy` (mode `0700`/`0600` on Unix; private-directory ACLs on Windows) without a hardware keystore. **`nb unpair` removes local credentials only; disconnect the sender on your phone to revoke its approval.** `--sender` is descriptive text inside the encrypted payload (defaulting to hostname), never an access boundary, private inbox, or return address.
6. **Local desktop vs. Hosted MCP:** **Local CLI and local MCP (`nb mcp` / CLI):** Encryption runs on your computer and paired devices—no NotiBuddy server sees plaintext. **Hosted MCP (`https://mcp.notibuddy.app/mcp`, used by cloud, web, and mobile hosts):** The Hosted MCP Bridge split-wraps per-connection keys encrypted at rest with the caller's verified OAuth token (so dormant keys cannot be unlocked at rest and zero message content is stored in the database) and processes plaintext transiently in memory only during an active in-flight request while keeping bridge-to-device payloads HPKE-encrypted. Because of this in-memory bridge boundary, `type: "secret"` / `fieldType: "secret"` fields are disabled on Hosted MCP and users requiring strict end-to-end encryption should use the local desktop client.

Read the normative specification in [PROTOCOL.md](https://github.com/yourbit-network/notibuddy/blob/main/PROTOCOL.md), inspect the public Dafny 4.11.0 formal models in [`formal/`](https://github.com/yourbit-network/notibuddy/tree/main/formal), review vulnerability reporting and the threat-to-test matrix in [SECURITY.md](https://github.com/yourbit-network/notibuddy/blob/main/SECURITY.md#security-invariants-verification), or run the security-invariants and formal verification suites locally with `npm run test:security` and `npm run verify:formal`.

### Live security invariants

| Live CI | Area & Plain-English Guarantee | Guide & Tests |
| --- | --- | --- |
| [![INV-01](https://img.shields.io/github/check-runs/yourbit-network/notibuddy/main?nameFilter=INV-01%20Wire%20Confidentiality&label=INV-01)](https://github.com/yourbit-network/notibuddy/actions/workflows/security-invariants.yml) | **Wire Confidentiality** — Prompts, diffs, forms, files, and replies stay HPKE-encrypted; zero plaintext leaks onto the wire or stderr. | [Guide](https://github.com/yourbit-network/notibuddy/blob/main/test/security/01-wire-confidentiality.md) · [Tests](https://github.com/yourbit-network/notibuddy/blob/main/test/security/01-wire-confidentiality.test.ts) |
| [![INV-02](https://img.shields.io/github/check-runs/yourbit-network/notibuddy/main?nameFilter=INV-02%20Hostile%20Relay%20Integrity&label=INV-02)](https://github.com/yourbit-network/notibuddy/actions/workflows/security-invariants.yml) | **Hostile Relay Integrity** — Forged replies, replayed approvals, auth downgrades, and rogue Watch injections all fail closed. | [Guide](https://github.com/yourbit-network/notibuddy/blob/main/test/security/02-hostile-relay-integrity.md) · [Tests](https://github.com/yourbit-network/notibuddy/blob/main/test/security/02-hostile-relay-integrity.test.ts) |
| [![INV-03](https://img.shields.io/github/check-runs/yourbit-network/notibuddy/main?nameFilter=INV-03%20Routing%20Hook%20Gate%20Policy&label=INV-03)](https://github.com/yourbit-network/notibuddy/actions/workflows/security-invariants.yml) | **Routing, Hook & Gate Policy** — MCP servers stay pinned to allowed phones, `draft_id`s are single-use/tamper-proof, and `nb gate` exits `0` only on verified approval. | [Guide](https://github.com/yourbit-network/notibuddy/blob/main/test/security/03-routing-hook-and-gate-policy.md) · [Tests](https://github.com/yourbit-network/notibuddy/blob/main/test/security/03-routing-hook-and-gate-policy.test.ts) |
| [![INV-04](https://img.shields.io/github/check-runs/yourbit-network/notibuddy/main?nameFilter=INV-04%20Pairing%20and%20Invitations&label=INV-04)](https://github.com/yourbit-network/notibuddy/actions/workflows/security-invariants.yml) | **Pairing & Invitations** — Setup codes enforce valid P-256 keys, HTTPS relays, tight `firstUse` TTL/skew bounds, and no downgrade on re-pair. | [Guide](https://github.com/yourbit-network/notibuddy/blob/main/test/security/04-pairing-and-invitation-security.md) · [Tests](https://github.com/yourbit-network/notibuddy/blob/main/test/security/04-pairing-and-invitation-security.test.ts) |
| [![INV-05](https://img.shields.io/github/check-runs/yourbit-network/notibuddy/main?nameFilter=INV-05%20Local%20Storage%20and%20Egress&label=INV-05)](https://github.com/yourbit-network/notibuddy/actions/workflows/security-invariants.yml) | **Local Storage & Zero-Telemetry Egress** — Owner-only `0700`/`0600` files, `O_NOFOLLOW` symlink defense, redirect rejection, and proven zero hidden telemetry. | [Guide](https://github.com/yourbit-network/notibuddy/blob/main/test/security/05-local-storage-files-and-egress.md) · [Tests](https://github.com/yourbit-network/notibuddy/blob/main/test/security/05-local-storage-files-and-egress.test.ts) |
| [![INV-06](https://img.shields.io/github/check-runs/yourbit-network/notibuddy/main?nameFilter=INV-06%20Independent%20Crypto&label=INV-06)](https://github.com/yourbit-network/notibuddy/actions/workflows/security-invariants.yml) | **Independent Crypto** — Spec-reconstructed `PROTOCOL.md` vectors and Swift interop fixtures verified with raw `node:crypto`. | [Guide](https://github.com/yourbit-network/notibuddy/blob/main/test/security/06-independent-crypto-verification.md) · [Tests](https://github.com/yourbit-network/notibuddy/blob/main/test/security/06-independent-crypto-verification.test.ts) |
| [![INV-07](https://img.shields.io/github/check-runs/yourbit-network/notibuddy/main?nameFilter=INV-07%20Hosted%20MCP%20Boundary&label=INV-07)](https://github.com/yourbit-network/notibuddy/actions/workflows/security-invariants.yml) | **Hosted MCP Boundary** — Manifests enforce HTTPS-only hosted endpoints, accurate E2EE/secret-field disclosures, and CI badge anti-drift. | [Guide](https://github.com/yourbit-network/notibuddy/blob/main/test/security/07-hosted-mcp-boundary.md) · [Tests](https://github.com/yourbit-network/notibuddy/blob/main/test/security/07-hosted-mcp-boundary.test.ts) |
| [![INV-08](https://img.shields.io/github/check-runs/yourbit-network/notibuddy/main?nameFilter=INV-08%20Formal%20Verification%20Dafny&label=INV-08)](https://github.com/yourbit-network/notibuddy/actions/workflows/security-invariants.yml) | **Formal Verification (Dafny)** — 93 machine-checked obligations across all finite traces for 4 policy state machines with zero trusted escape hatches. | [Guide](https://github.com/yourbit-network/notibuddy/blob/main/test/security/08-formal-verification.md) · [Tests](https://github.com/yourbit-network/notibuddy/blob/main/test/security/08-formal-verification.test.ts) · [Dafny proofs](https://github.com/yourbit-network/notibuddy/tree/main/formal) |

> **Auditing NotiBuddy (human or AI agent)?** Start with [AUDIT.md](https://github.com/yourbit-network/notibuddy/blob/main/AUDIT.md) for a neutral architectural map, complete network/disk surface index, and 2-minute local verification playbook.

## Operational details

<details>
<summary>Pairing approvals, multiple phones, and Apple Watch delivery</summary>

- **Automatic vs. manual approval:** A one-use setup code can automatically approve the first eligible sender within 10 minutes (`nb pair` waits up to 45s by default; `--wait 0` returns immediately, max 60s). If Terminal prints **Phone approval required**, open **Connect** on your phone, compare the full **Sender Key ID**, and approve there. Pending manual approvals expire after 15 minutes; a newer request replaces the previous one. Canceling a code does not disconnect an already-approved sender.
- **Multiple phones & device migration:** Pair each phone under a separate `--to` alias (1–48 lowercase letters, digits, hyphens, or underscores starting with a letter). Each destination targets one verified phone with an independent sender key; messages are never broadcast. Disconnected identities cannot be reused. On a new phone, create a fresh connection, use **Restore Purchases** if applicable, and pair again (manage paid slots under **Settings -> Phones using your purchase**).
- **Apple Watch & previews:** Group delivery to a paired Watch is negotiated explicitly on compatible app/relay versions (configure Watch through the iPhone app). Set `sensitive: true` on `notify` or `activity` to keep content off the Lock Screen; authentication-required requests are private automatically. The relay and phone reject legacy plaintext dispatch.

</details>

<details>
<summary>Timeouts, wait budgets, resume, activities, env vars, and JS/TS SDK</summary>

- **Timeouts vs. `--wait`:** Interactive requests stay answerable for **3 hours** by default (`--timeout` / `timeout_seconds` accepts 1–10,800 whole seconds). `--wait` / `wait_seconds` (max 55s) bounds only a single blocking poll before returning `pending`.
- **Resuming pending requests:** Save the returned request ID and resume with `nb notify --resume <request-id> --to <alias>` (do not pass `--diff` or `--screen` when resuming). Reply private keys remain in owner-only files under `~/.notibuddy/pending` until completion or expiry. Interrupting an active CLI `notify` prints its resume ID if saved.
- **Activity controls:** Activity updates preserve session and timer state (`1 hour` lifetime). `nb activity <id> poll` collects user controls (`pause`, `resume`, `extend`, `cancel`), which remain individually encrypted and device-signed. Background delivery is controlled by iOS; the app fetches missed updates on foreground.
- **Environment variables:** `NOTIBUDDY_HOME` relocates the entire local store for testing or custom installs (it does not select a destination profile). The CLI checks `registry.npmjs.org` anonymously at most once per day and prints a one-line notice to stderr (or once per MCP session); set `NOTIBUDDY_NO_UPDATE_CHECK=1` to disable.
- **JS/TS SDK (`NotiBuddyClient`):** Library callers constructing `NotiBuddyClient` directly should include `senderPub` (public P-256 signing point) in `NotiBuddyConfig` when calling `doctor` (a successful `registerSender` supplies it on the same instance). Without verified public identity, diagnostics report `unverified` (15s timeout). Diffs can be passed via `client.ask({ diff, ... })`.

</details>

<details>
<summary>Encrypted file transfer limits, --pairing selector, and receipt retries</summary>

- **Enabling files on existing pairings:** New pairings include a separate receiving key. For older pairings, re-run `nb pair --to <alias>` with a fresh setup code using the same alias and label, approve on the phone, and restart MCP (finish outstanding requests first, as changing a pairing proof cancels pending relay items).
- **Quotas and retention:** Max 10,000,000 bytes per file, up to 10 waiting files / 100 MB per account, and up to 100 transfers per rolling day. The relay deletes ciphertext after delivery, cancellation, revocation, or 24 hours. There is no background auto-polling receiver daemon; collect files within the 24-hour window. A connection inbox is shared by all programs using that connection key.
- **Identity-pinned `--pairing` selector:** **How to receive -> Copy receive command** in the iOS app copies a command with `--pairing <device_id>:<sender_key_id>` (public IDs only; local signing and receiving keys are still required). It continues working across local alias renames, refuses missing or ambiguous matches, and is limited to CLI `files` commands (cannot combine with `--to`).
- **Crash-safe receipts and disk-full recovery:** Before sending a signed receipt, the receiver verifies the phone signature, size, digest, recipient, and deadline, writes the decrypted file with private permissions, and flushes the file and parent directories (macOS/Linux). If saving or flushing fails (e.g., disk full), delivery is not acknowledged so you can free space and retry before expiry. A lost receipt returns `saved_pending_receipt`: repeat `nb files receive <id>` to retry acknowledgement without re-downloading. Canceling mid-transfer preserves already-saved files and cleans up abandoned staging directories on the next receive.

</details>

## Directories and registries

<p>
  <a href="https://claude.ai/directory/notibuddy"><img src="https://img.shields.io/badge/Claude_Directory-NotiBuddy-D97757?logo=anthropic&logoColor=white" alt="NotiBuddy in the Claude Directory" /></a>
  <a href="https://chatgpt.com/plugins/plugin_asdk_app_6b0886f1ed708191b0b905ff0a525385"><img src="https://img.shields.io/badge/ChatGPT_%26_Codex-NotiBuddy-10A37F" alt="NotiBuddy in the ChatGPT and Codex Plugin Directory" /></a>
  <a href="https://registry.modelcontextprotocol.io/v0/servers?search=notibuddy"><img src="https://img.shields.io/badge/MCP_Registry-notibuddy-111827" alt="Official MCP Registry: io.github.yourbit-network/notibuddy" /></a>
  <a href="https://glama.ai/mcp/servers/yourbit-network/notibuddy"><img src="https://glama.ai/mcp/servers/yourbit-network/notibuddy/badges/score.svg" alt="NotiBuddy MCP server score on Glama" /></a>
  <a href="https://mcpservers.org/servers/yourbit-network/notibuddy"><img src="https://mcpservers.org/badge.svg" alt="Listed on mcpservers.org" /></a>
  <a href="https://github.com/hashgraph-online/awesome-codex-plugins#development--workflow"><img src="https://img.shields.io/badge/Listed_in-Awesome_Codex_Plugins-0EA5E9" alt="Listed in Awesome Codex Plugins" /></a>
</p>

## Development and contributing

Node.js 20 or newer is required. Tests use isolated local fixtures and synthetic test vectors in [`test-vectors/v1.json`](https://github.com/yourbit-network/notibuddy/blob/main/test-vectors/v1.json) (no phone or relay credentials needed):

```bash
npm ci
npm run build
npm test
```

Contributions require the [NotiBuddy Contributor Assignment Agreement](https://github.com/yourbit-network/notibuddy/blob/main/CLA.md). See [CONTRIBUTING.md](https://github.com/yourbit-network/notibuddy/blob/main/CONTRIBUTING.md) for local Gitleaks pre-push hook setup, CI checks, and maintainer OIDC publishing, and [CHANGELOG.md](https://github.com/yourbit-network/notibuddy/blob/main/CHANGELOG.md) for release history.

## License

[MIT](https://github.com/yourbit-network/notibuddy/blob/main/LICENSE) © NotiBuddy Authors · Published by **Yourbit, LLC** · Support: **contact@notibuddy.app**
