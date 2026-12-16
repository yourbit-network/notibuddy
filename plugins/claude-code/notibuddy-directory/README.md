# NotiBuddy

Turn your iPhone, iPad, and Apple Watch into a two-way native control surface for Claude—with a dynamic custom screen builder, biometric approval gates, Lock Screen Live Activities, and iPhone-to-Claude file sharing.

Unlike built-in notifications that only ping you to return to a chat thread, NotiBuddy lets Claude compose bespoke native iOS screens on the fly from 12 UI blocks (inline code diffs, KPI strips, key-value lists, alerts, checklists, toggles, pickers, steppers, and structured forms) with optional dry-run validation, or launch 8 ready-made developer presets across Claude (web, Desktop, mobile, and Claude Code) and MCP-compatible tools.

## Quick Start

1. Install the **NotiBuddy** companion app on iPhone or iPad ([App Store](https://notibuddy.app/go/app-store/mcp-claude-dir?c=claude)).
2. Add NotiBuddy from the [Claude Directory](https://claude.ai/directory/notibuddy) (or connect the bundled **NotiBuddy** remote MCP server `https://mcp.notibuddy.app/mcp`) and enter the **8-character pairing code** (such as `K7M9-P4QX`) in **NotiBuddy → Connect → Add a connection (or + Add)** under **Connect an AI agent**, then approve on your device.
3. Ask Claude to send a deployment gate or custom native screen, track a long-running task with a Live Activity, or inspect files shared from your iPhone.

## Data & Privacy

- **Remote connection:** Connects over HTTPS using OAuth 2.1 with PKCE (`S256`) to `https://mcp.notibuddy.app/mcp`, which encrypts payloads between the hosted connector and your paired Apple device via `https://notibuddy.app`.
- **Key handling & trust boundary:** Per-connection private keys on `https://mcp.notibuddy.app/mcp` are stored encrypted at rest and decrypted only in memory using the caller's verified OAuth token, while payloads remain HPKE-encrypted between the hosted connector and your paired Apple device. Because the hosted connector processes plaintext transiently in memory, users who require strict end-to-end encryption should use the local desktop NotiBuddy client.
- **Data exchanged:** Sends only the notification titles, messages, native screen layouts/slots, Live Activity updates, and file-transfer requests initiated during your conversation, and returns your device's replies or explicitly requested shared files (via short-lived browser download links at `https://mcp.notibuddy.app/f/...` with the decryption key kept in the URL `#fragment`, or bounded UTF-8 text reads up to 128 KiB).
- **Guardrails:** Intentionally blocks `type: "secret"` / `fieldType: "secret"` form fields on the hosted connector and supports hiding lock-screen previews (`sensitive: true`).
- **Revocation:** Disconnecting in Claude revokes the OAuth grant (`POST /oauth/revoke`), purging stored per-connection keys and withdrawing the sender registration from your device.
- **Links:** [Privacy Policy](https://notibuddy.app/privacy) · [Terms of Service](https://notibuddy.app/terms) · [Support](https://notibuddy.app/support) · [Website](https://notibuddy.app/claude-code)
