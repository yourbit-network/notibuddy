# [INV-05] Local Disk Privacy, File Safety & Zero-Telemetry Egress

Defends against local filesystem snooping under `NOTIBUDDY_HOME`, hostile encrypted file transfers or POSIX symlink races in `FileInbox` and `ScreenTemplateStore`, transport downgrade attacks (HTTP `302` redirects and cleartext relay URLs), and hidden telemetry or credential-bearing outbound calls. The suite drives the real client, file inbox, template store, compiled CLI hook (`dist/cli.js`), and compiled MCP server (`dist/mcp-entry.js`) against a loopback hostile relay and a Node `--import` network egress interceptor.

## Quick run

```bash
npm run build && npx tsx test/security/05-local-storage-files-and-egress.test.ts
```

## What is verified

| ID | Threat / Attack | Invariant Proven | Source Under Test |
| --- | --- | --- | --- |
| `[INV-05.1]` | Local reader or backup scraper inspects `~/.notibuddy` to recover plaintext prompts, diffs, screens, `secret` fields, hook `tool_input`, or sensitive Live Activity text, or exploits loose POSIX permissions. | On POSIX, every directory under `NOTIBUDDY_HOME` is mode `0700` and every file is mode `0600`; zero prompt, diff, screen, secret, hook, or sensitive-activity canaries appear on disk (`pending/` and `hooks/events.jsonl`); persisted `sensitive: true` `ActivitySession` is scrubbed to `"Sensitive Activity"` with `status` and `presentation` omitted while same-process `activity` updates still carry them forward in memory over the E2EE wire. | [`pending-store.ts`](../../src/pending-store.ts), [`client.ts`](../../src/client.ts), [`hook.ts`](../../src/hook.ts), [`hook-ledger.ts`](../../src/hook-ledger.ts), [`config.ts`](../../src/config.ts), [`home.ts`](../../src/home.ts) |
| `[INV-05.2]` | Hostile device or relay sends traversal filenames (`../../.bashrc`, `../evil\shell.sh`), control/BiDi characters, Windows reserved names (`CON.txt`), `receipt.json` collisions, wrong manifest IDs, expired/future timestamps, tampered ciphertext or digest, or oversized streams. | All 5 hostile filename cases are sanitized and strictly confined to `<inbox>/<id>/` (`CON.txt` -> `received-CON.txt`, `receipt.json` -> `received-receipt.json`) with `receipt.json` intact; all 6 hostile transfer vectors (wrong manifest ID, expired manifest, future `createdAt > now + 120s`, tampered ciphertext, tampered manifest `sha256`, and `Content-Length > MAX_FILE_CIPHERTEXT`) fail closed with zero `/ack` requests and zero files written. | [`files.ts`](../../src/files.ts) |
| `[INV-05.3]` | Local attacker modifies a saved file between initial write and retry `/ack`, tampers with a cached screen template record on disk, or plants POSIX symlinks in `FileInbox` or `ScreenTemplateStore`. | Single-byte tampering on a `saved_pending_receipt` file is detected before retry `/ack` (0 `/ack` sent); a tampered cached template signature causes `ScreenTemplateStore.readRecord()` to return `undefined`; on POSIX, symlinked saved payloads, symlinked `receipt.json`, symlinked cached template records, and symlinked `screens/records` parent directories all fail closed. | [`files.ts`](../../src/files.ts), [`screen-store.ts`](../../src/screen-store.ts) |
| `[INV-05.4]` | Active MITM or hostile relay responds with HTTP `302` redirects to steal credentials, or tampers with `destinations/phone.json` (or in-memory config objects) to downgrade the relay URL to `http://evil.example`. | HTTP `302` redirects fail closed across `NotiBuddyClient` and `FileInbox` (`list` and `receive`) with 0 requests reaching the redirect target; non-HTTPS `http://evil.example` is rejected by `DestinationStore.open()`, `FileInbox` construction and `requestOnce()`, and `NotiBuddyClient` construction (which also snapshots config against post-construction caller mutation). | [`config.ts`](../../src/config.ts), [`client.ts`](../../src/client.ts), [`client-http.ts`](../../src/client-http.ts), [`files.ts`](../../src/files.ts), [`relay-url.ts`](../../src/relay-url.ts) |
| `[INV-05.5]` | Compiled MCP server (`dist/mcp-entry.js`) dials unauthorized third-party hosts, emits telemetry beacons, or attaches sender/device credentials to update checks. | With `NOTIBUDDY_NO_UPDATE_CHECK=1`, 100% of outbound calls across `list_destinations`, `notify`, `activity` (`start`/`end`), and `files` (`list`/`receive`) dial strictly `127.0.0.1:<relayPort>` with zero blocked egress. Without opt-out, the sole non-relay request is `GET https://registry.npmjs.org/notibuddy/latest` via `fetch` carrying zero `authorization`, `x-sender-*`, `token`, `device`, or `cookie` headers. | [`mcp-entry.ts`](../../src/mcp-entry.ts), [`mcp.ts`](../../src/mcp.ts), [`update-check.ts`](../../src/update-check.ts), [`update-notice.ts`](../../src/update-notice.ts), [`egress-preload.mjs`](./helpers/egress-preload.mjs) |

## How the test works

- **End-to-end canary audit on real files:** `[INV-05.1]` runs live `ask`, `diff`, `screen`, `activity` (`sensitive: true` start + two updates), and a spawned `dist/cli.js hook claude PermissionRequest` subprocess, then recursively walks every directory and file under `NOTIBUDDY_HOME` checking permissions and scanning raw bytes for every unique canary.
- **Process-level egress interception:** `[INV-05.5]` spawns the compiled `dist/mcp-entry.js` over real `stdio` with `--import` loading [`egress-preload.mjs`](./helpers/egress-preload.mjs), which wraps `globalThis.fetch`, `http.request`/`get`, `https.request`/`get`, `net.connect`/`createConnection`/`Socket.prototype.connect`, `tls.connect`, and `globalThis.WebSocket` (and syncs ESM built-in exports), logging and blocking any non-loopback dial.
- **Two-server redirect verification:** `[INV-05.4]` stands up a second loopback `HostileRelay` as the `302` redirect target and asserts its transcript remains strictly empty (`length === 0`), proving redirects are rejected before opening a socket to the target.

## What this suite does NOT prove

- **Windows ACL semantics & kernel-level syscalls:** POSIX `0700`/`0600` mode assertions and symlink tests (`O_NOFOLLOW`/`lstatSync`) are gated on `process.platform !== 'win32'`; Windows NTFS ACL hardening and native-addon/subprocess network syscalls bypassing Node.js APIs are outside this harness.
- **OS memory/swap or root compromise:** In-memory carry-forward of sensitive Live Activity metadata and local software private keys remain readable to a privileged local process or root attacker with memory inspection access.
- **Full-disk / I/O error durability:** Disk-full handling and crash-recovery fsync behavior are exercised in dedicated unit tests (`test/file-disk-full.test.ts`, `test/file-durability.test.ts`), not in `[INV-05]`.

---

[← Back to AUDIT.md](../../AUDIT.md) · [SECURITY.md](../../SECURITY.md) · [Test source](./05-local-storage-files-and-egress.test.ts)
