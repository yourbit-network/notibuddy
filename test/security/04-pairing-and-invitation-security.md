# [INV-04] Pairing & First-Use Invitation Hardening

Defends against crafted, replayed, or pasted-in `nbpair1.` setup bundles that inject invalid elliptic-curve points, spoof `device.id`, smuggle extra schema fields, redirect traffic over cleartext or DNS-rebindable relays, abuse `firstUse` automatic pairing invitations, or hijack/downgrade an existing paired destination alias. The suite directly drives the real pairing parsers, P-256 key validators, `validateFirstUse`, `extractSetupCode`, and `DestinationStore.prepare` with real `prime256v1` keys and isolated temp `NOTIBUDDY_HOME` directories.

## Quick run

```bash
npm run build && npx tsx test/security/04-pairing-and-invitation-security.test.ts
```

## What is verified

| ID | Threat / Attack | Invariant Proven | Source Under Test |
| --- | --- | --- | --- |
| [`[INV-04.1]`](./04-pairing-and-invitation-security.test.ts) | Attacker supplies off-curve P-256 points, compressed 33-byte points, identity/zeroes (`0x04 \|\| 0^64` or all-zero 65 bytes), or non-canonical base64url (mutated trailing bits or `=` padding) in `device.encPub`, `device.sigPub`, or `firstUse.invitation.publicKey`. | All three public-key fields accept only canonical uncompressed on-curve P-256 points (65 bytes, 87 canonical base64url chars); all six malformed key variants are rejected across `parsePairingBundle`, `validatePairingBundle`, and `validateFirstUse` (even if `invitation.id` is recomputed to match the bad bytes). | [`src/protocol.ts`](../../src/protocol.ts), [`src/crypto.ts`](../../src/crypto.ts), [`src/pairing-invitation.ts`](../../src/pairing-invitation.ts) |
| [`[INV-04.2]`](./04-pairing-and-invitation-security.test.ts) | Spoofed `device.id`, extra unvalidated schema fields, or cleartext/credential-bearing/query/fragment/DNS-rebindable relay URLs (including `http://localhost` or path-bearing URLs in `firstUse`). | `device.id` must match `SHA-256(DE.pub \|\| DS.pub)`; root, `device`, `firstUse`, and `firstUse.invitation` schemas are `.strict()`; relays require HTTPS (with `firstUse` rejecting `http://localhost` and URL paths while allowing literal `http://127.0.0.1` and `http://[::1]`). | [`src/protocol.ts`](../../src/protocol.ts), [`src/relay-url.ts`](../../src/relay-url.ts), [`src/pairing-invitation.ts`](../../src/pairing-invitation.ts) |
| [`[INV-04.3]`](./04-pairing-and-invitation-security.test.ts) | Replay or substitution of a `firstUse` invitation across protocol v1, accounts, devices, keys, or excessive clock-skew/TTL windows, or leaking `firstUse.privateKey` onto disk. | `firstUse` enforces `requestProtocol: 2`, exact binding to `accountId`/`deviceId`/`devicePub`/`id` (`pin_<sha256>`), valid `privateKey <-> publicKey` scalar match (rejecting wrong or all-zero scalars), `createdAt <= now + 120s`, `0 < expiresAt - createdAt <= 600s`, and `DestinationStore.prepare()` never persists `firstUse` or `firstUse.privateKey`. | [`src/pairing-invitation.ts`](../../src/pairing-invitation.ts), [`src/protocol.ts`](../../src/protocol.ts), [`src/config.ts`](../../src/config.ts) |
| [`[INV-04.4]`](./04-pairing-and-invitation-security.test.ts) | Attacker injects a second `nbpair1.` setup code into pasted setup instructions (inline, Markdown-quoted, or hard-wrapped) to trick the user into pairing an attacker device, or feeds empty/missing/>64 KiB text. | `extractSetupCode` fails closed whenever two distinct `nbpair1.` bundles appear (and on empty, missing, or >64 KiB inputs), while extracting a single wrapped bundle or exact duplicate unambiguously. | [`src/setup-code.ts`](../../src/setup-code.ts) |
| [`[INV-04.5]`](./04-pairing-and-invitation-security.test.ts) | Attacker or stale setup code re-pairs an existing alias (`work`) to another phone, another account token, a rotated same-account token, a different connection label, or a different relay, or downgrades `requestProtocol` (`2 -> 1`/omitted) or `minimumRecipientGeneration` (`5 -> 2`/omitted). | `DestinationStore.prepare` rejects all identity-switch and protocol/generation downgrade attempts and leaves `destinations/work.json` byte-for-byte unchanged, while permitting an authorized monotonic upgrade (`5 -> 6`) that preserves `connectionId` and `senderKeyId`. | [`src/config.ts`](../../src/config.ts) |

## How the test works

- **Real P-256 curve arithmetic:** Fixtures generate genuine `prime256v1` keypairs via `node:crypto` and construct mathematically precise invalid variants (flipping `y` to leave the curve, exporting 33-byte compressed points, mutating the unused low 2 bits of the 87th base64url character, and testing boundary timestamps like `now + 119s` vs `now + 121s` and `600s` vs `600.001s`).
- **Dual-layer validation coverage:** Invalid keys and invitation mutations are checked through both the full encoded `nbpair1.` entry point (`parsePairingBundle`) and the lower-level validators (`validatePairingBundle`, `validateFirstUse`), ensuring no code path bypasses checks.
- **Byte-for-byte disk integrity:** `[INV-04.3]` and `[INV-04.5]` inspect actual files written under isolated temporary `NOTIBUDDY_HOME/destinations/` directories, asserting `firstUse.privateKey` never hits disk and refused re-pair attempts leave existing destination files byte-for-byte identical.

## What this suite does NOT prove

- **Server-side invitation consumption and single-use enforcement:** These tests verify client-side bundle parsing, binding, and storage guarantees; enforcing single-use redemption of `firstUse` invitations across multiple computers is a relay/iOS responsibility outside this repository.
- **Out-of-band setup-code confidentiality:** A setup code carries pairing credentials (`token`, `pairSecret`, and optionally ephemeral `firstUse.privateKey`); this suite cannot prevent an attacker who intercepts a setup code copied into an untrusted chat, terminal history, or clipboard.
- **Social engineering of an unpaired alias:** Refusing re-pair hijacks protects already-paired aliases, but cannot stop a user from willingly pairing a brand-new alias using an attacker's single valid setup code.

[← Back to AUDIT.md](../../AUDIT.md) · [SECURITY.md](../../SECURITY.md) · [Test source](./04-pairing-and-invitation-security.test.ts)
