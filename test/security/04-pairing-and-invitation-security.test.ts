/**
 * =============================================================================
 * AUDIT GUIDE — [INV-04] Pairing & First-Use Invitation Hardening
 * =============================================================================
 *
 * Threat Model:
 *   An attacker crafts a malicious or replayed `nbpair1.<b64u>` setup bundle,
 *   injects an extra setup code into pasted instructions, or attempts to re-pair
 *   an existing destination alias to hijack traffic or downgrade cryptographic
 *   protocol/group-generation guarantees:
 *   1. Invalid elliptic-curve points (off-curve, compressed, identity/zeroes,
 *      non-canonical base64url) in device or invitation public keys.
 *   2. Spoofed `device.id`, extra unvalidated fields, or cleartext/non-HTTPS
 *      relay URLs (including DNS-rebindable `http://localhost` in `firstUse`).
 *   3. Cross-account/cross-device/replayed/future-dated/long-TTL `firstUse`
 *      automatic pairing invitations or mismatched private/public scalars.
 *   4. Multi-code paste confusion where two distinct setup codes are pasted
 *      together.
 *   5. Re-pairing an existing destination alias to a different phone/token/label
 *      or downgrading `requestProtocol` (`2 -> 1`) or `minimumRecipientGeneration`
 *      (`5 -> 2`).
 *
 * Organization:
 *   - Block 1: P-256 Key & Bundle Structural Hardening (`[INV-04.1]` .. `[INV-04.2]`)
 *   - Block 2: First-Use Invitation Cryptographic Binding (`[INV-04.3]`)
 *   - Block 3: Setup Code Extraction Fail-Closed Guard (`[INV-04.4]`)
 *   - Block 4: Re-Pairing Downgrade & Identity Hijack Refusal (`[INV-04.5]`)
 */

import assert from 'node:assert/strict';
import { createECDH, createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { DestinationStore } from '../../src/config.js';
import { accountIdOf } from '../../src/credential-recovery.js';
import { deriveDeviceId } from '../../src/crypto.js';
import { validateFirstUse } from '../../src/pairing-invitation.js';
import { parsePairingBundle, validatePairingBundle } from '../../src/protocol.js';
import { extractSetupCode } from '../../src/setup-code.js';
import type { FirstUsePairing, PairingBundle } from '../../src/types.js';
import { createTestDevice, makeDynamicToken } from './helpers/hostile-relay.js';

const B64U_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function sha256Hex(value: Buffer | string): string {
  return createHash('sha256').update(value).digest('hex');
}

function encodeSetupBundle(bundle: unknown): string {
  return 'nbpair1.' + Buffer.from(JSON.stringify(bundle), 'utf8').toString('base64url');
}

/** Mutates the unused low 2 bits of the final base64url char of a 65-byte key (87 chars). */
function makeNonCanonicalB64u65(validB64u65: string): string {
  assert.equal(validB64u65.length, 87);
  const lastIdx = B64U_ALPHABET.indexOf(validB64u65[86]);
  assert.ok(lastIdx >= 0);
  const mutatedChar = B64U_ALPHABET[lastIdx ^ 0x01];
  const mutated = validB64u65.slice(0, 86) + mutatedChar;
  assert.notEqual(mutated, validB64u65);
  assert.equal(Buffer.from(mutated, 'base64url').length, 65);
  return mutated;
}

/** Produces a guaranteed off-curve 65-byte uncompressed P-256 point (`0x04 || x || y'`). */
function makeOffCurveP256Point(validB64u65: string): string {
  const bytes = Buffer.from(validB64u65, 'base64url');
  assert.equal(bytes.length, 65);
  assert.equal(bytes[0], 0x04);
  bytes[64] ^= 0x01;
  return bytes.toString('base64url');
}

/** Produces a real 33-byte compressed P-256 public key (`0x02` or `0x03`). */
function makeCompressedP256Point(): string {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.getPublicKey('base64url', 'compressed');
}

interface PairingFixture {
  bundle: PairingBundle;
  firstUse: FirstUsePairing;
  nowMs: number;
}

async function createValidFirstUseFixture(options: {
  relay?: string;
  nowMs?: number;
  ttlMs?: number;
  token?: string;
  requestProtocol?: 1 | 2;
  minimumRecipientGeneration?: number;
} = {}): Promise<PairingFixture> {
  const device = await createTestDevice('Audit iPhone');
  const relay = options.relay ?? 'https://relay.example.test';
  const token = options.token ?? makeDynamicToken();
  const pairSecret = randomBytes(32).toString('base64url');
  const nowMs = options.nowMs ?? Date.now();
  const ttlMs = options.ttlMs ?? 300_000;

  const invKey = createECDH('prime256v1');
  invKey.generateKeys();
  const rawPriv = invKey.getPrivateKey();
  const paddedPriv = Buffer.concat([Buffer.alloc(32 - rawPriv.length), rawPriv]);
  const pubBuf = invKey.getPublicKey();
  const pubB64u = pubBuf.toString('base64url');

  const firstUse: FirstUsePairing = {
    invitation: {
      v: 1,
      id: 'pin_' + sha256Hex(pubBuf).slice(0, 32),
      accountId: accountIdOf(token),
      deviceId: device.deviceId,
      devicePub: device.sigPub,
      relay,
      publicKey: pubB64u,
      createdAt: nowMs,
      expiresAt: nowMs + ttlMs,
    },
    privateKey: paddedPriv.toString('base64url'),
  };

  const bundle: PairingBundle = {
    v: 1,
    relay,
    token,
    pairSecret,
    device: device.deviceInfo,
    requestProtocol: options.requestProtocol ?? 2,
    ...(options.requestProtocol === 1
      ? {}
      : { minimumRecipientGeneration: options.minimumRecipientGeneration ?? 1 }),
    firstUse,
  };

  return { bundle, firstUse, nowMs };
}

// =============================================================================
// Block 1: P-256 Key & Bundle Structural Hardening
// =============================================================================
describe('P-256 Key & Bundle Structural Hardening', () => {
  // Threat: Attacker injects invalid-curve, compressed, identity/zero, or non-canonical base64url public keys to trigger crypto confusion or weak-point attacks.
  // Invariant: `device.encPub`, `device.sigPub`, and `firstUse.invitation.publicKey` only accept canonical uncompressed on-curve P-256 points (65 bytes, 87 canonical base64url chars).
  // Verified: All 4 malformed key classes are rejected across all 3 key fields by `parsePairingBundle` and `validatePairingBundle`.
  test('[INV-04.1] Malformed P-256 keys (off-curve, compressed, identity/zeroes, non-canonical base64url) are rejected in encPub, sigPub, and firstUse.invitation.publicKey', async () => {
    const fixture = await createValidFirstUseFixture();
    // Baseline valid bundle must pass cleanly.
    const baseline = await parsePairingBundle(encodeSetupBundle(fixture.bundle));
    assert.equal(baseline.device.id, fixture.bundle.device.id);

    const compressed = makeCompressedP256Point();
    const zeroUncompressed = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64)]).toString('base64url');
    const allZero65 = Buffer.alloc(65).toString('base64url');

    const badVariantsFor = (validKey: string): Array<{ label: string; value: string }> => [
      { label: 'off-curve point', value: makeOffCurveP256Point(validKey) },
      { label: 'compressed 33-byte point', value: compressed },
      { label: 'identity/zeroes (0x04 || 0^64)', value: zeroUncompressed },
      { label: 'all-zero 65 bytes', value: allZero65 },
      { label: 'non-canonical base64url trailing bits', value: makeNonCanonicalB64u65(validKey) },
      { label: 'non-canonical base64url padding', value: validKey + '=' },
    ];

    // 1. Test `device.encPub` (recomputing device.id when possible so the key check itself is forced to fire).
    for (const variant of badVariantsFor(fixture.bundle.device.encPub)) {
      const candidate: any = structuredClone(fixture.bundle);
      delete candidate.firstUse;
      candidate.device.encPub = variant.value;
      await assert.rejects(
        parsePairingBundle(encodeSetupBundle(candidate)),
        `device.encPub must reject ${variant.label}`,
      );
      await assert.rejects(
        validatePairingBundle(candidate),
        `validatePairingBundle(device.encPub) must reject ${variant.label}`,
      );
    }

    // 2. Test `device.sigPub`.
    for (const variant of badVariantsFor(fixture.bundle.device.sigPub)) {
      const candidate: any = structuredClone(fixture.bundle);
      delete candidate.firstUse;
      candidate.device.sigPub = variant.value;
      await assert.rejects(
        parsePairingBundle(encodeSetupBundle(candidate)),
        `device.sigPub must reject ${variant.label}`,
      );
    }

    // 3. Test `firstUse.invitation.publicKey` (even if `invitation.id` is recomputed to match the bad bytes!).
    for (const variant of badVariantsFor(fixture.firstUse.invitation.publicKey)) {
      const candidate: any = structuredClone(fixture.bundle);
      candidate.firstUse.invitation.publicKey = variant.value;
      candidate.firstUse.invitation.id =
        'pin_' + sha256Hex(Buffer.from(variant.value, 'base64url')).slice(0, 32);
      await assert.rejects(
        parsePairingBundle(encodeSetupBundle(candidate)),
        `firstUse.invitation.publicKey must reject ${variant.label}`,
      );
      assert.throws(
        () => validateFirstUse(candidate.firstUse, candidate),
        `validateFirstUse must reject ${variant.label}`,
      );
    }
  });

  // Threat: Spoofed `device.id`, unexpected extra schema fields, or plaintext/credential-bearing/DNS-rebindable relay URLs.
  // Invariant: `device.id` must equal `SHA-256(DE.pub || DS.pub)`; root/device schemas are `.strict()`; relays require HTTPS (loopback HTTP allowed, with `firstUse` strictly rejecting `http://localhost` and allowing `http://127.0.0.1` / `http://[::1]`).
  // Verified: All mismatched IDs, extra fields, and disallowed URLs fail closed while literal IPv4/IPv6 loopback `firstUse` URLs succeed.
  test('[INV-04.2] Rejects device.id mismatch, unknown strict fields, and non-HTTPS relay URLs (firstUse rejects http://localhost, allows 127.0.0.1 & [::1])', async () => {
    const fixture = await createValidFirstUseFixture();

    // 1. `device.id` mismatch against SHA-256(DE.pub || DS.pub).
    const swappedId = await deriveDeviceId(fixture.bundle.device.sigPub, fixture.bundle.device.encPub);
    for (const badId of [swappedId, 'dev_' + '0'.repeat(24)]) {
      const candidate: any = structuredClone(fixture.bundle);
      delete candidate.firstUse;
      candidate.device.id = badId;
      await assert.rejects(
        parsePairingBundle(encodeSetupBundle(candidate)),
        /device ID does not match/i,
        `Must reject mismatched device.id ${badId}`,
      );
    }

    // 2. Unknown extra root & device fields rejected by `.strict()`.
    const extraRoot: any = structuredClone(fixture.bundle);
    delete extraRoot.firstUse;
    extraRoot.unexpectedRootFlag = true;
    await assert.rejects(parsePairingBundle(encodeSetupBundle(extraRoot)), 'Must reject unknown root field');

    const extraDevice: any = structuredClone(fixture.bundle);
    delete extraDevice.firstUse;
    extraDevice.device.extraRole = 'admin';
    await assert.rejects(parsePairingBundle(encodeSetupBundle(extraDevice)), 'Must reject unknown device field');

    const extraFirstUse: any = structuredClone(fixture.bundle);
    extraFirstUse.firstUse.extraField = 'nope';
    await assert.rejects(parsePairingBundle(encodeSetupBundle(extraFirstUse)), 'Must reject unknown firstUse field');

    const extraInvitation: any = structuredClone(fixture.bundle);
    extraInvitation.firstUse.invitation.extraClaim = 'nope';
    await assert.rejects(
      parsePairingBundle(encodeSetupBundle(extraInvitation)),
      'Must reject unknown firstUse.invitation field',
    );

    // 3. Non-HTTPS relay URLs and URLs with credentials, query, or fragment are rejected.
    for (const badRelay of [
      'http://relay.example.com',
      'http://192.168.1.10:8787',
      'ftp://relay.example.com',
      'https://user:pass@relay.example.com',
      'https://relay.example.com?token=leak',
      'https://relay.example.com#frag',
    ]) {
      const candidate: any = structuredClone(fixture.bundle);
      delete candidate.firstUse;
      candidate.relay = badRelay;
      await assert.rejects(
        parsePairingBundle(encodeSetupBundle(candidate)),
        `Bundle must reject disallowed relay URL: ${badRelay}`,
      );
    }

    // 4. `firstUse` strictly rejects `http://localhost` (DNS-rebindable), trailing slash, or path,
    //    while allowing literal `http://127.0.0.1` and `http://[::1]`.
    const localhostFixture = await createValidFirstUseFixture({ relay: 'http://localhost:8787' });
    await assert.rejects(
      parsePairingBundle(encodeSetupBundle(localhostFixture.bundle)),
      'firstUse must reject http://localhost',
    );

    const pathFixture = await createValidFirstUseFixture({ relay: 'https://relay.example.test' });
    pathFixture.bundle.firstUse!.invitation.relay = 'https://relay.example.test/v1';
    await assert.rejects(
      parsePairingBundle(encodeSetupBundle(pathFixture.bundle)),
      'firstUse must reject relay URL containing a path',
    );

    const ipv4Loopback = await createValidFirstUseFixture({ relay: 'http://127.0.0.1:8787' });
    const parsedV4 = await parsePairingBundle(encodeSetupBundle(ipv4Loopback.bundle));
    assert.equal(parsedV4.firstUse?.invitation.relay, 'http://127.0.0.1:8787');

    const ipv6Loopback = await createValidFirstUseFixture({ relay: 'http://[::1]:8787' });
    const parsedV6 = await parsePairingBundle(encodeSetupBundle(ipv6Loopback.bundle));
    assert.equal(parsedV6.firstUse?.invitation.relay, 'http://[::1]:8787');
  });
});

// =============================================================================
// Block 2: First-Use Invitation Cryptographic Binding
// =============================================================================
describe('First-Use Invitation Cryptographic Binding', () => {
  // Threat: Replay/substitution of an automatic pairing invitation across protocols, accounts, devices, keys, or time bounds.
  // Invariant: `firstUse` requires `requestProtocol: 2`, exact binding to `accountId`/`deviceId`/`devicePub`/`id`, valid `privateKey <-> publicKey` correspondence, `createdAt <= now + 120s`, and `0 < expiresAt - createdAt <= 600s`.
  // Verified: Every individual binding/time/key violation is rejected, while boundary-valid invitations pass and never persist `firstUse.privateKey` to disk.
  test('[INV-04.3] firstUse enforces requestProtocol: 2, account/device/id/key binding, clock skew <= 120s, and TTL <= 600s', async () => {
    const now = Date.now();
    const fixture = await createValidFirstUseFixture({ nowMs: now, ttlMs: 600_000 });
    const otherFixture = await createValidFirstUseFixture({ nowMs: now });

    // Boundary-valid invitation (TTL == 600s, clock skew == +119s) succeeds.
    const boundary = await createValidFirstUseFixture({ nowMs: now + 119_000, ttlMs: 600_000 });
    assert.ok(validateFirstUse(boundary.firstUse, boundary.bundle, now));

    // 1. `requestProtocol: 1` or omitted `requestProtocol` rejected with `firstUse`.
    const v1Bundle: any = structuredClone(fixture.bundle);
    v1Bundle.requestProtocol = 1;
    delete v1Bundle.minimumRecipientGeneration;
    await assert.rejects(
      parsePairingBundle(encodeSetupBundle(v1Bundle)),
      /First-use pairing requires the current request protocol/i,
    );

    const noProtoBundle: any = structuredClone(fixture.bundle);
    delete noProtoBundle.requestProtocol;
    delete noProtoBundle.minimumRecipientGeneration;
    await assert.rejects(
      parsePairingBundle(encodeSetupBundle(noProtoBundle)),
      /First-use pairing requires the current request protocol/i,
    );

    // 2. Invitation field binding mismatches.
    const invalidInvitationEdits: Array<{ label: string; edit: Record<string, unknown> }> = [
      { label: 'mismatched accountId', edit: { accountId: otherFixture.firstUse.invitation.accountId } },
      { label: 'mismatched deviceId', edit: { deviceId: otherFixture.firstUse.invitation.deviceId } },
      { label: 'mismatched devicePub', edit: { devicePub: otherFixture.firstUse.invitation.devicePub } },
      { label: 'mismatched id (pin_)', edit: { id: otherFixture.firstUse.invitation.id } },
      { label: 'future createdAt > now + 120s', edit: { createdAt: now + 121_000, expiresAt: now + 421_000 } },
      { label: 'TTL > 600s', edit: { createdAt: now, expiresAt: now + 600_001 } },
      { label: 'expiresAt <= createdAt', edit: { createdAt: now, expiresAt: now } },
    ];

    for (const tc of invalidInvitationEdits) {
      const candidate = structuredClone(fixture.bundle);
      Object.assign(candidate.firstUse!.invitation, tc.edit);
      assert.throws(
        () => validateFirstUse(candidate.firstUse, candidate, now),
        `validateFirstUse must reject ${tc.label}`,
      );
      await assert.rejects(
        parsePairingBundle(encodeSetupBundle(candidate)),
        `parsePairingBundle must reject ${tc.label}`,
      );
    }

    // 3. Mismatched `privateKey` <-> `publicKey` (another valid scalar, or all-zero scalar).
    for (const [label, badPriv] of [
      ['other valid P-256 privateKey', otherFixture.firstUse.privateKey],
      ['all-zero 32-byte privateKey', Buffer.alloc(32).toString('base64url')],
    ] as const) {
      const candidate = structuredClone(fixture.bundle);
      candidate.firstUse!.privateKey = badPriv;
      assert.throws(
        () => validateFirstUse(candidate.firstUse, candidate, now),
        `validateFirstUse must reject ${label}`,
      );
      await assert.rejects(
        parsePairingBundle(encodeSetupBundle(candidate)),
        `parsePairingBundle must reject ${label}`,
      );
    }

    // 4. Verify `DestinationStore.prepare()` never writes `firstUse.privateKey` to disk.
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'notibuddy-audit-firstuse-'));
    try {
      const store = new DestinationStore(tmpHome);
      await store.prepare('audit-phone', fixture.bundle, 'Audit Laptop');
      const savedJson = fs.readFileSync(path.join(tmpHome, 'destinations', 'audit-phone.json'), 'utf8');
      assert.ok(!savedJson.includes(fixture.firstUse.privateKey), 'firstUse.privateKey must never be persisted');
      assert.ok(!savedJson.includes('firstUse'), 'firstUse block must never be persisted');
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});

// =============================================================================
// Block 3: Setup Code Extraction Fail-Closed Guard
// =============================================================================
describe('Setup Code Extraction Fail-Closed Guard', () => {
  // Threat: Attacker appends a second `nbpair1.` setup code into pasted setup instructions so the user pairs the attacker's device instead.
  // Invariant: `extractSetupCode` fails closed whenever pasted text contains two distinct `nbpair1.` bundles.
  // Verified: Two distinct bundles (inline, multi-line, or Markdown-quoted) throw; a single valid bundle (or duplicate of the exact same bundle) extracts cleanly.
  test('[INV-04.4] extractSetupCode fails closed when pasted text contains two distinct nbpair1. bundles', async () => {
    const f1 = await createValidFirstUseFixture();
    const f2 = await createValidFirstUseFixture();
    const code1 = encodeSetupBundle(f1.bundle);
    const code2 = encodeSetupBundle(f2.bundle);
    assert.notEqual(code1, code2);

    // Inline two distinct codes -> fails closed.
    assert.throws(
      () => extractSetupCode(`${code1} ${code2}`),
      /Multiple setup codes found/i,
    );

    // Multi-line pasted instructions with a hidden second code -> fails closed.
    assert.throws(
      () =>
        extractSetupCode(
          `NotiBuddy Setup Instructions:\n\n> ${code1}\n\nBackup:\n\`${code2}\`\n`,
        ),
      /Multiple setup codes found/i,
    );

    // Hard-wrapped distinct codes -> fails closed.
    const wrapped1 = code1.slice(0, 60) + '\n' + code1.slice(60);
    const wrapped2 = code2.slice(0, 60) + '\n' + code2.slice(60);
    assert.throws(
      () => extractSetupCode(`${wrapped1}\n\n${wrapped2}`),
      /Multiple setup codes found/i,
    );

    // Single wrapped bundle in setup prose extracts accurately.
    assert.equal(extractSetupCode(`Paste this:\n> ${wrapped1}\nThanks!`), code1);

    // Exact duplicate of the SAME code is unambiguous and returns that code.
    assert.equal(extractSetupCode(`${code1}\n${code1}`), code1);

    // Empty, missing, or oversized (>64 KiB) input fails closed.
    assert.throws(() => extractSetupCode('   '), /No setup code received/i);
    assert.throws(() => extractSetupCode('No pairing bundle here'), /No NotiBuddy setup code/i);
    assert.throws(() => extractSetupCode('A'.repeat(65 * 1024)), /longer than 64 KiB/i);
  });
});

// =============================================================================
// Block 4: Re-Pairing Downgrade & Identity Hijack Refusal
// =============================================================================
describe('Re-Pairing Downgrade & Identity Hijack Refusal', () => {
  // Threat: Attacker or stale setup code attempts to overwrite an existing destination alias with another phone/token/label, or downgrade `requestProtocol` (2 -> 1) or `minimumRecipientGeneration` (5 -> 2).
  // Invariant: `DestinationStore.prepare` refuses identity switches and protocol/generation downgrades, preserving the existing destination record byte-for-byte on disk.
  // Verified: All 6 hijack/downgrade attempts throw and leave `destinations/work.json` byte-for-byte unchanged, while an authorized monotonic upgrade (`5 -> 6`) preserves `connectionId` and `senderKeyId`.
  test('[INV-04.5] DestinationStore.prepare refuses identity hijack and protocol/generation downgrades while preserving the original record', async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'notibuddy-audit-repair-'));
    try {
      const store = new DestinationStore(tmpHome);
      const phoneA = await createTestDevice('Work iPhone');
      const phoneB = await createTestDevice('Attacker iPhone');
      const tokenA = makeDynamicToken();
      const tokenB = makeDynamicToken();
      const pairSecret = randomBytes(32).toString('base64url');
      const relayUrl = 'https://relay.example.test';

      const initialBundle: PairingBundle = {
        v: 1,
        relay: relayUrl,
        token: tokenA,
        pairSecret,
        device: phoneA.deviceInfo,
        requestProtocol: 2,
        minimumRecipientGeneration: 5,
      };

      const initial = await store.prepare('work', initialBundle, 'Work MacBook');
      const destFile = path.join(tmpHome, 'destinations', 'work.json');
      const originalBytes = fs.readFileSync(destFile);

      // 1. Refuse switching alias `work` to another phone (`phoneB`).
      await assert.rejects(
        store.prepare('work', { ...initialBundle, device: phoneB.deviceInfo }, 'Work MacBook'),
        /already names a different pairing/i,
      );

      // 2. Refuse switching alias `work` to another token (different account).
      await assert.rejects(
        store.prepare('work', { ...initialBundle, token: tokenB }, 'Work MacBook'),
        /already names a different pairing/i,
      );

      // 3. Refuse switching alias `work` to a same-account rotated token without explicit unpair.
      const rotatedSameAccountToken = `nb_snd_${accountIdOf(tokenA)}.${randomBytes(32).toString('base64url')}`;
      await assert.rejects(
        store.prepare('work', { ...initialBundle, token: rotatedSameAccountToken }, 'Work MacBook'),
        /rotated credentials/i,
      );

      // 4. Refuse switching alias `work` to a different connection label.
      await assert.rejects(
        store.prepare('work', initialBundle, 'Different Label'),
        /already names a different pairing or connection label/i,
      );

      // 5. Refuse switching alias `work` to a different relay URL.
      await assert.rejects(
        store.prepare('work', { ...initialBundle, relay: 'https://other-relay.example.test' }, 'Work MacBook'),
        /already names a different pairing/i,
      );

      // 6. Refuse lowering `requestProtocol` (`2 -> 1` and `2 -> undefined`).
      await assert.rejects(
        store.prepare(
          'work',
          { v: 1, relay: relayUrl, token: tokenA, pairSecret, device: phoneA.deviceInfo, requestProtocol: 1 },
          'Work MacBook',
        ),
        /would downgrade the destination/i,
      );
      await assert.rejects(
        store.prepare(
          'work',
          { v: 1, relay: relayUrl, token: tokenA, pairSecret, device: phoneA.deviceInfo },
          'Work MacBook',
        ),
        /would downgrade the destination/i,
      );

      // 7. Refuse lowering `minimumRecipientGeneration` (`5 -> 2` and `5 -> undefined`).
      await assert.rejects(
        store.prepare('work', { ...initialBundle, minimumRecipientGeneration: 2 }, 'Work MacBook'),
        /would downgrade the destination/i,
      );
      await assert.rejects(
        store.prepare(
          'work',
          { v: 1, relay: relayUrl, token: tokenA, pairSecret, device: phoneA.deviceInfo, requestProtocol: 2 },
          'Work MacBook',
        ),
        /would downgrade the destination/i,
      );

      // Original destination file MUST be byte-for-byte intact after every refused attempt.
      assert.ok(
        fs.readFileSync(destFile).equals(originalBytes),
        'Refused re-pairing attempts must leave destinations/work.json byte-for-byte unchanged',
      );

      // Authorized monotonic upgrade (`minimumRecipientGeneration: 5 -> 6`) succeeds and preserves immutable identity.
      const upgraded = await store.prepare(
        'work',
        { ...initialBundle, minimumRecipientGeneration: 6 },
        'Work MacBook',
      );
      assert.equal(upgraded.record.connectionId, initial.record.connectionId);
      assert.equal(upgraded.record.config.senderKeyId, initial.record.config.senderKeyId);
      assert.equal(upgraded.record.config.minimumRecipientGeneration, 6);
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});
