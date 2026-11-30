/**
 * ============================================================================
 * AUDIT GUIDE — [INV-06] Independent Crypto Verification & Cross-Platform Vectors
 * ============================================================================
 *
 * Threat Model:
 *   A client that validates its own wire envelopes solely by calling its own
 *   internal signing-input builders or its own verification wrappers can mask
 *   spec-divergence bugs ("self-grading security theater"). Separately, weak
 *   encoding or malleability checks (accepting ASN.1 DER signatures, padded or
 *   non-canonical base64url, or tampered HPKE ciphertexts/AAD/info) can allow
 *   replay, signature-idempotency bypass, or cross-implementation divergence
 *   between the TypeScript client, the hosted relay, and the native Swift app.
 *
 * Anti-Theater Verification Methodology:
 *   All positive cryptographic verifications in [INV-06.1], [INV-06.2],
 *   [INV-06.3], and [INV-06.6] reconstruct every canonical header, AAD string,
 *   digest, HMAC, and ECDSA signing transcript directly from `PROTOCOL.md`
 *   inside this test file and verify signatures exclusively with raw
 *   `node:crypto` (`createPublicKey` from SPKI + 65-byte uncompressed SEC1
 *   P-256 point, and `verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig)`).
 *   Internal `src/` input builders (`buildRequestHeader`, `groupDeliveryInput`,
 *   `groupResponseInput`, `httpSigningInput`, `fileSignatureInput`, etc.) are
 *   NEVER imported or called to grade outputs. `ecdsaVerify` from `src/` is
 *   imported ONLY for negative rejection tests in [INV-06.4].
 *
 * Audit Chunks:
 *   - [INV-06.1] Independent `node:crypto` verification of Protocol v1
 *                `sealRequest()` and `sealReply()` signatures & HPKE AAD.
 *   - [INV-06.2] Independent `node:crypto` verification of Protocol v2
 *                `sealGroupRequest()` deliveries and length-prefixed v2
 *                group responses with peer receipts.
 *   - [INV-06.3] Independent `node:crypto` verification of live `X-Sender-Signature`
 *                HTTP headers captured from `NotiBuddyClient` / `FileInbox`
 *                against `HostileRelay`, plus `FileManifest` and
 *                `openCredentialRecord` signatures.
 *   - [INV-06.4] Signature malleability & non-canonical encoding rejection:
 *                valid-DER signatures (converted from P1363), truncated/extended
 *                signatures, padded base64url (`=`), and non-canonical trailing
 *                base64url bits.
 *   - [INV-06.5] HPKE ciphertext authenticity (bit-flips in `enc`, ciphertext
 *                body, 16-byte AES-GCM tag, `aad`, and `info`) and IND-CPA
 *                semantic security (fresh ephemeral encapsulation per seal).
 *   - [INV-06.6] Full cross-platform verification of every checked-in vector
 *                in `test-vectors/*.json` (v1, v1-swift-reply, group-delivery-v2,
 *                http-signature-v2, screen-wire-v1, sender-credential-record-v1,
 *                and pairing-invitation-v1).
 * ============================================================================
 */

import assert from 'node:assert/strict';
import {
  createECDH,
  createHash,
  createHmac,
  createPublicKey,
  randomBytes,
  verify,
  type KeyObject,
} from 'node:crypto';
import fs from 'node:fs';
import { describe, test } from 'node:test';
import { NotiBuddyClient } from '../../src/client.js';
import { openCredentialRecord } from '../../src/credential-recovery.js';
import {
  ecdsaVerify,
  generateReplyKeyPair,
  generateSenderSigningKeyPair,
  hpkeOpen,
  hpkeSeal,
} from '../../src/crypto.js';
import { FileInbox, openFile } from '../../src/files.js';
import { openGroupResponse, sealGroupRequest, verifyRecipients } from '../../src/groups.js';
import { openError, openReply, parsePairingBundle, sealReply, sealRequest } from '../../src/protocol.js';
import { canonJson, type ScreenCanonValue } from '../../src/screen-canon.js';
import { verifySignedTemplateRecord } from '../../src/screen-record.js';
import type { ScreenSkeleton } from '../../src/screen-types.js';
import {
  computeTemplateId,
  validateScreenAnswer,
  validateScreenRequestPlaintext,
  verifyScreenAnswer,
} from '../../src/screen-wire.js';
import {
  HostileRelay,
  createTestDevice,
  createTestTaAuthority,
  makeDynamicToken,
  setupPairedHome,
} from './helpers/hostile-relay.js';

// ---------------------------------------------------------------------------
// Independent Spec-Derived Crypto Primitives (Raw node:crypto Only)
// ---------------------------------------------------------------------------

/** ASN.1 DER SubjectPublicKeyInfo prefix for EC P-256 (id-ecPublicKey + prime256v1) + 66-byte BIT STRING header. */
const P256_SPKI_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
const B64U_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function sha256Hex(data: Buffer | Uint8Array | string): string {
  return createHash('sha256').update(data).digest('hex');
}

function createIndependentP256PublicKey(pubB64u: string): KeyObject {
  const raw = Buffer.from(pubB64u, 'base64url');
  assert.equal(raw.length, 65, 'Uncompressed SEC1 P-256 public key must be 65 bytes');
  assert.equal(raw[0], 0x04, 'Uncompressed SEC1 P-256 public key must begin with 0x04');
  return createPublicKey({
    key: Buffer.concat([P256_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

function verifyIndependentP1363(pubB64u: string, data: Buffer, sigB64u: string): boolean {
  const sig = Buffer.from(sigB64u, 'base64url');
  if (sig.length !== 64) return false;
  const key = createIndependentP256PublicKey(pubB64u);
  return verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, sig);
}

function verifyIndependentDer(pubB64u: string, data: Buffer, derSig: Buffer): boolean {
  const key = createIndependentP256PublicKey(pubB64u);
  return verify('sha256', data, { key, dsaEncoding: 'der' }, derSig);
}

/**
 * Converts a 64-byte IEEE P1363 P-256 signature (`r || s`) into a valid ASN.1
 * DER SEQUENCE { INTEGER r, INTEGER s }.
 */
function p1363ToDer(sigBytes: Uint8Array): Buffer {
  assert.equal(sigBytes.length, 64, 'IEEE P1363 P-256 signature must be 64 bytes');
  const encodeInteger = (raw: Uint8Array): Buffer => {
    let start = 0;
    while (start < raw.length - 1 && raw[start] === 0x00) start += 1;
    let body = Buffer.from(raw.subarray(start));
    if ((body[0] & 0x80) !== 0) {
      body = Buffer.concat([Buffer.from([0x00]), body]);
    }
    return Buffer.concat([Buffer.from([0x02, body.length]), body]);
  };
  const r = encodeInteger(sigBytes.subarray(0, 32));
  const s = encodeInteger(sigBytes.subarray(32, 64));
  const seq = Buffer.concat([r, s]);
  return Buffer.concat([Buffer.from([0x30, seq.length]), seq]);
}

/**
 * Mutates the unused low bits of the final character of a 64-byte base64url
 * signature (86 chars; 64 * 8 = 512 bits -> 86 * 6 = 516 bits -> 4 trailing
 * unused bits). Node's `Buffer.from(..., 'base64url')` decodes this to the
 * exact same 64 bytes, while canonical re-encoding differs.
 */
function makeNonCanonicalTrailingB64u(canonicalB64u: string): string {
  assert.equal(canonicalB64u.length, 86, 'Expected 86-char canonical base64url for 64-byte signature');
  const lastChar = canonicalB64u[canonicalB64u.length - 1];
  const idx = B64U_ALPHABET.indexOf(lastChar);
  assert.ok(idx >= 0, 'Invalid base64url character');
  const mutatedChar = B64U_ALPHABET[idx ^ 0x01];
  const nonCanonical = canonicalB64u.slice(0, -1) + mutatedChar;
  assert.notEqual(nonCanonical, canonicalB64u);
  assert.ok(
    Buffer.from(nonCanonical, 'base64url').equals(Buffer.from(canonicalB64u, 'base64url')),
    'Non-canonical trailing bits must decode to identical bytes',
  );
  return nonCanonical;
}

/** Independent `PROTOCOL.md` account ID derivation from a bearer token. */
function independentAccountId(token: string): string {
  const epochMatch = /^nb_snd_([a-f0-9]{32})\.[A-Za-z0-9_-]{43}$/.exec(token);
  if (epochMatch) return epochMatch[1];
  const realm = token.replace(/^nb_(?:snd|dev|usr)_/, '');
  return sha256Hex(Buffer.from(realm, 'utf8')).slice(0, 32);
}

/** Independent `PROTOCOL.md` §3 deviceId derivation: `"dev_" + sha256(encPub || sigPub)[0:24]`. */
function independentDeviceId(encPubB64u: string, sigPubB64u: string): string {
  const combined = Buffer.concat([Buffer.from(encPubB64u, 'base64url'), Buffer.from(sigPubB64u, 'base64url')]);
  return 'dev_' + sha256Hex(combined).slice(0, 24);
}

/** Independent `PROTOCOL.md` §3 senderKeyId derivation: `"snd_" + sha256(sigPub)[0:24]`. */
function independentSenderKeyId(sigPubB64u: string): string {
  return 'snd_' + sha256Hex(Buffer.from(sigPubB64u, 'base64url')).slice(0, 24);
}

/** Imports a raw 32-byte P-256 private scalar as a WebCrypto ECDH private CryptoKey. */
async function importEcdhPrivateScalar(scalarBytes: Buffer): Promise<CryptoKey> {
  assert.equal(scalarBytes.length, 32, 'P-256 scalar must be 32 bytes');
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(scalarBytes);
  const pub = ecdh.getPublicKey();
  return crypto.subtle.importKey(
    'jwk',
    {
      kty: 'EC',
      crv: 'P-256',
      x: pub.subarray(1, 33).toString('base64url'),
      y: pub.subarray(33, 65).toString('base64url'),
      d: scalarBytes.toString('base64url'),
      ext: true,
    },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
}

function loadVector<T = any>(filename: string): T {
  const url = new URL(`../../test-vectors/${filename}`, import.meta.url);
  return JSON.parse(fs.readFileSync(url, 'utf8')) as T;
}

function flipBitInB64u(b64u: string, byteIndex: number, bitMask = 0x01): string {
  const buf = Buffer.from(b64u, 'base64url');
  const idx = byteIndex < 0 ? buf.length + byteIndex : byteIndex;
  assert.ok(idx >= 0 && idx < buf.length, `Byte index ${byteIndex} out of bounds for length ${buf.length}`);
  buf[idx] ^= bitMask;
  return buf.toString('base64url');
}

function u32be(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n, 0);
  return b;
}

// ===========================================================================
// [INV-06.1] Independent Verification of Protocol v1 Request & Reply Envelopes
// ===========================================================================

describe('[INV-06.1] Independent node:crypto verification of Protocol v1 request & reply envelopes', () => {
  test('[INV-06.1a] sealRequest() signature & HPKE AAD match PROTOCOL.md §5 via raw node:crypto', async () => {
    // Threat: Self-grading crypto wrapper hides malformed AAD header or signing transcript in v1 requests.
    // Invariant: `sealRequest()` signs `UTF-8("nb1|request|...") || 0x00 || enc || ct` with IEEE P1363 ECDSA P-256 and seals HPKE with `info = "notibuddy/v1/request"` and `aad = header`.
    // Verified: Independently reconstructed §5 header/transcript verifies under raw `node:crypto`, rejects header tampering, and decrypts the exact JSON payload.
    const device = await createTestDevice('Independent v1 Phone');
    const sender = await generateSenderSigningKeyPair();
    const reply = await generateReplyKeyPair();
    const payload = {
      type: 'ask' as const,
      replyPub: reply.publicKeyB64u,
      title: 'Deploy release 2.5.0',
      options: ['Approve', 'Deny'],
      requiresAuth: true,
    };

    const envelope = await sealRequest({
      requestId: 'req_indep_v1_001',
      deviceId: device.deviceId,
      senderKeyId: sender.senderKeyId,
      senderSigningPrivateKey: sender.privateKey,
      deviceEncryptionPublicKey: device.encPub,
      primitive: 'approval',
      payload,
      timeoutSeconds: 600,
    });

    const specHeader =
      `nb1|request|${envelope.requestId}|${envelope.deviceId}|${envelope.senderKeyId}|` +
      `${envelope.primitive}|${envelope.createdAt}|${envelope.expiresAt}`;
    const specSigningInput = Buffer.concat([
      Buffer.from(specHeader, 'utf8'),
      Buffer.from([0x00]),
      Buffer.from(envelope.enc, 'base64url'),
      Buffer.from(envelope.ct, 'base64url'),
    ]);

    assert.equal(
      verifyIndependentP1363(sender.publicKeyB64u, specSigningInput, envelope.sig),
      true,
      'Raw node:crypto must verify sealRequest() signature against PROTOCOL.md §5 transcript',
    );

    const tamperedHeader =
      `nb1|request|${envelope.requestId}|${envelope.deviceId}|${envelope.senderKeyId}|` +
      `${envelope.primitive}|${envelope.createdAt}|${envelope.expiresAt + 1}`;
    const tamperedInput = Buffer.concat([
      Buffer.from(tamperedHeader, 'utf8'),
      Buffer.from([0x00]),
      Buffer.from(envelope.enc, 'base64url'),
      Buffer.from(envelope.ct, 'base64url'),
    ]);
    assert.equal(
      verifyIndependentP1363(sender.publicKeyB64u, tamperedInput, envelope.sig),
      false,
      'Tampering any single header field must invalidate raw node:crypto verification',
    );

    const decrypted = await hpkeOpen(
      device.encPrivateKey,
      envelope.enc,
      'notibuddy/v1/request',
      specHeader,
      envelope.ct,
    );
    assert.deepEqual(JSON.parse(decrypted), payload);
  });

  test('[INV-06.1b] sealReply() signature & HPKE AAD match PROTOCOL.md §6 via raw node:crypto', async () => {
    // Threat: Reply envelope header or signature diverges from PROTOCOL.md §6, breaking device-answer binding.
    // Invariant: `sealReply()` signs `UTF-8("nb1|reply|requestId|deviceId|createdAt") || 0x00 || enc || ct` and seals HPKE with `info = "notibuddy/v1/reply"`.
    // Verified: Independently reconstructed §6 transcript verifies via raw `node:crypto`, fails on altered `createdAt`, and decrypts the exact answer.
    const device = await createTestDevice('Independent Reply Phone');
    const replyKp = await generateReplyKeyPair();
    const answer = { action: 'Approve', authenticated: true };

    const envelope = await sealReply({
      requestId: 'req_indep_reply_001',
      deviceId: device.deviceId,
      deviceSigningPrivateKey: device.sigPrivateKey,
      replyPublicKey: replyKp.publicKeyB64u,
      answer,
      createdAt: Math.floor(Date.now() / 1000),
    });

    const specHeader = `nb1|reply|${envelope.requestId}|${envelope.deviceId}|${envelope.createdAt}`;
    const specSigningInput = Buffer.concat([
      Buffer.from(specHeader, 'utf8'),
      Buffer.from([0x00]),
      Buffer.from(envelope.enc, 'base64url'),
      Buffer.from(envelope.ct, 'base64url'),
    ]);

    assert.equal(
      verifyIndependentP1363(device.sigPub, specSigningInput, envelope.sig),
      true,
      'Raw node:crypto must verify sealReply() signature against PROTOCOL.md §6 transcript',
    );

    const alteredInput = Buffer.concat([
      Buffer.from(`nb1|reply|${envelope.requestId}|${envelope.deviceId}|${envelope.createdAt + 1}`, 'utf8'),
      Buffer.from([0x00]),
      Buffer.from(envelope.enc, 'base64url'),
      Buffer.from(envelope.ct, 'base64url'),
    ]);
    assert.equal(verifyIndependentP1363(device.sigPub, alteredInput, envelope.sig), false);

    const decrypted = await hpkeOpen(
      replyKp.privateKey,
      envelope.enc,
      'notibuddy/v1/reply',
      specHeader,
      envelope.ct,
    );
    assert.deepEqual(JSON.parse(decrypted), answer);
  });
});

// ===========================================================================
// [INV-06.2] Independent Verification of Protocol v2 Group Requests & Responses
// ===========================================================================

describe('[INV-06.2] Independent node:crypto verification of Protocol v2 group requests & responses', () => {
  test('[INV-06.2a] sealGroupRequest() per-recipient delivery signatures & AAD match PROTOCOL.md v2 spec', async () => {
    // Threat: Group delivery signatures omit roster binding, generation, or recipient ID, enabling recipient substitution across iPhone/Watch deliveries.
    // Invariant: Each v2 delivery signs `UTF-8("nb2|request|reqId|primaryId|recipientId|senderKeyId|primitive|createdAt|expiresAt|gen|sessionId|rev|sortedIds") || 0x00 || enc || ct`.
    // Verified: Independently constructed headers/inputs for both iPhone and Watch deliveries verify with raw `node:crypto` and decrypt with `notibuddy/v2/request`.
    const device = await createTestDevice('v2 Primary Phone');
    const sender = await generateSenderSigningKeyPair();
    const replyKp = await generateReplyKeyPair();
    const token = makeDynamicToken();
    const accountId = independentAccountId(token);
    const generation = 3;
    const watch = await device.createCompanionWatch(accountId, generation, ['approval', 'text_input']);

    const config = {
      relay: 'https://relay.example.test',
      token,
      senderKeyId: sender.senderKeyId,
      senderLabel: 'Independent Test Sender',
      device: device.deviceInfo,
      requestProtocol: 2 as const,
    };

    const verifiedRecipients = await verifyRecipients(
      {
        v: 2,
        deviceId: device.deviceId,
        generation,
        primary: { deviceId: device.deviceId, encPub: device.encPub, sigPub: device.sigPub },
        companions: [watch.record],
      },
      config,
    );

    const payload = {
      type: 'ask' as const,
      replyPub: replyKp.publicKeyB64u,
      title: 'Approve canary rollout?',
      options: ['Approve', 'Deny'],
    };

    const groupReq = await sealGroupRequest({
      requestId: 'req_group_indep_01',
      senderKeyId: sender.senderKeyId,
      signingKey: sender.privateKey,
      recipients: verifiedRecipients,
      primitive: 'approval',
      payload,
      timeoutSeconds: 600,
    });

    assert.equal(groupReq.deliveries.length, 2);
    const sortedRecipientIds = [...groupReq.deliveries.map((d) => d.deviceId)].sort().join(',');
    assert.equal(
      groupReq.deliveries.map((d) => d.deviceId).join(','),
      sortedRecipientIds,
      'Deliveries must be sorted by deviceId',
    );

    const privById = new Map<string, CryptoKey>([
      [device.deviceId, device.encPrivateKey],
      [watch.deviceId, watch.encPrivateKey],
    ]);

    for (const delivery of groupReq.deliveries) {
      const specHeader =
        `nb2|request|${groupReq.requestId}|${groupReq.deviceId}|${delivery.deviceId}|` +
        `${groupReq.senderKeyId}|${groupReq.primitive}|${groupReq.createdAt}|${groupReq.expiresAt}|` +
        `${groupReq.generation}|${groupReq.sessionId}|${groupReq.revision}|${sortedRecipientIds}`;

      const specInput = Buffer.concat([
        Buffer.from(specHeader, 'utf8'),
        Buffer.from([0x00]),
        Buffer.from(delivery.enc, 'base64url'),
        Buffer.from(delivery.ct, 'base64url'),
      ]);

      assert.equal(
        verifyIndependentP1363(sender.publicKeyB64u, specInput, delivery.sig),
        true,
        `Raw node:crypto must verify v2 delivery signature for ${delivery.deviceId}`,
      );

      // Mutating generation must invalidate signature
      const badHeader = specHeader.replace(`|${groupReq.generation}|`, `|${groupReq.generation + 1}|`);
      const badInput = Buffer.concat([
        Buffer.from(badHeader, 'utf8'),
        Buffer.from([0x00]),
        Buffer.from(delivery.enc, 'base64url'),
        Buffer.from(delivery.ct, 'base64url'),
      ]);
      assert.equal(verifyIndependentP1363(sender.publicKeyB64u, badInput, delivery.sig), false);

      const plaintext = await hpkeOpen(
        privById.get(delivery.deviceId)!,
        delivery.enc,
        'notibuddy/v2/request',
        specHeader,
        delivery.ct,
      );
      assert.deepEqual(JSON.parse(plaintext), payload);
    }
  });

  test('[INV-06.2b] v2 GroupResponse signature with length-prefixed sender ciphertext & peer receipt matches PROTOCOL.md', async () => {
    // Threat: Ambiguous concatenation between sender ciphertext and peer receipts allows ciphertext boundary shifting or unauthenticated receipt tampering.
    // Invariant: v2 responses sign `UTF-8(header) || 0x00 || (enc || uint32BE(ct.length) || ct)` for the sender reply followed by each peer receipt in order.
    // Verified: Independently constructed length-prefixed transcript verifies under Watch's `sigPub` via raw `node:crypto`, rejects length/receipt mutations, and opens both sender & receipt HPKE ciphertexts.
    const device = await createTestDevice('v2 Receipt Primary');
    const sender = await generateSenderSigningKeyPair();
    const replyKp = await generateReplyKeyPair();
    const token = makeDynamicToken();
    const accountId = independentAccountId(token);
    const generation = 4;
    const watch = await device.createCompanionWatch(accountId, generation, ['approval']);

    const verifiedRecipients = await verifyRecipients(
      {
        v: 2,
        deviceId: device.deviceId,
        generation,
        primary: { deviceId: device.deviceId, encPub: device.encPub, sigPub: device.sigPub },
        companions: [watch.record],
      },
      {
        relay: 'https://relay.example.test',
        token,
        senderKeyId: sender.senderKeyId,
        senderLabel: 'Independent Test Sender',
        device: device.deviceInfo,
        requestProtocol: 2,
      },
    );

    const groupReq = await sealGroupRequest({
      requestId: 'req_group_resp_01',
      senderKeyId: sender.senderKeyId,
      signingKey: sender.privateKey,
      recipients: verifiedRecipients,
      primitive: 'approval',
      payload: { type: 'ask', replyPub: replyKp.publicKeyB64u, title: 'Watch confirm?', options: ['Approve', 'Deny'] },
      timeoutSeconds: 600,
    });

    const answer = { action: 'Approve', authenticated: true };
    const response = await device.signV2Reply(groupReq, replyKp.publicKeyB64u, answer, {
      responder: watch,
      receiptPeers: [{ deviceId: device.deviceId, encPub: device.encPub }],
    });

    assert.equal(response.receipts.length, 1);
    const peerIds = response.receipts.map((r) => r.deviceId).join(',');
    const specHeader =
      `nb2|${response.kind}|${response.requestId}|${response.parentDeviceId}|${response.deviceId}|` +
      `${response.generation}|${response.responseId}|${response.createdAt}|${peerIds}`;

    const senderEnc = Buffer.from(response.enc, 'base64url');
    const senderCt = Buffer.from(response.ct, 'base64url');
    const receipt = response.receipts[0];
    const receiptEnc = Buffer.from(receipt.enc, 'base64url');
    const receiptCt = Buffer.from(receipt.ct, 'base64url');

    const specSigningInput = Buffer.concat([
      Buffer.from(specHeader, 'utf8'),
      Buffer.from([0x00]),
      senderEnc,
      u32be(senderCt.length),
      senderCt,
      receiptEnc,
      u32be(receiptCt.length),
      receiptCt,
    ]);

    assert.equal(
      verifyIndependentP1363(watch.sigPub, specSigningInput, response.sig),
      true,
      'Raw node:crypto must verify Watch v2 response signature over length-prefixed sender + receipt ciphertexts',
    );

    // Tampering a single byte of the peer receipt must invalidate the response signature
    const mutatedReceiptCt = Buffer.from(receiptCt);
    mutatedReceiptCt[0] ^= 0x01;
    const tamperedInput = Buffer.concat([
      Buffer.from(specHeader, 'utf8'),
      Buffer.from([0x00]),
      senderEnc,
      u32be(senderCt.length),
      senderCt,
      receiptEnc,
      u32be(mutatedReceiptCt.length),
      mutatedReceiptCt,
    ]);
    assert.equal(verifyIndependentP1363(watch.sigPub, tamperedInput, response.sig), false);

    // Independently decrypt both sender reply (`header|sender`) and peer receipt (`header|receipt|<peerId>`)
    const senderPlain = await hpkeOpen(
      replyKp.privateKey,
      response.enc,
      'notibuddy/v2/reply',
      `${specHeader}|sender`,
      response.ct,
    );
    assert.deepEqual(JSON.parse(senderPlain), answer);

    const receiptPlain = await hpkeOpen(
      device.encPrivateKey,
      receipt.enc,
      'notibuddy/v2/receipt',
      `${specHeader}|receipt|${device.deviceId}`,
      receipt.ct,
    );
    assert.deepEqual(JSON.parse(receiptPlain), answer);
  });
});

// ===========================================================================
// [INV-06.3] Independent Verification of HTTP, FileManifest & Credential Records
// ===========================================================================

describe('[INV-06.3] Independent node:crypto verification of HTTP, FileManifest & credential record signatures', () => {
  test('[INV-06.3a] Live NotiBuddyClient & FileInbox X-Sender-Signature headers verify independently via raw node:crypto', async () => {
    // Threat: Account-bound `nb2|http|` request signing silently drifts between `NotiBuddyClient`, `FileInbox`, and relay verification.
    // Invariant: Signed HTTP requests cover `nb2|http|<accountId>|<METHOD>|<route>|<ts>|<nonce>|<sha256(body)>` (keeping `/v2` on v2 routes and stripping `/v1` on v1 routes).
    // Verified: Captures live HTTP requests from `NotiBuddyClient` (v2 `/v2/recipients`) and `FileInbox` (v1 `/v1/files`) on `HostileRelay` and verifies every `X-Sender-Signature` via raw `node:crypto`.
    const relay = await HostileRelay.create();
    const home = await setupPairedHome({ relayUrl: relay.url, device: relay.device, protocol: 2 });
    try {
      const client = new NotiBuddyClient(home.record.config, home.signingKey, undefined, 'indep-crypto-test', undefined, {
        enabled: false,
      });

      // Trigger signed GET /v2/recipients?deviceId=... via a real v2 ask call
      relay.autoReplyV2(async () => ({ action: 'Approve', authenticated: true }));
      const res = await client.ask({
        title: 'Verify HTTP signature',
        options: ['Approve', 'Deny'],
        waitSeconds: 5,
      });
      assert.equal(res.status, 'resolved');

      // Trigger signed GET /v1/files via FileInbox.list()
      const inbox = new FileInbox(home.record, home.signingKey, home.homeDir);
      const files = await inbox.list();
      assert.deepEqual(files, []);

      const accountId = independentAccountId(home.record.config.token);
      const senderPub = home.record.keys.publicKeyB64u;

      const v2RecipientsReq = relay.transcript.find(
        (r) => r.method === 'GET' && r.pathname === '/v2/recipients',
      );
      assert.ok(v2RecipientsReq, 'Expected captured GET /v2/recipients request');

      const v1FilesReq = relay.transcript.find((r) => r.method === 'GET' && r.pathname === '/v1/files');
      assert.ok(v1FilesReq, 'Expected captured GET /v1/files request');

      for (const captured of [v2RecipientsReq, v1FilesReq]) {
        const keyId = String(captured.headers['x-sender-key-id'] ?? '');
        const ts = String(captured.headers['x-sender-timestamp'] ?? '');
        const nonce = String(captured.headers['x-sender-nonce'] ?? '');
        const sig = String(captured.headers['x-sender-signature'] ?? '');

        assert.equal(keyId, home.record.config.senderKeyId);
        assert.ok(/^\d+$/.test(ts), `Expected numeric timestamp header, got "${ts}"`);
        assert.ok(nonce.length >= 16, 'Expected non-empty nonce header');

        // PROTOCOL.md / edge contract: v1 routes strip leading `/v1`, v2 routes keep `/v2`.
        const signedRoute = `${captured.pathname.replace(/^\/v1(?=\/)/, '')}${captured.search}`;
        const bodySha256 = sha256Hex(captured.rawBody);
        const specHttpInput = Buffer.from(
          `nb2|http|${accountId}|${captured.method}|${signedRoute}|${ts}|${nonce}|${bodySha256}`,
          'utf8',
        );

        assert.equal(
          verifyIndependentP1363(senderPub, specHttpInput, sig),
          true,
          `Raw node:crypto must verify X-Sender-Signature for ${captured.method} ${captured.url}`,
        );

        // Wrong accountId must fail verification (proves account-binding)
        const wrongAccountInput = Buffer.from(
          `nb2|http|${'0'.repeat(32)}|${captured.method}|${signedRoute}|${ts}|${nonce}|${bodySha256}`,
          'utf8',
        );
        assert.equal(verifyIndependentP1363(senderPub, wrongAccountInput, sig), false);
      }
    } finally {
      home.cleanup();
      await relay.close();
    }
  });

  test('[INV-06.3b] FileManifest signature & ciphertext digest match PROTOCOL.md `nb1|file|` spec via raw node:crypto', async () => {
    // Threat: Tampered file manifest metadata or ciphertext bypasses receiver verification if AAD or signature format diverges.
    // Invariant: `FileManifest.sig` signs UTF-8 `nb1|file|id|deviceId|senderKeyId|fileEncPub|createdAt|expiresAt|size|enc|cipherSize|sha256` with the device signing key.
    // Verified: Independently verifies `sha256(ciphertext)`, raw `node:crypto` signature over the reconstructed `nb1|file|` transcript, and `openFile()` decryption.
    const device = await createTestDevice('File Vector Phone');
    const home = await setupPairedHome({ relayUrl: 'https://relay.example.test', device });
    try {
      const payloadBytes = Buffer.from('Independent file crypto verification payload\n', 'utf8');
      const { manifest, ciphertext } = await device.sealEncryptedFile(
        home.record,
        'audit-report.txt',
        'text/plain',
        payloadBytes,
      );

      assert.equal(ciphertext.length, manifest.cipherSize);
      assert.equal(sha256Hex(ciphertext), manifest.sha256);

      const specFileAad =
        `nb1|file|${manifest.id}|${manifest.deviceId}|${manifest.senderKeyId}|` +
        `${manifest.fileEncPub}|${manifest.createdAt}|${manifest.expiresAt}|${manifest.size}`;
      const specFileSigInput = Buffer.from(
        `${specFileAad}|${manifest.enc}|${manifest.cipherSize}|${manifest.sha256}`,
        'utf8',
      );

      assert.equal(
        verifyIndependentP1363(device.sigPub, specFileSigInput, manifest.sig),
        true,
        'Raw node:crypto must verify FileManifest signature against PROTOCOL.md nb1|file| transcript',
      );

      // Tampering size in signing transcript invalidates signature
      const badFileInput = Buffer.from(
        `nb1|file|${manifest.id}|${manifest.deviceId}|${manifest.senderKeyId}|` +
          `${manifest.fileEncPub}|${manifest.createdAt}|${manifest.expiresAt}|${manifest.size + 1}|` +
          `${manifest.enc}|${manifest.cipherSize}|${manifest.sha256}`,
        'utf8',
      );
      assert.equal(verifyIndependentP1363(device.sigPub, badFileInput, manifest.sig), false);

      const opened = await openFile(home.record, manifest, ciphertext);
      assert.equal(opened.name, 'audit-report.txt');
      assert.deepEqual(Buffer.from(opened.bytes), payloadBytes);
    } finally {
      home.cleanup();
    }
  });

  test('[INV-06.3c] openCredentialRecord() signature matches `nb2|sender-credentials|` spec via raw node:crypto', async () => {
    // Threat: A hostile relay substitutes a rotated sender bearer token if `nb2|sender-credentials|` signature binding is incomplete.
    // Invariant: Credential rotation records sign UTF-8 `nb2|sender-credentials|<accountId>|<deviceId>|<senderKeyId>|<epoch>|<sha256(secret)>|<sha256(enc || ct)>`.
    // Verified: Opens a dynamically sealed rotation record via `openCredentialRecord()` and independently verifies its signature with raw `node:crypto`.
    const device = await createTestDevice('Cred Rotation Phone');
    const home = await setupPairedHome({ relayUrl: 'https://relay.example.test', device });
    try {
      const newSecret = randomBytes(32);
      const epoch = 5;
      const { body, newToken } = await device.sealCredentialRotation(
        home.record.config,
        home.record.keys.publicKeyB64u,
        newSecret,
        epoch,
      );

      const opened = await openCredentialRecord(home.record.config, home.record.keys.privateKeyJwk, body);
      assert.equal(opened.token, newToken);
      assert.equal(opened.epoch, epoch);

      const accountId = independentAccountId(home.record.config.token);
      const epochHash = sha256Hex(newSecret);
      const joinedHash = sha256Hex(
        Buffer.concat([
          Buffer.from(body.record.enc, 'base64url'),
          Buffer.from(body.record.ct, 'base64url'),
        ]),
      );
      const specCredSigInput = Buffer.from(
        `nb2|sender-credentials|${accountId}|${device.deviceId}|${home.record.config.senderKeyId}|${epoch}|${epochHash}|${joinedHash}`,
        'utf8',
      );

      assert.equal(
        verifyIndependentP1363(device.sigPub, specCredSigInput, body.record.sig),
        true,
        'Raw node:crypto must verify credential record signature over nb2|sender-credentials| transcript',
      );

      // Mutating epoch in transcript must invalidate signature
      const badEpochInput = Buffer.from(
        `nb2|sender-credentials|${accountId}|${device.deviceId}|${home.record.config.senderKeyId}|${epoch + 1}|${epochHash}|${joinedHash}`,
        'utf8',
      );
      assert.equal(verifyIndependentP1363(device.sigPub, badEpochInput, body.record.sig), false);
    } finally {
      home.cleanup();
    }
  });
});

// ===========================================================================
// [INV-06.4] Signature Malleability & Non-Canonical Encoding Rejection
// ===========================================================================

describe('[INV-06.4] Signature malleability & non-canonical encoding rejection', () => {
  test('[INV-06.4a] Valid ASN.1 DER ECDSA signatures converted from valid P1363 signatures are rejected everywhere', async () => {
    // Threat: Signature format confusion (accepting DER alongside raw 64-byte IEEE P1363) creates wire-level malleability across JS, relay, and Swift parsers.
    // Invariant: Only canonical 64-byte IEEE P1363 (`r || s`) signatures are accepted; even mathematically valid ASN.1 DER signatures for the same key/message MUST be rejected.
    // Verified: Converts valid P1363 signatures to valid DER (verified via raw `node:crypto` `dsaEncoding: 'der'`) and asserts rejection by `ecdsaVerify`, `openReply`, `openGroupResponse`, and `verifySignedTemplateRecord`.
    const device = await createTestDevice('DER Rejection Phone');
    const sender = await generateSenderSigningKeyPair();
    const replyKp = await generateReplyKeyPair();
    const ta = await createTestTaAuthority();
    const token = makeDynamicToken();

    // 1. v1 reply fixture
    const v1Reply = await sealReply({
      requestId: 'req_der_v1_01',
      deviceId: device.deviceId,
      deviceSigningPrivateKey: device.sigPrivateKey,
      replyPublicKey: replyKp.publicKeyB64u,
      answer: { action: 'Approve', authenticated: true },
    });
    const v1Header = `nb1|reply|${v1Reply.requestId}|${v1Reply.deviceId}|${v1Reply.createdAt}`;
    const v1SignData = Buffer.concat([
      Buffer.from(v1Header, 'utf8'),
      Buffer.from([0x00]),
      Buffer.from(v1Reply.enc, 'base64url'),
      Buffer.from(v1Reply.ct, 'base64url'),
    ]);
    const v1DerBuf = p1363ToDer(Buffer.from(v1Reply.sig, 'base64url'));
    assert.equal(
      verifyIndependentDer(device.sigPub, v1SignData, v1DerBuf),
      true,
      'Sanity check: converted DER signature must be cryptographically valid under raw node:crypto DER verification',
    );
    const v1DerB64u = v1DerBuf.toString('base64url');

    assert.equal(await ecdsaVerify(device.sigPub, v1SignData, v1DerB64u), false, 'ecdsaVerify must reject DER');
    await assert.rejects(
      openReply({
        envelope: { ...v1Reply, sig: v1DerB64u },
        replyPrivateKey: replyKp.privateKey,
        expectedRequestId: v1Reply.requestId,
        expectedDeviceId: device.deviceId,
        deviceSigningPublicKey: device.sigPub,
      }),
      'openReply must reject DER-encoded signature',
    );

    // 2. v2 group response fixture
    const recipients = await verifyRecipients(
      {
        v: 2,
        deviceId: device.deviceId,
        generation: 1,
        primary: { deviceId: device.deviceId, encPub: device.encPub, sigPub: device.sigPub },
        companions: [],
      },
      {
        relay: 'https://relay.example.test',
        token,
        senderKeyId: sender.senderKeyId,
        senderLabel: 'Independent Test Sender',
        device: device.deviceInfo,
        requestProtocol: 2,
      },
    );
    const v2Req = await sealGroupRequest({
      requestId: 'req_der_v2_01',
      senderKeyId: sender.senderKeyId,
      signingKey: sender.privateKey,
      recipients,
      primitive: 'approval',
      payload: { type: 'ask', replyPub: replyKp.publicKeyB64u, title: 'DER v2', options: ['Approve', 'Deny'] },
    });
    const v2Resp = await device.signV2Reply(v2Req, replyKp.publicKeyB64u, { action: 'Approve', authenticated: true });
    const v2DerB64u = p1363ToDer(Buffer.from(v2Resp.sig, 'base64url')).toString('base64url');
    await assert.rejects(
      openGroupResponse({
        input: { ...v2Resp, sig: v2DerB64u },
        request: v2Req,
        recipients,
        replyKey: replyKp.privateKey,
      }),
      'openGroupResponse must reject DER-encoded signature',
    );

    // 3. Signed screen template record fixture
    const minimalSkeleton: ScreenSkeleton = {
      v: 1,
      root: {
        kind: 'vstack',
        children: [{ kind: 'text', text: { slot: 's0', maxGraphemes: 40, maxBytes: 160 } }],
      },
      actions: [{ id: 'a0', label: { slot: 's1', maxGraphemes: 20, maxBytes: 80 }, role: 'primary', requireBio: false }],
    };
    const signedTemplate = await ta.signTemplateRecord(minimalSkeleton);
    const taDerB64u = p1363ToDer(Buffer.from(signedTemplate.sig, 'base64url')).toString('base64url');
    await assert.rejects(
      verifySignedTemplateRecord(
        { ...signedTemplate, sig: taDerB64u },
        { expectedPurpose: 'attestation', resolveTaPublicKey: ta.resolveTaPublicKey },
      ),
      'verifySignedTemplateRecord must reject DER-encoded signature',
    );
  });

  test('[INV-06.4b] Truncated, extended, padded base64url (=), and non-canonical trailing base64url signatures are rejected', async () => {
    // Threat: Non-canonical base64url encodings (padding `=`, nonzero unused trailing bits, or length mismatch) allow malleable duplicate representations of the same signature bytes.
    // Invariant: Wire verifiers reject truncated (63B), extended (65B), padded (`==`), and non-canonical trailing-bit signatures; `ecdsaVerify` rejects any non-64-byte signature.
    // Verified: Exercises all 4 malformed encodings across `openReply`, `openGroupResponse`, `verifySignedTemplateRecord`, and `ecdsaVerify`.
    const device = await createTestDevice('Encoding Strictness Phone');
    const sender = await generateSenderSigningKeyPair();
    const replyKp = await generateReplyKeyPair();
    const ta = await createTestTaAuthority();
    const token = makeDynamicToken();

    // Baseline valid v1 reply
    const v1Reply = await sealReply({
      requestId: 'req_canon_v1_01',
      deviceId: device.deviceId,
      deviceSigningPrivateKey: device.sigPrivateKey,
      replyPublicKey: replyKp.publicKeyB64u,
      answer: { action: 'Approve', authenticated: true },
    });
    const v1SignData = Buffer.concat([
      Buffer.from(`nb1|reply|${v1Reply.requestId}|${v1Reply.deviceId}|${v1Reply.createdAt}`, 'utf8'),
      Buffer.from([0x00]),
      Buffer.from(v1Reply.enc, 'base64url'),
      Buffer.from(v1Reply.ct, 'base64url'),
    ]);

    const makeBadVariants = (validSigB64u: string) => {
      const raw = Buffer.from(validSigB64u, 'base64url');
      return {
        truncated63: raw.subarray(0, 63).toString('base64url'),
        extended65: Buffer.concat([raw, Buffer.from([0x00])]).toString('base64url'),
        paddedB64u: `${validSigB64u}==`,
        nonCanonicalTrailingBits: makeNonCanonicalTrailingB64u(validSigB64u),
      };
    };

    const v1Bad = makeBadVariants(v1Reply.sig);
    // Low-level `ecdsaVerify` enforces exact 64-byte decoded signature length
    assert.equal(await ecdsaVerify(device.sigPub, v1SignData, v1Bad.truncated63), false);
    assert.equal(await ecdsaVerify(device.sigPub, v1SignData, v1Bad.extended65), false);
    assert.equal(await ecdsaVerify(device.sigPub, v1SignData, ''), false);

    // Wire-layer `openReply` enforces canonical unpadded base64url + exact 64-byte length
    for (const [label, badSig] of Object.entries(v1Bad)) {
      await assert.rejects(
        openReply({
          envelope: { ...v1Reply, sig: badSig },
          replyPrivateKey: replyKp.privateKey,
          expectedRequestId: v1Reply.requestId,
          expectedDeviceId: device.deviceId,
          deviceSigningPublicKey: device.sigPub,
        }),
        Error,
        `openReply must reject ${label}`,
      );
    }

    // Wire-layer `openGroupResponse` enforces canonical unpadded base64url + exact 64-byte length
    const recipients = await verifyRecipients(
      {
        v: 2,
        deviceId: device.deviceId,
        generation: 2,
        primary: { deviceId: device.deviceId, encPub: device.encPub, sigPub: device.sigPub },
        companions: [],
      },
      {
        relay: 'https://relay.example.test',
        token,
        senderKeyId: sender.senderKeyId,
        senderLabel: 'Independent Test Sender',
        device: device.deviceInfo,
        requestProtocol: 2,
      },
    );
    const v2Req = await sealGroupRequest({
      requestId: 'req_canon_v2_01',
      senderKeyId: sender.senderKeyId,
      signingKey: sender.privateKey,
      recipients,
      primitive: 'approval',
      payload: { type: 'ask', replyPub: replyKp.publicKeyB64u, title: 'Canonical v2', options: ['Approve', 'Deny'] },
    });
    const v2Resp = await device.signV2Reply(v2Req, replyKp.publicKeyB64u, { action: 'Approve', authenticated: true });
    for (const [label, badSig] of Object.entries(makeBadVariants(v2Resp.sig))) {
      await assert.rejects(
        openGroupResponse({
          input: { ...v2Resp, sig: badSig },
          request: v2Req,
          recipients,
          replyKey: replyKp.privateKey,
        }),
        Error,
        `openGroupResponse must reject ${label}`,
      );
    }

    // Wire-layer `verifySignedTemplateRecord` enforces canonical unpadded base64url + exact 64-byte length
    const skeleton: ScreenSkeleton = {
      v: 1,
      root: {
        kind: 'vstack',
        children: [{ kind: 'text', text: { slot: 's0', maxGraphemes: 40, maxBytes: 160 } }],
      },
      actions: [{ id: 'a0', label: { slot: 's1', maxGraphemes: 20, maxBytes: 80 }, role: 'primary', requireBio: false }],
    };
    const signedTemplate = await ta.signTemplateRecord(skeleton);
    for (const [label, badSig] of Object.entries(makeBadVariants(signedTemplate.sig))) {
      await assert.rejects(
        verifySignedTemplateRecord(
          { ...signedTemplate, sig: badSig },
          { expectedPurpose: 'attestation', resolveTaPublicKey: ta.resolveTaPublicKey },
        ),
        Error,
        `verifySignedTemplateRecord must reject ${label}`,
      );
    }
  });
});

// ===========================================================================
// [INV-06.5] HPKE Ciphertext Authenticity & Semantic Security
// ===========================================================================

describe('[INV-06.5] HPKE ciphertext authenticity & semantic security', () => {
  test('[INV-06.5a] Flipping a single bit in enc, ciphertext body, AES-GCM tag, aad, or info fails closed', async () => {
    // Threat: Active MITM modifies encapsulated KEM key, ciphertext, AES-256-GCM authentication tag, AAD binding, or HPKE info domain separator.
    // Invariant: Every bit of `enc`, `ct` (body + 16-byte GCM tag), `aad`, and `info` is cryptographically authenticated; any single-bit modification fails decryption.
    // Verified: Mutates each component independently in `hpkeOpen` and also re-signs a tag-flipped reply to prove `openReply` rejects tampered ciphertext even with a valid device signature.
    const recipient = await generateReplyKeyPair();
    const info = 'notibuddy/v1/request';
    const aad = 'nb1|request|req_hpke_01|dev_00112233445566778899aabb|snd_aabbccddeeff001122334455|approval|1800000000|1800000600';
    const plaintext = JSON.stringify({ type: 'ask', title: 'Authenticate every bit' });

    const { enc, ct } = await hpkeSeal(recipient.publicKeyB64u, info, aad, plaintext);
    assert.equal(await hpkeOpen(recipient.privateKey, enc, info, aad, ct), plaintext);

    // 1. Flip 1 bit in `enc` (inside X coordinate)
    await assert.rejects(
      hpkeOpen(recipient.privateKey, flipBitInB64u(enc, 10), info, aad, ct),
      'Flipping a bit in HPKE enc must fail decryption',
    );
    // 2. Flip 1 bit in ciphertext body (byte 0)
    await assert.rejects(
      hpkeOpen(recipient.privateKey, enc, info, aad, flipBitInB64u(ct, 0)),
      'Flipping a bit in HPKE ciphertext body must fail decryption',
    );
    // 3. Flip 1 bit in the 16-byte AES-256-GCM auth tag (final byte)
    await assert.rejects(
      hpkeOpen(recipient.privateKey, enc, info, aad, flipBitInB64u(ct, -1)),
      'Flipping a bit in AES-256-GCM auth tag must fail decryption',
    );
    // 4. Alter 1 character in `aad`
    const mutatedAad = aad.slice(0, -1) + (aad.endsWith('0') ? '1' : '0');
    await assert.rejects(
      hpkeOpen(recipient.privateKey, enc, info, mutatedAad, ct),
      'Mutating a single character in AAD must fail decryption',
    );
    // 5. Alter 1 character in `info`
    await assert.rejects(
      hpkeOpen(recipient.privateKey, enc, 'notibuddy/v1/requesT', aad, ct),
      'Mutating a single character in HPKE info must fail decryption',
    );

    // 6. Prove `openReply` rejects GCM tag bit-flip even when the envelope is freshly re-signed by the device key
    const device = await createTestDevice('HPKE Tag Tamper Phone');
    const validReply = await device.signV1Reply('req_hpke_reply_01', recipient.publicKeyB64u, {
      action: 'Approve',
      authenticated: true,
    });
    const tagFlippedCt = flipBitInB64u(validReply.ct, -1);
    const resignedTamperedReply = await device.signV1Reply(
      validReply.requestId,
      recipient.publicKeyB64u,
      { action: 'Approve', authenticated: true },
      { createdAt: validReply.createdAt, enc: validReply.enc, ct: tagFlippedCt },
    );
    await assert.rejects(
      openReply({
        envelope: resignedTamperedReply,
        replyPrivateKey: recipient.privateKey,
        expectedRequestId: validReply.requestId,
        expectedDeviceId: device.deviceId,
        deviceSigningPublicKey: device.sigPub,
      }),
      'openReply must reject tag-tampered ciphertext even if signature is valid',
    );
  });

  test('[INV-06.5b] Sealing identical plaintext twice produces distinct ephemeral enc & ct (semantic security)', async () => {
    // Threat: Reusing KEM ephemeral keys or nonces across identical prompts lets a passive relay correlate repeated messages (IND-CPA failure).
    // Invariant: Each HPKE seal generates a fresh ephemeral P-256 encapsulation (`enc`) and distinct ciphertext (`ct`), even for byte-identical plaintexts and metadata.
    // Verified: Seals identical payloads twice via both `hpkeSeal()` and `sealRequest()`, confirming distinct `enc` and `ct` while both decrypt identically.
    const device = await createTestDevice('Semantic Security Phone');
    const sender = await generateSenderSigningKeyPair();
    const replyKp = await generateReplyKeyPair();
    const aad = 'nb1|request|req_sem_01|dev_00112233445566778899aabb|snd_aabbccddeeff001122334455|approval|1800000000|1800000600';
    const plaintext = JSON.stringify({ type: 'ask', replyPub: replyKp.publicKeyB64u, title: 'Identical prompt' });

    const s1 = await hpkeSeal(device.encPub, 'notibuddy/v1/request', aad, plaintext);
    const s2 = await hpkeSeal(device.encPub, 'notibuddy/v1/request', aad, plaintext);
    assert.notEqual(s1.enc, s2.enc, 'Repeated hpkeSeal must generate fresh ephemeral enc');
    assert.notEqual(s1.ct, s2.ct, 'Repeated hpkeSeal must generate distinct ciphertext');
    assert.equal(await hpkeOpen(device.encPrivateKey, s1.enc, 'notibuddy/v1/request', aad, s1.ct), plaintext);
    assert.equal(await hpkeOpen(device.encPrivateKey, s2.enc, 'notibuddy/v1/request', aad, s2.ct), plaintext);

    const reqPayload = {
      type: 'ask' as const,
      replyPub: replyKp.publicKeyB64u,
      title: 'Repeated deploy confirmation',
      options: ['Approve', 'Deny'],
    };
    const r1 = await sealRequest({
      requestId: 'req_sem_same',
      deviceId: device.deviceId,
      senderKeyId: sender.senderKeyId,
      senderSigningPrivateKey: sender.privateKey,
      deviceEncryptionPublicKey: device.encPub,
      primitive: 'approval',
      payload: reqPayload,
    });
    const r2 = await sealRequest({
      requestId: 'req_sem_same',
      deviceId: device.deviceId,
      senderKeyId: sender.senderKeyId,
      senderSigningPrivateKey: sender.privateKey,
      deviceEncryptionPublicKey: device.encPub,
      primitive: 'approval',
      payload: reqPayload,
    });
    assert.notEqual(r1.enc, r2.enc, 'Repeated sealRequest must use fresh ephemeral KEM encapsulation');
    assert.notEqual(r1.ct, r2.ct, 'Repeated sealRequest must produce distinct ciphertext');
  });
});

// ===========================================================================
// [INV-06.6] Full Cross-Platform Test Vector Verification (test-vectors/*.json)
// ===========================================================================

describe('[INV-06.6] Cross-platform test vector verification (test-vectors/*.json)', () => {
  test('[INV-06.6a] test-vectors/v1.json — IDs, pairing bundle/MAC, v1 request/reply sigs, and HPKE open', async () => {
    // Threat: Protocol v1 regression breaks compatibility with checked-in reference vectors.
    // Invariant: Every key ID, pairing MAC, request/reply signature, and HPKE ciphertext in `test-vectors/v1.json` matches PROTOCOL.md independently.
    // Verified: Re-derives deviceId, senderKeyId, HMAC-SHA256 pairing MAC, raw `node:crypto` signatures, and HPKE request decryption.
    const v1 = loadVector('v1.json');

    assert.equal(
      independentDeviceId(v1.keys.device.encryptionPublicKey, v1.keys.device.signingPublicKey),
      v1.keys.device.id,
    );
    assert.equal(independentSenderKeyId(v1.keys.sender.signingPublicKey), v1.keys.sender.id);

    const parsedBundle = await parsePairingBundle(v1.pairing.bundle);
    assert.equal(parsedBundle.device.id, v1.keys.device.id);
    assert.equal(parsedBundle.pairSecret, v1.pairing.pairSecret);

    // Independent HMAC-SHA256 pairing MAC per PROTOCOL.md §4.2 (label: "agent@macbook")
    const macInput = Buffer.concat([
      Buffer.from(`nb1|sender|${v1.keys.device.id}|${v1.keys.sender.id}`, 'utf8'),
      Buffer.from([0x00]),
      Buffer.from(v1.keys.sender.signingPublicKey, 'base64url'),
      Buffer.from([0x00]),
      Buffer.from('agent@macbook', 'utf8'),
    ]);
    const expectedMac = createHmac('sha256', Buffer.from(v1.pairing.pairSecret, 'base64url'))
      .update(macInput)
      .digest('base64url');
    assert.equal(expectedMac, v1.pairing.mac, 'v1.json pairing HMAC-SHA256 must match spec');

    // Request envelope signature + HPKE decryption
    const req = v1.requestEnvelope;
    const reqHeader =
      `nb1|request|${req.requestId}|${req.deviceId}|${req.senderKeyId}|` +
      `${req.primitive}|${req.createdAt}|${req.expiresAt}`;
    const reqSignInput = Buffer.concat([
      Buffer.from(reqHeader, 'utf8'),
      Buffer.from([0x00]),
      Buffer.from(req.enc, 'base64url'),
      Buffer.from(req.ct, 'base64url'),
    ]);
    assert.equal(verifyIndependentP1363(v1.keys.sender.signingPublicKey, reqSignInput, req.sig), true);

    const deviceEncPriv = await importEcdhPrivateScalar(
      Buffer.from(v1.keys.device.encryptionPrivateKeyForTesting, 'base64url'),
    );
    const decryptedReq = JSON.parse(
      await hpkeOpen(deviceEncPriv, req.enc, 'notibuddy/v1/request', reqHeader, req.ct),
    );
    assert.equal(decryptedReq.replyPub, v1.keys.reply.publicKey);

    // Reply envelope signature
    const rep = v1.replyEnvelope;
    const repHeader = `nb1|reply|${rep.requestId}|${rep.deviceId}|${rep.createdAt}`;
    const repSignInput = Buffer.concat([
      Buffer.from(repHeader, 'utf8'),
      Buffer.from([0x00]),
      Buffer.from(rep.enc, 'base64url'),
      Buffer.from(rep.ct, 'base64url'),
    ]);
    assert.equal(verifyIndependentP1363(v1.keys.device.signingPublicKey, repSignInput, rep.sig), true);
  });

  test('[INV-06.6b] test-vectors/v1-swift-reply.json — all 6 Swift replies & 7 Swift errors verified independently', async () => {
    // Threat: Swift native app reply/error encoding or HPKE/ECDSA signing diverges from TypeScript receiver.
    // Invariant: Every native Swift reply and error vector verifies independently under raw `node:crypto` and opens to the exact expected answer/error code.
    // Verified: Independently verifies all 6 Swift reply signatures + HPKE decryptions + `openReply()`, and all 7 Swift error signatures + `openError()`.
    const swift = loadVector('v1-swift-reply.json');
    assert.equal(swift.schemaVersion, 1);
    assert.equal(swift.replies.length, 6);
    assert.equal(swift.errors.length, 7);

    const scalarBytes = Buffer.alloc(32);
    scalarBytes[31] = swift.replyPrivateScalar;
    const replyPrivKey = await importEcdhPrivateScalar(scalarBytes);

    for (const entry of swift.replies) {
      const env = entry.envelope;
      const specHeader = `nb1|reply|${env.requestId}|${env.deviceId}|${env.createdAt}`;
      const specInput = Buffer.concat([
        Buffer.from(specHeader, 'utf8'),
        Buffer.from([0x00]),
        Buffer.from(env.enc, 'base64url'),
        Buffer.from(env.ct, 'base64url'),
      ]);
      assert.equal(
        verifyIndependentP1363(swift.deviceSigPub, specInput, env.sig),
        true,
        `Raw node:crypto must verify Swift reply vector "${entry.id}"`,
      );

      const rawDecrypted = JSON.parse(
        await hpkeOpen(replyPrivKey, env.enc, 'notibuddy/v1/reply', specHeader, env.ct),
      );
      assert.deepEqual(rawDecrypted, entry.answer);

      const opened = await openReply({
        envelope: env,
        replyPrivateKey: replyPrivKey,
        expectedRequestId: env.requestId,
        expectedDeviceId: swift.deviceId,
        deviceSigningPublicKey: swift.deviceSigPub,
      });
      assert.deepEqual(opened, entry.answer);
    }

    for (const errEnv of swift.errors) {
      const specHeader = `nb1|error|${errEnv.requestId}|${errEnv.deviceId}|${errEnv.createdAt}|${errEnv.code}`;
      const specInput = Buffer.concat([Buffer.from(specHeader, 'utf8'), Buffer.from([0x00])]);
      assert.equal(
        verifyIndependentP1363(swift.deviceSigPub, specInput, errEnv.sig),
        true,
        `Raw node:crypto must verify Swift error vector "${errEnv.code}"`,
      );

      const code = await openError({
        envelope: errEnv,
        expectedRequestId: errEnv.requestId,
        expectedDeviceId: swift.deviceId,
        deviceSigningPublicKey: swift.deviceSigPub,
      });
      assert.equal(code, errEnv.code);
    }
  });

  test('[INV-06.6c] test-vectors/group-delivery-v2.json — v2 request deliveries & length-prefixed response vector', () => {
    // Threat: v2 group delivery or length-prefixed response signing transcript diverges across JS, relay, and Swift.
    // Invariant: Independently reconstructed v2 delivery and response headers/bytes match fixture byte-for-byte and verify via raw `node:crypto`.
    // Verified: Checks senderKeyId derivation, exact header/signingInput equality, and raw `node:crypto` ECDSA P1363 signatures for every delivery and response.
    const vec = loadVector('group-delivery-v2.json');
    const req = vec.request;
    assert.equal(independentSenderKeyId(vec.senderSigningPublicKey), req.senderKeyId);

    const sortedIds = [...req.deliveries.map((d: any) => d.deviceId)].sort().join(',');
    for (let i = 0; i < req.deliveries.length; i += 1) {
      const delivery = req.deliveries[i];
      const expected = vec.deliveryVectors[i];
      const specHeader =
        `nb2|request|${req.requestId}|${req.deviceId}|${delivery.deviceId}|${req.senderKeyId}|` +
        `${req.primitive}|${req.createdAt}|${req.expiresAt}|${req.generation}|${req.sessionId}|` +
        `${req.revision}|${sortedIds}`;
      assert.equal(specHeader, expected.header);

      const specInput = Buffer.concat([
        Buffer.from(specHeader, 'utf8'),
        Buffer.from([0x00]),
        Buffer.from(delivery.enc, 'base64url'),
        Buffer.from(delivery.ct, 'base64url'),
      ]);
      assert.equal(specInput.toString('base64url'), expected.signingInput);
      assert.equal(verifyIndependentP1363(vec.senderSigningPublicKey, specInput, delivery.sig), true);
    }

    const resp = vec.response;
    const peerIds = resp.receipts.map((r: any) => r.deviceId).join(',');
    const specRespHeader =
      `nb2|${resp.kind}|${resp.requestId}|${resp.parentDeviceId}|${resp.deviceId}|` +
      `${resp.generation}|${resp.responseId}|${resp.createdAt}|${peerIds}`;
    assert.equal(specRespHeader, vec.responseHeader);

    const chunks: Buffer[] = [Buffer.from(specRespHeader, 'utf8'), Buffer.from([0x00])];
    for (const item of [resp, ...resp.receipts]) {
      const enc = Buffer.from(item.enc, 'base64url');
      const ct = Buffer.from(item.ct, 'base64url');
      chunks.push(enc, u32be(ct.length), ct);
    }
    const specRespInput = Buffer.concat(chunks);
    assert.equal(specRespInput.toString('base64url'), vec.responseSigningInput);
    assert.equal(verifyIndependentP1363(vec.responderSigningPublicKey, specRespInput, resp.sig), true);
  });

  test('[INV-06.6d] test-vectors/http-signature-v2.json — account-bound nb2 HTTP signing vector', () => {
    // Threat: Account ID derivation, body digest, or `nb2|http|` formatting diverges between sender, Swift, and relay.
    // Invariant: `accountId`, `bodySha256`, `v1Input`, `v2Input`, and `v2Signature` reproduce identically from PROTOCOL.md.
    // Verified: Reconstructs all fields independently and verifies `v2Signature` via raw `node:crypto`.
    const vec = loadVector('http-signature-v2.json');
    const derivedAccountId = independentAccountId(vec.token);
    assert.equal(derivedAccountId, vec.accountId);

    const derivedBodySha = sha256Hex(Buffer.from(vec.body, 'utf8'));
    assert.equal(derivedBodySha, vec.bodySha256);

    const specV1 = `nb1|http|${vec.method}|${vec.path}|${vec.timestamp}|${vec.nonce}|${derivedBodySha}`;
    const specV2 = `nb2|http|${derivedAccountId}|${vec.method}|${vec.path}|${vec.timestamp}|${vec.nonce}|${derivedBodySha}`;
    assert.equal(specV1, vec.v1Input);
    assert.equal(specV2, vec.v2Input);
    assert.equal(verifyIndependentP1363(vec.publicKey, Buffer.from(specV2, 'utf8'), vec.v2Signature), true);
  });

  test('[INV-06.6e] test-vectors/screen-wire-v1.json — canon, bytewise key order, templateId, contextDigest, renderDigest & answer cases', async () => {
    // Threat: Canonical JSON, UTF-8 bytewise key sorting, or screen digest domains drift across TypeScript and Swift, breaking render settlement.
    // Invariant: `templateId`, `contextDigest`, `renderDigest`, `allChecked`, and accept/reject screen answer variants match `test-vectors/screen-wire-v1.json` exactly.
    // Verified: Independently recomputes every SHA-256 digest from raw bytes per PROTOCOL.md and validates all accept/reject answer fixtures.
    const vec = loadVector('screen-wire-v1.json');
    assert.equal(vec.schemaVersion, 1);

    for (const c of vec.canonStrings) {
      assert.equal(canonJson(c.input), c.expected);
    }

    for (const ko of vec.keyOrder) {
      const obj: Record<string, ScreenCanonValue> = {};
      for (const k of ko.input) obj[k] = 1;
      const expectedJson = `{${ko.expected.map((k: string) => `${canonJson(k)}:1`).join(',')}}`;
      assert.equal(canonJson(obj), expectedJson);
    }

    for (const sk of vec.skeletons) {
      const canonical = canonJson(sk.skeleton as ScreenCanonValue);
      assert.equal(canonical, sk.canonicalJson);
      const independentTplId = 'tpl_' + sha256Hex(Buffer.from(canonical, 'utf8'));
      assert.equal(independentTplId, sk.templateId);
      assert.equal(await computeTemplateId(sk.skeleton), sk.templateId);
    }

    for (const req of vec.requests) {
      validateScreenRequestPlaintext(req.plaintext);

      // Independent contextDigest = hex(SHA-256("nb-screen-ctx-v1" || 0x00 || UTF-8(requestId) || 0x00 || plaintextBytes))
      const independentCtxDigest = sha256Hex(
        Buffer.concat([
          Buffer.from('nb-screen-ctx-v1', 'utf8'),
          Buffer.from([0x00]),
          Buffer.from(req.requestId, 'utf8'),
          Buffer.from([0x00]),
          Buffer.from(req.rawPlaintextUtf8, 'utf8'),
        ]),
      );
      assert.equal(independentCtxDigest, req.contextDigest, `contextDigest mismatch for ${req.name}`);

      // Independent renderDigest = hex(SHA-256("nb-screen-render-v1" || 0x00 || raw(contextDigest) || UTF-8(canon({action,form}))))
      const canonRender = canonJson({ action: req.action, form: req.form } as ScreenCanonValue);
      assert.equal(canonRender, req.canonRenderInput);
      const independentRenderDigest = sha256Hex(
        Buffer.concat([
          Buffer.from('nb-screen-render-v1', 'utf8'),
          Buffer.from([0x00]),
          Buffer.from(independentCtxDigest, 'hex'),
          Buffer.from(canonRender, 'utf8'),
        ]),
      );
      assert.equal(independentRenderDigest, req.renderDigest, `renderDigest mismatch for ${req.name}`);

      const verified = await verifyScreenAnswer(req.contextDigest, {
        action: req.action,
        values: req.answerValues,
      });
      assert.equal(verified.kind, 'rendered');
    }

    for (const ac of vec.allCheckedCases) {
      const result = Array.isArray(ac.items) && ac.items.length > 0 && ac.items.every((b: boolean) => b === true);
      assert.equal(result, ac.expected);
    }

    for (const acceptCase of vec.answerCases.accept) {
      const parsed = validateScreenAnswer(acceptCase.answer);
      assert.equal(
        parsed.action === 'dismiss' ? 'unavailable' : 'rendered',
        acceptCase.variant,
        `Accept case "${acceptCase.name}" variant mismatch`,
      );
    }

    for (const rejectCase of vec.answerCases.reject) {
      assert.throws(
        () => validateScreenAnswer(rejectCase.answer),
        Error,
        `Reject case "${rejectCase.name}" must fail validateScreenAnswer`,
      );
    }
  });

  test('[INV-06.6f] test-vectors/sender-credential-record-v1.json — Swift credential rotation record verified independently', async () => {
    // Threat: Swift-produced credential rotation records fail to verify or open cleanly on the TypeScript sender.
    // Invariant: `sender-credential-record-v1.json` reproduces `accountId`, `senderKeyId`, `epochHash`, raw `node:crypto` signature, and `openCredentialRecord()` token output.
    // Verified: Independently verifies every digest and raw `node:crypto` ECDSA signature, then opens via `openCredentialRecord()`.
    const vec = loadVector('sender-credential-record-v1.json');

    assert.equal(independentAccountId(vec.token), vec.accountId);
    assert.equal(independentSenderKeyId(vec.senderPub), vec.senderKeyId);
    assert.equal(sha256Hex(Buffer.from(vec.epochSecret, 'base64url')), vec.epochHash);

    const joinedHash = sha256Hex(
      Buffer.concat([
        Buffer.from(vec.body.record.enc, 'base64url'),
        Buffer.from(vec.body.record.ct, 'base64url'),
      ]),
    );
    const specSigInput = Buffer.from(
      `nb2|sender-credentials|${vec.accountId}|${vec.deviceId}|${vec.senderKeyId}|${vec.epoch}|${vec.epochHash}|${joinedHash}`,
      'utf8',
    );
    assert.equal(verifyIndependentP1363(vec.devicePub, specSigInput, vec.body.record.sig), true);

    const opened = await openCredentialRecord(
      {
        relay: 'https://relay.example.test',
        token: vec.token,
        senderKeyId: vec.senderKeyId,
        senderLabel: 'Vector Sender',
        device: {
          id: vec.deviceId,
          encPub: vec.devicePub,
          sigPub: vec.devicePub,
        },
      },
      vec.senderPrivateJwk,
      vec.body,
    );
    assert.equal(opened.token, vec.expectedToken);
    assert.equal(opened.epoch, vec.epoch);
  });

  test('[INV-06.6g] test-vectors/pairing-invitation-v1.json — first-use invitation claim & nb3 registration signatures', () => {
    // Threat: First-use pairing invitation binding or `nb3` sender-registration signature diverges across platforms, allowing invitation stripping or replay.
    // Invariant: `pin_` ID, `nb2` file-capable HMAC, `registrationBinding`/`registrationHash`, `claimInput` signature, and `nb3` registration signature match PROTOCOL.md §4.3 byte-for-byte.
    // Verified: Independently reconstructs every byte buffer and verifies both invitation and sender signatures with raw `node:crypto` for all cases (including Unicode/escape labels).
    const vec = loadVector('pairing-invitation-v1.json');
    const pairSecret = Buffer.from(vec.pairSecretHex, 'hex');

    for (const c of vec.cases) {
      const inv = c.claim.invitation;
      const reg = c.claim.registration;
      const req = c.request;

      assert.equal('pin_' + sha256Hex(Buffer.from(inv.publicKey, 'base64url')).slice(0, 32), inv.id);
      assert.equal(independentSenderKeyId(reg.senderPub), reg.senderKeyId);

      // Independent `nb2` file-capable pairing HMAC
      const macInput = Buffer.concat([
        Buffer.from(`nb2|sender|${inv.deviceId}|${reg.senderKeyId}`, 'utf8'),
        Buffer.from([0x00]),
        Buffer.from(reg.senderPub, 'base64url'),
        Buffer.from([0x00]),
        Buffer.from(reg.label, 'utf8'),
        Buffer.from([0x00]),
        Buffer.from(reg.fileEncPub, 'base64url'),
      ]);
      const expectedMac = createHmac('sha256', pairSecret).update(macInput).digest('base64url');
      assert.equal(expectedMac, reg.mac);

      // Independent registrationBinding & registrationHash (PROTOCOL.md §4.3)
      const bindingBuf = Buffer.concat([
        Buffer.from(`nb2|sender-registration|${reg.senderKeyId}|${reg.fileDeviceId}`, 'utf8'),
        Buffer.from([0x00]),
        Buffer.from(reg.senderPub, 'base64url'),
        Buffer.from(reg.mac, 'base64url'),
        Buffer.from(reg.fileEncPub, 'base64url'),
        Buffer.from([0x00]),
        Buffer.from(reg.label, 'utf8'),
      ]);
      assert.equal(bindingBuf.toString('base64url'), c.registrationBinding);
      const regHash = sha256Hex(bindingBuf);
      assert.equal(regHash, c.claim.registrationHash);

      // Independent claimInput & invitation signature verification
      const specClaimInput = JSON.stringify([
        'nb2',
        'pairing-invitation-claim',
        inv.accountId,
        inv.deviceId,
        inv.devicePub,
        inv.relay,
        inv.id,
        inv.publicKey,
        inv.createdAt,
        inv.expiresAt,
        regHash,
      ]);
      assert.equal(specClaimInput, c.claimInput);
      assert.equal(
        verifyIndependentP1363(inv.publicKey, Buffer.from(specClaimInput, 'utf8'), c.claim.signature),
        true,
      );

      // Independent `nb3` sender-registration ownership signature verification
      const parsedRegTuple = JSON.parse(c.registrationInput) as unknown[];
      const realm = String(parsedRegTuple[2]);
      const specRegInput = JSON.stringify([
        'nb3',
        'sender-registration',
        realm,
        req.senderKeyId,
        req.senderPub,
        req.label,
        req.mac,
        req.createdAt,
        req.nonce,
        req.fileDeviceId,
        req.fileEncPub,
        req.invitation.invitationId,
        req.invitation.signature,
      ]);
      assert.equal(specRegInput, c.registrationInput);
      assert.equal(
        verifyIndependentP1363(req.senderPub, Buffer.from(specRegInput, 'utf8'), req.sig),
        true,
      );
    }
  });
});
