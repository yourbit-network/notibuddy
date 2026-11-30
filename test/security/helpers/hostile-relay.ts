/**
 * Shared adversarial test harness for NotiBuddy security-invariants tests.
 *
 * Provides:
 * - Gitleaks-safe dynamic token/key/canary generators (`makeCanary`, `assertNoCanaryLeaked`, `collectFilesUnder`)
 * - Simulated Apple device (`createTestDevice`), Watch companion (`createCompanionWatch`),
 *   and Template Authority (`createTestTaAuthority`) with real P-256 ECDSA + HPKE wire crypto
 * - Real loopback recording & programmable hostile relay (`HostileRelay`) with pure-Node RFC 6455 WebSockets
 * - Isolated `NOTIBUDDY_HOME` pairing helper (`setupPairedHome`)
 */

import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import {
  createServer,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { Duplex } from 'node:stream';
import { DestinationStore, type DestinationRecord } from '../../../src/config.js';
import { companionGrantInput, type CompanionGrant } from '../../../src/companion-grant.js';
import { accountIdOf } from '../../../src/credential-recovery.js';
import {
  deriveDeviceId,
  ecdsaSign,
  ecdsaVerify,
  fromB64u,
  generateReplyKeyPair,
  generateSenderSigningKeyPair,
  hpkeOpen,
  hpkeSeal,
  hpkeSealBytes,
  sha256,
  toB64u,
  toHex,
} from '../../../src/crypto.js';
import { fileHeader, fileSignatureInput, type FileManifest } from '../../../src/files.js';
import {
  groupDeliveryHeader,
  groupDeliveryInput,
  groupResponseHeader,
  groupResponseInput,
  type GroupReceipt,
  type GroupRequest,
  type GroupResponse,
} from '../../../src/group-wire.js';
import { buildErrorHeader, buildReplyHeader, buildRequestHeader } from '../../../src/protocol.js';
import { canonJson, type ScreenCanonValue } from '../../../src/screen-canon.js';
import {
  buildScreenTaSigningInput,
  type ScreenSignedTemplateRecord,
  type ScreenTaPublicKey,
} from '../../../src/screen-catalog.js';
import type { ScreenSkeleton, ScreenTemplateId } from '../../../src/screen-types.js';
import { computeTemplateId } from '../../../src/screen-wire.js';
import type {
  AnswerPayload,
  DeviceInfo,
  ErrorCode,
  ErrorEnvelope,
  NotiBuddyConfig,
  PairingBundle,
  ReplyEnvelope,
  RequestEnvelope,
} from '../../../src/types.js';

const utf8Encoder = new TextEncoder();

// ---------------------------------------------------------------------------
// Canary & Disk Inspection Helpers
// ---------------------------------------------------------------------------

/**
 * Generates a unique, high-entropy, non-secret-looking canary marker safe for
 * `.gitleaks.toml` and `scripts/scan-push.mjs`.
 */
export function makeCanary(tag: string): string {
  const safeTag = tag.replace(/[^A-Za-z0-9_-]/g, '_');
  return `CANARY_${safeTag}_${randomBytes(8).toString('hex')}`;
}

/**
 * Generates a gitleaks-safe synthetic sender bearer token dynamically at runtime.
 * Never uses `nb_snd_live_` or `nb_snd_test_` prefixes.
 */
export function makeDynamicToken(): string {
  return 'nb_snd_' + randomBytes(16).toString('hex');
}

/**
 * Flips a single bit in the first byte of a base64url-encoded payload.
 */
export function flipBase64UrlByte(b64u: string, byteIndex = 0): string {
  const bytes = Uint8Array.from(fromB64u(b64u));
  if (bytes.length === 0) throw new Error('Cannot flip bit in empty byte array');
  const idx = Math.min(Math.max(0, byteIndex), bytes.length - 1);
  bytes[idx] ^= 0x01;
  return toB64u(bytes);
}

/**
 * Asserts that none of `canaries` appear in `haystack` under raw UTF-8,
 * lowercase, UTF-8 hex (case-insensitive), standard base64 (padding-trimmed),
 * or base64url (padding-trimmed) encodings.
 */
export function assertNoCanaryLeaked(
  haystack: string | Buffer | Uint8Array,
  canaries: readonly string[],
  context: string,
): void {
  const rawBuf = typeof haystack === 'string' ? Buffer.from(haystack, 'utf8') : Buffer.from(haystack);
  const text = typeof haystack === 'string' ? haystack : rawBuf.toString('utf8');
  const lower = text.toLowerCase();

  for (const canary of canaries) {
    if (!canary) {
      throw new Error(`Invalid empty canary passed to assertNoCanaryLeaked (${context})`);
    }
    const canaryBuf = Buffer.from(canary, 'utf8');
    if (rawBuf.includes(canaryBuf) || text.includes(canary)) {
      throw new Error(`Canary leak detected in ${context}: "${canary}" leaked as raw UTF-8`);
    }

    const lowerCanary = canary.toLowerCase();
    if (lower.includes(lowerCanary)) {
      throw new Error(`Canary leak detected in ${context}: "${canary}" leaked as lowercase UTF-8`);
    }

    const hexCanary = canaryBuf.toString('hex');
    if (lower.includes(hexCanary)) {
      throw new Error(`Canary leak detected in ${context}: "${canary}" leaked as UTF-8 hex`);
    }

    const b64Canary = canaryBuf.toString('base64').replace(/=+$/, '');
    if (text.includes(b64Canary)) {
      throw new Error(`Canary leak detected in ${context}: "${canary}" leaked as base64`);
    }

    const b64uCanary = canaryBuf.toString('base64url').replace(/=+$/, '');
    if (text.includes(b64uCanary)) {
      throw new Error(`Canary leak detected in ${context}: "${canary}" leaked as base64url`);
    }
  }
}

export interface CollectedFile {
  path: string;
  relativePath: string;
  content: Buffer;
  mode: number;
}

/**
 * Recursively collects all regular files under `dir` without following symlinks
 * (`lstatSync`), returning absolute path, relative path, raw bytes, and POSIX mode bits.
 */
export function collectFilesUnder(dir: string): CollectedFile[] {
  if (!fs.existsSync(dir)) return [];
  const results: CollectedFile[] = [];

  const walk = (current: string): void => {
    for (const entry of fs.readdirSync(current)) {
      const fullPath = path.join(current, entry);
      const stat = fs.lstatSync(fullPath);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        walk(fullPath);
      } else if (stat.isFile()) {
        results.push({
          path: fullPath,
          relativePath: path.relative(dir, fullPath),
          content: fs.readFileSync(fullPath),
          mode: stat.mode & 0o777,
        });
      }
    }
  };

  walk(dir);
  results.sort((a, b) => a.relativePath.localeCompare(b.relativePath));
  return results;
}

// ---------------------------------------------------------------------------
// Simulated Device, Watch Companion & Test Template Authority
// ---------------------------------------------------------------------------

export interface V1ReplyOverrides {
  requestId?: string;
  deviceId?: string;
  createdAt?: number;
  replyPub?: string;
  signingKey?: CryptoKey;
  info?: string;
  aad?: string;
  corruptCt?: boolean;
  corruptSig?: boolean;
  ct?: string;
  enc?: string;
  sig?: string;
  v?: number;
  kind?: string;
}

export interface V1ErrorOverrides {
  requestId?: string;
  deviceId?: string;
  createdAt?: number;
  signingKey?: CryptoKey;
  corruptSig?: boolean;
  sig?: string;
}

export interface V2ReplyOverrides {
  kind?: 'reply' | 'control';
  requestId?: string;
  parentDeviceId?: string;
  deviceId?: string;
  generation?: number;
  responseId?: string;
  createdAt?: number;
  replyPub?: string;
  responder?: Pick<TestDevice | TestWatchCompanion, 'deviceId' | 'sigPrivateKey'>;
  signingKey?: CryptoKey;
  receiptPeers?: Array<{ deviceId: string; encPub: string }>;
  receipts?: GroupReceipt[];
  info?: string;
  aad?: string;
  corruptCt?: boolean;
  corruptSig?: boolean;
  ct?: string;
  enc?: string;
  sig?: string;
}

export interface CompanionWatchOverrides {
  capabilities?: string[];
  credentialHash?: string;
  nonce?: string;
  expiresAt?: number;
  parentSigningKey?: CryptoKey;
  childSigningKey?: CryptoKey;
  parentSignature?: string;
  childSignature?: string;
}

export interface CompanionManifestEntry {
  grant: CompanionGrant;
  parentSignature: string;
  childSignature: string;
}

export interface TestWatchCompanion {
  deviceId: string;
  encPub: string;
  sigPub: string;
  encPrivateKey: CryptoKey;
  sigPrivateKey: CryptoKey;
  capabilities: string[];
  grant: CompanionGrant;
  parentSignature: string;
  childSignature: string;
  record: CompanionManifestEntry;
}

export interface SealedFileOverrides {
  id?: string;
  deviceId?: string;
  senderKeyId?: string;
  fileEncPub?: string;
  createdAt?: number;
  expiresAt?: number;
  signingKey?: CryptoKey;
  corruptCiphertext?: boolean;
  ciphertextOverride?: Buffer;
  manifestOverrides?: Partial<FileManifest>;
}

export interface SealedFileResult {
  manifest: FileManifest;
  ciphertext: Buffer;
  manifestHeaderB64u: string;
}

export interface CredentialRotationOverrides {
  accountId?: string;
  deviceId?: string;
  bodyDeviceId?: string;
  aadDeviceId?: string;
  aadEpoch?: number;
  bodyEpoch?: number;
  epochHash?: string;
  signingKey?: CryptoKey;
  sig?: string;
  corruptCt?: boolean;
}

export interface SealedCredentialRotation {
  body: {
    v: 1;
    epoch: number;
    deviceId: string;
    record: {
      enc: string;
      ct: string;
      sig: string;
    };
  };
  newToken: string;
}

export interface TestDevice {
  readonly deviceId: string;
  readonly id: string;
  readonly name: string;
  readonly encPub: string;
  readonly sigPub: string;
  readonly encPrivateKey: CryptoKey;
  readonly sigPrivateKey: CryptoKey;
  readonly deviceInfo: DeviceInfo;

  decryptV1Request(envelope: RequestEnvelope, senderSigPub?: string): Promise<{ raw: string; parsed: any }>;
  decryptV2Request(
    envelope: GroupRequest,
    targetDevice?: Pick<TestDevice | TestWatchCompanion, 'deviceId' | 'encPrivateKey'>,
    senderSigPub?: string,
  ): Promise<{ raw: string; parsed: any }>;
  signV1Reply(
    requestId: string,
    replyPub: string,
    answer: AnswerPayload | Record<string, unknown>,
    overrides?: V1ReplyOverrides,
  ): Promise<ReplyEnvelope>;
  signV1Error(requestId: string, code: ErrorCode, overrides?: V1ErrorOverrides): Promise<ErrorEnvelope>;
  signV2Reply(
    request: GroupRequest,
    replyPub: string,
    answer: AnswerPayload | Record<string, unknown>,
    overrides?: V2ReplyOverrides,
  ): Promise<GroupResponse>;
  createCompanionWatch(
    accountId: string,
    generation: number,
    capabilities?: string[],
    overrides?: CompanionWatchOverrides,
  ): Promise<TestWatchCompanion>;
  sealEncryptedFile(
    record: DestinationRecord,
    filename: string,
    mimeType: string,
    bytes: Uint8Array | Buffer,
    overrides?: SealedFileOverrides,
  ): Promise<SealedFileResult>;
  sealCredentialRotation(
    config: NotiBuddyConfig,
    senderPubB64u: string,
    newSecretBytes: Uint8Array,
    epoch: number,
    overrides?: CredentialRotationOverrides,
  ): Promise<SealedCredentialRotation>;
}

/**
 * Creates a simulated Apple device with fresh P-256 ECDH (`DE`) and ECDSA (`DS`)
 * keypairs and protocol-accurate encrypt/decrypt/sign helpers (with optional
 * adversarial overrides).
 */
export async function createTestDevice(name = 'Test iPhone'): Promise<TestDevice> {
  const enc = await generateReplyKeyPair();
  const sig = await generateSenderSigningKeyPair();
  const deviceId = await deriveDeviceId(enc.publicKeyB64u, sig.publicKeyB64u);
  const deviceInfo: DeviceInfo = {
    id: deviceId,
    encPub: enc.publicKeyB64u,
    sigPub: sig.publicKeyB64u,
    name,
  };

  const device: TestDevice = {
    deviceId,
    id: deviceId,
    name,
    encPub: enc.publicKeyB64u,
    sigPub: sig.publicKeyB64u,
    encPrivateKey: enc.privateKey,
    sigPrivateKey: sig.privateKey,
    deviceInfo,

    async decryptV1Request(envelope, senderSigPub) {
      const header = buildRequestHeader(
        envelope.requestId,
        envelope.deviceId,
        envelope.senderKeyId,
        envelope.primitive,
        envelope.createdAt,
        envelope.expiresAt,
      );
      if (senderSigPub) {
        const headerBytes = utf8Encoder.encode(header);
        const encBytes = fromB64u(envelope.enc);
        const ctBytes = fromB64u(envelope.ct);
        const signBuf = new Uint8Array(headerBytes.length + 1 + encBytes.length + ctBytes.length);
        signBuf.set(headerBytes, 0);
        signBuf[headerBytes.length] = 0x00;
        signBuf.set(encBytes, headerBytes.length + 1);
        signBuf.set(ctBytes, headerBytes.length + 1 + encBytes.length);
        const valid = await ecdsaVerify(senderSigPub, signBuf, envelope.sig);
        if (!valid) throw new Error('v1 request sender signature verification failed');
      }
      const raw = await hpkeOpen(
        enc.privateKey,
        envelope.enc,
        'notibuddy/v1/request',
        header,
        envelope.ct,
      );
      return { raw, parsed: JSON.parse(raw) };
    },

    async decryptV2Request(envelope, targetDevice, senderSigPub) {
      const targetId = targetDevice?.deviceId ?? deviceId;
      const targetKey = targetDevice?.encPrivateKey ?? enc.privateKey;
      const delivery = envelope.deliveries.find((d) => d.deviceId === targetId);
      if (!delivery) {
        throw new Error(`No v2 delivery found for device ${targetId}`);
      }
      if (senderSigPub) {
        const valid = await ecdsaVerify(senderSigPub, groupDeliveryInput(envelope, delivery), delivery.sig);
        if (!valid) throw new Error('v2 delivery sender signature verification failed');
      }
      const raw = await hpkeOpen(
        targetKey,
        delivery.enc,
        'notibuddy/v2/request',
        groupDeliveryHeader(envelope, delivery.deviceId),
        delivery.ct,
      );
      return { raw, parsed: JSON.parse(raw) };
    },

    async signV1Reply(requestId, replyPub, answer, overrides = {}) {
      const envRequestId = overrides.requestId ?? requestId;
      const envDeviceId = overrides.deviceId ?? deviceId;
      const createdAt = overrides.createdAt ?? Math.floor(Date.now() / 1000);
      const header = buildReplyHeader(envRequestId, envDeviceId, createdAt);
      const sealed = await hpkeSeal(
        overrides.replyPub ?? replyPub,
        overrides.info ?? 'notibuddy/v1/reply',
        overrides.aad ?? header,
        JSON.stringify(answer),
      );

      const encField = overrides.enc ?? sealed.enc;
      let ctField = overrides.ct ?? sealed.ct;
      const headerBytes = utf8Encoder.encode(header);
      const encBytes = fromB64u(encField);
      const ctBytes = fromB64u(ctField);
      const signBuf = new Uint8Array(headerBytes.length + 1 + encBytes.length + ctBytes.length);
      signBuf.set(headerBytes, 0);
      signBuf[headerBytes.length] = 0x00;
      signBuf.set(encBytes, headerBytes.length + 1);
      signBuf.set(ctBytes, headerBytes.length + 1 + encBytes.length);

      let sigField = overrides.sig ?? (await ecdsaSign(overrides.signingKey ?? sig.privateKey, signBuf));
      if (overrides.corruptCt) ctField = flipBase64UrlByte(ctField);
      if (overrides.corruptSig) sigField = flipBase64UrlByte(sigField);

      return {
        v: (overrides.v ?? 1) as 1,
        kind: (overrides.kind ?? 'reply') as 'reply',
        requestId: envRequestId,
        deviceId: envDeviceId,
        createdAt,
        enc: encField,
        ct: ctField,
        sig: sigField,
      };
    },

    async signV1Error(requestId, code, overrides = {}) {
      const envRequestId = overrides.requestId ?? requestId;
      const envDeviceId = overrides.deviceId ?? deviceId;
      const createdAt = overrides.createdAt ?? Math.floor(Date.now() / 1000);
      const header = buildErrorHeader(envRequestId, envDeviceId, createdAt, code);
      const headerBytes = utf8Encoder.encode(header);
      const signBuf = new Uint8Array(headerBytes.length + 1);
      signBuf.set(headerBytes, 0);
      signBuf[headerBytes.length] = 0x00;

      let sigField = overrides.sig ?? (await ecdsaSign(overrides.signingKey ?? sig.privateKey, signBuf));
      if (overrides.corruptSig) sigField = flipBase64UrlByte(sigField);

      return {
        v: 1,
        kind: 'error',
        requestId: envRequestId,
        deviceId: envDeviceId,
        createdAt,
        code,
        sig: sigField,
      };
    },

    async signV2Reply(request, replyPub, answer, overrides = {}) {
      const responderId = overrides.responder?.deviceId ?? overrides.deviceId ?? deviceId;
      const responderSigKey = overrides.signingKey ?? overrides.responder?.sigPrivateKey ?? sig.privateKey;
      const nowSec = Math.floor(Date.now() / 1000);
      const defaultCreatedAt = Math.min(Math.max(request.createdAt, nowSec), request.expiresAt - 1);
      const createdAt = overrides.createdAt ?? defaultCreatedAt;
      const responseId = overrides.responseId ?? 'rsp_' + randomBytes(12).toString('hex');
      const kind = overrides.kind ?? (request.primitive.startsWith('activity_') ? 'control' : 'reply');
      const answerJson = JSON.stringify(answer);

      const receipts: GroupReceipt[] = overrides.receipts
        ? structuredClone(overrides.receipts)
        : (overrides.receiptPeers ?? []).map((peer) => ({ deviceId: peer.deviceId, enc: '', ct: '' }));

      const draft: GroupResponse = {
        v: 2,
        kind,
        requestId: overrides.requestId ?? request.requestId,
        parentDeviceId: overrides.parentDeviceId ?? request.deviceId,
        deviceId: responderId,
        generation: overrides.generation ?? request.generation,
        responseId,
        createdAt,
        enc: '',
        ct: '',
        receipts,
        sig: '',
      };

      const header = groupResponseHeader(draft);
      const sealed = await hpkeSeal(
        overrides.replyPub ?? replyPub,
        overrides.info ?? 'notibuddy/v2/reply',
        overrides.aad ?? `${header}|sender`,
        answerJson,
      );
      draft.enc = overrides.enc ?? sealed.enc;
      draft.ct = overrides.ct ?? sealed.ct;

      if (!overrides.receipts && overrides.receiptPeers) {
        for (let i = 0; i < overrides.receiptPeers.length; i += 1) {
          const peer = overrides.receiptPeers[i];
          const peerSealed = await hpkeSeal(
            peer.encPub,
            'notibuddy/v2/receipt',
            `${header}|receipt|${peer.deviceId}`,
            answerJson,
          );
          draft.receipts[i].enc = peerSealed.enc;
          draft.receipts[i].ct = peerSealed.ct;
        }
      }

      draft.sig = overrides.sig ?? (await ecdsaSign(responderSigKey, groupResponseInput(draft)));
      if (overrides.corruptCt) draft.ct = flipBase64UrlByte(draft.ct);
      if (overrides.corruptSig) draft.sig = flipBase64UrlByte(draft.sig);
      return draft;
    },

    async createCompanionWatch(accountId, generation, capabilities, overrides = {}) {
      const watchEnc = await generateReplyKeyPair();
      const watchSig = await generateSenderSigningKeyPair();
      const watchDeviceId = await deriveDeviceId(watchEnc.publicKeyB64u, watchSig.publicKeyB64u);
      const sortedCaps = [...(overrides.capabilities ?? capabilities ?? ['approval', 'text_input', 'timer_control'])].sort();

      const grant: CompanionGrant = {
        v: 1,
        accountId,
        parentDeviceId: deviceId,
        deviceId: watchDeviceId,
        encPub: watchEnc.publicKeyB64u,
        sigPub: watchSig.publicKeyB64u,
        credentialHash: overrides.credentialHash ?? createHash('sha256').update(randomBytes(32)).digest('hex'),
        capabilities: sortedCaps,
        generation,
        nonce: overrides.nonce ?? toB64u(randomBytes(32)),
        expiresAt: overrides.expiresAt ?? Math.floor(Date.now() / 1000) + 3600,
      };

      const parentSignature =
        overrides.parentSignature ??
        (await ecdsaSign(overrides.parentSigningKey ?? sig.privateKey, companionGrantInput(grant, 'parent')));
      const childSignature =
        overrides.childSignature ??
        (await ecdsaSign(overrides.childSigningKey ?? watchSig.privateKey, companionGrantInput(grant, 'child')));

      const record: CompanionManifestEntry = { grant, parentSignature, childSignature };
      return {
        deviceId: watchDeviceId,
        encPub: watchEnc.publicKeyB64u,
        sigPub: watchSig.publicKeyB64u,
        encPrivateKey: watchEnc.privateKey,
        sigPrivateKey: watchSig.privateKey,
        capabilities: sortedCaps,
        grant,
        parentSignature,
        childSignature,
        record,
      };
    },

    async sealEncryptedFile(record, filename, mimeType, bytes, overrides = {}) {
      const fileEncPub = overrides.fileEncPub ?? record.fileKey?.publicKeyB64u;
      if (!fileEncPub) {
        throw new Error('DestinationRecord is missing fileKey; pair via DestinationStore.prepare() first');
      }
      const now = Math.floor(Date.now() / 1000);
      const payloadBytes = Buffer.from(bytes);
      const createdAt = overrides.createdAt ?? now;
      const expiresAt = overrides.expiresAt ?? createdAt + 3600;

      const manifest: FileManifest = {
        v: 1,
        id: overrides.id ?? 'file_' + randomBytes(16).toString('hex'),
        deviceId: overrides.deviceId ?? deviceId,
        senderKeyId: overrides.senderKeyId ?? record.config.senderKeyId,
        fileEncPub,
        createdAt,
        expiresAt,
        size: payloadBytes.length,
        cipherSize: 0,
        enc: '',
        sha256: '',
        sig: '',
      };

      const metaBuf = Buffer.from(JSON.stringify({ name: filename, type: mimeType }), 'utf8');
      const lenBuf = Buffer.alloc(4);
      lenBuf.writeUInt32BE(metaBuf.length, 0);
      const plaintext = Buffer.concat([lenBuf, metaBuf, payloadBytes]);

      const sealed = await hpkeSealBytes(fileEncPub, 'notibuddy/file/v1', fileHeader(manifest), plaintext);
      let ciphertext = Buffer.from(sealed.ct);
      manifest.enc = sealed.enc;
      manifest.cipherSize = ciphertext.length;
      manifest.sha256 = createHash('sha256').update(ciphertext).digest('hex');
      manifest.sig = await ecdsaSign(overrides.signingKey ?? sig.privateKey, fileSignatureInput(manifest));

      if (overrides.corruptCiphertext && ciphertext.length > 0) {
        ciphertext = Buffer.from(ciphertext);
        ciphertext[0] ^= 0x01;
      }
      if (overrides.ciphertextOverride) {
        ciphertext = Buffer.from(overrides.ciphertextOverride);
      }
      if (overrides.manifestOverrides) {
        Object.assign(manifest, overrides.manifestOverrides);
      }

      const manifestHeaderB64u = Buffer.from(JSON.stringify(manifest), 'utf8').toString('base64url');
      return { manifest, ciphertext, manifestHeaderB64u };
    },

    async sealCredentialRotation(config, senderPubB64u, newSecretBytes, epoch, overrides = {}) {
      const accountId = overrides.accountId ?? accountIdOf(config.token);
      const targetDeviceId = overrides.deviceId ?? deviceId;
      const aadDeviceId = overrides.aadDeviceId ?? targetDeviceId;
      const aadEpoch = overrides.aadEpoch ?? epoch;
      const aad = `nb2|sender-credentials|${accountId}|${aadDeviceId}|${config.senderKeyId}|${aadEpoch}`;

      const sealed = await hpkeSealBytes(
        senderPubB64u,
        'notibuddy/v2/sender-credentials',
        aad,
        newSecretBytes,
      );
      let ctB64u = toB64u(sealed.ct);
      const epochHash = overrides.epochHash ?? toHex(await sha256(newSecretBytes));
      const joined = Buffer.concat([Buffer.from(sealed.enc, 'base64url'), Buffer.from(sealed.ct)]);
      const joinedHash = createHash('sha256').update(joined).digest('hex');
      const sigInput = utf8Encoder.encode(
        `nb2|sender-credentials|${accountId}|${targetDeviceId}|${config.senderKeyId}|${epoch}|${epochHash}|${joinedHash}`,
      );
      const sigField = overrides.sig ?? (await ecdsaSign(overrides.signingKey ?? sig.privateKey, sigInput));
      if (overrides.corruptCt) {
        ctB64u = flipBase64UrlByte(ctB64u);
      }

      return {
        body: {
          v: 1,
          epoch: overrides.bodyEpoch ?? epoch,
          deviceId: overrides.bodyDeviceId ?? targetDeviceId,
          record: {
            enc: sealed.enc,
            ct: ctB64u,
            sig: sigField,
          },
        },
        newToken: `nb_snd_${accountId}.${toB64u(newSecretBytes)}`,
      };
    },
  };

  return device;
}

export interface TestTaAuthority {
  readonly attestKey: ScreenTaPublicKey;
  readonly catalogKey: ScreenTaPublicKey;
  readonly attestPrivateKey: CryptoKey;
  readonly catalogPrivateKey: CryptoKey;
  readonly keys: Readonly<Record<string, ScreenTaPublicKey>>;
  resolveTaPublicKey(kid: string): ScreenTaPublicKey | undefined;
  signTemplateRecord(
    skeleton: ScreenSkeleton,
    kid?: string,
    overrides?: { signingKey?: CryptoKey; templateId?: ScreenTemplateId; sig?: string },
  ): Promise<ScreenSignedTemplateRecord>;
}

/**
 * Generates ephemeral P-256 Template Authority (TA) keys for testing certified
 * bespoke screen templates (`ta-attest-test` with `purpose: 'attestation'` and
 * `ta-catalog-test` with `purpose: 'catalog'`).
 */
export async function createTestTaAuthority(): Promise<TestTaAuthority> {
  const attestKp = await generateSenderSigningKeyPair();
  const catalogKp = await generateSenderSigningKeyPair();

  const attestKey: ScreenTaPublicKey = {
    kid: 'ta-attest-test',
    purpose: 'attestation',
    status: 'active',
    algorithm: 'ES256',
    publicKeyB64u: attestKp.publicKeyB64u,
  };
  const catalogKey: ScreenTaPublicKey = {
    kid: 'ta-catalog-test',
    purpose: 'catalog',
    status: 'active',
    algorithm: 'ES256',
    publicKeyB64u: catalogKp.publicKeyB64u,
  };

  const keys: Record<string, ScreenTaPublicKey> = {
    [attestKey.kid]: attestKey,
    [catalogKey.kid]: catalogKey,
  };

  return {
    attestKey,
    catalogKey,
    attestPrivateKey: attestKp.privateKey,
    catalogPrivateKey: catalogKp.privateKey,
    keys,
    resolveTaPublicKey(kid: string) {
      return keys[kid];
    },
    async signTemplateRecord(skeleton, kid = attestKey.kid, overrides = {}) {
      const templateId = overrides.templateId ?? (await computeTemplateId(skeleton));
      const signingKey =
        overrides.signingKey ?? (kid === catalogKey.kid ? catalogKp.privateKey : attestKp.privateKey);
      const sig = overrides.sig ?? (await ecdsaSign(signingKey, buildScreenTaSigningInput(kid, templateId)));
      return {
        v: 1,
        kid,
        templateId,
        skeleton,
        sig,
      };
    },
  };
}

// ---------------------------------------------------------------------------
// Pure-Node RFC 6455 WebSocket Frame Utilities
// ---------------------------------------------------------------------------

/**
 * Encodes an unmasked server-to-client RFC 6455 text frame (supports all 3 payload length encodings).
 */
export function encodeWsTextFrame(text: string): Buffer {
  const payload = Buffer.from(text, 'utf8');
  return encodeWsFrame(0x01, payload);
}

/**
 * Encodes an unmasked server-to-client RFC 6455 close frame with status code and UTF-8 reason.
 */
export function encodeWsCloseFrame(code = 1000, reason = ''): Buffer {
  const reasonBuf = Buffer.from(reason, 'utf8');
  const payload = Buffer.alloc(2 + reasonBuf.length);
  payload.writeUInt16BE(code, 0);
  reasonBuf.copy(payload, 2);
  return encodeWsFrame(0x08, payload);
}

function encodeWsFrame(opcode: number, payload: Buffer): Buffer {
  const finOpcode = 0x80 | (opcode & 0x0f);
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([finOpcode, payload.length]), payload]);
  }
  if (payload.length <= 0xffff) {
    const header = Buffer.alloc(4);
    header[0] = finOpcode;
    header[1] = 126;
    header.writeUInt16BE(payload.length, 2);
    return Buffer.concat([header, payload]);
  }
  const header = Buffer.alloc(10);
  header[0] = finOpcode;
  header[1] = 127;
  header.writeBigUInt64BE(BigInt(payload.length), 2);
  return Buffer.concat([header, payload]);
}

function decodeWsClientFrames(buffer: Buffer): { frames: Array<{ opcode: number; payload: Buffer }>; rest: Buffer } {
  const frames: Array<{ opcode: number; payload: Buffer }> = [];
  let offset = 0;

  while (offset + 2 <= buffer.length) {
    const first = buffer[offset];
    const second = buffer[offset + 1];
    const opcode = first & 0x0f;
    const masked = (second & 0x80) !== 0;
    let payloadLen = second & 0x7f;
    let pos = offset + 2;

    if (payloadLen === 126) {
      if (pos + 2 > buffer.length) break;
      payloadLen = buffer.readUInt16BE(pos);
      pos += 2;
    } else if (payloadLen === 127) {
      if (pos + 8 > buffer.length) break;
      payloadLen = Number(buffer.readBigUInt64BE(pos));
      pos += 8;
    }

    const maskLen = masked ? 4 : 0;
    if (pos + maskLen + payloadLen > buffer.length) break;

    let payload: Buffer;
    if (masked) {
      const mask = buffer.subarray(pos, pos + 4);
      const raw = buffer.subarray(pos + 4, pos + 4 + payloadLen);
      payload = Buffer.alloc(payloadLen);
      for (let i = 0; i < payloadLen; i += 1) {
        payload[i] = raw[i] ^ mask[i & 3];
      }
    } else {
      payload = Buffer.from(buffer.subarray(pos, pos + payloadLen));
    }

    frames.push({ opcode, payload });
    offset = pos + maskLen + payloadLen;
  }

  return { frames, rest: buffer.subarray(offset) };
}

// ---------------------------------------------------------------------------
// Recording & Programmable Hostile Relay
// ---------------------------------------------------------------------------

export interface RecordedHttpRequest {
  method: string;
  url: string;
  pathname: string;
  search: string;
  headers: IncomingHttpHeaders;
  rawBody: Buffer;
  bodyText: string;
  receivedAt: number;
}

export type RecordedWsEvent =
  | {
      kind: 'upgrade';
      url: string;
      pathname: string;
      headers: IncomingHttpHeaders;
      receivedAt: number;
    }
  | {
      kind: 'client_frame';
      opcode: number;
      payload: Buffer;
      text?: string;
      receivedAt: number;
    }
  | {
      kind: 'server_frame';
      opcode: number;
      text?: string;
      code?: number;
      reason?: string;
      receivedAt: number;
    }
  | {
      kind: 'close';
      receivedAt: number;
    };

export interface RouteContext {
  req: IncomingMessage;
  res: ServerResponse;
  url: URL;
  pathname: string;
  method: string;
  headers: IncomingHttpHeaders;
  rawBody: Buffer;
  bodyText: string;
  relay: HostileRelay;
  json<T = any>(): T;
  sendJson(status: number, body: unknown, headers?: Record<string, string>): void;
  sendText(status: number, text: string, headers?: Record<string, string>): void;
  sendBytes(status: number, bytes: Buffer | Uint8Array, headers?: Record<string, string>): void;
  redirect(status: number, location: string): void;
  pass(): 'pass';
}

export type PathMatcher = string | RegExp | ((pathname: string, url: URL) => boolean);
export type RouteHandler = (ctx: RouteContext) => Promise<void | 'pass'> | void | 'pass';
export type WsUpgradeHandler = (
  req: IncomingMessage,
  socket: Duplex,
  relay: HostileRelay,
) => Promise<boolean | void> | boolean | void;

export interface StagedFileEntry {
  manifest: FileManifest;
  ciphertext: Buffer;
  manifestHeaderB64u: string;
  status: 'uploading' | 'ready' | 'delivered' | 'cancelled' | 'expired';
}

export interface HostileRelayOptions {
  device: TestDevice;
  taAuthority?: TestTaAuthority;
  recipientsGeneration?: number;
  companions?: CompanionManifestEntry[];
  onRequest?: (
    envelope: RequestEnvelope | GroupRequest,
    context: { version: 1 | 2; relay: HostileRelay },
  ) => Promise<void> | void;
}

interface RegisteredRoute {
  id: number;
  method: string;
  matcher: PathMatcher;
  handler: RouteHandler;
}

function matchesPath(matcher: PathMatcher, pathname: string, url: URL): boolean {
  if (typeof matcher === 'function') return matcher(pathname, url);
  if (matcher instanceof RegExp) return matcher.test(pathname);
  if (matcher.endsWith('*')) return pathname.startsWith(matcher.slice(0, -1));
  if (matcher.endsWith('/')) return pathname.startsWith(matcher);
  return pathname === matcher;
}

function sendJsonResponse(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}

/**
 * Loopback HTTP + RFC 6455 WebSocket relay that records every inbound wire byte
 * and supports concise per-route adversarial overrides.
 */
export class HostileRelay {
  readonly device: TestDevice;
  taAuthority?: TestTaAuthority;
  readonly transcript: RecordedHttpRequest[] = [];
  readonly wsTranscript: RecordedWsEvent[] = [];

  readonly v1Requests = new Map<string, RequestEnvelope>();
  readonly v2Requests = new Map<string, GroupRequest>();
  readonly v1Replies = new Map<string, { seq: number; envelope: ReplyEnvelope | ErrorEnvelope }>();
  readonly v2Replies = new Map<string, { seq: number; envelope: GroupResponse }>();
  readonly templates = new Map<string, string>();
  readonly files = new Map<string, StagedFileEntry>();
  readonly registeredSenders = new Map<string, { senderKeyId: string; senderPub?: string; approved: 0 | 1 }>();

  recipientsGeneration: number;
  companions: CompanionManifestEntry[];
  credentialRecord: unknown | null = null;
  onRequest?: HostileRelayOptions['onRequest'];

  private server?: Server;
  private readonly wsSockets = new Set<Duplex>();
  private readonly routes: RegisteredRoute[] = [];
  private wsUpgradeOverride?: WsUpgradeHandler;
  private nextRouteId = 1;
  private nextSeq = 1;
  private _port = 0;
  private _url = '';

  constructor(options: HostileRelayOptions) {
    this.device = options.device;
    this.taAuthority = options.taAuthority;
    this.recipientsGeneration = options.recipientsGeneration ?? 1;
    this.companions = options.companions ? [...options.companions] : [];
    this.onRequest = options.onRequest;
  }

  /**
   * Convenience factory creating a device, TA authority, and started `HostileRelay` on `127.0.0.1:0`.
   */
  static async create(options: Partial<HostileRelayOptions> = {}): Promise<HostileRelay> {
    const device = options.device ?? (await createTestDevice());
    const taAuthority = options.taAuthority ?? (await createTestTaAuthority());
    const relay = new HostileRelay({
      ...options,
      device,
      taAuthority,
    });
    await relay.start();
    return relay;
  }

  get port(): number {
    return this._port;
  }

  get url(): string {
    return this._url;
  }

  get activeWsCount(): number {
    return this.wsSockets.size;
  }

  /**
   * Starts listening on an ephemeral loopback port (`127.0.0.1:0`).
   */
  async start(): Promise<string> {
    if (this.server) return this._url;

    const server = createServer((req, res) => {
      void this.handleHttpRequest(req, res);
    });
    server.on('upgrade', (req, socket) => {
      void this.handleWsUpgrade(req, socket);
    });

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        server.off('error', reject);
        resolve();
      });
    });

    const address = server.address();
    if (!address || typeof address === 'string') {
      throw new Error('Failed to bind HostileRelay to loopback port');
    }
    this.server = server;
    this._port = address.port;
    this._url = `http://127.0.0.1:${address.port}`;
    return this._url;
  }

  /**
   * Closes all active WebSocket connections and stops the HTTP server.
   */
  async close(): Promise<void> {
    for (const socket of this.wsSockets) {
      try {
        socket.destroy();
      } catch {}
    }
    this.wsSockets.clear();
    const server = this.server;
    this.server = undefined;
    if (!server) return;
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  }

  /**
   * Clears recorded HTTP and WebSocket transcripts.
   */
  clearTranscript(): void {
    this.transcript.length = 0;
    this.wsTranscript.length = 0;
  }

  /**
   * Registers a high-precedence route interceptor (LIFO). Return `'pass'` or call `ctx.pass()`
   * to fall through to earlier interceptors or the default happy-path handler.
   * Returns an unsubscribe function.
   */
  onRoute(method: string, pathMatcher: PathMatcher, handler: RouteHandler): () => void {
    const id = this.nextRouteId++;
    const entry: RegisteredRoute = { id, method: method.toUpperCase(), matcher: pathMatcher, handler };
    this.routes.unshift(entry);
    return () => {
      const idx = this.routes.findIndex((r) => r.id === id);
      if (idx >= 0) this.routes.splice(idx, 1);
    };
  }

  /**
   * Alias for `onRoute` matching the plan's override terminology.
   */
  setOverride(method: string, pathMatcher: PathMatcher, handler: RouteHandler): () => void {
    return this.onRoute(method, pathMatcher, handler);
  }

  /**
   * Removes all custom HTTP route overrides and WebSocket upgrade overrides.
   */
  clearOverrides(): void {
    this.routes.length = 0;
    this.wsUpgradeOverride = undefined;
  }

  /**
   * Registers an interceptor for WebSocket upgrades. Return `true` if handled;
   * return `false` / `undefined` to fall through to the default `/v2/sender/ws` handshake.
   */
  onWsUpgrade(handler: WsUpgradeHandler): () => void {
    this.wsUpgradeOverride = handler;
    return () => {
      if (this.wsUpgradeOverride === handler) {
        this.wsUpgradeOverride = undefined;
      }
    };
  }

  /**
   * Stages a v1 reply or error envelope for `GET /v1/replies/:requestId`.
   */
  setV1Reply(requestId: string, envelope: ReplyEnvelope | ErrorEnvelope, notifyWs = false): number {
    const seq = this.nextSeq++;
    this.v1Replies.set(requestId, { seq, envelope });
    if (notifyWs) {
      this.sendWsJson({ type: 'reply.available', requestId, seq });
    }
    return seq;
  }

  /**
   * Stages a v2 `GroupResponse` envelope for `GET /v2/replies/:requestId`.
   */
  setV2Reply(requestId: string, envelope: GroupResponse, notifyWs = false): number {
    const seq = this.nextSeq++;
    this.v2Replies.set(requestId, { seq, envelope });
    if (notifyWs) {
      this.sendWsJson({ type: 'reply.available', requestId, seq });
    }
    return seq;
  }

  /**
   * Updates the v2 recipient roster returned by `GET /v2/recipients`.
   */
  setRecipients(generation: number, companions: CompanionManifestEntry[] = []): void {
    this.recipientsGeneration = generation;
    this.companions = [...companions];
  }

  /**
   * Stages an encrypted file transfer for `GET /v1/files` and `GET /v1/files/:id`.
   */
  addFile(entry: {
    manifest: FileManifest;
    ciphertext: Buffer;
    manifestHeaderB64u?: string;
    status?: StagedFileEntry['status'];
  }): void {
    this.files.set(entry.manifest.id, {
      manifest: entry.manifest,
      ciphertext: Buffer.from(entry.ciphertext),
      manifestHeaderB64u:
        entry.manifestHeaderB64u ?? Buffer.from(JSON.stringify(entry.manifest), 'utf8').toString('base64url'),
      status: entry.status ?? 'ready',
    });
  }

  /**
   * Stages the payload returned by `GET /v1/sender/credentials` (or `null` for 404).
   */
  setCredentialRecord(body: unknown | null): void {
    this.credentialRecord = body;
  }

  /**
   * Stages a signed screen template record for `GET /templates/:id`.
   */
  setTemplate(templateId: string, record: ScreenSignedTemplateRecord | string): void {
    const body = typeof record === 'string' ? record : canonJson(record as unknown as ScreenCanonValue);
    this.templates.set(templateId, body);
  }

  /**
   * Configures automatic v1 request decryption and reply staging via `this.device`.
   */
  autoReplyV1(
    responder: (
      req: RequestEnvelope,
      plaintext: any,
    ) => Promise<AnswerPayload | Record<string, unknown> | null> | AnswerPayload | Record<string, unknown> | null,
    options: { delayMs?: number; notifyWs?: boolean; senderSigPub?: string; overrides?: V1ReplyOverrides } = {},
  ): void {
    this.onRequest = async (env, { version }) => {
      if (version !== 1) return;
      const v1 = env as RequestEnvelope;
      const { parsed } = await this.device.decryptV1Request(v1, options.senderSigPub);
      const answer = await responder(v1, parsed);
      if (!answer || !parsed.replyPub) return;
      const reply = await this.device.signV1Reply(v1.requestId, parsed.replyPub, answer, options.overrides);
      const stage = () => this.setV1Reply(v1.requestId, reply, options.notifyWs ?? false);
      if (options.delayMs && options.delayMs > 0) {
        setTimeout(stage, options.delayMs).unref();
      } else {
        stage();
      }
    };
  }

  /**
   * Configures automatic v2 request decryption and reply staging via `this.device`.
   */
  autoReplyV2(
    responder: (
      req: GroupRequest,
      plaintext: any,
      raw: string,
    ) => Promise<AnswerPayload | Record<string, unknown> | null> | AnswerPayload | Record<string, unknown> | null,
    options: { delayMs?: number; notifyWs?: boolean; senderSigPub?: string; overrides?: V2ReplyOverrides } = {},
  ): void {
    this.onRequest = async (env, { version }) => {
      if (version !== 2) return;
      const v2 = env as GroupRequest;
      const { raw, parsed } = await this.device.decryptV2Request(v2, undefined, options.senderSigPub);
      const answer = await responder(v2, parsed, raw);
      if (!answer || !parsed.replyPub) return;
      const reply = await this.device.signV2Reply(v2, parsed.replyPub, answer, options.overrides);
      const stage = () => this.setV2Reply(v2.requestId, reply, options.notifyWs ?? false);
      if (options.delayMs && options.delayMs > 0) {
        setTimeout(stage, options.delayMs).unref();
      } else {
        stage();
      }
    };
  }

  /**
   * Broadcasts an unmasked RFC 6455 text frame to all connected WebSocket clients.
   */
  sendWsText(text: string): void {
    const frame = encodeWsTextFrame(text);
    this.wsTranscript.push({ kind: 'server_frame', opcode: 0x01, text, receivedAt: Date.now() });
    for (const socket of this.wsSockets) {
      if (!socket.destroyed) {
        socket.write(frame);
      }
    }
  }

  /**
   * Broadcasts a JSON payload over RFC 6455 text frame to all connected WebSocket clients.
   */
  sendWsJson(payload: unknown): void {
    this.sendWsText(JSON.stringify(payload));
  }

  /**
   * Sends an RFC 6455 close frame (e.g. `closeWs(4001, 'SENDER_REVOKED')`) and closes all WS clients.
   */
  closeWs(code = 1000, reason = ''): void {
    const frame = encodeWsCloseFrame(code, reason);
    this.wsTranscript.push({ kind: 'server_frame', opcode: 0x08, code, reason, receivedAt: Date.now() });
    for (const socket of Array.from(this.wsSockets)) {
      if (!socket.destroyed) {
        socket.end(frame);
      }
      this.wsSockets.delete(socket);
    }
  }

  /**
   * Verifies that none of `canaries` leaked anywhere across recorded HTTP URLs,
   * headers, raw bodies, or WebSocket upgrades/frames.
   */
  assertNoCanaryLeaked(canaries: readonly string[], context = 'HostileRelay wire transcript'): void {
    for (let i = 0; i < this.transcript.length; i += 1) {
      const entry = this.transcript[i];
      const prefix = `${context} [HTTP #${i} ${entry.method} ${entry.pathname}]`;
      assertNoCanaryLeaked(entry.url, canaries, `${prefix} url`);
      assertNoCanaryLeaked(JSON.stringify(entry.headers), canaries, `${prefix} headers`);
      assertNoCanaryLeaked(entry.rawBody, canaries, `${prefix} body`);
    }
    for (let i = 0; i < this.wsTranscript.length; i += 1) {
      const ev = this.wsTranscript[i];
      const prefix = `${context} [WS #${i} ${ev.kind}]`;
      if (ev.kind === 'upgrade') {
        assertNoCanaryLeaked(ev.url, canaries, `${prefix} url`);
        assertNoCanaryLeaked(JSON.stringify(ev.headers), canaries, `${prefix} headers`);
      } else if (ev.kind === 'client_frame') {
        assertNoCanaryLeaked(ev.payload, canaries, `${prefix} payload`);
      } else if (ev.kind === 'server_frame' && ev.text) {
        assertNoCanaryLeaked(ev.text, canaries, `${prefix} text`);
      }
    }
  }

  private async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks);
    const bodyText = rawBody.toString('utf8');
    const method = (req.method ?? 'GET').toUpperCase();
    const rawUrl = req.url ?? '/';
    const url = new URL(rawUrl, `http://127.0.0.1:${this._port || 80}`);

    this.transcript.push({
      method,
      url: rawUrl,
      pathname: url.pathname,
      search: url.search,
      headers: { ...req.headers },
      rawBody,
      bodyText,
      receivedAt: Date.now(),
    });

    const ctx: RouteContext = {
      req,
      res,
      url,
      pathname: url.pathname,
      method,
      headers: req.headers,
      rawBody,
      bodyText,
      relay: this,
      json: <T = any>() => JSON.parse(bodyText) as T,
      sendJson: (status, body, headers) => sendJsonResponse(res, status, body, headers),
      sendText: (status, text, headers = {}) => {
        res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', ...headers });
        res.end(text);
      },
      sendBytes: (status, bytes, headers = {}) => {
        res.writeHead(status, { 'Content-Type': 'application/octet-stream', ...headers });
        res.end(Buffer.from(bytes));
      },
      redirect: (status, location) => {
        res.writeHead(status, { Location: location });
        res.end();
      },
      pass: () => 'pass',
    };

    try {
      for (const route of this.routes) {
        if (route.method !== '*' && route.method !== method) continue;
        if (!matchesPath(route.matcher, url.pathname, url)) continue;
        const result = await route.handler(ctx);
        if (result !== 'pass' || res.writableEnded) {
          if (!res.writableEnded) res.end();
          return;
        }
      }

      await this.handleDefaultRoute(ctx);
    } catch (error) {
      if (!res.writableEnded) {
        sendJsonResponse(res, 500, {
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  }

  private async handleDefaultRoute(ctx: RouteContext): Promise<void> {
    const { method, pathname, url, res } = ctx;

    // GET /v1/health
    if (method === 'GET' && pathname === '/v1/health') {
      ctx.sendJson(200, { status: 'healthy', edgeTime: new Date().toISOString() });
      return;
    }

    // POST /v1/senders
    if (method === 'POST' && pathname === '/v1/senders') {
      const body = ctx.json<{ senderKeyId: string; senderPub?: string }>();
      this.registeredSenders.set(body.senderKeyId, {
        senderKeyId: body.senderKeyId,
        senderPub: body.senderPub,
        approved: 1,
      });
      ctx.sendJson(200, { status: 'registered', senderKeyId: body.senderKeyId });
      return;
    }

    // POST /v1/sender/status
    if (method === 'POST' && pathname === '/v1/sender/status') {
      const body = ctx.json<{ senderKeyId: string }>();
      const existing = this.registeredSenders.get(body.senderKeyId);
      ctx.sendJson(200, {
        sender: { senderKeyId: body.senderKeyId, approved: existing?.approved ?? 1 },
      });
      return;
    }

    // GET /v1/senders/:id
    if (method === 'GET' && pathname.startsWith('/v1/senders/')) {
      const id = decodeURIComponent(pathname.slice('/v1/senders/'.length));
      const existing = this.registeredSenders.get(id);
      ctx.sendJson(200, {
        sender: { senderKeyId: id, approved: existing?.approved ?? 1 },
      });
      return;
    }

    // GET /v1/senders
    if (method === 'GET' && pathname === '/v1/senders') {
      ctx.sendJson(200, {
        senders: Array.from(this.registeredSenders.values()).map((s) => ({
          senderKeyId: s.senderKeyId,
          approved: s.approved,
        })),
      });
      return;
    }

    // GET /v2/recipients
    if (method === 'GET' && pathname === '/v2/recipients') {
      ctx.sendJson(200, {
        v: 2,
        deviceId: this.device.deviceId,
        generation: this.recipientsGeneration,
        primary: {
          deviceId: this.device.deviceId,
          encPub: this.device.encPub,
          sigPub: this.device.sigPub,
        },
        companions: this.companions,
      });
      return;
    }

    // POST /v1/requests
    if (method === 'POST' && pathname === '/v1/requests') {
      const envelope = ctx.json<RequestEnvelope>();
      this.v1Requests.set(envelope.requestId, envelope);
      const seq = this.nextSeq++;
      if (this.onRequest) {
        await this.onRequest(envelope, { version: 1, relay: this });
      }
      ctx.sendJson(202, { requestId: envelope.requestId, seq });
      return;
    }

    // POST /v2/requests
    if (method === 'POST' && pathname === '/v2/requests') {
      const envelope = ctx.json<GroupRequest>();
      this.v2Requests.set(envelope.requestId, envelope);
      const seq = this.nextSeq++;
      if (this.onRequest) {
        await this.onRequest(envelope, { version: 2, relay: this });
      }
      ctx.sendJson(202, { requestId: envelope.requestId, seq });
      return;
    }

    // GET /v1/replies/:id
    if (method === 'GET' && pathname.startsWith('/v1/replies/')) {
      const id = decodeURIComponent(pathname.slice('/v1/replies/'.length));
      const afterSeq = Number(url.searchParams.get('afterSeq') ?? '0');
      const entry = this.v1Replies.get(id);
      if (!entry || entry.seq <= afterSeq) {
        res.writeHead(204);
        res.end();
        return;
      }
      ctx.sendJson(200, { ...entry.envelope, seq: entry.seq });
      return;
    }

    // GET /v2/replies/:id
    if (method === 'GET' && pathname.startsWith('/v2/replies/')) {
      const id = decodeURIComponent(pathname.slice('/v2/replies/'.length));
      const afterSeq = Number(url.searchParams.get('afterSeq') ?? '0');
      const entry = this.v2Replies.get(id);
      if (!entry || entry.seq <= afterSeq) {
        res.writeHead(204);
        res.end();
        return;
      }
      ctx.sendJson(200, { seq: entry.seq, envelope: entry.envelope });
      return;
    }

    // POST /v2/templates
    if (method === 'POST' && pathname === '/v2/templates') {
      if (!this.taAuthority) {
        this.taAuthority = await createTestTaAuthority();
      }
      const body = ctx.json<{ skeleton: ScreenSkeleton; mode?: 'auto' | 'strict' }>();
      const record = await this.taAuthority.signTemplateRecord(body.skeleton);
      this.setTemplate(record.templateId, record);
      ctx.sendJson(200, {
        status: 'certified',
        repaired: false,
        templateId: record.templateId,
        record,
        changes: [],
      });
      return;
    }

    // GET /templates/:id
    if (method === 'GET' && pathname.startsWith('/templates/')) {
      const templateId = decodeURIComponent(pathname.slice('/templates/'.length));
      const stored = this.templates.get(templateId);
      if (!stored) {
        ctx.sendJson(404, { error: 'Template not found', code: 'TEMPLATE_NOT_FOUND' });
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Cache-Control': 'public, max-age=31536000, immutable',
      });
      res.end(stored);
      return;
    }

    // PUT /v2/templates/:id or PUT /templates/:id
    if (method === 'PUT' && (pathname.startsWith('/v2/templates/') || pathname.startsWith('/templates/'))) {
      const prefix = pathname.startsWith('/v2/templates/') ? '/v2/templates/' : '/templates/';
      const templateId = decodeURIComponent(pathname.slice(prefix.length));
      const existed = this.templates.has(templateId);
      const parsed = ctx.json<ScreenSignedTemplateRecord>();
      this.setTemplate(templateId, parsed);
      ctx.sendJson(200, { status: existed ? 'refreshed' : 'restored' });
      return;
    }

    // GET /v1/files
    if (method === 'GET' && pathname === '/v1/files') {
      ctx.sendJson(200, {
        files: Array.from(this.files.values()).map((entry) => ({
          id: entry.manifest.id,
          status: entry.status,
          expiresAt: entry.manifest.expiresAt,
          size: entry.manifest.size,
        })),
      });
      return;
    }

    // POST /v1/files/:id/ack
    if (method === 'POST' && pathname.startsWith('/v1/files/') && pathname.endsWith('/ack')) {
      const id = decodeURIComponent(pathname.slice('/v1/files/'.length, -'/ack'.length));
      const entry = this.files.get(id);
      if (!entry) {
        ctx.sendJson(404, { error: 'File not found', code: 'FILE_NOT_FOUND' });
        return;
      }
      entry.status = 'delivered';
      ctx.sendJson(200, { status: 'delivered' });
      return;
    }

    // GET /v1/files/:id
    if (method === 'GET' && pathname.startsWith('/v1/files/')) {
      const id = decodeURIComponent(pathname.slice('/v1/files/'.length));
      const entry = this.files.get(id);
      if (!entry) {
        ctx.sendJson(404, { error: 'File not found', code: 'FILE_NOT_FOUND' });
        return;
      }
      ctx.sendBytes(200, entry.ciphertext, { 'X-File-Manifest': entry.manifestHeaderB64u });
      return;
    }

    // GET /v1/sender/credentials
    if (method === 'GET' && pathname === '/v1/sender/credentials') {
      if (this.credentialRecord === null) {
        ctx.sendJson(404, { code: 'SENDER_NOT_FOUND' });
        return;
      }
      ctx.sendJson(200, this.credentialRecord);
      return;
    }

    ctx.sendJson(404, { error: 'Not found' });
  }

  private async handleWsUpgrade(req: IncomingMessage, socket: Duplex): Promise<void> {
    const rawUrl = req.url ?? '/';
    const url = new URL(rawUrl, `http://127.0.0.1:${this._port || 80}`);

    this.wsTranscript.push({
      kind: 'upgrade',
      url: rawUrl,
      pathname: url.pathname,
      headers: { ...req.headers },
      receivedAt: Date.now(),
    });

    if (this.wsUpgradeOverride) {
      const handled = await this.wsUpgradeOverride(req, socket, this);
      if (handled) return;
    }

    if (url.pathname !== '/v2/sender/ws') {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }

    const key = req.headers['sec-websocket-key'];
    if (typeof key !== 'string' || !key) {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }

    const accept = createHash('sha1')
      .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
      .digest('base64');

    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );

    this.wsSockets.add(socket);
    const senderKeyId = String(req.headers['x-sender-key-id'] ?? '');
    const readyText = JSON.stringify({ type: 'ready', senderKeyId });
    this.wsTranscript.push({ kind: 'server_frame', opcode: 0x01, text: readyText, receivedAt: Date.now() });
    socket.write(encodeWsTextFrame(readyText));

    let pending: Buffer = Buffer.alloc(0);
    socket.on('data', (chunk: Buffer) => {
      pending = Buffer.concat([pending, chunk]);
      const { frames, rest } = decodeWsClientFrames(pending);
      pending = Buffer.from(rest);
      for (const frame of frames) {
        this.wsTranscript.push({
          kind: 'client_frame',
          opcode: frame.opcode,
          payload: frame.payload,
          ...(frame.opcode === 0x01 ? { text: frame.payload.toString('utf8') } : {}),
          receivedAt: Date.now(),
        });
        if (frame.opcode === 0x08) {
          socket.end(Buffer.from([0x88, 0x00]));
          this.wsSockets.delete(socket);
        } else if (frame.opcode === 0x09) {
          // Ping -> Pong
          socket.write(encodeWsFrame(0x0a, frame.payload));
        }
      }
    });

    const onEnd = () => {
      if (this.wsSockets.delete(socket)) {
        this.wsTranscript.push({ kind: 'close', receivedAt: Date.now() });
      }
    };
    socket.on('close', onEnd);
    socket.on('error', onEnd);
  }
}

// ---------------------------------------------------------------------------
// Isolated NOTIBUDDY_HOME Pairing Helper
// ---------------------------------------------------------------------------

export interface SetupPairedHomeOptions {
  relayUrl: string;
  device: TestDevice;
  protocol?: 1 | 2;
  minimumRecipientGeneration?: number;
  alias?: string;
  label?: string;
  token?: string;
  pairSecret?: string;
  parentDir?: string;
}

export interface PairedHomeFixture {
  homeDir: string;
  store: DestinationStore;
  record: DestinationRecord;
  signingKey: CryptoKey;
  alias: string;
  token: string;
  pairSecret: string;
  bundle: PairingBundle;
  cleanup: () => void;
}

/**
 * Creates an isolated temporary `NOTIBUDDY_HOME`, pairs a destination via
 * `DestinationStore.prepare()` (creating both sender signing key and `fileKey`),
 * and returns a cleanup callback.
 */
export async function setupPairedHome(options: SetupPairedHomeOptions): Promise<PairedHomeFixture> {
  const homeDir = fs.mkdtempSync(path.join(options.parentDir ?? os.tmpdir(), 'notibuddy-audit-home-'));
  if (process.platform !== 'win32') {
    fs.chmodSync(homeDir, 0o700);
  }

  const alias = options.alias ?? 'phone';
  const label = options.label ?? 'Security Test Sender';
  const token = options.token ?? makeDynamicToken();
  const pairSecret = options.pairSecret ?? toB64u(randomBytes(32));

  const bundle: PairingBundle = {
    v: 1,
    relay: options.relayUrl,
    token,
    pairSecret,
    device: options.device.deviceInfo,
    ...(options.protocol !== undefined ? { requestProtocol: options.protocol } : {}),
    ...(options.minimumRecipientGeneration !== undefined
      ? { minimumRecipientGeneration: options.minimumRecipientGeneration }
      : {}),
  };

  const store = new DestinationStore(homeDir);
  const { record, signingKey } = await store.prepare(alias, bundle, label);

  return {
    homeDir,
    store,
    record,
    signingKey,
    alias,
    token,
    pairSecret,
    bundle,
    cleanup() {
      fs.rmSync(homeDir, { recursive: true, force: true });
    },
  };
}
