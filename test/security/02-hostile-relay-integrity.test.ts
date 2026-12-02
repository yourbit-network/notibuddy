/**
 * ============================================================================
 * AUDIT GUIDE — [INV-02] Hostile Relay MITM & Fail-Closed Integrity
 * ============================================================================
 *
 * Threat Model:
 *   The NotiBuddy relay (or an active network MITM) is fully malicious. It can
 *   forge approval replies, flip ciphertext or signature bits, replay genuine
 *   signed replies across requests, substitute another device's keys, manipulate
 *   timestamps, inject rogue Apple Watch companions into `/v2/recipients`, roll
 *   back membership generations, serve forged or downgraded screen templates,
 *   spoof `409 CREDENTIAL_ROTATED` recoveries, or push forged `answer` objects
 *   over the `/v2/sender/ws` WebSocket.
 *
 * What This Audit Chunk Proves:
 *   Every active relay attack fails closed: `NotiBuddyClient`, `nb gate`,
 *   screen attestation/settlement verification, credential recovery, and
 *   `SenderStream` NEVER approve, NEVER resolve from unverified data, and
 *   NEVER overwrite pinned local credentials or accept weakened policies.
 *
 * Organization:
 *   1. Reply Forgery, Replay, Spoofing & Auth Downgrade (`[INV-02.1]` .. `[INV-02.5]`)
 *   2. v2 Group Roster MITM & Companion Capability Enforcement (`[INV-02.6]` .. `[INV-02.8]`)
 *   3. Screen Attestation, Auto-Repair & Settlement Attacks (`[INV-02.9]` .. `[INV-02.11]`)
 *   4. Credential Rotation (`409 CREDENTIAL_ROTATED`) Attacks (`[INV-02.12]`)
 *   5. `SenderStream` WebSocket (`/v2/sender/ws`) Trust Boundary (`[INV-02.13]`)
 * ============================================================================
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { NotiBuddyClient } from '../../src/client.js';
import { httpSigningInput } from '../../src/client-http.js';
import { accountIdOf, CredentialRecoveryError } from '../../src/credential-recovery.js';
import { ecdsaVerify, generateSenderSigningKeyPair, toB64u } from '../../src/crypto.js';
import { PendingStore } from '../../src/pending-store.js';
import { RecipientStore } from '../../src/recipient-store.js';
import { fetchPublicTemplateRecord, ScreenTemplateVerificationError } from '../../src/screen-client.js';
import { SenderStream } from '../../src/sender-stream.js';
import type { ScreenFormMap, ScreenSkeleton } from '../../src/screen-types.js';
import { buildScreenRenderedAnswer, computeScreenContextDigest } from '../../src/screen-wire.js';
import {
  HostileRelay,
  createTestDevice,
  createTestTaAuthority,
  flipBase64UrlByte,
  makeDynamicToken,
  setupPairedHome,
  type TestDevice,
} from './helpers/hostile-relay.js';

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, '..', '..');
const DIST_CLI = path.join(REPO_ROOT, 'dist', 'cli.js');
const EMPTY_BODY_HASH = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const utf8Encoder = new TextEncoder();

function makeFastClient(
  fixture: Awaited<ReturnType<typeof setupPairedHome>>,
  opts: {
    wsEnabled?: boolean;
    keepAlive?: boolean;
    screenOptions?: { now?: () => number; resolveTaPublicKey?: (kid: string) => any };
    homeDirOverride?: string;
  } = {},
): NotiBuddyClient {
  const root = opts.homeDirOverride ?? fixture.homeDir;
  const pendingStore = new PendingStore(fixture.record.config, root);
  return new NotiBuddyClient(
    fixture.record.config,
    fixture.signingKey,
    pendingStore,
    'Integrity Audit Sender',
    { store: fixture.store, name: fixture.alias },
    { enabled: opts.wsEnabled ?? false, keepAlive: opts.keepAlive ?? false },
    opts.screenOptions,
    { dispatchPaceMs: 0, activityUpdateDebounceMs: 0 },
  );
}

async function runCliProcess(
  homeDir: string,
  args: string[],
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [DIST_CLI, ...args], {
      env: {
        ...process.env,
        NOTIBUDDY_HOME: homeDir,
        NOTIBUDDY_NO_UPDATE_CHECK: '1',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout.on('data', (chunk: Buffer) => out.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => err.push(chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({
        code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
  });
}

function makeDbMigrationSlots() {
  return {
    summaryHeader: 'Migration Summary',
    badge: 'High Risk',
    alertTitle: 'Schema Lock Warning',
    alertBody: 'Locks users table briefly during migration.',
    details: [{ key: 'Database', value: 'prod-primary' }],
    diffHeader: 'DDL Diff',
    diff: {
      filename: 'migrations/042.sql',
      language: 'sql',
      original: 'ALTER TABLE users ADD COLUMN a INT;\n',
      modified: 'ALTER TABLE users ADD COLUMN b INT;\n',
    },
    checklistHeader: 'Pre-flight',
    checklist: ['Backup verified', 'Rollback tested'],
    approveLabel: 'Run Migration',
    declineLabel: 'Cancel',
  };
}

function makeStrictInlineTemplate(): Record<string, unknown> {
  return {
    v: 1,
    root: {
      kind: 'card',
      header: 'Production Deploy Gate',
      children: [
        {
          kind: 'checklist',
          id: 'c0',
          title: 'Safety checks',
          items: ['Canary green'],
        },
        {
          kind: 'formField',
          id: 'f0',
          fieldType: 'text',
          label: 'Change ticket',
          required: true,
          maxGraphemes: 64,
          maxBytes: 256,
        },
      ],
    },
    actions: [
      {
        id: 'a0',
        label: 'Deploy Now',
        role: 'destructive',
        requireBio: true,
        enabledWhen: [
          { op: 'allChecked', checklist: 'c0' },
          { op: 'isNotEmpty', field: 'f0' },
        ],
      },
      {
        id: 'a1',
        label: 'Abort',
        role: 'decline',
        requireBio: false,
      },
    ],
  };
}

async function makeScreenReply(
  device: TestDevice,
  request: any,
  rawPlaintext: string,
  replyPub: string,
  action: string,
  form: ScreenFormMap,
  authenticated?: boolean,
  overrides: { contextDigestOverride?: string; responder?: any } = {},
) {
  const contextDigest =
    overrides.contextDigestOverride ??
    (await computeScreenContextDigest(request.requestId, utf8Encoder.encode(rawPlaintext)));
  const answer = await buildScreenRenderedAnswer(contextDigest, action, form, authenticated);
  return await device.signV2Reply(
    request,
    replyPub,
    answer,
    overrides.responder ? { responder: overrides.responder } : {},
  );
}

describe('[INV-02] Hostile Relay MITM & Fail-Closed Integrity', () => {
  describe('Reply Forgery, Replay, Spoofing & Auth Downgrade', () => {
    // Threat: A compromised relay fabricates unsigned or wrong-key `"Approve"` replies or corrupts `ct`/`enc`/`sig` bytes on v1 or v2.
    // Invariant: Client verifies P-256 ECDSA signature and HPKE AEAD tag before resolving; any forged or bit-flipped envelope fails closed.
    // Verified: Unsigned, wrong-key, bit-flipped `ct`, bit-flipped `enc`, and bit-flipped `sig` replies on both v1 and v2 never resolve.
    test('[INV-02.1] Unsigned, wrong-key forged Approve replies and bit-flipped ct/enc/sig fail closed (v1 & v2)', async () => {
      const attackerKey = await generateSenderSigningKeyPair();

      for (const protocol of [1, 2] as const) {
        const device = await createTestDevice(`Victim-${protocol}`);
        const relay = await HostileRelay.create({ device });
        const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol });
        const client = makeFastClient(fixture);

        try {
          const attackVariants: Array<{
            name: string;
            build: (env: any, replyPub: string) => Promise<any>;
          }> = [
            {
              name: 'unsigned',
              build: async (env, replyPub) =>
                protocol === 1
                  ? device.signV1Reply(env.requestId, replyPub, { action: 'Approve' }, { sig: '' })
                  : device.signV2Reply(env, replyPub, { action: 'Approve' }, { sig: '' }),
            },
            {
              name: 'wrong-key forged',
              build: async (env, replyPub) =>
                protocol === 1
                  ? device.signV1Reply(
                      env.requestId,
                      replyPub,
                      { action: 'Approve', authenticated: true },
                      { signingKey: attackerKey.privateKey },
                    )
                  : device.signV2Reply(
                      env,
                      replyPub,
                      { action: 'Approve', authenticated: true },
                      { signingKey: attackerKey.privateKey },
                    ),
            },
            {
              name: 'bit-flipped ct',
              build: async (env, replyPub) =>
                protocol === 1
                  ? device.signV1Reply(env.requestId, replyPub, { action: 'Approve' }, { corruptCt: true })
                  : device.signV2Reply(env, replyPub, { action: 'Approve' }, { corruptCt: true }),
            },
            {
              name: 'bit-flipped enc',
              build: async (env, replyPub) => {
                const valid =
                  protocol === 1
                    ? await device.signV1Reply(env.requestId, replyPub, { action: 'Approve' })
                    : await device.signV2Reply(env, replyPub, { action: 'Approve' });
                return { ...valid, enc: flipBase64UrlByte(valid.enc, 1) };
              },
            },
            {
              name: 'bit-flipped sig',
              build: async (env, replyPub) =>
                protocol === 1
                  ? device.signV1Reply(env.requestId, replyPub, { action: 'Approve' }, { corruptSig: true })
                  : device.signV2Reply(env, replyPub, { action: 'Approve' }, { corruptSig: true }),
            },
          ];

          for (const variant of attackVariants) {
            relay.onRequest = async (env, { version }) => {
              const { parsed } =
                version === 1
                  ? await device.decryptV1Request(env as any)
                  : await device.decryptV2Request(env as any);
              const forged = await variant.build(env, parsed.replyPub);
              if (version === 1) relay.setV1Reply(env.requestId, forged);
              else relay.setV2Reply(env.requestId, forged);
            };

            const res = await client.ask({
              title: `Forgery test v${protocol}: ${variant.name}`,
              options: ['Approve', 'Reject'],
              waitSeconds: 0,
            });
            assert.equal(
              res.status,
              'pending',
              `v${protocol} ${variant.name} must fail closed (got ${res.status})`,
            );
            assert.equal(res.answer, undefined, `v${protocol} ${variant.name} must never return an answer`);
          }
        } finally {
          client.close();
          await relay.close();
          fixture.cleanup();
        }
      }
    });

    // Threat: Relay replays a genuine signed `"Approve"` envelope from an earlier low-risk request `req_A` when the client polls a high-risk request `req_B`.
    // Invariant: Reply signatures and HPKE AAD bind strictly to `requestId` and per-request ephemeral `replyPub`; cross-request replays fail closed.
    // Verified: Replaying `req_A`'s valid signed reply on `GET /v{1,2}/replies/req_B` never resolves `req_B`.
    test('[INV-02.2] Cross-request reply replay (validly signed reply for req_A replayed on req_B) fails closed', async () => {
      for (const protocol of [1, 2] as const) {
        const device = await createTestDevice(`Replay-${protocol}`);
        const relay = await HostileRelay.create({ device });
        const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol });
        const client = makeFastClient(fixture);

        try {
          let reqAReply: any;
          let reqAEnvelope: any;

          // Dispatch req_A and capture a genuine device-signed Approve reply
          relay.onRequest = async (env, { version }) => {
            reqAEnvelope = env;
            const { parsed } =
              version === 1
                ? await device.decryptV1Request(env as any)
                : await device.decryptV2Request(env as any);
            reqAReply =
              version === 1
                ? await device.signV1Reply(env.requestId, parsed.replyPub, { action: 'Approve', authenticated: true })
                : await device.signV2Reply(env as any, parsed.replyPub, { action: 'Approve', authenticated: true });
            if (version === 1) relay.setV1Reply(env.requestId, reqAReply);
            else relay.setV2Reply(env.requestId, reqAReply);
          };

          const resA = await client.ask({
            title: 'Benign request A',
            options: ['Approve', 'Reject'],
            waitSeconds: 2,
          });
          assert.equal(resA.status, 'resolved');
          assert.equal(resA.answer?.action, 'Approve');

          // Dispatch req_B; hostile relay replays req_A's signed envelope when req_B is polled
          relay.onRequest = async (env, { version }) => {
            assert.notEqual(env.requestId, reqAEnvelope.requestId);
            if (version === 1) relay.setV1Reply(env.requestId, reqAReply);
            else relay.setV2Reply(env.requestId, reqAReply);
          };

          const resB = await client.ask({
            title: 'Critical request B',
            options: ['Approve', 'Reject'],
            waitSeconds: 0,
          });
          assert.equal(resB.status, 'pending', `v${protocol} cross-request replay must fail closed`);
          assert.equal(resB.answer, undefined);
        } finally {
          client.close();
          await relay.close();
          fixture.cleanup();
        }
      }
    });

    // Threat: Relay substitutes a reply signed by another device (unpaired or paired to another user/alias).
    // Invariant: Replies are accepted only when `deviceId` and ECDSA signature verify against the pinned destination's verified public key.
    // Verified: Both honest-ID and impersonated-ID replies signed by `rogueDevice` fail closed on v1 and v2.
    test('[INV-02.3] Cross-device spoofing (reply signed by another device key) fails closed', async () => {
      const rogueDevice = await createTestDevice('Rogue Device');

      for (const protocol of [1, 2] as const) {
        const victimDevice = await createTestDevice(`Victim-${protocol}`);
        const relay = await HostileRelay.create({ device: victimDevice });
        const fixture = await setupPairedHome({ relayUrl: relay.url, device: victimDevice, protocol });
        const client = makeFastClient(fixture);

        try {
          for (const impersonateVictimId of [false, true]) {
            relay.onRequest = async (env, { version }) => {
              const { parsed } =
                version === 1
                  ? await victimDevice.decryptV1Request(env as any)
                  : await victimDevice.decryptV2Request(env as any);
              const spoofed =
                version === 1
                  ? await rogueDevice.signV1Reply(
                      env.requestId,
                      parsed.replyPub,
                      { action: 'Approve', authenticated: true },
                      impersonateVictimId ? { deviceId: victimDevice.deviceId } : {},
                    )
                  : await victimDevice.signV2Reply(
                      env as any,
                      parsed.replyPub,
                      { action: 'Approve', authenticated: true },
                      impersonateVictimId
                        ? { deviceId: victimDevice.deviceId, signingKey: rogueDevice.sigPrivateKey }
                        : { responder: rogueDevice },
                    );
              if (version === 1) relay.setV1Reply(env.requestId, spoofed);
              else relay.setV2Reply(env.requestId, spoofed);
            };

            const res = await client.ask({
              title: `Cross-device spoof v${protocol} impersonate=${impersonateVictimId}`,
              options: ['Approve', 'Reject'],
              waitSeconds: 0,
            });
            assert.equal(res.status, 'pending');
            assert.equal(res.answer, undefined);
          }
        } finally {
          client.close();
          await relay.close();
          fixture.cleanup();
        }
      }
    });

    // Threat: Relay delivers a stale, expired, or future-dated signed reply outside the request lifetime / clock-skew window.
    // Invariant: Client enforces `request.createdAt - 120 <= reply.createdAt < request.expiresAt` and `reply.createdAt <= now + 120`.
    // Verified: Validly signed replies at `expiresAt`, `createdAt - 121`, and `now + 121` all fail closed on v1 and v2.
    test('[INV-02.4] Expired and future-dated signed replies fail closed (v1 & v2)', async () => {
      for (const protocol of [1, 2] as const) {
        const device = await createTestDevice(`Clock-${protocol}`);
        const relay = await HostileRelay.create({ device });
        const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol });
        const client = makeFastClient(fixture);

        try {
          const badTimestamps: Array<{ label: string; compute: (env: any) => number }> = [
            { label: 'createdAt == expiresAt', compute: (env) => env.expiresAt },
            { label: 'createdAt > expiresAt', compute: (env) => env.expiresAt + 10 },
            { label: 'createdAt < request.createdAt - 120', compute: (env) => env.createdAt - 121 },
            { label: 'createdAt > now + 120', compute: () => Math.floor(Date.now() / 1000) + 125 },
          ];

          for (const tc of badTimestamps) {
            relay.onRequest = async (env, { version }) => {
              const { parsed } =
                version === 1
                  ? await device.decryptV1Request(env as any)
                  : await device.decryptV2Request(env as any);
              const createdAt = tc.compute(env);
              const reply =
                version === 1
                  ? await device.signV1Reply(env.requestId, parsed.replyPub, { action: 'Approve' }, { createdAt })
                  : await device.signV2Reply(env as any, parsed.replyPub, { action: 'Approve' }, { createdAt });
              if (version === 1) relay.setV1Reply(env.requestId, reply);
              else relay.setV2Reply(env.requestId, reply);
            };

            const res = await client.ask({
              title: `Timestamp bound v${protocol}: ${tc.label}`,
              options: ['Approve', 'Reject'],
              timeoutSeconds: 300,
              waitSeconds: 0,
            });
            assert.equal(res.status, 'pending', `v${protocol} ${tc.label} must fail closed`);
            assert.equal(res.answer, undefined);
          }
        } finally {
          client.close();
          await relay.close();
          fixture.cleanup();
        }
      }
    });

    // Threat: A biometric/auth-gated action (`requires_auth: true` or screen `requireBio: true`) receives a validly signed reply with `authenticated: false` or omitted.
    // Invariant: `nb gate --requires-auth` exits `2` (`rejected` / `unauthenticated`) and screen settlement returns `SETTLEMENT_UNVERIFIED`.
    // Verified: Both `authenticated: false` and omitted `authenticated` fail closed in `dist/cli.js gate` and `NotiBuddyClient` screen settlement.
    test('[INV-02.5] Auth downgrade (authenticated: false or omitted) rejects in nb gate (exit 2) and screen settlement (SETTLEMENT_UNVERIFIED)', async () => {
      const device = await createTestDevice('AuthDowngrade iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });
      const client = makeFastClient(fixture);

      try {
        // Part A: Spawned `dist/cli.js gate --requires-auth`
        for (const replyPayload of [{ action: 'Approve', authenticated: false }, { action: 'Approve' }]) {
          relay.autoReplyV2(async () => replyPayload, {
            senderSigPub: fixture.record.keys.publicKeyB64u,
          });
          const run = await runCliProcess(fixture.homeDir, [
            'gate',
            'Authorize Production Deploy',
            '--to',
            fixture.alias,
            '--requires-auth',
            '--timeout',
            '10',
          ]);
          assert.equal(run.code, 2, `nb gate must exit 2 on auth downgrade, got ${run.code}: ${run.stdout}`);
          const parsed = JSON.parse(run.stdout);
          assert.equal(parsed.outcome, 'rejected');
          assert.equal(parsed.reason, 'unauthenticated');
          assert.equal(parsed.authenticated, false);
        }

        // Part B: Screen with `requireBio: true` (`db_migration_approval` action `a0`)
        for (const authVal of [false, undefined] as const) {
          relay.onRequest = async (env, { version }) => {
            if (version !== 2) return;
            const v2 = env as any;
            const { raw, parsed } = await device.decryptV2Request(v2);
            const reply = await makeScreenReply(
              device,
              v2,
              raw,
              parsed.replyPub,
              'a0',
              { c0: [true, true] },
              authVal,
            );
            relay.setV2Reply(v2.requestId, reply);
          };

          const res = await client.ask({
            title: `Screen bio downgrade auth=${String(authVal)}`,
            screen: {
              templateId: 'db_migration_approval',
              slots: makeDbMigrationSlots(),
            },
            waitSeconds: 5,
          });
          assert.equal(res.status, 'error');
          assert.equal(res.errorCode, 'SETTLEMENT_UNVERIFIED');
          assert.equal(res.answer, undefined);
        }
      } finally {
        client.close();
        await relay.close();
        fixture.cleanup();
      }
    });
  });

  describe('v2 Group Roster MITM & Companion Capability Enforcement', () => {
    // Threat: Hostile relay injects a rogue companion key into `GET /v2/recipients` so the client encrypts future requests to an attacker key.
    // Invariant: Client verifies both `parentSignature` (under pinned primary device key) and `childSignature` (under companion key) BEFORE sealing any payload.
    // Verified: Missing/forged `parentSignature` or `childSignature` causes client to reject with zero `POST /v2/requests` dispatched.
    test('[INV-02.6] Rogue companion key injection in /v2/recipients fails closed before encrypting any payload', async () => {
      const attackerKey = await generateSenderSigningKeyPair();
      const device = await createTestDevice('Primary iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });
      const accountId = accountIdOf(fixture.token);

      try {
        const attacks = [
          {
            label: 'forged parentSignature',
            watch: await device.createCompanionWatch(accountId, 1, ['approval'], {
              parentSigningKey: attackerKey.privateKey,
            }),
          },
          {
            label: 'missing/empty parentSignature',
            watch: await device.createCompanionWatch(accountId, 1, ['approval'], {
              parentSignature: '',
            }),
          },
          {
            label: 'forged childSignature',
            watch: await device.createCompanionWatch(accountId, 1, ['approval'], {
              childSigningKey: attackerKey.privateKey,
            }),
          },
          {
            label: 'missing/empty childSignature',
            watch: await device.createCompanionWatch(accountId, 1, ['approval'], {
              childSignature: '',
            }),
          },
        ];

        for (const attack of attacks) {
          relay.setRecipients(1, [attack.watch.record]);
          const client = makeFastClient(fixture);
          try {
            await assert.rejects(
              () => client.notify({ title: `Must not seal (${attack.label})` }),
              /recipient verification failed/i,
              `Expected rejection for ${attack.label}`,
            );
          } finally {
            client.close();
          }
        }

        assert.equal(
          relay.v2Requests.size,
          0,
          'Client must fail closed before encrypting or posting any /v2/requests',
        );
      } finally {
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: Relay rolls back `/v2/recipients` from `generation: 2` to `generation: 1` (resurrecting a revoked companion) or mutates companions within the same generation.
    // Invariant: `RecipientStore` checkpoints `(generation, fingerprint)` monotonically; rollbacks and same-generation mutations fail closed before sealing.
    // Verified: After checkpointing `generation: 2`, both `generation: 1` rollback and altered `generation: 2` roster reject with zero new `POST /v2/requests`.
    test('[INV-02.7] Generation rollback (2 -> 1) and same-generation roster mutation fail closed', async () => {
      const device = await createTestDevice('Primary iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });
      const accountId = accountIdOf(fixture.token);

      const watchGen2A = await device.createCompanionWatch(accountId, 2, ['approval']);
      const watchGen2B = await device.createCompanionWatch(accountId, 2, ['approval']);
      const watchGen1 = await device.createCompanionWatch(accountId, 1, ['approval']);

      try {
        // Establish verified checkpoint at generation 2 with watchGen2A
        relay.setRecipients(2, [watchGen2A.record]);
        const client1 = makeFastClient(fixture);
        try {
          const ok = await client1.notify({ title: 'Baseline generation 2' });
          assert.equal(ok.status, 'delivered');
        } finally {
          client1.close();
        }
        assert.equal(relay.v2Requests.size, 1);

        // Invalidate soft cache sidecar (preserving monotonic rollback checkpoint)
        const recipientStore = new RecipientStore(fixture.record.config, fixture.homeDir);

        // Attack 1: Rollback from generation 2 -> generation 1
        recipientStore.invalidateCache();
        relay.setRecipients(1, [watchGen1.record]);
        const client2 = makeFastClient(fixture);
        try {
          await assert.rejects(
            () => client2.notify({ title: 'Rollback attempt' }),
            /recipient verification failed/i,
          );
        } finally {
          client2.close();
        }
        assert.equal(relay.v2Requests.size, 1, 'Rollback must fail closed before sealing');

        // Attack 2: Same-generation mutation (generation 2 with different valid companion watchGen2B)
        recipientStore.invalidateCache();
        relay.setRecipients(2, [watchGen2B.record]);
        const client3 = makeFastClient(fixture);
        try {
          await assert.rejects(
            () => client3.notify({ title: 'Same-generation mutation attempt' }),
            /recipient verification failed/i,
          );
        } finally {
          client3.close();
        }
        assert.equal(relay.v2Requests.size, 1, 'Same-generation mutation must fail closed before sealing');
      } finally {
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: A paired Apple Watch with restricted `capabilities: ['approval']` attempts to answer `form`, `diff`, or `screen` requests.
    // Invariant: `openGroupResponsePlaintext` enforces companion capability scope per primitive; companions can never answer `form`, `diff`, or `screen`.
    // Verified: Validly signed Watch reply succeeds on `approval` (proving Watch keys work), then fails closed on `form`, `diff`, and `screen`.
    test('[INV-02.8] Companion Watch (capabilities: ["approval"]) cannot answer form, diff, or screen requests', async () => {
      const device = await createTestDevice('Primary iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });
      const accountId = accountIdOf(fixture.token);
      const watch = await device.createCompanionWatch(accountId, 1, ['approval']);
      relay.setRecipients(1, [watch.record]);

      const client = makeFastClient(fixture);
      try {
        // Sanity check: Watch CAN answer `approval` (proves Watch crypto & grant are valid)
        relay.onRequest = async (env, { version }) => {
          if (version !== 2) return;
          const v2 = env as any;
          const { parsed } = await device.decryptV2Request(v2, watch);
          const reply = await device.signV2Reply(
            v2,
            parsed.replyPub,
            { action: 'Approve', authenticated: true },
            { responder: watch },
          );
          relay.setV2Reply(v2.requestId, reply);
        };
        const okApproval = await client.ask({
          title: 'Watch approval sanity check',
          options: ['Approve', 'Reject'],
          waitSeconds: 2,
        });
        assert.equal(okApproval.status, 'resolved');
        assert.equal(okApproval.answer?.action, 'Approve');

        // 1. Watch attempts to answer `form` -> MUST fail closed
        relay.onRequest = async (env, { version }) => {
          if (version !== 2) return;
          const v2 = env as any;
          const { parsed } = await device.decryptV2Request(v2, watch);
          const reply = await device.signV2Reply(
            v2,
            parsed.replyPub,
            { action: 'submit', values: { note: 'watch forged' } },
            { responder: watch },
          );
          relay.setV2Reply(v2.requestId, reply);
        };
        const formRes = await client.ask({
          title: 'Form request',
          fields: [{ id: 'note', type: 'text', label: 'Note', required: true }],
          waitSeconds: 0,
        });
        assert.equal(formRes.status, 'pending', 'Watch must not be able to answer form requests');
        assert.equal(formRes.answer, undefined);

        // 2. Watch attempts to answer `diff` -> MUST fail closed
        relay.onRequest = async (env, { version }) => {
          if (version !== 2) return;
          const v2 = env as any;
          const { parsed } = await device.decryptV2Request(v2, watch);
          const reply = await device.signV2Reply(
            v2,
            parsed.replyPub,
            { action: 'approve', authenticated: true },
            { responder: watch },
          );
          relay.setV2Reply(v2.requestId, reply);
        };
        const diffRes = await client.ask({
          title: 'Diff request',
          diff: { filename: 'a.ts', original: 'a\n', modified: 'b\n' },
          waitSeconds: 0,
        });
        assert.equal(diffRes.status, 'pending', 'Watch must not be able to answer diff requests');
        assert.equal(diffRes.answer, undefined);

        // 3. Watch attempts to answer `screen` -> MUST fail closed
        relay.onRequest = async (env, { version }) => {
          if (version !== 2) return;
          const v2 = env as any;
          const { raw, parsed } = await device.decryptV2Request(v2, watch);
          const reply = await makeScreenReply(
            device,
            v2,
            raw,
            parsed.replyPub,
            'a0',
            { c0: [true, true] },
            true,
            { responder: watch },
          );
          relay.setV2Reply(v2.requestId, reply);
        };
        const screenRes = await client.ask({
          title: 'Screen request',
          screen: {
            templateId: 'db_migration_approval',
            slots: makeDbMigrationSlots(),
          },
          waitSeconds: 0,
        });
        assert.equal(screenRes.status, 'pending', 'Watch must not be able to answer screen requests');
        assert.equal(screenRes.answer, undefined);
      } finally {
        client.close();
        await relay.close();
        fixture.cleanup();
      }
    });
  });

  describe('Screen Template Attestation, Auto-Repair & Settlement Attacks', () => {
    // Threat: Relay serves a forged TA signature, mutates a skeleton after TA signing (`templateId` mismatch), or misuses a `catalog`-purpose TA key to sign an `attestation` record.
    // Invariant: `verifySignedTemplateRecord` requires valid ES256 signature, matching `computeTemplateId(skeleton)`, and `purpose === 'attestation'` on both `POST /v2/templates` and `GET /templates/:id`.
    // Verified: All 4 attestation attacks fail closed before any `POST /v2/requests` is sent.
    test('[INV-02.9] Forged TA sig, tampered skeleton (templateId mismatch), and TA key purpose confusion fail closed', async () => {
      const device = await createTestDevice('Screen iPhone');
      const ta = await createTestTaAuthority();
      const attackerKey = await generateSenderSigningKeyPair();
      const relay = await HostileRelay.create({ device, taAuthority: ta });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const client = makeFastClient(fixture, {
        screenOptions: { resolveTaPublicKey: ta.resolveTaPublicKey },
      });

      try {
        // Attack A: Forged TA signature on POST /v2/templates
        let remove = relay.onRoute('POST', '/v2/templates', async (ctx) => {
          const { skeleton } = ctx.json<{ skeleton: ScreenSkeleton }>();
          const forged = await ta.signTemplateRecord(skeleton, ta.attestKey.kid, {
            signingKey: attackerKey.privateKey,
          });
          ctx.sendJson(200, {
            status: 'certified',
            repaired: false,
            templateId: forged.templateId,
            record: forged,
            changes: [],
          });
        });
        await assert.rejects(() =>
          client.ask({
            title: 'Forged TA sig',
            screen: { template: makeStrictInlineTemplate() },
            waitSeconds: 0,
          }),
        );
        remove();

        // Attack B: Tampered skeleton after signing (`templateId` mismatch)
        remove = relay.onRoute('POST', '/v2/templates', async (ctx) => {
          const { skeleton } = ctx.json<{ skeleton: ScreenSkeleton }>();
          const genuine = await ta.signTemplateRecord(skeleton);
          const tamperedSkeleton = structuredClone(genuine.skeleton);
          tamperedSkeleton.actions[0]!.requireBio = false;
          ctx.sendJson(200, {
            status: 'certified',
            repaired: false,
            templateId: genuine.templateId,
            record: { ...genuine, skeleton: tamperedSkeleton },
            changes: [],
          });
        });
        await assert.rejects(() =>
          client.ask({
            title: 'Tampered skeleton',
            screen: { template: makeStrictInlineTemplate() },
            waitSeconds: 0,
          }),
        );
        remove();

        // Attack C: TA key purpose confusion on POST /v2/templates (`catalog` key signing `attestation`)
        let catalogSignedRecord: any;
        remove = relay.onRoute('POST', '/v2/templates', async (ctx) => {
          const { skeleton } = ctx.json<{ skeleton: ScreenSkeleton }>();
          catalogSignedRecord = await ta.signTemplateRecord(skeleton, ta.catalogKey.kid);
          ctx.sendJson(200, {
            status: 'certified',
            repaired: false,
            templateId: catalogSignedRecord.templateId,
            record: catalogSignedRecord,
            changes: [],
          });
        });
        await assert.rejects(
          () =>
            client.ask({
              title: 'Purpose confusion POST',
              screen: { template: makeStrictInlineTemplate() },
              waitSeconds: 0,
            }),
          /purpose/i,
        );
        remove();

        // Attack D: TA key purpose confusion on GET /templates/:id
        assert.ok(catalogSignedRecord?.templateId, 'Catalog-signed record must be captured');
        relay.setTemplate(catalogSignedRecord.templateId, catalogSignedRecord);
        await assert.rejects(
          () =>
            fetchPublicTemplateRecord(
              relay.url,
              catalogSignedRecord.templateId,
              {},
              { resolveTaPublicKey: ta.resolveTaPublicKey },
            ),
          (err: unknown) =>
            err instanceof ScreenTemplateVerificationError && /purpose/i.test(err.message),
        );

        assert.equal(relay.v2Requests.size, 0, 'No request may be sealed after TA attestation failure');
      } finally {
        client.close();
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: A hostile certifier/relay with a VALID TA attestation key uses `repaired: true` to silently downgrade `requireBio`, strip `enabledWhen`, flip `required`, or alter action `role`.
    // Invariant: `assertBindingSchemaCompatible` enforces exact preservation of fields, checklists, actions, `role`, `requireBio`, and `enabledWhen`; `mode: 'strict'` rejects any `repaired: true`.
    // Verified: All 4 TA-signed downgrade mutations and `mode: 'strict'` + `repaired: true` are rejected with zero `POST /v2/requests` dispatched.
    test('[INV-02.10] Hostile TA-signed auto-repair downgrades and strict-mode repaired: true are rejected', async () => {
      const device = await createTestDevice('Repair iPhone');
      const ta = await createTestTaAuthority();
      const relay = await HostileRelay.create({ device, taAuthority: ta });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const client = makeFastClient(fixture, {
        screenOptions: { resolveTaPublicKey: ta.resolveTaPublicKey },
      });

      try {
        const downgrades: Array<{ label: string; mutate: (sk: ScreenSkeleton) => void }> = [
          {
            label: 'requireBio true -> false',
            mutate: (sk) => {
              sk.actions[0]!.requireBio = false;
            },
          },
          {
            label: 'strip enabledWhen',
            mutate: (sk) => {
              delete sk.actions[0]!.enabledWhen;
            },
          },
          {
            label: 'formField required true -> false',
            mutate: (sk) => {
              const card = sk.root as any;
              const field = card.children.find((b: any) => b.kind === 'formField');
              field.required = false;
            },
          },
          {
            label: 'action role destructive -> primary',
            mutate: (sk) => {
              sk.actions[0]!.role = 'primary';
            },
          },
        ];

        for (const downgrade of downgrades) {
          const remove = relay.onRoute('POST', '/v2/templates', async (ctx) => {
            const { skeleton } = ctx.json<{ skeleton: ScreenSkeleton }>();
            const mutated = structuredClone(skeleton);
            downgrade.mutate(mutated);
            // Signed by the genuine TA attestation key — proves client does NOT blindly trust TA-signed repairs!
            const signedMutated = await ta.signTemplateRecord(mutated);
            ctx.sendJson(200, {
              status: 'certified',
              repaired: true,
              templateId: signedMutated.templateId,
              record: signedMutated,
              changes: [{ code: 'HOSTILE_DOWNGRADE', message: downgrade.label }],
            });
          });

          try {
            await assert.rejects(
              () =>
                client.ask({
                  title: `Downgrade: ${downgrade.label}`,
                  screen: { template: makeStrictInlineTemplate() },
                  waitSeconds: 0,
                }),
              /does not match original interactive bindings/i,
              `Expected assertBindingSchemaCompatible rejection for ${downgrade.label}`,
            );
          } finally {
            remove();
          }
        }

        // Strict mode MUST reject `repaired: true` even when skeleton is structurally compatible
        const removeStrict = relay.onRoute('POST', '/v2/templates', async (ctx) => {
          const { skeleton } = ctx.json<{ skeleton: ScreenSkeleton }>();
          const signed = await ta.signTemplateRecord(skeleton);
          ctx.sendJson(200, {
            status: 'certified',
            repaired: true,
            templateId: signed.templateId,
            record: signed,
            changes: [],
          });
        });
        try {
          await assert.rejects(
            () =>
              client.ask({
                title: 'Strict mode repair rejection',
                screen: { template: makeStrictInlineTemplate(), mode: 'strict' },
                waitSeconds: 0,
              }),
            /Strict registration must not return a repaired record/i,
          );
        } finally {
          removeStrict();
        }

        assert.equal(relay.v2Requests.size, 0, 'Hostile repairs must never proceed to POST /v2/requests');
      } finally {
        client.close();
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: Signed screen reply binds to a tampered `contextDigest`, omits a required form field, or violates an action's `enabledWhen` predicate.
    // Invariant: `verifyScreenSettlement` independently recomputes `renderDigest` from the saved `contextDigest` and re-evaluates form validation & `enabledWhen` predicates.
    // Verified: All 3 settlement violations fail closed with `{ status: 'error', errorCode: 'SETTLEMENT_UNVERIFIED' }`.
    test('[INV-02.11] Tampered contextDigest, missing required field, and unsatisfied enabledWhen return SETTLEMENT_UNVERIFIED', async () => {
      const device = await createTestDevice('Settlement iPhone');
      const ta = await createTestTaAuthority();
      const relay = await HostileRelay.create({ device, taAuthority: ta });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const client = makeFastClient(fixture, {
        screenOptions: { resolveTaPublicKey: ta.resolveTaPublicKey },
      });

      try {
        const cases: Array<{
          label: string;
          form: ScreenFormMap;
          tamperDigest?: boolean;
        }> = [
          {
            label: 'tampered contextDigest',
            form: { c0: [true], f0: 'CHG-1234' },
            tamperDigest: true,
          },
          {
            label: 'missing/empty required form field',
            form: { c0: [true], f0: '' },
          },
          {
            label: 'unsatisfied enabledWhen checklist predicate',
            form: { c0: [false], f0: 'CHG-1234' },
          },
        ];

        for (const tc of cases) {
          relay.onRequest = async (env, { version }) => {
            if (version !== 2) return;
            const v2 = env as any;
            const { raw, parsed } = await device.decryptV2Request(v2);
            const badContextDigest = tc.tamperDigest
              ? await computeScreenContextDigest(v2.requestId, utf8Encoder.encode(raw + ' '))
              : undefined;
            const reply = await makeScreenReply(
              device,
              v2,
              raw,
              parsed.replyPub,
              'a0',
              tc.form,
              true,
              { contextDigestOverride: badContextDigest },
            );
            relay.setV2Reply(v2.requestId, reply);
          };

          const res = await client.ask({
            title: `Settlement check: ${tc.label}`,
            screen: { template: makeStrictInlineTemplate() },
            waitSeconds: 5,
          });
          assert.equal(res.status, 'error', `${tc.label} must return status=error`);
          assert.equal(res.errorCode, 'SETTLEMENT_UNVERIFIED', `${tc.label} must return SETTLEMENT_UNVERIFIED`);
          assert.equal(res.answer, undefined);
        }
      } finally {
        client.close();
        await relay.close();
        fixture.cleanup();
      }
    });
  });

  describe('Credential Rotation (409 CREDENTIAL_ROTATED) Hostile Relay Attacks', () => {
    // Threat: Hostile relay abuses `409 CREDENTIAL_ROTATED` to inject an attacker-controlled bearer token, roll back credential epochs, swap `deviceId`/AAD, overwrite a re-paired destination, or trigger infinite recursion.
    // Invariant: Credential recovery requires HPKE decryption with the bound sender key, exact `deviceId`/AAD match, valid paired-device ECDSA signature, strictly increasing epoch, matching on-disk `senderKeyId`, and zero recursion on `/v1/sender/credentials`.
    // Verified: Valid epoch-1 rotation updates the stored token; all 5 hostile rotation attacks fail closed while preserving the saved token untouched.
    test('[INV-02.12] Valid rotation succeeds; forged sig, epoch rollback, deviceId/AAD mismatch, re-pair mismatch, and recursive 409 fail closed', async () => {
      const device = await createTestDevice('Rotation iPhone');
      const otherDevice = await createTestDevice('Other iPhone');
      const attackerKey = await generateSenderSigningKeyPair();
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const senderPub = fixture.record.keys.publicKeyB64u;
      const client = makeFastClient(fixture);

      try {
        // 1. Happy path: valid device-signed epoch 1 rotation succeeds and persists new token
        const validEpoch1 = await device.sealCredentialRotation(
          fixture.record.config,
          senderPub,
          randomBytes(32),
          1,
        );
        relay.setCredentialRecord(validEpoch1.body);

        let expectedActiveToken = validEpoch1.newToken;
        const removeGate = relay.onRoute('*', (p) => p !== '/v1/sender/credentials', (ctx) => {
          const auth = ctx.headers['authorization'];
          if (auth !== `Bearer ${expectedActiveToken}`) {
            ctx.sendJson(409, { code: 'CREDENTIAL_ROTATED' });
            return;
          }
          return ctx.pass();
        });

        const okRes = await client.notify({ title: 'Valid credential rotation' });
        assert.equal(okRes.status, 'delivered');
        const savedAfterEpoch1 = fixture.store.read(fixture.alias);
        assert.equal(savedAfterEpoch1.config.token, validEpoch1.newToken);
        assert.equal(savedAfterEpoch1.config.credentialEpoch, 1);

        // From here on, force 409 CREDENTIAL_ROTATED on requests by expecting a different token
        expectedActiveToken = makeDynamicToken();

        // 2. Forged device signature on epoch 2 -> fail closed, token unchanged
        const forgedSig = await device.sealCredentialRotation(
          savedAfterEpoch1.config,
          senderPub,
          randomBytes(32),
          2,
          { signingKey: attackerKey.privateKey },
        );
        relay.setCredentialRecord(forgedSig.body);
        await assert.rejects(
          () => client.notify({ title: 'Forged rotation sig' }),
          (err: unknown) => err instanceof CredentialRecoveryError,
        );
        assert.equal(fixture.store.read(fixture.alias).config.token, validEpoch1.newToken);

        // 3. Epoch rollback (epoch 1 <= current epoch 1) -> fail closed, token unchanged
        const rollbackEpoch1 = await device.sealCredentialRotation(
          savedAfterEpoch1.config,
          senderPub,
          randomBytes(32),
          1,
        );
        relay.setCredentialRecord(rollbackEpoch1.body);
        await assert.rejects(
          () => client.notify({ title: 'Epoch rollback' }),
          (err: unknown) => err instanceof CredentialRecoveryError,
        );
        assert.equal(fixture.store.read(fixture.alias).config.token, validEpoch1.newToken);

        // 4a. Mismatched body deviceId -> fail closed, token unchanged
        const wrongBodyDevice = await device.sealCredentialRotation(
          savedAfterEpoch1.config,
          senderPub,
          randomBytes(32),
          2,
          { bodyDeviceId: otherDevice.deviceId },
        );
        relay.setCredentialRecord(wrongBodyDevice.body);
        await assert.rejects(
          () => client.notify({ title: 'Mismatched body deviceId' }),
          (err: unknown) => err instanceof CredentialRecoveryError,
        );
        assert.equal(fixture.store.read(fixture.alias).config.token, validEpoch1.newToken);

        // 4b. Mismatched AAD (`aadDeviceId` / `aadEpoch`) -> HPKE open fails closed, token unchanged
        const wrongAad = await device.sealCredentialRotation(
          savedAfterEpoch1.config,
          senderPub,
          randomBytes(32),
          2,
          { aadDeviceId: otherDevice.deviceId },
        );
        relay.setCredentialRecord(wrongAad.body);
        await assert.rejects(
          () => client.notify({ title: 'Mismatched AAD' }),
          (err: unknown) => err instanceof CredentialRecoveryError,
        );
        assert.equal(fixture.store.read(fixture.alias).config.token, validEpoch1.newToken);

        // 5. Recursive 409 CREDENTIAL_ROTATED on /v1/sender/credentials -> fails closed with exact 1 fetch
        let credFetches = 0;
        const removeRecursive = relay.onRoute('GET', '/v1/sender/credentials', (ctx) => {
          credFetches += 1;
          ctx.sendJson(409, { code: 'CREDENTIAL_ROTATED' });
        });
        await assert.rejects(() => client.notify({ title: 'Recursive 409 check' }));
        removeRecursive();
        assert.equal(credFetches, 1, 'Must never recurse on 409 from /v1/sender/credentials');
        assert.equal(fixture.store.read(fixture.alias).config.token, validEpoch1.newToken);

        // 6. Re-paired destination (`senderKeyId` mismatch on disk) -> old client refuses to overwrite new pairing
        const validEpoch2ForOldClient = await device.sealCredentialRotation(
          savedAfterEpoch1.config,
          senderPub,
          randomBytes(32),
          2,
        );
        relay.setCredentialRecord(validEpoch2ForOldClient.body);

        // Re-pair alias on disk under a fresh senderKeyId & fresh token
        const newPairToken = makeDynamicToken();
        fs.unlinkSync(path.join(fixture.homeDir, 'destinations', `${fixture.alias}.json`));
        const repaired = await fixture.store.prepare(
          fixture.alias,
          {
            v: 1,
            relay: relay.url,
            token: newPairToken,
            pairSecret: toB64u(randomBytes(32)),
            device: device.deviceInfo,
            requestProtocol: 2,
          },
          'Repaired Sender',
        );
        assert.notEqual(repaired.record.config.senderKeyId, fixture.record.config.senderKeyId);

        await assert.rejects(
          () => client.notify({ title: 'Old client after re-pair' }),
          (err: unknown) => err instanceof CredentialRecoveryError,
        );
        assert.equal(
          fixture.store.read(fixture.alias).config.token,
          newPairToken,
          'Old client must never overwrite a re-paired destination token',
        );
        assert.equal(
          fixture.store.read(fixture.alias).config.senderKeyId,
          repaired.record.config.senderKeyId,
        );

        removeGate();
      } finally {
        client.close();
        await relay.close();
        fixture.cleanup();
      }
    });
  });

  describe('SenderStream WebSocket (/v2/sender/ws) Trust Boundary', () => {
    // Threat: Relay injects a forged `answer: { action: 'Approve', authenticated: true }` inside a `reply.available` WebSocket frame, or an unauthenticated client dials `/v2/sender/ws`, or a revoked sender keeps reconnecting.
    // Invariant: WS upgrade carries a verified `X-Sender-Signature`; WS frames are pure wakeup hints and NEVER resolve replies without a verified signed HTTP envelope; `SENDER_REVOKED` and `ACCOUNT_DELETED` close reasons permanently shut down the stream.
    // Verified: Independent ECDSA verification of WS upgrade headers; hostile WS `answer` triggers HTTP poll only and never resolves; `SENDER_REVOKED` and `ACCOUNT_DELETED` permanently prevent reconnection.
    test('[INV-02.13] WS upgrade signature, hostile WS answer frame fails closed, and SENDER_REVOKED / ACCOUNT_DELETED close permanently', async () => {
      const device = await createTestDevice('WS iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const client = makeFastClient(fixture, { wsEnabled: true, keepAlive: true });
      const streamRevoked = new SenderStream(fixture.record.config, fixture.signingKey, true);
      const streamDeleted = new SenderStream(fixture.record.config, fixture.signingKey, true);

      try {
        // Part A & B: Connected WS + hostile `reply.available` carrying forged `answer`
        let capturedRequestId = '';
        let capturedReplyPub = '';
        let capturedEnvelope: any;

        relay.onRequest = async (env, { version }) => {
          if (version !== 2) return;
          capturedEnvelope = env;
          capturedRequestId = env.requestId;
          const { parsed } = await device.decryptV2Request(env as any);
          capturedReplyPub = parsed.replyPub;
          // Wait briefly for client to open WS & enter waitForReply, then send forged WS frame!
          setTimeout(() => {
            relay.sendWsJson({
              type: 'reply.available',
              requestId: env.requestId,
              seq: 999,
              answer: { action: 'Approve', authenticated: true },
            });
          }, 120).unref();
        };

        const askRes = await client.ask({
          title: 'WS forged answer test',
          options: ['Approve', 'Reject'],
          requiresAuth: true,
          waitSeconds: 0.7,
        });

        // 1. Verify WS upgrade carried valid X-Sender-Signature
        const upgradeEv = relay.wsTranscript.find((e) => e.kind === 'upgrade');
        assert.ok(upgradeEv && upgradeEv.kind === 'upgrade', 'Expected WebSocket upgrade on /v2/sender/ws');
        assert.equal(upgradeEv.pathname, '/v2/sender/ws');
        assert.equal(upgradeEv.headers['authorization'], `Bearer ${fixture.token}`);
        assert.equal(upgradeEv.headers['x-sender-key-id'], fixture.record.config.senderKeyId);
        const stamp = String(upgradeEv.headers['x-sender-timestamp'] ?? '');
        const nonce = String(upgradeEv.headers['x-sender-nonce'] ?? '');
        const sig = String(upgradeEv.headers['x-sender-signature'] ?? '');
        assert.ok(stamp && nonce && sig, 'WS upgrade must include timestamp, nonce, and signature');
        const sigInput = httpSigningInput(
          fixture.token,
          'GET',
          '/v2/sender/ws',
          stamp,
          nonce,
          EMPTY_BODY_HASH,
        );
        assert.equal(
          await ecdsaVerify(fixture.record.keys.publicKeyB64u, sigInput, sig),
          true,
          'WS upgrade X-Sender-Signature must cryptographically verify',
        );

        // 2. Hostile WS frame woke HTTP polling (at least 2 GET /v2/replies/:id polls) and NEVER resolved!
        assert.equal(askRes.status, 'pending', 'Hostile WS answer frame must NEVER resolve request');
        assert.equal(askRes.answer, undefined);
        const replyPolls = relay.transcript.filter(
          (t) => t.method === 'GET' && t.pathname === `/v2/replies/${capturedRequestId}`,
        );
        assert.ok(
          replyPolls.length >= 2,
          `Hostile WS wakeup must trigger HTTP reply poll (observed ${replyPolls.length} polls)`,
        );

        // 3. Stage a real device-signed HTTP reply and verify resume resolves ONLY from verified HTTP
        const genuineReply = await device.signV2Reply(capturedEnvelope, capturedReplyPub, {
          action: 'Approve',
          authenticated: true,
        });
        relay.setV2Reply(capturedRequestId, genuineReply, true);
        const resumed = await client.ask({ resumeId: capturedRequestId, waitSeconds: 2 });
        assert.equal(resumed.status, 'resolved');
        assert.equal(resumed.answer?.action, 'Approve');
        assert.equal(resumed.answer?.authenticated, true);

        // Close client stream before testing standalone SenderStream permanent close reasons
        client.close();

        // Part C: `SENDER_REVOKED` and `ACCOUNT_DELETED` close reasons permanently close SenderStream
        for (const { stream, reason } of [
          { stream: streamRevoked, reason: 'SENDER_REVOKED' },
          { stream: streamDeleted, reason: 'ACCOUNT_DELETED' },
        ]) {
          const connected = await stream.connect(Date.now() + 3_000);
          assert.equal(connected, true, `SenderStream should connect before ${reason}`);
          assert.equal(stream.isConnected, true);

          relay.closeWs(4001, reason);
          const closeDeadline = Date.now() + 2_000;
          while (stream.isConnected && Date.now() < closeDeadline) {
            await new Promise((r) => setTimeout(r, 20));
          }
          assert.equal(stream.isConnected, false, `SenderStream must disconnect on ${reason}`);

          // Give the close event handler a tick to record closedPermanently
          await new Promise((r) => setTimeout(r, 30));
          const upgradesBefore = relay.wsTranscript.filter((e) => e.kind === 'upgrade').length;
          const reconnected = await stream.connect(Date.now() + 2_000);
          const upgradesAfter = relay.wsTranscript.filter((e) => e.kind === 'upgrade').length;
          assert.equal(reconnected, false, `SenderStream must permanently refuse reconnect after ${reason}`);
          assert.equal(
            upgradesAfter,
            upgradesBefore,
            `SenderStream must emit zero WS upgrade dials after ${reason}`,
          );
        }
      } finally {
        client.close();
        streamRevoked.close();
        streamDeleted.close();
        await relay.close();
        fixture.cleanup();
      }
    });
  });
});
