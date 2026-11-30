/**
 * ============================================================================
 * AUDIT GUIDE — [INV-01] End-to-End Wire Confidentiality (Black-Box Canary Proofs)
 * ============================================================================
 *
 * Threat Model:
 *   An honest-but-curious or actively compromised NotiBuddy relay (or passive
 *   network observer) inspects every byte of every HTTP request URL, header,
 *   raw body, response manifest header, WebSocket upgrade/frame, local hook
 *   event log, and child-process stderr emitted by the compiled local client.
 *
 * What This Audit Chunk Proves:
 *   Using unique, dynamically generated high-entropy canaries (`makeCanary()`),
 *   these tests drive the REAL compiled MCP server (`dist/mcp-entry.js` over
 *   stdio via `@modelcontextprotocol/sdk`) and CLI (`dist/cli.js hook`) against
 *   a recording loopback `HostileRelay` + real P-256 ECDH/ECDSA device simulator.
 *   Every canary is checked against raw UTF-8, lowercase, hex, base64, and
 *   base64url encodings across the entire wire transcript and stderr.
 *
 * Organization:
 *   1. Spawned MCP Core Primitives (`[INV-01.1]` .. `[INV-01.3]`)
 *      - One-way notification, interactive approval/text/form+`secret`, code diff
 *   2. Spawned MCP & Client Native Screens (`[INV-01.4]` .. `[INV-01.7]`)
 *      - Built-in catalog preset, bespoke inline zero-literal stripping +
 *        production TA key pinning, full certified bespoke lifecycle
 *        (`POST`/`PUT`/`GET /templates/:id`), zero-network `dry_run: true`
 *   3. Live Activities, Encrypted Files & Agent Hooks (`[INV-01.8]` .. `[INV-01.10]`)
 *      - `notibuddy_activity` (`start` -> `update` -> `end`, random wire `sessionId`),
 *        `notibuddy_files` (`list` + `receive`), spawned `dist/cli.js hook claude`
 * ============================================================================
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { NotiBuddyClient } from '../../src/client.js';
import { PendingStore } from '../../src/pending-store.js';
import { buildScreenRenderedAnswer, computeScreenContextDigest } from '../../src/screen-wire.js';
import type { ScreenFormMap } from '../../src/screen-types.js';
import {
  HostileRelay,
  assertNoCanaryLeaked,
  createTestDevice,
  createTestTaAuthority,
  makeCanary,
  setupPairedHome,
  type TestDevice,
} from './helpers/hostile-relay.js';

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, '..', '..');
const DIST_MCP_ENTRY = path.join(REPO_ROOT, 'dist', 'mcp-entry.js');
const DIST_CLI = path.join(REPO_ROOT, 'dist', 'cli.js');
const utf8Encoder = new TextEncoder();

interface SpawnedMcpSession {
  client: Client;
  transport: StdioClientTransport;
  getStderr: () => string;
  callToolRaw: (
    name: string,
    args: Record<string, unknown>,
  ) => Promise<{ isError?: boolean; text: string; json?: any }>;
  close: () => Promise<void>;
}

async function spawnMcpSession(
  homeDir: string,
  alias: string,
  extraArgs: string[] = [],
): Promise<SpawnedMcpSession> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) env[key] = value;
  }
  env.NOTIBUDDY_HOME = homeDir;
  env.NOTIBUDDY_NO_UPDATE_CHECK = '1';

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [DIST_MCP_ENTRY, '--to', alias, ...extraArgs],
    env,
    stderr: 'pipe',
  });

  const stderrChunks: Buffer[] = [];
  transport.stderr?.on('data', (chunk: Buffer | string) => {
    stderrChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8'));
  });

  const client = new Client({ name: 'security-audit-client', version: '1.0.0' });
  try {
    await client.connect(transport);
  } catch (err) {
    try {
      await transport.close();
    } catch {}
    const stderrText = Buffer.concat(stderrChunks).toString('utf8');
    throw new Error(
      `Failed to connect to spawned MCP server: ${err instanceof Error ? err.message : String(err)}${stderrText ? ` | stderr: ${stderrText}` : ''}`,
    );
  }

  return {
    client,
    transport,
    getStderr: () => Buffer.concat(stderrChunks).toString('utf8'),
    async callToolRaw(name, args) {
      const res = await client.callTool({ name, arguments: args });
      const content = Array.isArray(res.content) ? res.content : [];
      const text = content
        .filter((item: any) => item?.type === 'text' && typeof item.text === 'string')
        .map((item: any) => item.text)
        .join('\n');
      let json: any;
      try {
        json = JSON.parse(text);
      } catch {
        json = undefined;
      }
      return { isError: Boolean(res.isError), text, json };
    },
    async close() {
      try {
        await client.close();
      } catch {}
      try {
        await transport.close();
      } catch {}
    },
  };
}

async function runCliProcess(
  homeDir: string,
  args: string[],
  stdinText?: string,
  extraEnv: Record<string, string> = {},
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [DIST_CLI, ...args], {
      env: {
        ...process.env,
        NOTIBUDDY_HOME: homeDir,
        NOTIBUDDY_NO_UPDATE_CHECK: '1',
        ...extraEnv,
      },
      stdio: ['pipe', 'pipe', 'pipe'],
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
    if (stdinText !== undefined) {
      child.stdin.write(stdinText);
    }
    child.stdin.end();
  });
}

async function makeScreenRenderedReply(
  device: TestDevice,
  request: any,
  rawPlaintext: string,
  replyPub: string,
  action: string,
  form: ScreenFormMap,
  authenticated = true,
) {
  const contextDigest = await computeScreenContextDigest(
    request.requestId,
    utf8Encoder.encode(rawPlaintext),
  );
  const answer = await buildScreenRenderedAnswer(contextDigest, action, form, authenticated);
  return await device.signV2Reply(request, replyPub, answer);
}

function makeDbMigrationSlots(canaries: {
  summaryHeader: string;
  badge: string;
  alertTitle: string;
  alertBody: string;
  detailKey: string;
  detailVal: string;
  diffHeader: string;
  diffFile: string;
  diffOrig: string;
  diffMod: string;
  checklistHeader: string;
  checkItem1: string;
  checkItem2: string;
  approveLabel: string;
  declineLabel: string;
}) {
  return {
    summaryHeader: canaries.summaryHeader,
    badge: canaries.badge,
    alertTitle: canaries.alertTitle,
    alertBody: canaries.alertBody,
    details: [{ key: canaries.detailKey, value: canaries.detailVal }],
    diffHeader: canaries.diffHeader,
    diff: {
      filename: `${canaries.diffFile}.sql`,
      language: 'sql',
      original: `ALTER TABLE ${canaries.diffOrig} ADD COLUMN x INT;\n`,
      modified: `ALTER TABLE ${canaries.diffMod} ADD COLUMN y INT;\n`,
    },
    checklistHeader: canaries.checklistHeader,
    checklist: [canaries.checkItem1, canaries.checkItem2],
    approveLabel: canaries.approveLabel,
    declineLabel: canaries.declineLabel,
  };
}

function makeBespokeCanaryTemplate(c: {
  header: string;
  bodyText: string;
  checkTitle: string;
  checkItem: string;
  fieldLabel: string;
  fieldPlaceholder: string;
  approveLabel: string;
  declineLabel: string;
}) {
  return {
    v: 1,
    root: {
      kind: 'card',
      header: `card_header_canary ${c.header}`,
      children: [
        {
          kind: 'text',
          text: c.bodyText,
        },
        {
          kind: 'checklist',
          id: 'checklist_canary',
          title: c.checkTitle,
          items: [c.checkItem],
        },
        {
          kind: 'formField',
          id: 'field_canary',
          fieldType: 'text',
          label: c.fieldLabel,
          placeholder: c.fieldPlaceholder,
          required: true,
          maxGraphemes: 64,
          maxBytes: 256,
        },
      ],
    },
    actions: [
      {
        id: 'action_canary',
        label: c.approveLabel,
        role: 'primary',
        requireBio: true,
        enabledWhen: [
          { op: 'allChecked', checklist: 'checklist_canary' },
          { op: 'isNotEmpty', field: 'field_canary' },
        ],
      },
      {
        id: 'decline_canary',
        label: c.declineLabel,
        role: 'decline',
        requireBio: false,
      },
    ],
  };
}

describe('[INV-01] End-to-End Wire Confidentiality (Black-Box Canary Proofs)', () => {
  describe('Spawned MCP Core Primitives (notify, ask, diff)', () => {
    // Threat: A compromised relay or stderr log observer extracts plaintext notification titles, messages, presentation hints, or sender labels.
    // Invariant: Every one-way `notibuddy_notify` payload is HPKE-sealed before leaving `dist/mcp-entry.js`, leaking zero canaries on HTTP/WS wire or stderr.
    // Verified: Device decrypts exact canary title, message, presentation (`shortTitle`/`summary`), and sender label; full wire transcript and stderr contain zero canaries.
    test('[INV-01.1] One-way notibuddy_notify encrypts title, message, presentation, and sender end-to-end', async () => {
      const device = await createTestDevice('Audit iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const titleCanary = makeCanary('notify_title');
      const messageCanary = makeCanary('notify_msg');
      const shortTitleCanary = makeCanary('st'); // <= 40 chars
      const summaryCanary = makeCanary('summary'); // <= 100 chars
      const senderCanary = makeCanary('sender');
      const allCanaries = [
        titleCanary,
        messageCanary,
        shortTitleCanary,
        summaryCanary,
        senderCanary,
      ];

      let mcp: SpawnedMcpSession | undefined;
      try {
        mcp = await spawnMcpSession(fixture.homeDir, fixture.alias, ['--sender', senderCanary]);
        const res = await mcp.callToolRaw('notibuddy_notify', {
          title: titleCanary,
          message: messageCanary,
          presentation: { shortTitle: shortTitleCanary, summary: summaryCanary },
        });
        assert.equal(res.isError, false, `Expected success, got: ${res.text}`);
        assert.equal(res.json?.status, 'delivered');

        const envelope = relay.v2Requests.get(res.json.requestId);
        assert.ok(envelope, 'Relay must have recorded the v2 request envelope');
        const { parsed } = await device.decryptV2Request(envelope, undefined, fixture.record.keys.publicKeyB64u);
        assert.equal(parsed.title, titleCanary);
        assert.equal(parsed.message, messageCanary);
        assert.equal(parsed.presentation?.shortTitle, shortTitleCanary);
        assert.equal(parsed.presentation?.summary, summaryCanary);
        assert.equal(parsed.source?.label, senderCanary);

        assert.ok(relay.transcript.length > 0, 'Wire transcript must be non-empty');
        relay.assertNoCanaryLeaked(allCanaries, '[INV-01.1] one-way notify wire');
        assertNoCanaryLeaked(mcp.getStderr(), allCanaries, '[INV-01.1] MCP stderr');
      } finally {
        await mcp?.close();
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: Relay or stderr observes interactive prompts, approval buttons, decline choices, form schemas, or `type: "secret"` replies returned from the phone.
    // Invariant: Interactive approval, text prompt, and structured form (including `type: "secret"`) requests and phone replies are HPKE-encrypted in both directions.
    // Verified: Spawned `dist/mcp-entry.js` returns exact decrypted phone replies for all 3 modes; zero request or reply canaries appear anywhere on wire or stderr.
    test('[INV-01.2] Interactive approval, text prompt, and structured form with type="secret" leak zero request/reply canaries', async () => {
      const device = await createTestDevice('Audit iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const approveCanary = makeCanary('opt_ok');
      const declineCanary = makeCanary('opt_no');
      const approvalTitleCanary = makeCanary('app_title');
      const approvalMsgCanary = makeCanary('app_msg');

      const promptTitleCanary = makeCanary('txt_title');
      const promptPlaceholderCanary = makeCanary('txt_ph');
      const promptReplyCanary = makeCanary('txt_reply');

      const formTitleCanary = makeCanary('frm_title');
      const secretFieldIdCanary = makeCanary('sec_id');
      const secretFieldLabelCanary = makeCanary('sec_lbl');
      const secretFieldPhCanary = makeCanary('sec_ph');
      const secretAnswerCanary = makeCanary('sec_val');

      const allCanaries = [
        approveCanary,
        declineCanary,
        approvalTitleCanary,
        approvalMsgCanary,
        promptTitleCanary,
        promptPlaceholderCanary,
        promptReplyCanary,
        formTitleCanary,
        secretFieldIdCanary,
        secretFieldLabelCanary,
        secretFieldPhCanary,
        secretAnswerCanary,
      ];

      const decryptedRequests: any[] = [];
      relay.autoReplyV2(
        async (req, plaintext) => {
          decryptedRequests.push({ primitive: req.primitive, plaintext });
          if (req.primitive === 'approval') {
            return { action: approveCanary, authenticated: true };
          }
          if (req.primitive === 'text_input') {
            return { action: 'reply', text: promptReplyCanary };
          }
          if (req.primitive === 'form') {
            return { action: 'submit', values: { [secretFieldIdCanary]: secretAnswerCanary } };
          }
          return null;
        },
        { senderSigPub: fixture.record.keys.publicKeyB64u },
      );

      // Spawn 3 independent MCP sessions to avoid waiting on default 3s inter-dispatch pacing.
      let mcpApproval: SpawnedMcpSession | undefined;
      let mcpText: SpawnedMcpSession | undefined;
      let mcpForm: SpawnedMcpSession | undefined;
      try {
        [mcpApproval, mcpText, mcpForm] = await Promise.all([
          spawnMcpSession(fixture.homeDir, fixture.alias),
          spawnMcpSession(fixture.homeDir, fixture.alias),
          spawnMcpSession(fixture.homeDir, fixture.alias),
        ]);

        // 1. Approval with decline_option, requires_auth, sensitive
        const approvalRes = await mcpApproval.callToolRaw('notibuddy_notify', {
          title: approvalTitleCanary,
          message: approvalMsgCanary,
          options: [approveCanary, declineCanary],
          decline_option: declineCanary,
          requires_auth: true,
          sensitive: true,
          wait_seconds: 10,
        });
        assert.equal(approvalRes.isError, false, approvalRes.text);
        assert.equal(approvalRes.json?.status, 'resolved');
        assert.equal(approvalRes.json?.answer?.action, approveCanary);
        assert.equal(approvalRes.json?.answer?.authenticated, true);

        // 2. Free-text prompt
        const textRes = await mcpText.callToolRaw('notibuddy_notify', {
          title: promptTitleCanary,
          input_placeholder: promptPlaceholderCanary,
          wait_seconds: 10,
        });
        assert.equal(textRes.isError, false, textRes.text);
        assert.equal(textRes.json?.status, 'resolved');
        assert.equal(textRes.json?.answer?.text, promptReplyCanary);

        // 3. Structured form with type: "secret"
        const formRes = await mcpForm.callToolRaw('notibuddy_notify', {
          title: formTitleCanary,
          fields: [
            {
              id: secretFieldIdCanary,
              type: 'secret',
              label: secretFieldLabelCanary,
              placeholder: secretFieldPhCanary,
              required: true,
            },
          ],
          wait_seconds: 10,
        });
        assert.equal(formRes.isError, false, formRes.text);
        assert.equal(formRes.json?.status, 'resolved');
        assert.equal(formRes.json?.answer?.values?.[secretFieldIdCanary], secretAnswerCanary);

        // Verify device decrypted exact fields
        assert.equal(decryptedRequests.length, 3);
        const appReq = decryptedRequests.find((r) => r.primitive === 'approval')?.plaintext;
        assert.equal(appReq?.requiresAuth, true);
        assert.equal(appReq?.sensitive, true);
        assert.deepEqual(appReq?.options, [
          approveCanary,
          { id: declineCanary, label: declineCanary, role: 'decline' },
        ]);
        const formReq = decryptedRequests.find((r) => r.primitive === 'form')?.plaintext;
        assert.equal(formReq?.fields?.[0]?.type, 'secret');
        assert.equal(formReq?.fields?.[0]?.id, secretFieldIdCanary);
        assert.equal(formReq?.fields?.[0]?.label, secretFieldLabelCanary);

        relay.assertNoCanaryLeaked(allCanaries, '[INV-01.2] interactive wire');
        assertNoCanaryLeaked(
          mcpApproval.getStderr() + mcpText.getStderr() + mcpForm.getStderr(),
          allCanaries,
          '[INV-01.2] MCP stderr',
        );
      } finally {
        await Promise.all([mcpApproval?.close(), mcpText?.close(), mcpForm?.close()]);
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: Relay inspects proprietary source code filenames or diff hunks sent for phone review.
    // Invariant: `diff: { filename, language, original, modified }` is encrypted inside the HPKE request envelope with zero plaintext exposure on wire or stderr.
    // Verified: Device decrypts exact diff fields and replies `approve`; zero diff canaries appear in `relay.transcript` or MCP stderr.
    test('[INV-01.3] Encrypted code diff conceals filename, original, and modified source code', async () => {
      const device = await createTestDevice('Audit iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const titleCanary = makeCanary('diff_title');
      const fileCanary = makeCanary('diff_file');
      const origCanary = makeCanary('diff_orig');
      const modCanary = makeCanary('diff_mod');
      const allCanaries = [titleCanary, fileCanary, origCanary, modCanary];

      let decryptedDiff: any;
      relay.autoReplyV2(
        async (req, plaintext) => {
          assert.equal(req.primitive, 'diff');
          decryptedDiff = plaintext;
          return { action: 'approve' };
        },
        { senderSigPub: fixture.record.keys.publicKeyB64u },
      );

      let mcp: SpawnedMcpSession | undefined;
      try {
        mcp = await spawnMcpSession(fixture.homeDir, fixture.alias);
        const res = await mcp.callToolRaw('notibuddy_notify', {
          title: titleCanary,
          diff: {
            filename: `src/${fileCanary}.ts`,
            language: 'typescript',
            original: `export const token = "${origCanary}";\n`,
            modified: `export const token = "${modCanary}";\n`,
          },
          wait_seconds: 10,
        });
        assert.equal(res.isError, false, res.text);
        assert.equal(res.json?.status, 'resolved');
        assert.equal(res.json?.answer?.action, 'approve');
        assert.equal(decryptedDiff?.filename, `src/${fileCanary}.ts`);
        assert.equal(decryptedDiff?.language, 'typescript');
        assert.ok(decryptedDiff?.original.includes(origCanary));
        assert.ok(decryptedDiff?.modified.includes(modCanary));

        relay.assertNoCanaryLeaked(allCanaries, '[INV-01.3] diff wire');
        assertNoCanaryLeaked(mcp.getStderr(), allCanaries, '[INV-01.3] MCP stderr');
      } finally {
        await mcp?.close();
        await relay.close();
        fixture.cleanup();
      }
    });
  });

  describe('Spawned MCP & Client Native Screens (Presets, Bespoke Pinning, Certified Lifecycle, Dry-Run)', () => {
    // Threat: Built-in screen preset slot values (database names, DDL diffs, checklist items, button labels) leak to the relay.
    // Invariant: Built-in catalog presets (`db_migration_approval`) require zero template API calls and keep all slot labels/data inside HPKE ciphertext.
    // Verified: Device decrypts exact screen labels/data, settles with valid `renderDigest` + `authenticated: true`; zero slot canaries on wire or stderr.
    test('[INV-01.4] Built-in Custom Native Screen preset (db_migration_approval) encrypts all slot labels and data', async () => {
      const device = await createTestDevice('Audit iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const titleCanary = makeCanary('scr_title');
      const c = {
        summaryHeader: makeCanary('sh'),
        badge: makeCanary('bdg'), // 26 chars <= 32
        alertTitle: makeCanary('al_t'),
        alertBody: makeCanary('al_b'),
        detailKey: makeCanary('dk'),
        detailVal: makeCanary('dv'),
        diffHeader: makeCanary('dh'),
        diffFile: makeCanary('df'),
        diffOrig: makeCanary('do'),
        diffMod: makeCanary('dm'),
        checklistHeader: makeCanary('ch'),
        checkItem1: makeCanary('ci1'),
        checkItem2: makeCanary('ci2'),
        approveLabel: makeCanary('ok'), // 25 chars <= 32
        declineLabel: makeCanary('no'), // 25 chars <= 32
      };
      const allCanaries = [titleCanary, ...Object.values(c)];

      let decryptedPlaintext: any;
      relay.onRequest = async (env, { version }) => {
        if (version !== 2) return;
        const v2 = env as any;
        const { raw, parsed } = await device.decryptV2Request(
          v2,
          undefined,
          fixture.record.keys.publicKeyB64u,
        );
        decryptedPlaintext = parsed;
        const reply = await makeScreenRenderedReply(
          device,
          v2,
          raw,
          parsed.replyPub,
          'a0',
          { c0: [true, true] },
          true,
        );
        relay.setV2Reply(v2.requestId, reply);
      };

      let mcp: SpawnedMcpSession | undefined;
      try {
        mcp = await spawnMcpSession(fixture.homeDir, fixture.alias);
        const res = await mcp.callToolRaw('notibuddy_notify', {
          title: titleCanary,
          screen: {
            templateId: 'db_migration_approval',
            slots: makeDbMigrationSlots(c),
          },
          wait_seconds: 10,
        });
        assert.equal(res.isError, false, res.text);
        assert.equal(res.json?.status, 'resolved');
        assert.equal(res.json?.answer?.action, 'a0');
        assert.equal(res.json?.answer?.authenticated, true);
        assert.equal(res.json?.decoded?.action?.label, c.approveLabel);

        // Verify device decrypted every slot canary
        assert.equal(decryptedPlaintext?.labels?.s0, c.summaryHeader);
        assert.equal(decryptedPlaintext?.labels?.s9, c.approveLabel);
        assert.equal(decryptedPlaintext?.data?.s4?.[0]?.value, c.detailVal);
        assert.ok(String(decryptedPlaintext?.data?.s6?.modified).includes(c.diffMod));

        // Built-in catalog preset must never touch /v2/templates or /templates/
        const templateCalls = relay.transcript.filter(
          (t) => t.pathname.startsWith('/v2/templates') || t.pathname.startsWith('/templates/'),
        );
        assert.equal(templateCalls.length, 0, 'Built-in catalog preset must not call template endpoints');

        relay.assertNoCanaryLeaked(allCanaries, '[INV-01.4] preset screen wire');
        assertNoCanaryLeaked(mcp.getStderr(), allCanaries, '[INV-01.4] MCP stderr');
      } finally {
        await mcp?.close();
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: Bespoke inline `screen.template` registration leaks user text or semantic IDs to `POST /v2/templates`, or accepts a forged/non-production TA attestation.
    // Invariant: Client strips all strings and semantic IDs into canonical ordinals (`s0..`, `f0..`, `c0..`, `a0..`) before `POST /v2/templates`, and compiled MCP strictly pins production TA keys.
    // Verified: `POST /v2/templates` wire body has zero canary strings and zero semantic IDs; spawned `dist/mcp-entry.js` rejects test-TA-signed response and never dispatches `POST /v2/requests`.
    test('[INV-01.5] Bespoke inline screen.template strips all literals & semantic IDs and enforces production TA key pinning', async () => {
      const device = await createTestDevice('Audit iPhone');
      const ta = await createTestTaAuthority();
      const relay = await HostileRelay.create({ device, taAuthority: ta });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const titleCanary = makeCanary('bsp_title');
      const c = {
        header: makeCanary('bsp_hdr'),
        bodyText: makeCanary('bsp_txt'),
        checkTitle: makeCanary('bsp_chk_t'),
        checkItem: makeCanary('bsp_chk_i'),
        fieldLabel: makeCanary('bsp_fld_l'),
        fieldPlaceholder: makeCanary('bsp_fld_p'),
        approveLabel: makeCanary('bsp_ok'),
        declineLabel: makeCanary('bsp_no'),
      };
      const semanticIds = ['card_header_canary', 'checklist_canary', 'field_canary', 'action_canary', 'decline_canary'];
      const allCanaries = [titleCanary, ...Object.values(c), ...semanticIds];

      let mcp: SpawnedMcpSession | undefined;
      try {
        mcp = await spawnMcpSession(fixture.homeDir, fixture.alias);
        const res = await mcp.callToolRaw('notibuddy_notify', {
          title: titleCanary,
          screen: {
            template: makeBespokeCanaryTemplate(c),
          },
          wait_seconds: 5,
        });

        // (a) POST /v2/templates was called with zero canary strings and zero semantic IDs
        const postTpl = relay.transcript.find(
          (t) => t.method === 'POST' && t.pathname === '/v2/templates',
        );
        assert.ok(postTpl, 'Expected POST /v2/templates for inline bespoke screen');
        assertNoCanaryLeaked(postTpl.rawBody, allCanaries, '[INV-01.5] POST /v2/templates body');

        const wireBody = JSON.parse(postTpl.bodyText);
        assert.equal(wireBody.skeleton.root.header.slot, 's0');
        const checklist = wireBody.skeleton.root.children.find((b: any) => b.kind === 'checklist');
        const formField = wireBody.skeleton.root.children.find((b: any) => b.kind === 'formField');
        assert.equal(checklist?.id, 'c0');
        assert.equal(formField?.id, 'f0');
        assert.equal(wireBody.skeleton.actions[0]?.id, 'a0');
        assert.equal(wireBody.skeleton.actions[1]?.id, 'a1');

        // (b) Production TA key pinning: compiled MCP MUST reject test-TA key `ta-attest-test`
        assert.equal(res.isError, true, `Spawned MCP must reject non-production TA key, got: ${res.text}`);
        assert.equal(
          relay.v2Requests.size,
          0,
          'Spawned MCP must not dispatch POST /v2/requests after TA verification failure',
        );

        relay.assertNoCanaryLeaked(allCanaries, '[INV-01.5] bespoke wire transcript');
        assertNoCanaryLeaked(mcp.getStderr(), allCanaries, '[INV-01.5] MCP stderr');
      } finally {
        await mcp?.close();
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: Bespoke template registration (`POST`), 15-day refresh (`PUT`), public fetch (`GET`), or request dispatch leaks user content or sender credentials on `GET /templates/:id`.
    // Invariant: All template lifecycle routes carry only zero-literal skeletons, `GET /templates/:id` is strictly unauthenticated (zero `Authorization`/`X-Sender-*` headers), and phone replies settle cleanly.
    // Verified: Full `POST /v2/templates` -> `PUT /v2/templates/:id` -> `GET /templates/:id` -> `POST /v2/requests` lifecycle resolves with `decoded` answer and zero canary or auth-header leaks.
    test('[INV-01.6] Full certified bespoke screen lifecycle (POST -> PUT refresh -> unauthenticated GET -> settlement)', async () => {
      const device = await createTestDevice('Audit iPhone');
      const ta = await createTestTaAuthority();
      const relay = await HostileRelay.create({ device, taAuthority: ta });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const titleCanary = makeCanary('life_title');
      const answerNoteCanary = makeCanary('life_ans');
      const c = {
        header: makeCanary('life_hdr'),
        bodyText: makeCanary('life_txt'),
        checkTitle: makeCanary('life_ct'),
        checkItem: makeCanary('life_ci'),
        fieldLabel: makeCanary('life_fl'),
        fieldPlaceholder: makeCanary('life_fp'),
        approveLabel: makeCanary('life_ok'),
        declineLabel: makeCanary('life_no'),
      };
      const semanticIds = ['card_header_canary', 'checklist_canary', 'field_canary', 'action_canary', 'decline_canary'];
      const allCanaries = [titleCanary, answerNoteCanary, ...Object.values(c), ...semanticIds];

      let fakeNow = Date.UTC(2026, 10, 1, 12, 0, 0);
      const pendingStore1 = new PendingStore(fixture.record.config, fixture.homeDir);
      const client1 = new NotiBuddyClient(
        fixture.record.config,
        fixture.signingKey,
        pendingStore1,
        'Audit Sender',
        { store: fixture.store, name: fixture.alias },
        { enabled: false },
        { now: () => fakeNow, resolveTaPublicKey: ta.resolveTaPublicKey },
        { dispatchPaceMs: 0, activityUpdateDebounceMs: 0 },
      );

      let capturedWireLabels: Record<string, string> = {};
      let capturedWireData: Record<string, any> = {};

      relay.onRequest = async (env, { version }) => {
        if (version !== 2) return;
        const v2 = env as any;
        const { raw, parsed } = await device.decryptV2Request(
          v2,
          undefined,
          fixture.record.keys.publicKeyB64u,
        );
        capturedWireLabels = parsed.labels;
        capturedWireData = parsed.data;
        const reply = await makeScreenRenderedReply(
          device,
          v2,
          raw,
          parsed.replyPub,
          'a0',
          { c0: [true], f0: answerNoteCanary },
          true,
        );
        relay.setV2Reply(v2.requestId, reply);
      };

      const freshHomeDir = fs.mkdtempSync(path.join(fixture.homeDir, 'fresh-cache-'));
      const pendingStore2 = new PendingStore(fixture.record.config, freshHomeDir);
      const client2 = new NotiBuddyClient(
        fixture.record.config,
        fixture.signingKey,
        pendingStore2,
        'Audit Sender',
        { store: fixture.store, name: fixture.alias },
        { enabled: false },
        { now: () => fakeNow, resolveTaPublicKey: ta.resolveTaPublicKey },
        { dispatchPaceMs: 0, activityUpdateDebounceMs: 0 },
      );

      try {
        // Step 1: Initial bespoke inline registration (POST /v2/templates + POST /v2/requests)
        const res1 = await client1.ask({
          title: titleCanary,
          screen: { template: makeBespokeCanaryTemplate(c) },
          waitSeconds: 5,
        });
        assert.equal(res1.status, 'resolved');
        assert.ok(res1.templateId?.startsWith('tpl_'));
        assert.equal(res1.decoded?.action?.label, c.approveLabel);
        assert.equal(res1.decoded?.fields?.[0]?.value, answerNoteCanary);
        const certifiedTemplateId = res1.templateId!;

        // Step 2: Advance clock 16 days -> triggers PUT /v2/templates/:id refresh (no second POST)
        fakeNow += 16 * 24 * 60 * 60 * 1000;
        const res2 = await client1.ask({
          title: titleCanary,
          screen: { template: makeBespokeCanaryTemplate(c) },
          waitSeconds: 5,
        });
        assert.equal(res2.status, 'resolved');
        assert.equal(res2.templateId, certifiedTemplateId);

        const postTemplates = relay.transcript.filter(
          (t) => t.method === 'POST' && t.pathname === '/v2/templates',
        );
        const putTemplates = relay.transcript.filter(
          (t) => t.method === 'PUT' && t.pathname === `/v2/templates/${certifiedTemplateId}`,
        );
        assert.equal(postTemplates.length, 1, 'Memo hit must not re-POST /v2/templates');
        assert.equal(putTemplates.length, 1, 'Stale cached template must refresh via PUT /v2/templates/:id');

        // Step 3: Fresh cache client referencing certifiedTemplateId triggers unauthenticated GET /templates/:id
        const res3 = await client2.ask({
          title: titleCanary,
          screen: {
            templateId: certifiedTemplateId,
            labels: capturedWireLabels,
            data: capturedWireData,
          },
          waitSeconds: 5,
        });
        assert.equal(res3.status, 'resolved');
        assert.equal(res3.answer?.values?.form?.f0, answerNoteCanary);

        const getTemplates = relay.transcript.filter(
          (t) => t.method === 'GET' && t.pathname === `/templates/${certifiedTemplateId}`,
        );
        assert.equal(getTemplates.length, 1, 'Fresh client must fetch GET /templates/:id');
        const getHeaders = getTemplates[0]!.headers;
        assert.equal(getHeaders['authorization'], undefined, 'GET /templates/:id must send zero Authorization header');
        for (const headerName of Object.keys(getHeaders)) {
          assert.ok(
            !headerName.toLowerCase().startsWith('x-sender-'),
            `GET /templates/:id must send zero X-Sender-* headers (found ${headerName})`,
          );
        }

        // Zero canaries or semantic IDs anywhere across POST/PUT/GET templates or POST /v2/requests
        relay.assertNoCanaryLeaked(allCanaries, '[INV-01.6] full certified bespoke lifecycle');
      } finally {
        client1.close();
        client2.close();
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: `dry_run: true` inadvertently registers skeletons or dispatches previewed payloads to the relay.
    // Invariant: `dry_run: true` validates and renders previews strictly offline with zero network traffic.
    // Verified: Both built-in preset and bespoke inline `screen.template` dry runs via spawned `dist/mcp-entry.js` produce `relay.transcript.length === 0`.
    test('[INV-01.7] dry_run: true for preset and bespoke screen.template makes ZERO network calls', async () => {
      const device = await createTestDevice('Audit iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const presetCanaries = {
        summaryHeader: makeCanary('dr_sh'),
        badge: makeCanary('dr_b'),
        alertTitle: makeCanary('dr_at'),
        alertBody: makeCanary('dr_ab'),
        detailKey: makeCanary('dr_dk'),
        detailVal: makeCanary('dr_dv'),
        diffHeader: makeCanary('dr_dh'),
        diffFile: makeCanary('dr_df'),
        diffOrig: makeCanary('dr_do'),
        diffMod: makeCanary('dr_dm'),
        checklistHeader: makeCanary('dr_ch'),
        checkItem1: makeCanary('dr_c1'),
        checkItem2: makeCanary('dr_c2'),
        approveLabel: makeCanary('dr_ok'),
        declineLabel: makeCanary('dr_no'),
      };
      const bespokeCanaries = {
        header: makeCanary('drb_h'),
        bodyText: makeCanary('drb_t'),
        checkTitle: makeCanary('drb_ct'),
        checkItem: makeCanary('drb_ci'),
        fieldLabel: makeCanary('drb_fl'),
        fieldPlaceholder: makeCanary('drb_fp'),
        approveLabel: makeCanary('drb_ok'),
        declineLabel: makeCanary('drb_no'),
      };

      let mcp: SpawnedMcpSession | undefined;
      try {
        mcp = await spawnMcpSession(fixture.homeDir, fixture.alias);
        const resPreset = await mcp.callToolRaw('notibuddy_notify', {
          title: makeCanary('dr_title1'),
          dry_run: true,
          screen: {
            templateId: 'db_migration_approval',
            slots: makeDbMigrationSlots(presetCanaries),
          },
        });
        assert.equal(resPreset.isError, false, resPreset.text);
        assert.equal(resPreset.json?.status, 'dry_run');
        assert.equal(resPreset.json?.valid, true);
        assert.match(String(resPreset.json?.draft_id), /^drf_[0-9a-f]{16}$/);

        const resBespoke = await mcp.callToolRaw('notibuddy_notify', {
          title: makeCanary('dr_title2'),
          dry_run: true,
          screen: {
            template: makeBespokeCanaryTemplate(bespokeCanaries),
          },
        });
        assert.equal(resBespoke.isError, false, resBespoke.text);
        assert.equal(resBespoke.json?.status, 'dry_run');
        assert.equal(resBespoke.json?.valid, true);
        assert.match(String(resBespoke.json?.draft_id), /^drf_[0-9a-f]{16}$/);

        assert.equal(relay.transcript.length, 0, 'dry_run must make zero HTTP calls');
        assert.equal(relay.wsTranscript.length, 0, 'dry_run must make zero WebSocket connections');
      } finally {
        await mcp?.close();
        await relay.close();
        fixture.cleanup();
      }
    });
  });

  describe('Live Activities, Encrypted Files & Agent Hooks', () => {
    // Threat: Live Activity envelopes leak the user-chosen activity `id` (e.g., project/branch name) in wire `sessionId`, or leak title/status/presentation.
    // Invariant: Live Activity `start`, `update`, and `end` use a random wire `sessionId` (`act_<32 hex>`) unrelated to user `id`, and encrypt all metadata inside HPKE ciphertext.
    // Verified: All 3 lifecycle envelopes decrypt to exact canaries on the device, wire `sessionId` is random `act_<hex>`, and zero canaries appear on wire or stderr.
    test('[INV-01.8] Live Activity (start -> update -> end) uses random wire sessionId and conceals id, title, status, presentation', async () => {
      const device = await createTestDevice('Audit iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const userIdCanary = makeCanary('actid');
      const startTitleCanary = makeCanary('act_t1');
      const startStatusCanary = makeCanary('act_s1');
      const startShortCanary = makeCanary('as1');
      const startSummaryCanary = makeCanary('asum1');
      const updateStatusCanary = makeCanary('act_s2');
      const endStatusCanary = makeCanary('act_s3');

      const allCanaries = [
        userIdCanary,
        startTitleCanary,
        startStatusCanary,
        startShortCanary,
        startSummaryCanary,
        updateStatusCanary,
        endStatusCanary,
      ];

      let mcp: SpawnedMcpSession | undefined;
      try {
        mcp = await spawnMcpSession(fixture.homeDir, fixture.alias);
        const startRes = await mcp.callToolRaw('notibuddy_activity', {
          id: userIdCanary,
          action: 'start',
          title: startTitleCanary,
          status: startStatusCanary,
          step: 1,
          total_steps: 3,
          presentation: { shortTitle: startShortCanary, summary: startSummaryCanary },
        });
        assert.equal(startRes.isError, false, startRes.text);
        assert.equal(startRes.json?.status, 'dispatched');

        const updateRes = await mcp.callToolRaw('notibuddy_activity', {
          id: userIdCanary,
          action: 'update',
          status: updateStatusCanary,
          step: 2,
          total_steps: 3,
        });
        assert.equal(updateRes.isError, false, updateRes.text);

        // Wait for the debounced `activity_update` (5s default) to flush to the relay
        // so all three primitives (`activity_start`, `activity_update`, `activity_end`) are proven on wire.
        const flushDeadline = Date.now() + 7_500;
        while (relay.v2Requests.size < 2 && Date.now() < flushDeadline) {
          await new Promise((r) => setTimeout(r, 100));
        }

        const endRes = await mcp.callToolRaw('notibuddy_activity', {
          id: userIdCanary,
          action: 'end',
          status: endStatusCanary,
          step: 3,
          total_steps: 3,
        });
        assert.equal(endRes.isError, false, endRes.text);
        assert.equal(endRes.json?.status, 'dispatched');

        const envelopes = Array.from(relay.v2Requests.values());
        const primitives = envelopes.map((e) => e.primitive);
        assert.ok(primitives.includes('activity_start'), 'Expected activity_start on wire');
        assert.ok(primitives.includes('activity_update'), 'Expected activity_update on wire');
        assert.ok(primitives.includes('activity_end'), 'Expected activity_end on wire');

        const wireSessionIds = new Set(envelopes.map((e) => e.sessionId));
        assert.equal(wireSessionIds.size, 1, 'All activity revisions must share one random wire sessionId');
        const wireSessionId = Array.from(wireSessionIds)[0]!;
        assert.match(wireSessionId, /^act_[0-9a-f]{32}$/, 'Wire sessionId must be random act_<32 hex>');
        assert.notEqual(wireSessionId, userIdCanary, 'Wire sessionId must never equal user-chosen id');

        const decrypted = await Promise.all(
          envelopes.map((e) => device.decryptV2Request(e, undefined, fixture.record.keys.publicKeyB64u)),
        );
        const startPt = decrypted.find((d) => d.parsed.action === 'start')?.parsed;
        const updatePt = decrypted.find((d) => d.parsed.action === 'update')?.parsed;
        const endPt = decrypted.find((d) => d.parsed.action === 'end')?.parsed;
        assert.equal(startPt?.title, startTitleCanary);
        assert.equal(startPt?.status, startStatusCanary);
        assert.equal(startPt?.presentation?.shortTitle, startShortCanary);
        assert.equal(startPt?.presentation?.summary, startSummaryCanary);
        assert.equal(updatePt?.status, updateStatusCanary);
        assert.equal(endPt?.status, endStatusCanary);

        relay.assertNoCanaryLeaked(allCanaries, '[INV-01.8] activity wire');
        assertNoCanaryLeaked(mcp.getStderr(), allCanaries, '[INV-01.8] MCP stderr');
      } finally {
        await mcp?.close();
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: Phone-to-computer file transfer exposes filenames, MIME types, or file contents in relay HTTP requests, `X-File-Manifest` headers, or `/ack` bodies.
    // Invariant: Filename, MIME type, and file bytes are all encapsulated inside HPKE ciphertext; `list`, `receive`, `X-File-Manifest`, and `/ack` carry zero plaintext metadata.
    // Verified: Spawned `dist/mcp-entry.js` lists, downloads, and decrypts the exact file locally while zero canaries appear on wire, in `X-File-Manifest`, or in stderr.
    test('[INV-01.9] Encrypted file transfer (list + receive) conceals filename, MIME type, and contents', async () => {
      const device = await createTestDevice('Audit iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const nameCanary = makeCanary('fname');
      const mimeCanary = makeCanary('fmime');
      const contentCanary = makeCanary('fbody');
      const allCanaries = [nameCanary, mimeCanary, contentCanary];

      const plaintextBytes = Buffer.from(`Confidential transfer payload: ${contentCanary}\n`, 'utf8');
      const sealed = await device.sealEncryptedFile(
        fixture.record,
        `${nameCanary}.txt`,
        `text/plain; x-tag=${mimeCanary}`,
        plaintextBytes,
      );
      relay.addFile(sealed);

      let mcp: SpawnedMcpSession | undefined;
      try {
        mcp = await spawnMcpSession(fixture.homeDir, fixture.alias);
        const listRes = await mcp.callToolRaw('notibuddy_files', { action: 'list' });
        assert.equal(listRes.isError, false, listRes.text);
        const listedFiles = Array.isArray(listRes.json?.result) ? listRes.json.result : [];
        assert.equal(listedFiles.length, 1);
        assert.equal(listedFiles[0].id, sealed.manifest.id);

        const recvRes = await mcp.callToolRaw('notibuddy_files', {
          action: 'receive',
          id: sealed.manifest.id,
        });
        assert.equal(recvRes.isError, false, recvRes.text);
        const savedPath = recvRes.json?.result?.path as string;
        assert.ok(savedPath && fs.existsSync(savedPath), 'Decrypted file must exist locally');
        assert.ok(path.basename(savedPath).includes(nameCanary));
        assert.equal(fs.readFileSync(savedPath, 'utf8'), plaintextBytes.toString('utf8'));

        const ackEntry = relay.transcript.find(
          (t) => t.method === 'POST' && t.pathname === `/v1/files/${sealed.manifest.id}/ack`,
        );
        assert.ok(ackEntry, 'Client must acknowledge file receipt via POST /v1/files/:id/ack');

        // Verify X-File-Manifest response header itself contains zero filename/MIME/content canaries
        assertNoCanaryLeaked(
          sealed.manifestHeaderB64u,
          allCanaries,
          '[INV-01.9] X-File-Manifest base64url header',
        );
        assertNoCanaryLeaked(
          JSON.stringify(sealed.manifest),
          allCanaries,
          '[INV-01.9] X-File-Manifest decoded JSON',
        );
        relay.assertNoCanaryLeaked(allCanaries, '[INV-01.9] file transfer wire');
        assertNoCanaryLeaked(mcp.getStderr(), allCanaries, '[INV-01.9] MCP stderr');
      } finally {
        await mcp?.close();
        await relay.close();
        fixture.cleanup();
      }
    });

    // Threat: Claude Code PermissionRequest hook leaks shell commands, file edit diffs, or working directory paths on the wire, in stderr, or in `hooks/events.jsonl`.
    // Invariant: `nb hook claude PermissionRequest` encrypts all `Bash` commands, `Edit` diffs, and `cwd` paths end-to-end and logs metadata-only records locally.
    // Verified: Spawned `dist/cli.js hook claude PermissionRequest --grace 0` approves both `Bash` and `Edit` requests with zero canaries on wire, stderr, or `hooks/events.jsonl`.
    test('[INV-01.10] Spawned dist/cli.js hook claude PermissionRequest conceals Bash command, Edit diff, and cwd on wire, stderr, and events.jsonl', async () => {
      const device = await createTestDevice('Audit iPhone');
      const relay = await HostileRelay.create({ device });
      const fixture = await setupPairedHome({ relayUrl: relay.url, device, protocol: 2 });

      const bashCmdCanary = makeCanary('bash_cmd');
      const bashCwdCanary = makeCanary('bash_cwd');
      const bashDescCanary = makeCanary('bash_desc');
      const editFileCanary = makeCanary('edit_file');
      const editOrigCanary = makeCanary('edit_orig');
      const editNewCanary = makeCanary('edit_new');
      const editCwdCanary = makeCanary('edit_cwd');

      const allCanaries = [
        bashCmdCanary,
        bashCwdCanary,
        bashDescCanary,
        editFileCanary,
        editOrigCanary,
        editNewCanary,
        editCwdCanary,
      ];

      const decryptedPayloads: Array<{ primitive: string; plaintext: any }> = [];
      relay.autoReplyV2(
        async (req, plaintext) => {
          decryptedPayloads.push({ primitive: req.primitive, plaintext });
          if (req.primitive === 'diff') {
            return { action: 'approve' };
          }
          return { action: 'Approve' };
        },
        { senderSigPub: fixture.record.keys.publicKeyB64u },
      );

      try {
        // 1. Bash PermissionRequest
        const bashStdin = JSON.stringify({
          hook_event_name: 'PermissionRequest',
          tool_name: 'Bash',
          tool_input: {
            command: `curl -H "X-Secret: ${bashCmdCanary}" https://example.invalid`,
            description: `Should be omitted: ${bashDescCanary}`,
          },
          cwd: `/workspace/${bashCwdCanary}`,
          session_id: 'sess_bash_audit',
        });
        const bashRun = await runCliProcess(
          fixture.homeDir,
          ['hook', 'claude', 'PermissionRequest', '--to', fixture.alias, '--grace', '0', '--timeout', '15'],
          bashStdin,
          { NOTIBUDDY_HOOK_DEBUG: '1' },
        );
        assert.equal(bashRun.code, 0, `Bash hook failed: ${bashRun.stderr}`);
        const bashOut = JSON.parse(bashRun.stdout);
        assert.equal(bashOut?.hookSpecificOutput?.decision?.behavior, 'allow');

        // 2. Edit PermissionRequest (encrypted diff)
        const editStdin = JSON.stringify({
          hook_event_name: 'PermissionRequest',
          tool_name: 'Edit',
          tool_input: {
            file_path: `/workspace/${editCwdCanary}/${editFileCanary}.ts`,
            old_string: `const before = "${editOrigCanary}";`,
            new_string: `const after = "${editNewCanary}";`,
          },
          cwd: `/workspace/${editCwdCanary}`,
          session_id: 'sess_edit_audit',
        });
        const editRun = await runCliProcess(
          fixture.homeDir,
          ['hook', 'claude', 'PermissionRequest', '--to', fixture.alias, '--grace', '0', '--timeout', '15'],
          editStdin,
          { NOTIBUDDY_HOOK_DEBUG: '1' },
        );
        assert.equal(editRun.code, 0, `Edit hook failed: ${editRun.stderr}`);
        const editOut = JSON.parse(editRun.stdout);
        assert.equal(editOut?.hookSpecificOutput?.decision?.behavior, 'allow');

        // Verify device decrypted both requests accurately
        const bashPayload = decryptedPayloads.find((p) => p.primitive === 'approval')?.plaintext;
        assert.ok(bashPayload?.message?.includes(bashCmdCanary), 'Device must see Bash command');
        assert.ok(bashPayload?.message?.includes(bashCwdCanary), 'Device must see Bash cwd');
        assert.ok(
          !bashPayload?.message?.includes(bashDescCanary),
          'Untrusted tool_input.description must be omitted',
        );

        const editPayload = decryptedPayloads.find((p) => p.primitive === 'diff')?.plaintext;
        assert.ok(editPayload?.filename?.includes(editFileCanary));
        assert.ok(editPayload?.original?.includes(editOrigCanary));
        assert.ok(editPayload?.modified?.includes(editNewCanary));

        // Verify zero canaries on wire, stderr, and hooks/events.jsonl
        relay.assertNoCanaryLeaked(allCanaries, '[INV-01.10] hook wire');
        assertNoCanaryLeaked(bashRun.stderr + editRun.stderr, allCanaries, '[INV-01.10] hook stderr');
        const eventsLogPath = path.join(fixture.homeDir, 'hooks', 'events.jsonl');
        if (fs.existsSync(eventsLogPath)) {
          assertNoCanaryLeaked(
            fs.readFileSync(eventsLogPath),
            allCanaries,
            '[INV-01.10] hooks/events.jsonl',
          );
        }
      } finally {
        await relay.close();
        fixture.cleanup();
      }
    });
  });
});
