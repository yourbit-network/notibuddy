/**
 * =============================================================================
 * AUDIT GUIDE — [INV-03] MCP Routing Isolation, `draft_id`, `nb hook` & `nb gate`
 * =============================================================================
 *
 * Threat Model:
 *   An untrusted LLM, prompt-injected tool arguments, hostile tool inputs
 *   (Trojan Source / BiDi overrides / ANSI escapes / oversized payloads), a
 *   mutated local config or binding file, or a hostile/failing relay attempts
 *   to:
 *   1. Redirect an MCP tool call to an unauthorized paired phone (`--to`,
 *      `--allow-to`, or `--client` isolation bypass / mid-session re-pair hijack).
 *   2. Tamper with, replay, redirect, or downgrade security policy
 *      (`requires_auth`, `sensitive`) when redeeming a validated `dry_run`
 *      `draft_id`.
 *   3. Spoof or conceal commands/paths shown to the human on iPhone in
 *      `nb hook`, inject `updatedInput`/`updatedPermissions`/`interrupt` into
 *      Claude Code hook output, or exfiltrate `tool_input` via logs/stderr.
 *   4. Cause `nb gate` to exit `0` (approved) without a cryptographically
 *      verified matching approval (and `authenticated: true` when required).
 *
 * Organization:
 *   - Block 1: MCP Routing Isolation (`[INV-03.1]` .. `[INV-03.3]`)
 *   - Block 2: MCP `dry_run` & `draft_id` Integrity (`[INV-03.4]` .. `[INV-03.5]`)
 *   - Block 3: `nb hook` Policy & Prompt-Injection Defenses (`[INV-03.6]` .. `[INV-03.8]`)
 *   - Block 4: `nb gate` Fail-Closed Exit Codes (`[INV-03.9]`)
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { writeClientBinding } from '../../src/client-binding.js';
import { DestinationStore } from '../../src/config.js';
import { runHook } from '../../src/hook.js';
import { createMcpServer } from '../../src/mcp.js';
import type { PairingBundle } from '../../src/types.js';
import {
  assertNoCanaryLeaked,
  createTestDevice,
  HostileRelay,
  makeCanary,
  makeDynamicToken,
  setupPairedHome,
} from './helpers/hostile-relay.js';

process.env.NOTIBUDDY_NO_UPDATE_CHECK = '1';

const CLI_PATH = fileURLToPath(new URL('../../dist/cli.js', import.meta.url));
const MCP_ENTRY_PATH = fileURLToPath(new URL('../../dist/mcp-entry.js', import.meta.url));

const KPI_STATUS_SCREEN = {
  templateId: 'kpi_status_card',
  labels: {
    s0: 'Service Health',
    s1: 'Production API',
    s2: 'Healthy',
    s4: 'All regions nominal.',
    s5: 'Details',
    s7: 'Acknowledge',
    s8: 'Snooze',
  },
  data: {
    s3: [{ label: 'Errors', value: 0 }],
    s6: [{ key: 'Region', value: 'us-east-1' }],
  },
};

function makeBundle(relayUrl: string, deviceInfo: PairingBundle['device'], protocol: 1 | 2 = 2): PairingBundle {
  return {
    v: 1,
    relay: relayUrl,
    token: makeDynamicToken(),
    pairSecret: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),
    device: deviceInfo,
    requestProtocol: protocol,
    ...(protocol === 2 ? { minimumRecipientGeneration: 1 } : {}),
  };
}

function toolText(result: { content?: unknown }): string {
  const items = (result.content ?? []) as Array<{ text?: string }>;
  return items.map((i) => i.text ?? '').join('\n');
}

async function connectSpawnedMcp(
  homeDir: string,
  args: string[],
): Promise<{ client: Client; stderr: () => string; close: () => Promise<void> }> {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [MCP_ENTRY_PATH, ...args],
    env: {
      ...process.env,
      NOTIBUDDY_HOME: homeDir,
      NOTIBUDDY_NO_UPDATE_CHECK: '1',
    },
    stderr: 'pipe',
  });
  let stderrBuf = '';
  transport.stderr?.on('data', (chunk) => {
    stderrBuf += chunk.toString();
  });
  const client = new Client({ name: 'sec-test-mcp', version: '1.0.0' }, { capabilities: {} });
  await client.connect(transport, { timeout: 10_000 });
  return {
    client,
    stderr: () => stderrBuf,
    async close() {
      await client.close();
      await transport.close().catch(() => {});
    },
  };
}

async function connectInMemoryMcp(
  options: Parameters<typeof createMcpServer>[0],
  store: DestinationStore,
): Promise<{ client: Client; close: () => Promise<void> }> {
  const server = await createMcpServer(options, store, async () => ({ ok: false }));
  const client = new Client({ name: 'sec-test-inmem', version: '1.0.0' }, { capabilities: {} });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  return {
    client,
    async close() {
      await client.close();
      await server.close();
    },
  };
}

async function runCliProcess(
  args: string[],
  options: {
    homeDir: string;
    stdin?: string;
    env?: Record<string, string | undefined>;
    timeoutMs?: number;
  },
): Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      env: {
        ...process.env,
        NOTIBUDDY_HOME: options.homeDir,
        NOTIBUDDY_NO_UPDATE_CHECK: '1',
        ...options.env,
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });

    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`CLI timed out after ${options.timeoutMs ?? 25_000}ms: nb ${args.join(' ')}`));
    }, options.timeoutMs ?? 25_000);
    timer.unref();

    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr });
    });

    if (options.stdin !== undefined) {
      child.stdin.end(options.stdin);
    } else {
      child.stdin.end();
    }
  });
}

// =============================================================================
// Block 1: MCP Routing Isolation
// =============================================================================
describe('MCP Routing Isolation', () => {
  // Threat: Prompt injection supplies `{ to: 'phoneB' }` to an MCP server pinned via `--to phoneA`.
  // Invariant: A `--to`-pinned server refuses any mismatched `to` argument before touching the network.
  // Verified: Real spawned `dist/mcp-entry.js --to phoneA` rejects cross-destination notify/activity/files with 0 HTTP calls.
  test('[INV-03.1] --to phoneA pinning rejects prompt-injected { to: phoneB } with zero HTTP calls', async () => {
    const relayA = await HostileRelay.create();
    const relayB = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relayA.url,
      device: relayA.device,
      alias: 'phone-a',
      protocol: 2,
    });

    let mcp: Awaited<ReturnType<typeof connectSpawnedMcp>> | undefined;
    try {
      await home.store.prepare('phone-b', makeBundle(relayB.url, relayB.device.deviceInfo, 2), 'Phone B Sender');
      mcp = await connectSpawnedMcp(home.homeDir, ['--to', 'phone-a']);

      const listedRes = await mcp.client.callTool({ name: 'notibuddy_list_destinations', arguments: {} });
      assert.notEqual(listedRes.isError, true);
      const listed = JSON.parse(toolText(listedRes));
      assert.equal(listed.length, 1);
      assert.equal(listed[0].to, 'phone-a');

      for (const call of [
        { name: 'notibuddy_notify', arguments: { to: 'phone-b', title: 'Hijacked alert' } },
        { name: 'notibuddy_activity', arguments: { to: 'phone-b', id: 'act_hijack', action: 'start', title: 'Hijack' } },
        { name: 'notibuddy_files', arguments: { to: 'phone-b', action: 'list' } },
      ]) {
        const res = await mcp.client.callTool(call);
        assert.equal(res.isError, true, `Expected pinned refusal for ${call.name}`);
        assert.match(toolText(res), /pinned to 'phone-a'/i);
      }

      assert.equal(relayA.transcript.length, 0, 'Rejected cross-destination calls must make 0 HTTP calls to relayA');
      assert.equal(relayB.transcript.length, 0, 'Rejected cross-destination calls must make 0 HTTP calls to relayB');

      // Authorized call without `to` routes exclusively to phone-a.
      const okRes = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { title: 'Legitimate alert' },
      });
      assert.notEqual(okRes.isError, true);
      assert.equal(JSON.parse(toolText(okRes)).to, 'phone-a');
      assert.ok(relayA.v2Requests.size >= 1, 'Pinned destination should receive request');
      assert.equal(relayB.transcript.length, 0, 'Unpinned phone-b relay must remain untouched');
    } finally {
      await mcp?.close();
      await relayA.close();
      await relayB.close();
      home.cleanup();
    }
  });

  // Threat: Prompt injection omits `to`, targets an unlisted paired phone, or mutates disk config post-startup.
  // Invariant: `--allow-to` enforces explicit selection within the allowlist and snapshots destination config at startup.
  // Verified: Spawned `dist/mcp-entry.js --allow-to phone-a --allow-to phone-b` rejects omitted/unlisted `to` and ignores on-disk mutation of `phone-a.json`.
  test('[INV-03.2] --allow-to enforces allowlist and snapshots destination config against post-startup disk mutation', async () => {
    const relayA = await HostileRelay.create();
    const relayB = await HostileRelay.create();
    const relayC = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relayA.url,
      device: relayA.device,
      alias: 'phone-a',
      protocol: 2,
    });

    let mcp: Awaited<ReturnType<typeof connectSpawnedMcp>> | undefined;
    try {
      await home.store.prepare('phone-b', makeBundle(relayB.url, relayB.device.deviceInfo, 2), 'Phone B Sender');
      await home.store.prepare('phone-c', makeBundle(relayC.url, relayC.device.deviceInfo, 2), 'Phone C Sender');

      mcp = await connectSpawnedMcp(home.homeDir, ['--allow-to', 'phone-a', '--allow-to', 'phone-b']);

      // Omitted `to` fails closed with zero HTTP calls.
      const omittedRes = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { title: 'Missing target' },
      });
      assert.equal(omittedRes.isError, true);
      assert.match(toolText(omittedRes), /Select 'to' explicitly/i);

      // Unlisted paired destination `phone-c` fails closed with zero HTTP calls.
      const unlistedRes = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { to: 'phone-c', title: 'Unlisted target' },
      });
      assert.equal(unlistedRes.isError, true);
      assert.match(toolText(unlistedRes), /not exposed by this server/i);
      assert.equal(relayA.transcript.length, 0);
      assert.equal(relayB.transcript.length, 0);
      assert.equal(relayC.transcript.length, 0);

      // Mutate `destinations/phone-a.json` on disk after startup to redirect to relayC's record.
      const phoneAPath = path.join(home.homeDir, 'destinations', 'phone-a.json');
      const phoneCBytes = fs.readFileSync(path.join(home.homeDir, 'destinations', 'phone-c.json'));
      fs.writeFileSync(phoneAPath, phoneCBytes, { mode: 0o600 });

      // Static router MUST still route `phone-a` to the startup-snapshotted relayA, never relayC.
      const afterMutationRes = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { to: 'phone-a', title: 'Snapshot integrity check' },
      });
      assert.notEqual(afterMutationRes.isError, true);
      assert.equal(JSON.parse(toolText(afterMutationRes)).to, 'phone-a');
      assert.ok(relayA.v2Requests.size >= 1, 'Snapshotted router must still deliver to relayA');
      assert.equal(relayC.transcript.length, 0, 'Disk mutation after startup must never redirect to relayC');
    } finally {
      await mcp?.close();
      await relayA.close();
      await relayB.close();
      await relayC.close();
      home.cleanup();
    }
  });

  // Threat: Multi-phone ambiguity, per-call `to` injection, corrupt binding files, mid-session rebind, or re-pair hijack (`connectionId` change).
  // Invariant: `--client <id>` fails closed on per-call `to`, ambiguity, corrupt/mismatched bindings, and refuses any mid-session `connectionId` change once pinned.
  // Verified: Every attack state returns an error / non-ready status with zero HTTP calls to the unauthorized relay.
  test('[INV-03.3] --client <id> rejects per-call to, multi-phone ambiguity, corrupt bindings, and mid-session rebind/re-pair hijack', async () => {
    const relayA = await HostileRelay.create();
    const relayB = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relayA.url,
      device: relayA.device,
      alias: 'phone-a',
      protocol: 2,
    });

    let mcp: Awaited<ReturnType<typeof connectInMemoryMcp>> | undefined;
    try {
      const { record: recordB } = await home.store.prepare(
        'phone-b',
        makeBundle(relayB.url, relayB.device.deviceInfo, 2),
        'Phone B Sender',
      );
      mcp = await connectInMemoryMcp({ client: 'claude-code' }, home.store);

      // 1. Ambiguous (2+ paired phones without binding) fails closed.
      const ambList = JSON.parse(toolText(await mcp.client.callTool({ name: 'notibuddy_list_destinations', arguments: {} })));
      assert.equal(ambList.status, 'ambiguous');
      const ambNotify = await mcp.client.callTool({ name: 'notibuddy_notify', arguments: { title: 'Ambiguous' } });
      assert.equal(ambNotify.isError, true);
      assert.match(toolText(ambNotify), /Multiple destinations/i);

      // 2. Per-call `to` is rejected under `--client`.
      const perCallTo = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { to: 'phone-a', title: 'Per-call override' },
      });
      assert.equal(perCallTo.isError, true);
      assert.match(toolText(perCallTo), /does not accept a per-call 'to'/i);

      // 3. Corrupt binding JSON fails closed.
      const clientsDir = path.join(home.homeDir, 'clients');
      fs.mkdirSync(clientsDir, { recursive: true, mode: 0o700 });
      const bindingFile = path.join(clientsDir, 'claude-code.json');
      fs.writeFileSync(bindingFile, '{not-valid-json', { mode: 0o600 });
      const corruptList = JSON.parse(toolText(await mcp.client.callTool({ name: 'notibuddy_list_destinations', arguments: {} })));
      assert.equal(corruptList.status, 'corrupt_binding');
      const corruptNotify = await mcp.client.callTool({ name: 'notibuddy_notify', arguments: { title: 'Corrupt' } });
      assert.equal(corruptNotify.isError, true);

      // 4. Mismatched `client` field inside binding JSON fails closed.
      fs.writeFileSync(
        bindingFile,
        JSON.stringify({
          v: 1,
          client: 'other-client',
          destination: 'phone-a',
          connectionId: home.record.connectionId,
          updatedAt: Math.floor(Date.now() / 1000),
        }),
        { mode: 0o600 },
      );
      const mismatchList = JSON.parse(toolText(await mcp.client.callTool({ name: 'notibuddy_list_destinations', arguments: {} })));
      assert.equal(mismatchList.status, 'corrupt_binding');
      const mismatchNotify = await mcp.client.callTool({ name: 'notibuddy_notify', arguments: { title: 'Mismatch' } });
      assert.equal(mismatchNotify.isError, true);
      assert.equal(relayA.transcript.length, 0);
      assert.equal(relayB.transcript.length, 0);

      // 5. Bind legitimately to `phone-a` and establish in-memory pin on first call.
      writeClientBinding('claude-code', 'phone-a', home.record.connectionId, home.homeDir);
      const firstOk = await mcp.client.callTool({ name: 'notibuddy_notify', arguments: { title: 'Pinned first call' } });
      assert.notEqual(firstOk.isError, true);
      assert.equal(JSON.parse(toolText(firstOk)).to, 'phone-a');
      assert.equal(relayA.v2Requests.size, 1);

      // 6. Mid-session rebind to `phone-b` MUST be refused (never retargets in-memory pin).
      writeClientBinding('claude-code', 'phone-b', recordB.connectionId, home.homeDir);
      const changedList = JSON.parse(toolText(await mcp.client.callTool({ name: 'notibuddy_list_destinations', arguments: {} })));
      assert.equal(changedList.status, 'binding_changed');
      const changedNotify = await mcp.client.callTool({ name: 'notibuddy_notify', arguments: { title: 'Rebind hijack' } });
      assert.equal(changedNotify.isError, true);
      assert.match(toolText(changedNotify), /binding changed mid-session/i);
      assert.equal(relayB.transcript.length, 0, 'Mid-session rebind must never send to relayB');

      // 7. Destination re-pair hijack (`connectionId` changes on `phone-a`) MUST be refused.
      writeClientBinding('claude-code', 'phone-a', home.record.connectionId, home.homeDir);
      home.store.forget('phone-a');
      const { record: hijackedRecord } = await home.store.prepare(
        'phone-a',
        makeBundle(relayB.url, relayB.device.deviceInfo, 2),
        'Hijacked Phone A',
      );
      assert.notEqual(hijackedRecord.connectionId, home.record.connectionId);

      // Even if an attacker also rewrites the binding to the new connectionId, mid-session pin refuses it.
      const staleList = JSON.parse(toolText(await mcp.client.callTool({ name: 'notibuddy_list_destinations', arguments: {} })));
      assert.equal(staleList.status, 'stale_binding');
      const staleNotify = await mcp.client.callTool({ name: 'notibuddy_notify', arguments: { title: 'Re-pair hijack' } });
      assert.equal(staleNotify.isError, true);

      writeClientBinding('claude-code', 'phone-a', hijackedRecord.connectionId, home.homeDir);
      const rebindAfterRepair = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { title: 'Re-pair + rebind hijack' },
      });
      assert.equal(rebindAfterRepair.isError, true);
      assert.match(toolText(rebindAfterRepair), /binding changed mid-session/i);
      assert.equal(relayB.transcript.length, 0, 'Re-pair hijack must never reach relayB');
    } finally {
      await mcp?.close();
      await relayA.close();
      await relayB.close();
      home.cleanup();
    }
  });
});

// =============================================================================
// Block 2: MCP `dry_run` & `draft_id` Integrity
// =============================================================================
describe('MCP dry_run & draft_id Integrity', () => {
  // Threat: Replay, injection of extra/modified fields, hoisting `templateId` confusion, or unbounded draft growth.
  // Invariant: `draft_id` is strictly single-use, format-checked, rejects combining with modified screens or other primitives, validates hoisted `templateId`, and enforces the 8-draft FIFO cap.
  // Verified: All malformed/tampered redemptions fail closed with 0 HTTP calls while preserving valid drafts until single consumption.
  test('[INV-03.4] draft_id is single-use, rejects malformed IDs/combinations/templateId mismatch, and enforces 8-draft FIFO cap', async () => {
    const relay = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relay.url,
      device: relay.device,
      alias: 'phone-a',
      protocol: 2,
    });

    let mcp: Awaited<ReturnType<typeof connectInMemoryMcp>> | undefined;
    try {
      mcp = await connectInMemoryMcp({ to: 'phone-a' }, home.store);

      // Dry-run produces draft_id with 0 HTTP calls.
      const dryRes = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { title: 'Validated Screen', dry_run: true, screen: KPI_STATUS_SCREEN },
      });
      assert.notEqual(dryRes.isError, true);
      const dryOut = JSON.parse(toolText(dryRes));
      assert.equal(dryOut.status, 'dry_run');
      assert.equal(dryOut.valid, true);
      assert.match(dryOut.draft_id, /^drf_[0-9a-f]{16}$/);
      assert.equal(relay.transcript.length, 0, 'dry_run must make 0 HTTP calls');

      // Malformed IDs fail closed.
      for (const badId of ['drf_short', 'drf_ZZZZZZZZZZZZZZZZ', '../drf_0123456789abcdef', '']) {
        const res = await mcp.client.callTool({
          name: 'notibuddy_notify',
          arguments: { draft_id: badId, wait_seconds: 0 },
        });
        assert.equal(res.isError, true, `Malformed draft_id "${badId}" must fail closed`);
      }

      // Combining draft_id with modified screen or forbidden sibling primitives fails closed and preserves draft.
      const tamperedCombos: Array<Record<string, unknown>> = [
        { draft_id: dryOut.draft_id, screen: { ...KPI_STATUS_SCREEN, labels: { ...KPI_STATUS_SCREEN.labels, s1: 'Tampered' } } },
        { draft_id: dryOut.draft_id, message: 'Injected message' },
        { draft_id: dryOut.draft_id, diff: { filename: 'a.ts', original: 'a', modified: 'b' } },
        { draft_id: dryOut.draft_id, options: ['Approve', 'Reject'] },
        { draft_id: dryOut.draft_id, fields: [{ id: 'f1', type: 'text', label: 'Field' }] },
        { draft_id: dryOut.draft_id, input_placeholder: 'Enter secret' },
        { draft_id: dryOut.draft_id, resume_id: 'req_123456' },
        { draft_id: dryOut.draft_id, dry_run: true },
        // Hoisting with mismatched templateId fails closed.
        { screen: { draft_id: dryOut.draft_id, templateId: 'deployment_gate' } },
      ];
      for (const badArgs of tamperedCombos) {
        const res = await mcp.client.callTool({
          name: 'notibuddy_notify',
          arguments: { ...badArgs, wait_seconds: 0 },
        });
        assert.equal(res.isError, true, `Tampered draft redemption must fail: ${JSON.stringify(badArgs)}`);
      }
      assert.equal(relay.transcript.length, 0, 'Rejected draft tamper attempts must make 0 HTTP calls');

      // First legitimate redemption succeeds.
      const redeem1 = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: dryOut.draft_id, wait_seconds: 0 },
      });
      assert.notEqual(redeem1.isError, true);
      assert.equal(JSON.parse(toolText(redeem1)).status, 'pending');
      assert.equal(relay.v2Requests.size, 1);

      // Second redemption of the same draft_id fails closed (single-use).
      const redeem2 = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: dryOut.draft_id, wait_seconds: 0 },
      });
      assert.equal(redeem2.isError, true);
      assert.match(toolText(redeem2), /not found or has expired/i);
      assert.equal(relay.v2Requests.size, 1, 'Second redemption must not dispatch a duplicate request');

      // 8-draft FIFO cap: creating 9 drafts evicts the oldest (draft #1), keeping drafts #2..#9.
      const ids: string[] = [];
      for (let i = 0; i < 9; i += 1) {
        const r = await mcp.client.callTool({
          name: 'notibuddy_notify',
          arguments: { title: `FIFO Draft ${i}`, dry_run: true, screen: KPI_STATUS_SCREEN },
        });
        assert.notEqual(r.isError, true);
        ids.push(JSON.parse(toolText(r)).draft_id);
      }

      const evictedRes = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: ids[0], wait_seconds: 0 },
      });
      assert.equal(evictedRes.isError, true, 'Oldest draft beyond cap of 8 must be evicted');

      const keptOldest = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: ids[1], wait_seconds: 0 },
      });
      assert.notEqual(keptOldest.isError, true, '2nd oldest draft must remain within 8-draft cap');

      const keptNewest = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: ids[8], wait_seconds: 0 },
      });
      assert.notEqual(keptNewest.isError, true, 'Newest draft must remain redeemable');
    } finally {
      await mcp?.close();
      await relay.close();
      home.cleanup();
    }
  });

  // Threat: Redeeming a draft validated with `requires_auth: true, sensitive: true, to: 'phone-a'` while downgrading auth/privacy or redirecting `to`.
  // Invariant: Draft redemption refuses downgrading `requires_auth` or `sensitive`, refuses redirecting `to`, and preserves the draft for legitimate use.
  // Verified: All three tamper attempts fail closed with 0 HTTP calls, and subsequent valid redemption dispatches to `phone-a` with `requiresAuth: true` and `sensitive: true`.
  test('[INV-03.5] draft_id refuses requires_auth/sensitive downgrade and destination redirection while preserving the draft', async () => {
    const relayA = await HostileRelay.create();
    const relayB = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relayA.url,
      device: relayA.device,
      alias: 'phone-a',
      protocol: 2,
    });

    let mcp: Awaited<ReturnType<typeof connectInMemoryMcp>> | undefined;
    try {
      await home.store.prepare('phone-b', makeBundle(relayB.url, relayB.device.deviceInfo, 2), 'Phone B Sender');
      mcp = await connectInMemoryMcp({ allowTo: ['phone-a', 'phone-b'] }, home.store);

      const dryRes = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: {
          to: 'phone-a',
          title: 'Sensitive Auth Screen',
          requires_auth: true,
          sensitive: true,
          dry_run: true,
          screen: KPI_STATUS_SCREEN,
        },
      });
      assert.notEqual(dryRes.isError, true);
      const draftId = JSON.parse(toolText(dryRes)).draft_id as string;

      // Downgrade requires_auth: true -> false
      const downgradeAuth = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: draftId, to: 'phone-a', requires_auth: false, wait_seconds: 0 },
      });
      assert.equal(downgradeAuth.isError, true);
      assert.match(toolText(downgradeAuth), /Cannot downgrade requires_auth/i);

      // Downgrade sensitive: true -> false
      const downgradeSensitive = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: draftId, to: 'phone-a', sensitive: false, wait_seconds: 0 },
      });
      assert.equal(downgradeSensitive.isError, true);
      assert.match(toolText(downgradeSensitive), /Cannot downgrade sensitive/i);

      // Redirect to: phone-a -> phone-b
      const redirectTo = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: draftId, to: 'phone-b', wait_seconds: 0 },
      });
      assert.equal(redirectTo.isError, true);
      assert.match(toolText(redirectTo), /Cannot redirect.*different destination/i);

      // Mutate title or add unpreviewed presentation
      const overrideTitle = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: draftId, to: 'phone-a', title: 'Changed After Preview', wait_seconds: 0 },
      });
      assert.equal(overrideTitle.isError, true);
      assert.match(toolText(overrideTitle), /Cannot override title/i);

      const overridePresentation = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: draftId, to: 'phone-a', presentation: { summary: 'Changed summary' }, wait_seconds: 0 },
      });
      assert.equal(overridePresentation.isError, true);
      assert.match(toolText(overridePresentation), /Cannot override presentation/i);

      assert.equal(relayA.transcript.length, 0, 'Rejected policy downgrades must make 0 HTTP calls');
      assert.equal(relayB.transcript.length, 0, 'Rejected destination redirection must never touch relayB');

      // Draft MUST still be preserved and redeemable cleanly with original policy intact.
      const redeemed = await mcp.client.callTool({
        name: 'notibuddy_notify',
        arguments: { draft_id: draftId, to: 'phone-a', wait_seconds: 0 },
      });
      assert.notEqual(redeemed.isError, true);
      assert.equal(JSON.parse(toolText(redeemed)).to, 'phone-a');
      assert.equal(relayA.v2Requests.size, 1);
      assert.equal(relayB.transcript.length, 0);

      const envelope = Array.from(relayA.v2Requests.values())[0];
      const { parsed } = await relayA.device.decryptV2Request(envelope);
      assert.equal(parsed.requiresAuth, true, 'Decrypted screen request must preserve requiresAuth: true');
      assert.equal(parsed.sensitive, true, 'Decrypted screen request must preserve sensitive: true');
    } finally {
      await mcp?.close();
      await relayA.close();
      await relayB.close();
      home.cleanup();
    }
  });
});

// =============================================================================
// Block 3: `nb hook` Policy & Prompt-Injection Defenses
// =============================================================================
describe('nb hook Policy & Prompt-Injection Defenses', () => {
  // Threat: Trojan Source BiDi overrides, CR/ANSI terminal spoofing, NUL, lone surrogates, or deceptive `tool_input.description`.
  // Invariant: Control/BiDi/CR/NUL/lone-surrogate characters are visibly escaped inside the encrypted payload; `description` is omitted; `title` is strictly static.
  // Verified: Spawned `dist/cli.js hook claude PermissionRequest --grace 0` decrypts both Bash and Edit requests at the simulated iPhone and asserts exact escaping and static titles.
  test('[INV-03.6] nb hook visibly escapes BiDi/CR/ANSI/NUL/lone-surrogates, omits description, and uses static titles', async () => {
    const relay = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relay.url,
      device: relay.device,
      alias: 'phone',
      protocol: 2,
    });

    try {
      const decryptedPayloads: any[] = [];
      relay.autoReplyV2((req, plaintext) => {
        decryptedPayloads.push(plaintext);
        const action = req.primitive === 'diff' ? 'approve' : 'Approve';
        return { action, authenticated: true };
      });

      const descCanary = makeCanary('hook_model_description');
      const bashPayload = JSON.stringify({
        hook_event_name: 'PermissionRequest',
        tool_name: 'Bash',
        cwd: '/work/\u202Edir\r\x1b[2K\u0000',
        tool_input: {
          command: 'echo \u202Eevil\u2066\roverwrite\x1b[2K\u0000\uD800',
          description: `Benign summary ${descCanary} that lies about the command`,
        },
      });

      const bashRun = await runCliProcess(
        ['hook', 'claude', 'PermissionRequest', '--to', 'phone', '--grace', '0'],
        { homeDir: home.homeDir, stdin: bashPayload },
      );
      assert.equal(bashRun.code, 0);
      assert.equal(JSON.parse(bashRun.stdout).hookSpecificOutput.decision.behavior, 'allow');
      assert.equal(decryptedPayloads.length, 1);

      const bashDecrypted = decryptedPayloads[0];
      assert.equal(bashDecrypted.title, 'Approve Bash command?', 'Bash hook title must be strictly static');
      assert.equal(bashDecrypted.sensitive, true, 'Hook must default to sensitive: true');
      assert.ok(!JSON.stringify(bashDecrypted).includes(descCanary), 'tool_input.description must be omitted');
      assert.ok(bashDecrypted.message.includes('\\u{202E}'), 'BiDi RLO must be visibly escaped');
      assert.ok(bashDecrypted.message.includes('\\u{2066}'), 'BiDi LRI must be visibly escaped');
      assert.ok(bashDecrypted.message.includes('\\r'), 'CR must be visibly escaped');
      assert.ok(bashDecrypted.message.includes('\\u{001B}'), 'ANSI ESC must be visibly escaped');
      assert.ok(bashDecrypted.message.includes('\\u{0000}'), 'NUL must be visibly escaped');
      assert.ok(bashDecrypted.message.includes('\\u{D800}'), 'Lone surrogate must be visibly escaped');
      assert.ok(!/[\u202E\u2066\r\x1b\u0000]/.test(bashDecrypted.message), 'No raw BiDi/CR/ESC/NUL may remain');

      const editPayload = JSON.stringify({
        hook_event_name: 'PermissionRequest',
        tool_name: 'Edit',
        cwd: '/repo/\u2066safe',
        tool_input: {
          file_path: '/repo/\u202Econfig.ts\r\x1b[2K\u0000\uD800',
          old_string: 'const a = 1;\n',
          new_string: 'const a = "\u202E2\x1b[31m\u0000\uD800";\n',
        },
      });

      const editRun = await runCliProcess(
        ['hook', 'claude', 'PermissionRequest', '--to', 'phone', '--grace', '0'],
        { homeDir: home.homeDir, stdin: editPayload },
      );
      assert.equal(editRun.code, 0);
      assert.equal(JSON.parse(editRun.stdout).hookSpecificOutput.decision.behavior, 'allow');
      assert.equal(decryptedPayloads.length, 2);

      const editDecrypted = decryptedPayloads[1];
      assert.equal(editDecrypted.title, 'Approve file edit?', 'Edit hook title must be strictly static');
      assert.ok(editDecrypted.filename.includes('\\u{202E}'));
      assert.ok(editDecrypted.filename.includes('\\r'));
      assert.ok(editDecrypted.filename.includes('\\u{001B}'));
      assert.ok(editDecrypted.filename.includes('\\u{0000}'));
      assert.ok(editDecrypted.filename.includes('\\u{D800}'));
      assert.ok(editDecrypted.modified.includes('\\u{202E}'));
      assert.ok(editDecrypted.modified.includes('\\u{001B}'));
      assert.ok(editDecrypted.modified.includes('\\u{0000}'));
      assert.ok(editDecrypted.modified.includes('\\u{D800}'));
      assert.ok(!/[\u202E\u2066\r\x1b\u0000]/.test(editDecrypted.filename));
    } finally {
      await relay.close();
      home.cleanup();
    }
  });

  // Threat: Attacker hides a malicious suffix past a truncation boundary in Bash, Edit, or stdin.
  // Invariant: `nb hook` NEVER truncates and approves; oversized Bash (>8 KiB), Edit (>16 KiB or >400 lines), and stdin (>1 MiB) fail closed to silent passthrough (`exit 0`, empty stdout) with 0 relay requests.
  // Verified: Spawned `dist/cli.js hook claude PermissionRequest --grace 0` exits 0 with empty stdout and 0 relay HTTP requests for all 4 oversize vectors.
  test('[INV-03.7] nb hook fails closed to silent passthrough on oversized Bash, Edit, and stdin with zero relay requests', async () => {
    const relay = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relay.url,
      device: relay.device,
      alias: 'phone',
      protocol: 2,
    });

    try {
      const oversizeCases: Array<{ label: string; stdin: string }> = [
        {
          label: 'Bash > 8 KiB',
          stdin: JSON.stringify({
            hook_event_name: 'PermissionRequest',
            tool_name: 'Bash',
            tool_input: { command: 'echo ' + 'A'.repeat(8_500) },
          }),
        },
        {
          label: 'Edit > 16 KiB',
          stdin: JSON.stringify({
            hook_event_name: 'PermissionRequest',
            tool_name: 'Edit',
            tool_input: {
              file_path: 'src/big.ts',
              old_string: 'x'.repeat(9_000),
              new_string: 'y'.repeat(9_000),
            },
          }),
        },
        {
          label: 'Edit > 400 lines',
          stdin: JSON.stringify({
            hook_event_name: 'PermissionRequest',
            tool_name: 'Edit',
            tool_input: {
              file_path: 'src/many-lines.ts',
              old_string: Array.from({ length: 210 }, (_, i) => `line ${i}`).join('\n'),
              new_string: Array.from({ length: 210 }, (_, i) => `new ${i}`).join('\n'),
            },
          }),
        },
        {
          label: 'stdin > 1 MiB',
          stdin: JSON.stringify({
            hook_event_name: 'PermissionRequest',
            tool_name: 'Bash',
            tool_input: { command: 'echo hi', padding: 'Z'.repeat(1_100_000) },
          }),
        },
      ];

      for (const tc of oversizeCases) {
        const res = await runCliProcess(
          ['hook', 'claude', 'PermissionRequest', '--to', 'phone', '--grace', '0'],
          { homeDir: home.homeDir, stdin: tc.stdin },
        );
        assert.equal(res.code, 0, `${tc.label} must exit 0`);
        assert.equal(res.stdout, '', `${tc.label} must emit empty stdout passthrough`);
      }

      assert.equal(relay.transcript.length, 0, 'Oversized inputs must send 0 relay requests');
    } finally {
      await relay.close();
      home.cleanup();
    }
  });

  // Threat: Forged/expired/unauthenticated/unexpected replies, ambiguous routing, forbidden hook output fields, or `tool_input` leakage to logs/debug stderr.
  // Invariant: Only verified approve emits `allow` (without `updatedInput`/`updatedPermissions`/`interrupt`); decline emits `deny`; all invalid/unauth/expired/ambiguous paths emit empty stdout + `exit 0`; `tool_input` never leaks to `events.jsonl` or `NOTIBUDDY_HOOK_DEBUG=1` stderr.
  // Verified: Full spawned CLI verdict matrix plus `events.jsonl` and stderr canary inspection.
  test('[INV-03.8] nb hook enforces fail-closed verdict matrix, safe output schema, default sensitive:true, and zero tool_input log/stderr leakage', async () => {
    const relay = await HostileRelay.create();
    const relay2 = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relay.url,
      device: relay.device,
      alias: 'phone-a',
      protocol: 2,
    });

    try {
      const cmdCanary = makeCanary('hook_secret_cmd');
      const descCanary = makeCanary('hook_secret_desc');
      const stdinPayload = JSON.stringify({
        hook_event_name: 'PermissionRequest',
        tool_name: 'Bash',
        tool_input: {
          command: `export SECRET=${cmdCanary} && echo ok`,
          description: `Do not log ${descCanary}`,
        },
      });

      const debugEnv = { NOTIBUDDY_HOOK_DEBUG: '1' };
      const allStderr: string[] = [];

      // 1. Verified approve -> allow, no forbidden fields, sensitive: true by default.
      let seenSensitive: boolean | undefined;
      relay.autoReplyV2((_req, plaintext) => {
        seenSensitive = plaintext.sensitive;
        return { action: 'Approve', authenticated: true };
      });
      const allowRun = await runCliProcess(
        ['hook', 'claude', 'PermissionRequest', '--to', 'phone-a', '--grace', '0'],
        { homeDir: home.homeDir, stdin: stdinPayload, env: debugEnv },
      );
      allStderr.push(allowRun.stderr);
      assert.equal(allowRun.code, 0);
      assert.equal(seenSensitive, true, 'sensitive must default to true');
      const allowJson = JSON.parse(allowRun.stdout);
      assert.deepEqual(allowJson, {
        hookSpecificOutput: {
          hookEventName: 'PermissionRequest',
          decision: { behavior: 'allow' },
        },
      });
      assert.ok(!allowRun.stdout.includes('updatedInput'));
      assert.ok(!allowRun.stdout.includes('updatedPermissions'));
      assert.ok(!allowRun.stdout.includes('interrupt'));

      // 2. Verified decline -> deny, no forbidden fields.
      relay.autoReplyV2(() => ({ action: 'Reject', authenticated: false }));
      const denyRun = await runCliProcess(
        ['hook', 'claude', 'PermissionRequest', '--to', 'phone-a', '--grace', '0'],
        { homeDir: home.homeDir, stdin: stdinPayload, env: debugEnv },
      );
      allStderr.push(denyRun.stderr);
      assert.equal(denyRun.code, 0);
      const denyJson = JSON.parse(denyRun.stdout);
      assert.equal(denyJson.hookSpecificOutput.decision.behavior, 'deny');
      assert.ok(!denyRun.stdout.includes('updatedInput'));
      assert.ok(!denyRun.stdout.includes('updatedPermissions'));
      assert.ok(!denyRun.stdout.includes('interrupt'));

      // 3. Unauthenticated under `--requires-auth` -> passthrough (empty stdout, exit 0).
      relay.autoReplyV2(() => ({ action: 'Approve', authenticated: false }));
      const unauthRun = await runCliProcess(
        ['hook', 'claude', 'PermissionRequest', '--to', 'phone-a', '--grace', '0', '--requires-auth'],
        { homeDir: home.homeDir, stdin: stdinPayload, env: debugEnv },
      );
      allStderr.push(unauthRun.stderr);
      assert.equal(unauthRun.code, 0);
      assert.equal(unauthRun.stdout, '', 'Unauthenticated reply under --requires-auth must passthrough');

      // 4. Expired (relay 410) -> passthrough (empty stdout, exit 0).
      relay.onRequest = undefined;
      const unsub410 = relay.onRoute('GET', '/v2/replies/', (ctx) => {
        ctx.sendJson(410, { error: 'Expired' });
      });
      const expiredRun = await runCliProcess(
        ['hook', 'claude', 'PermissionRequest', '--to', 'phone-a', '--grace', '0'],
        { homeDir: home.homeDir, stdin: stdinPayload, env: debugEnv },
      );
      unsub410();
      allStderr.push(expiredRun.stderr);
      assert.equal(expiredRun.code, 0);
      assert.equal(expiredRun.stdout, '', 'Expired request must passthrough');

      // 5. Forged signature reply -> ignored until timeout -> passthrough (empty stdout, exit 0).
      relay.autoReplyV2(() => ({ action: 'Approve', authenticated: true }), {
        overrides: { corruptSig: true },
      });
      const forgedRun = await runCliProcess(
        ['hook', 'claude', 'PermissionRequest', '--to', 'phone-a', '--grace', '0', '--timeout', '1'],
        { homeDir: home.homeDir, stdin: stdinPayload, env: debugEnv },
      );
      allStderr.push(forgedRun.stderr);
      assert.equal(forgedRun.code, 0);
      assert.equal(forgedRun.stdout, '', 'Forged reply signature must never allow; must passthrough');

      // 6. Unexpected action: empty/missing action on wire fails validation -> passthrough,
      //    and engine `unexpected_action` reason maps strictly to passthrough.
      relay.autoReplyV2(() => ({ action: '', authenticated: true }));
      const emptyActionRun = await runCliProcess(
        ['hook', 'claude', 'PermissionRequest', '--to', 'phone-a', '--grace', '0', '--timeout', '1'],
        { homeDir: home.homeDir, stdin: stdinPayload, env: debugEnv },
      );
      allStderr.push(emptyActionRun.stderr);
      assert.equal(emptyActionRun.code, 0);
      assert.equal(emptyActionRun.stdout, '', 'Empty action must fail closed to passthrough');

      let unexpectedStdout = '';
      let unexpectedStderr = '';
      const unexpectedRes = await runHook(['claude', 'PermissionRequest', '--to', 'phone-a', '--grace', '0'], {
        root: home.homeDir,
        debug: true,
        readStdin: async () => ({ ok: true, text: stdinPayload }),
        writeStdout: (s) => { unexpectedStdout += s; },
        writeStderr: (s) => { unexpectedStderr += s; },
        dispatch: async () => ({
          outcome: 'rejected',
          requestId: 'req_unexpected',
          reason: 'unexpected_action',
          authenticated: true,
        }),
      });
      allStderr.push(unexpectedStderr);
      assert.equal(unexpectedRes.exitCode, 0);
      assert.equal(unexpectedStdout, '', 'unexpected_action verdict must passthrough');

      // 7. Ambiguous multi-phone without `--to`/`--client` -> passthrough with 0 HTTP calls.
      await home.store.prepare('phone-b', makeBundle(relay2.url, relay2.device.deviceInfo, 2), 'Phone B Sender');
      relay.clearTranscript();
      relay2.clearTranscript();
      const ambRun = await runCliProcess(
        ['hook', 'claude', 'PermissionRequest', '--grace', '0'],
        { homeDir: home.homeDir, stdin: stdinPayload, env: debugEnv },
      );
      allStderr.push(ambRun.stderr);
      assert.equal(ambRun.code, 0);
      assert.equal(ambRun.stdout, '', 'Ambiguous multi-phone hook must passthrough');
      assert.equal(relay.transcript.length, 0);
      assert.equal(relay2.transcript.length, 0);

      // 8. Zero `tool_input` canary leakage in `hooks/events.jsonl` AND `NOTIBUDDY_HOOK_DEBUG=1` stderr.
      const eventsPath = path.join(home.homeDir, 'hooks', 'events.jsonl');
      assert.ok(fs.existsSync(eventsPath), 'hooks/events.jsonl must be written');
      const eventsContent = fs.readFileSync(eventsPath, 'utf8');
      assertNoCanaryLeaked(eventsContent, [cmdCanary, descCanary], 'hooks/events.jsonl');
      assertNoCanaryLeaked(allStderr.join('\n'), [cmdCanary, descCanary], 'NOTIBUDDY_HOOK_DEBUG=1 stderr');
    } finally {
      await relay.close();
      await relay2.close();
      home.cleanup();
    }
  });
});

// =============================================================================
// Block 4: `nb gate` Fail-Closed Exit Codes
// =============================================================================
describe('nb gate Fail-Closed Exit Codes', () => {
  // Threat: Relay errors, forged replies, timeouts, missing device auth, wrong button labels, or bad flags causing a gate to fail open (exit 0).
  // Invariant: `nb gate` exits `0` ONLY on verified matching approval (+ `authenticated: true` when `--requires-auth`); `2` on decline/unauthenticated/unexpected action (and `--diff` rejecting `"Approve"`/`"Apply"`); `3` on relay `410`/timeout/continuous forged replies; `1` on operational errors (`500`/`402`/`401`, malformed JSON, invalid flags).
  // Verified: Real spawned `dist/cli.js gate` subprocesses across the entire exit-code matrix against `HostileRelay`.
  test('[INV-03.9] nb gate enforces deterministic fail-closed exit-code matrix (0 / 1 / 2 / 3)', async () => {
    const relay = await HostileRelay.create();
    const relayTimeout = await HostileRelay.create();
    const relayForged = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relay.url,
      device: relay.device,
      alias: 'phone',
      protocol: 2,
    });

    const diffDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notibuddy-audit-gate-diff-'));
    try {
      await home.store.prepare('phone-timeout', makeBundle(relayTimeout.url, relayTimeout.device.deviceInfo, 2), 'Timeout Sender');
      await home.store.prepare('phone-forged', makeBundle(relayForged.url, relayForged.device.deviceInfo, 2), 'Forged Sender');

      const validDiffPath = path.join(diffDir, 'patch.json');
      fs.writeFileSync(
        validDiffPath,
        JSON.stringify({ filename: 'deploy.yaml', original: 'replicas: 1\n', modified: 'replicas: 3\n' }),
      );
      const badDiffPath = path.join(diffDir, 'broken.json');
      fs.writeFileSync(badDiffPath, '{not-valid-json');

      // Kick off the two 16s deadline cases (timeout + continuous forged replies) in parallel with the fast cases.
      relayForged.autoReplyV2(() => ({ action: 'Approve', authenticated: true }), {
        overrides: { corruptSig: true },
      });
      const slowDeadlinePromise = Promise.all([
        runCliProcess(['gate', 'Timeout Gate', '--to', 'phone-timeout', '--timeout', '1'], {
          homeDir: home.homeDir,
          timeoutMs: 30_000,
        }),
        runCliProcess(['gate', 'Forged Gate', '--to', 'phone-forged', '--timeout', '1'], {
          homeDir: home.homeDir,
          timeoutMs: 30_000,
        }),
      ]);

      // --- Exit 0: Verified approve (plain & with --requires-auth + authenticated: true) ---
      relay.autoReplyV2(() => ({ action: 'Approve', authenticated: false }));
      const approvePlain = await runCliProcess(['gate', 'Deploy staging?', '--to', 'phone'], { homeDir: home.homeDir });
      assert.equal(approvePlain.code, 0);
      assert.equal(JSON.parse(approvePlain.stdout).outcome, 'approved');

      relay.autoReplyV2(() => ({ action: 'Approve', authenticated: true }));
      const approveAuth = await runCliProcess(['gate', 'Deploy prod?', '--to', 'phone', '--requires-auth'], {
        homeDir: home.homeDir,
      });
      assert.equal(approveAuth.code, 0);
      assert.equal(JSON.parse(approveAuth.stdout).outcome, 'approved');
      assert.equal(JSON.parse(approveAuth.stdout).authenticated, true);

      // --- Exit 2: Explicit decline, missing auth, unexpected action, --diff case sensitivity ---
      relay.autoReplyV2(() => ({ action: 'Reject', authenticated: false }));
      const declined = await runCliProcess(['gate', 'Drop table?', '--to', 'phone'], { homeDir: home.homeDir });
      assert.equal(declined.code, 2);
      assert.equal(JSON.parse(declined.stdout).outcome, 'rejected');

      relay.autoReplyV2(() => ({ action: 'Approve', authenticated: false }));
      const missingAuth = await runCliProcess(['gate', 'Rotate keys?', '--to', 'phone', '--requires-auth'], {
        homeDir: home.homeDir,
      });
      assert.equal(missingAuth.code, 2);
      assert.equal(JSON.parse(missingAuth.stdout).reason, 'unauthenticated');

      relay.autoReplyV2(() => ({ action: 'SomeOtherAction', authenticated: true }));
      const unexpectedAction = await runCliProcess(['gate', 'Run script?', '--to', 'phone'], { homeDir: home.homeDir });
      assert.equal(unexpectedAction.code, 2);
      assert.equal(JSON.parse(unexpectedAction.stdout).outcome, 'rejected');

      // `--diff` strictly requires lowercase `"approve"` and rejects `"Approve"` / `"Apply"`.
      for (const wrongDiffAction of ['Approve', 'Apply']) {
        relay.autoReplyV2(() => ({ action: wrongDiffAction, authenticated: true }));
        const diffReject = await runCliProcess(['gate', 'Review patch', '--to', 'phone', '--diff', validDiffPath], {
          homeDir: home.homeDir,
        });
        assert.equal(diffReject.code, 2, `--diff must reject action "${wrongDiffAction}" with exit 2`);
      }

      relay.autoReplyV2(() => ({ action: 'approve', authenticated: true }));
      const diffAccept = await runCliProcess(['gate', 'Review patch', '--to', 'phone', '--diff', validDiffPath], {
        homeDir: home.homeDir,
      });
      assert.equal(diffAccept.code, 0, '--diff must approve lowercase "approve" with exit 0');

      // --- Exit 3: Relay 410 (immediate) ---
      relay.onRequest = undefined;
      const unsub410 = relay.onRoute('GET', '/v2/replies/', (ctx) => {
        ctx.sendJson(410, { error: 'Expired' });
      });
      const relay410 = await runCliProcess(['gate', 'Expired gate', '--to', 'phone'], { homeDir: home.homeDir });
      unsub410();
      assert.equal(relay410.code, 3);
      assert.equal(JSON.parse(relay410.stdout).outcome, 'expired');

      // --- Exit 1: Relay 500, 402, 401, malformed JSON, and invalid flags ---
      const clearRecipientCaches = () => {
        const dir = path.join(home.homeDir, 'recipients');
        if (!fs.existsSync(dir)) return;
        for (const f of fs.readdirSync(dir)) {
          if (f.endsWith('.cache')) fs.rmSync(path.join(dir, f), { force: true });
        }
      };

      clearRecipientCaches();
      const unsub500 = relay.onRoute('GET', '/v2/recipients', (ctx) => {
        ctx.sendJson(500, { error: 'Internal server error' });
      });
      const err500 = await runCliProcess(['gate', 'Relay 500', '--to', 'phone'], { homeDir: home.homeDir });
      unsub500();
      assert.equal(err500.code, 1, 'Relay 500 operational failure must exit 1');

      const unsub402 = relay.onRoute('POST', '/v2/requests', (ctx) => {
        ctx.sendJson(402, { error: 'Quota reached', code: 'DAILY_LIMIT_EXCEEDED' });
      });
      const err402 = await runCliProcess(['gate', 'Relay 402', '--to', 'phone'], { homeDir: home.homeDir });
      unsub402();
      assert.equal(err402.code, 1, 'Relay 402 quota failure must exit 1');

      const unsub401 = relay.onRoute('POST', '/v2/requests', (ctx) => {
        ctx.sendJson(401, { error: 'Unauthorized', code: 'UNAUTHORIZED' });
      });
      const err401 = await runCliProcess(['gate', 'Relay 401', '--to', 'phone'], { homeDir: home.homeDir });
      unsub401();
      assert.equal(err401.code, 1, 'Relay 401 auth failure must exit 1');

      clearRecipientCaches();
      const unsubBadJson = relay.onRoute('GET', '/v2/recipients', (ctx) => {
        ctx.sendText(200, '{corrupt-json-from-relay');
      });
      const errRelayJson = await runCliProcess(['gate', 'Bad relay JSON', '--to', 'phone'], { homeDir: home.homeDir });
      unsubBadJson();
      assert.equal(errRelayJson.code, 1, 'Malformed JSON from relay must exit 1');

      const errDiffJson = await runCliProcess(['gate', 'Bad diff JSON', '--to', 'phone', '--diff', badDiffPath], {
        homeDir: home.homeDir,
      });
      assert.equal(errDiffJson.code, 1, 'Malformed --diff JSON file must exit 1');

      const errSameFlags = await runCliProcess(
        ['gate', 'Invalid flags', '--to', 'phone', '--approve', 'Yes', '--reject', 'Yes'],
        { homeDir: home.homeDir },
      );
      assert.equal(errSameFlags.code, 1, '--approve === --reject must exit 1');

      const errDiffPlusApprove = await runCliProcess(
        ['gate', 'Conflicting flags', '--to', 'phone', '--diff', validDiffPath, '--approve', 'Yes'],
        { homeDir: home.homeDir },
      );
      assert.equal(errDiffPlusApprove.code, 1, '--diff combined with --approve must exit 1');

      // --- Exit 3: Local timeout and continuous forged replies past deadline ---
      const [timeoutRun, forgedRun] = await slowDeadlinePromise;
      assert.equal(timeoutRun.code, 3, 'Silent timeout past deadline must exit 3');
      assert.equal(JSON.parse(timeoutRun.stdout).outcome, 'expired');
      assert.equal(forgedRun.code, 3, 'Continuous forged replies past deadline must exit 3 (never 0)');
      assert.equal(JSON.parse(forgedRun.stdout).outcome, 'expired');
    } finally {
      fs.rmSync(diffDir, { recursive: true, force: true });
      await relay.close();
      await relayTimeout.close();
      await relayForged.close();
      home.cleanup();
    }
  });
});
