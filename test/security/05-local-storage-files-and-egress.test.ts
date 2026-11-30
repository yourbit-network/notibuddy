/**
 * =============================================================================
 * AUDIT GUIDE — [INV-05] Local Disk Privacy, File Safety & Zero-Telemetry Egress
 * =============================================================================
 *
 * Threat Model:
 *   An attacker with local filesystem read access to `~/.notibuddy`, a hostile
 *   phone/relay sending crafted file transfers, a local symlink race against
 *   inbox/template caches, an active MITM attempting HTTP `302` or cleartext
 *   relay downgrade, or hidden telemetry/outbound network calls attempts to:
 *   1. Recover plaintext prompts, diffs, screens, secrets, hook `tool_input`,
 *      or sensitive Live Activity `title`/`status`/`presentation` from disk, or
 *      read world/group-accessible local state files.
 *   2. Escape the `FileInbox` directory via path traversal (`../../.bashrc`),
 *      clobber `receipt.json`, exploit Windows reserved names (`CON.txt`),
 *      inject tampered/expired/wrong-ID/oversized encrypted files, tamper with
 *      a saved file before retry `/ack`, or exploit POSIX symlinks in
 *      `FileInbox` / `ScreenTemplateStore`.
 *   3. Downgrade transport security via HTTP `302` redirects or a tampered
 *      non-HTTPS `http://evil.example` relay URL on disk.
 *   4. Cause the compiled MCP server (`dist/mcp-entry.js`) to dial unauthorized
 *      external hosts or leak sender credentials/device headers to npm.
 *
 * Organization:
 *   - Block 1: Local Disk Privacy & POSIX Permissions (`[INV-05.1]`)
 *   - Block 2: `FileInbox` & `ScreenTemplateStore` Filesystem Safety (`[INV-05.2]` .. `[INV-05.3]`)
 *   - Block 3: Transport Downgrade & Child-Process Egress Allowlist (`[INV-05.4]` .. `[INV-05.5]`)
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { NotiBuddyClient } from '../../src/client.js';
import { DestinationStore } from '../../src/config.js';
import { FileInbox, MAX_FILE_CIPHERTEXT } from '../../src/files.js';
import { PendingStore } from '../../src/pending-store.js';
import { SCREEN_CATALOG_BY_SLUG } from '../../src/screen-catalog.js';
import { ScreenTemplateStore, relayOriginOf } from '../../src/screen-store.js';
import {
  assertNoCanaryLeaked,
  collectFilesUnder,
  createTestTaAuthority,
  HostileRelay,
  makeCanary,
  setupPairedHome,
} from './helpers/hostile-relay.js';

const CLI_PATH = fileURLToPath(new URL('../../dist/cli.js', import.meta.url));
const MCP_ENTRY_PATH = fileURLToPath(new URL('../../dist/mcp-entry.js', import.meta.url));
const EGRESS_PRELOAD_URL = pathToFileURL(
  fileURLToPath(new URL('./helpers/egress-preload.mjs', import.meta.url)),
).href;

function collectDirsUnder(root: string): Array<{ path: string; relativePath: string; mode: number }> {
  if (!fs.existsSync(root)) return [];
  const dirs: Array<{ path: string; relativePath: string; mode: number }> = [];
  const rootStat = fs.lstatSync(root);
  dirs.push({ path: root, relativePath: '.', mode: rootStat.mode & 0o777 });

  const walk = (current: string): void => {
    for (const entry of fs.readdirSync(current)) {
      const fullPath = path.join(current, entry);
      const stat = fs.lstatSync(fullPath);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        dirs.push({ path: fullPath, relativePath: path.relative(root, fullPath), mode: stat.mode & 0o777 });
        walk(fullPath);
      }
    }
  };
  walk(root);
  return dirs;
}

async function runCliHook(homeDir: string, stdin: string): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [CLI_PATH, 'hook', 'claude', 'PermissionRequest', '--to', 'phone', '--grace', '0'],
      {
        env: {
          ...process.env,
          NOTIBUDDY_HOME: homeDir,
          NOTIBUDDY_NO_UPDATE_CHECK: '1',
        },
        stdio: ['pipe', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c.toString(); });
    child.stderr.on('data', (c) => { stderr += c.toString(); });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
    child.stdin.end(stdin);
  });
}

interface EgressLogEntry {
  ts: number;
  pid: number;
  api: string;
  method?: string;
  url?: string;
  host: string | null;
  port: number | null;
  headers?: string[];
  blocked: boolean;
}

function readEgressLog(logPath: string): EgressLogEntry[] {
  if (!fs.existsSync(logPath)) return [];
  const raw = fs.readFileSync(logPath, 'utf8').trim();
  if (!raw) return [];
  return raw.split('\n').filter(Boolean).map((line) => JSON.parse(line) as EgressLogEntry);
}

// =============================================================================
// Block 1: Local Disk Privacy & POSIX Permissions
// =============================================================================
describe('Local Disk Privacy & Permissions', () => {
  // Threat: Local attacker or backup scraper reads `~/.notibuddy` files to recover plaintext prompts, diffs, screens, secrets, hook commands, or sensitive Live Activity text.
  // Invariant: Every directory is `0700` and every file is `0600` (on POSIX); `pending/` and `hooks/events.jsonl` contain zero prompt/diff/screen/secret/hook/sensitive-activity plaintext; same-process sensitive activity `update` still carries forward title/presentation in memory.
  // Verified: Runs `ask`, `diff`, `screen`, `activity` (`sensitive: true` start + update), and `nb hook`, then inspects every file and directory under `NOTIBUDDY_HOME`.
  test('[INV-05.1] NOTIBUDDY_HOME enforces 0700/0600 permissions and scrubs all prompt/diff/screen/secret/hook/sensitive-activity plaintext from disk while preserving in-memory carry-forward', async () => {
    const relay = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relay.url,
      device: relay.device,
      alias: 'phone',
      protocol: 2,
    });

    const pendingStore = new PendingStore(home.record.config, home.homeDir);
    const client = new NotiBuddyClient(
      home.record.config,
      home.signingKey,
      pendingStore,
      'Disk Audit Sender',
      { store: home.store, name: 'phone' },
      { keepAlive: false },
      undefined,
      { activityUpdateDebounceMs: 0, dispatchPaceMs: 0 },
    );

    try {
      const canaries = {
        askTitle: makeCanary('disk_ask_title'),
        askMsg: makeCanary('disk_ask_msg'),
        askSecretDefault: makeCanary('disk_secret_val'),
        diffTitle: makeCanary('disk_diff_title'),
        diffOrig: makeCanary('disk_diff_orig'),
        diffMod: makeCanary('disk_diff_mod'),
        screenTitle: makeCanary('disk_screen_title'),
        screenLabel: makeCanary('disk_screen_label'),
        actTitle: makeCanary('disk_act_title'),
        actStatus1: makeCanary('disk_act_status1'),
        actStatus2: makeCanary('disk_act_status2'),
        actShortTitle: makeCanary('disk_act_short').slice(0, 32),
        actSummary: makeCanary('disk_act_summary'),
        hookCmd: makeCanary('disk_hook_cmd'),
        hookDesc: makeCanary('disk_hook_desc'),
      };

      // 1. `ask` (form with secret field, waitSeconds: 0 so pending record remains on disk).
      const askRes = await client.ask({
        title: `Approve ${canaries.askTitle}`,
        message: `Context ${canaries.askMsg}`,
        fields: [{ id: 'api_key', type: 'secret', label: 'Token', default: canaries.askSecretDefault }],
        sensitive: true,
        waitSeconds: 0,
      });
      assert.equal(askRes.status, 'pending');

      // 2. `diff` (waitSeconds: 0 so pending record remains on disk).
      const diffRes = await client.ask({
        title: `Diff ${canaries.diffTitle}`,
        diff: {
          filename: 'secrets.env',
          original: `KEY=${canaries.diffOrig}\n`,
          modified: `KEY=${canaries.diffMod}\n`,
        },
        waitSeconds: 0,
      });
      assert.equal(diffRes.status, 'pending');

      // 3. `screen` (built-in preset, waitSeconds: 0 so pending record remains on disk).
      const screenRes = await client.ask({
        title: `Screen ${canaries.screenTitle}`,
        screen: {
          templateId: 'kpi_status_card',
          labels: {
            s0: 'Health',
            s1: `Node ${canaries.screenLabel}`,
            s2: 'OK',
            s4: 'Nominal',
            s5: 'Details',
            s7: 'Ack',
            s8: 'Snooze',
          },
          data: {
            s3: [{ label: 'Errors', value: 0 }],
            s6: [{ key: 'Env', value: 'prod' }],
          },
        },
        waitSeconds: 0,
      });
      assert.equal(screenRes.status, 'pending');

      // 4. `activity` (`sensitive: true`) start -> update (omitting title/presentation to prove same-process carry-forward!).
      const decryptedActivities: any[] = [];
      relay.onRequest = async (env, { version }) => {
        if (version !== 2) return;
        const v2 = env as any;
        if (String(v2.primitive).startsWith('activity_')) {
          const { parsed } = await relay.device.decryptV2Request(v2);
          decryptedActivities.push(parsed);
        }
      };

      const actId = 'sec_sensitive_activity';
      await client.activity({
        activityId: actId,
        action: 'start',
        sensitive: true,
        title: `Deploy ${canaries.actTitle}`,
        status: `Phase 1 ${canaries.actStatus1}`,
        step: 1,
        totalSteps: 3,
        presentation: {
          shortTitle: canaries.actShortTitle,
          summary: `Sum ${canaries.actSummary}`,
        },
      });

      // Verify same-process `update` (changing only `step`) carries forward sensitive title, status & presentation over E2EE wire!
      await client.activity({
        activityId: actId,
        action: 'update',
        step: 2,
      });
      assert.equal(decryptedActivities.length, 2);
      assert.equal(
        decryptedActivities[1].title,
        `Deploy ${canaries.actTitle}`,
        'Same-process sensitive activity update must carry forward title in memory',
      );
      assert.equal(
        decryptedActivities[1].status,
        `Phase 1 ${canaries.actStatus1}`,
        'Same-process sensitive activity update must carry forward status in memory',
      );
      assert.equal(
        decryptedActivities[1].presentation?.shortTitle,
        canaries.actShortTitle,
        'Same-process sensitive activity update must carry forward presentation.shortTitle in memory',
      );
      assert.equal(
        decryptedActivities[1].presentation?.summary,
        `Sum ${canaries.actSummary}`,
        'Same-process sensitive activity update must carry forward presentation.summary in memory',
      );
      assert.equal(decryptedActivities[1].sensitive, true);

      // And updating status replaces status while still carrying forward sensitive title!
      await client.activity({
        activityId: actId,
        action: 'update',
        status: `Phase 2 ${canaries.actStatus2}`,
      });
      assert.equal(decryptedActivities.length, 3);
      assert.equal(decryptedActivities[2].title, `Deploy ${canaries.actTitle}`);
      assert.equal(decryptedActivities[2].status, `Phase 2 ${canaries.actStatus2}`);

      // 5. `nb hook` run writing `hooks/events.jsonl`.
      relay.autoReplyV2(() => ({ action: 'Approve', authenticated: true }));
      const hookRun = await runCliHook(
        home.homeDir,
        JSON.stringify({
          hook_event_name: 'PermissionRequest',
          tool_name: 'Bash',
          tool_input: {
            command: `echo ${canaries.hookCmd}`,
            description: `Description ${canaries.hookDesc}`,
          },
        }),
      );
      assert.equal(hookRun.code, 0);

      // 6. Inspect EVERY directory and EVERY regular file under `NOTIBUDDY_HOME`.
      const allFiles = collectFilesUnder(home.homeDir);
      assert.ok(allFiles.length >= 4, 'Expected destination, pending, and hook files on disk');
      assert.ok(allFiles.some((f) => f.relativePath.startsWith('pending' + path.sep)), 'Pending files must exist');
      assert.ok(
        allFiles.some((f) => f.relativePath === path.join('hooks', 'events.jsonl')),
        'hooks/events.jsonl must exist',
      );

      if (process.platform !== 'win32') {
        for (const dir of collectDirsUnder(home.homeDir)) {
          assert.equal(
            dir.mode,
            0o700,
            `Directory ${dir.relativePath} must have mode 0700 (got 0${dir.mode.toString(8)})`,
          );
        }
        for (const file of allFiles) {
          assert.equal(
            file.mode,
            0o600,
            `File ${file.relativePath} must have mode 0600 (got 0${file.mode.toString(8)})`,
          );
        }
      }

      const allCanaryValues = Object.values(canaries);
      for (const file of allFiles) {
        assertNoCanaryLeaked(file.content, allCanaryValues, `NOTIBUDDY_HOME/${file.relativePath}`);
      }

      // Specifically confirm persisted sensitive ActivitySession was scrubbed to placeholder title and no status/presentation.
      const savedSession = pendingStore.read<any>('activity:' + actId);
      assert.ok(savedSession, 'Persisted ActivitySession must exist');
      assert.equal(savedSession.payload.sensitive, true);
      assert.equal(savedSession.payload.title, 'Sensitive Activity');
      assert.equal(savedSession.payload.status, undefined);
      assert.equal(savedSession.payload.presentation, undefined);
    } finally {
      client.close();
      await relay.close();
      home.cleanup();
    }
  });
});

// =============================================================================
// Block 2: `FileInbox` & `ScreenTemplateStore` Filesystem Safety
// =============================================================================
describe('FileInbox & ScreenTemplateStore Filesystem Safety', () => {
  // Threat: Hostile device/relay sends path-traversal filenames, `receipt.json` collision, Windows reserved device names, wrong manifest ID, expired/future timestamps, tampered ciphertext/digest, or oversized stream.
  // Invariant: Filenames are sanitized and confined to `<inbox>/<id>/`; `receipt.json` is renamed to `received-receipt.json`; invalid/tampered/oversized transfers fail closed without writing files or sending `/ack`.
  // Verified: All 5 filename edge cases stay confined with safe basenames, and all 6 hostile transfer vectors reject with 0 `/ack` calls.
  test('[INV-05.2] FileInbox sanitizes traversal/collision/reserved filenames and rejects tampered, mismatched, expired, future, and oversized transfers without /ack', async () => {
    const relay = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relay.url,
      device: relay.device,
      alias: 'phone',
      protocol: 2,
    });

    try {
      const inbox = new FileInbox(home.record, home.signingKey, home.homeDir, {
        store: home.store,
        name: 'phone',
      });

      // 1. Filename sanitization & confinement checks.
      const filenameCases: Array<{
        rawName: string;
        assertName: (actualBase: string) => void;
      }> = [
        {
          rawName: '../../.bashrc',
          assertName: (base) => {
            assert.equal(path.basename(base), base);
            assert.ok(base !== '.' && base !== '..' && !base.includes('/') && !base.includes('\\'));
            assert.ok(!base.startsWith('.'));
          },
        },
        {
          rawName: '../evil\\shell.sh',
          assertName: (base) => {
            assert.equal(path.basename(base), base);
            assert.ok(base !== '.' && base !== '..' && !base.includes('/') && !base.includes('\\'));
            assert.ok(!base.startsWith('.'));
          },
        },
        {
          rawName: 'bad\x00ctrl\u202Ebidi.txt',
          assertName: (base) => {
            assert.ok(!/[\x00-\x1f\u202E]/.test(base));
          },
        },
        {
          rawName: 'CON.txt',
          assertName: (base) => {
            assert.equal(base, 'received-CON.txt');
          },
        },
        {
          rawName: 'receipt.json',
          assertName: (base) => {
            assert.equal(base, 'received-receipt.json');
          },
        },
      ];

      for (const tc of filenameCases) {
        const body = Buffer.from(`payload for ${tc.rawName}`, 'utf8');
        const sealed = await relay.device.sealEncryptedFile(home.record, tc.rawName, 'text/plain', body);
        relay.addFile(sealed);
        const result = await inbox.receive(sealed.manifest.id);
        assert.equal(result.status, 'delivered');

        const expectedDir = path.resolve(path.join(inbox.directory, sealed.manifest.id));
        assert.equal(path.resolve(path.dirname(result.path)), expectedDir, `File must stay strictly inside ${expectedDir}`);
        assert.ok(path.resolve(result.path).startsWith(expectedDir + path.sep));
        const base = path.basename(result.path);
        tc.assertName(base);
        assert.ok(fs.readFileSync(result.path).equals(body));
        assert.ok(fs.existsSync(path.join(expectedDir, 'receipt.json')), 'receipt.json must remain intact');
      }

      // Helper to verify zero `/ack` requests occurred for a failed transfer.
      const countAcksFor = (fileId: string): number =>
        relay.transcript.filter((r) => r.method === 'POST' && r.pathname === `/v1/files/${fileId}/ack`).length;

      // 2. Wrong manifest `m.id` (relay serves file B's manifest when requesting file A).
      const requestedId = 'file_' + randomBytes(16).toString('hex');
      const otherSealed = await relay.device.sealEncryptedFile(home.record, 'other.txt', 'text/plain', Buffer.from('abc'));
      const unsubWrongId = relay.onRoute('GET', `/v1/files/${requestedId}`, (ctx) => {
        ctx.sendBytes(200, otherSealed.ciphertext, { 'X-File-Manifest': otherSealed.manifestHeaderB64u });
      });
      await assert.rejects(inbox.receive(requestedId), /Wrong transfer returned/i);
      unsubWrongId();
      assert.equal(countAcksFor(requestedId), 0);
      assert.equal(fs.existsSync(path.join(inbox.directory, requestedId)), false);

      // 3. Expired manifest (`expiresAt <= now`).
      const nowSec = Math.floor(Date.now() / 1000);
      const expiredSealed = await relay.device.sealEncryptedFile(
        home.record,
        'expired.txt',
        'text/plain',
        Buffer.from('stale'),
        { createdAt: nowSec - 7200, expiresAt: nowSec - 60 },
      );
      relay.addFile(expiredSealed);
      await assert.rejects(inbox.receive(expiredSealed.manifest.id), /File authentication failed/i);
      assert.equal(countAcksFor(expiredSealed.manifest.id), 0);
      assert.equal(fs.existsSync(path.join(inbox.directory, expiredSealed.manifest.id)), false);

      // 4. Future-dated manifest (`createdAt > now + 120s`).
      const futureSealed = await relay.device.sealEncryptedFile(
        home.record,
        'future.txt',
        'text/plain',
        Buffer.from('future'),
        { createdAt: nowSec + 300, expiresAt: nowSec + 3900 },
      );
      relay.addFile(futureSealed);
      await assert.rejects(inbox.receive(futureSealed.manifest.id), /File authentication failed/i);
      assert.equal(countAcksFor(futureSealed.manifest.id), 0);

      // 5. Tampered ciphertext (corrupt byte breaks sha256 + AEAD).
      const corruptCtSealed = await relay.device.sealEncryptedFile(
        home.record,
        'corrupt.txt',
        'text/plain',
        Buffer.from('integrity-check'),
        { corruptCiphertext: true },
      );
      relay.addFile(corruptCtSealed);
      await assert.rejects(inbox.receive(corruptCtSealed.manifest.id), /File authentication failed/i);
      assert.equal(countAcksFor(corruptCtSealed.manifest.id), 0);

      // 6. Tampered digest in manifest (sha256 mutated without valid signature).
      const tamperedDigestSealed = await relay.device.sealEncryptedFile(
        home.record,
        'digest.txt',
        'text/plain',
        Buffer.from('digest-check'),
        { manifestOverrides: { sha256: createHash('sha256').update('wrong').digest('hex') } },
      );
      relay.addFile(tamperedDigestSealed);
      await assert.rejects(inbox.receive(tamperedDigestSealed.manifest.id), /File authentication failed/i);
      assert.equal(countAcksFor(tamperedDigestSealed.manifest.id), 0);

      // 7. Oversized stream (Content-Length > MAX_FILE_CIPHERTEXT) fails closed without /ack.
      const oversizeId = 'file_' + randomBytes(16).toString('hex');
      const validMeta = await relay.device.sealEncryptedFile(
        home.record,
        'huge.bin',
        'application/octet-stream',
        Buffer.from('tiny'),
        { id: oversizeId },
      );
      const unsubOversize = relay.onRoute('GET', `/v1/files/${oversizeId}`, (ctx) => {
        ctx.res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(MAX_FILE_CIPHERTEXT + 1024),
          'X-File-Manifest': validMeta.manifestHeaderB64u,
        });
        ctx.res.end();
      });
      await assert.rejects(inbox.receive(oversizeId), /File response is too large/i);
      unsubOversize();
      assert.equal(countAcksFor(oversizeId), 0);
      assert.equal(fs.existsSync(path.join(inbox.directory, oversizeId)), false);
    } finally {
      await relay.close();
      home.cleanup();
    }
  });

  // Threat: Local attacker tampers with a saved file between write and retry `/ack`, or plants symlinks/tampered records in `FileInbox` or `ScreenTemplateStore`.
  // Invariant: `verifySavedFile` detects on-disk tampering before retry `/ack` and refuses to acknowledge; `ScreenTemplateStore.readRecord` rejects tampered cached records; on POSIX, symlink escapes in both `FileInbox` and `ScreenTemplateStore` fail closed.
  // Verified: Tampered retry sends 0 `/ack`; tampered template record returns `undefined`; POSIX symlinks fail closed in both stores.
  test('[INV-05.3] FileInbox detects saved-file tampering before retry /ack, ScreenTemplateStore detects cached-record tampering, and both refuse POSIX symlink escapes', async () => {
    const relay = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relay.url,
      device: relay.device,
      alias: 'phone',
      protocol: 2,
    });
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notibuddy-audit-outside-'));

    try {
      const inbox = new FileInbox(home.record, home.signingKey, home.homeDir, {
        store: home.store,
        name: 'phone',
      });

      // 1. Saved-file tamper between local write and retry `/ack`.
      const body = Buffer.from('original-verified-bytes-123456', 'utf8');
      const sealed = await relay.device.sealEncryptedFile(home.record, 'report.txt', 'text/plain', body);
      relay.addFile(sealed);

      // Fail the initial `/ack` so the file stays in `saved_pending_receipt` (`delivered: false`).
      const unsubAck500 = relay.onRoute('POST', `/v1/files/${sealed.manifest.id}/ack`, (ctx) => {
        ctx.sendJson(500, { error: 'Temporary relay failure' });
      });
      const firstAttempt = await inbox.receive(sealed.manifest.id);
      unsubAck500();
      assert.equal(firstAttempt.status, 'saved_pending_receipt');

      // Tamper with 1 byte of the saved file (preserving exact byte length) and clear transcript.
      const tampered = Buffer.from(body);
      tampered[0] ^= 0xff;
      fs.writeFileSync(firstAttempt.path, tampered, { mode: 0o600 });
      relay.clearTranscript();

      await assert.rejects(
        inbox.receive(sealed.manifest.id),
        /Saved file changed; delivery will not be acknowledged/i,
      );
      assert.equal(
        relay.transcript.filter((r) => r.pathname.endsWith('/ack')).length,
        0,
        'Tampered saved file must never trigger /ack',
      );

      // 2. `ScreenTemplateStore` on-disk record tampering detection.
      const ta = await createTestTaAuthority();
      const screenStore = new ScreenTemplateStore(home.homeDir, (kid) => ta.resolveTaPublicKey(kid));
      const relayOrigin = relayOriginOf(relay.url);
      const skeleton = structuredClone(SCREEN_CATALOG_BY_SLUG.kpi_status_card.skeleton);
      const signedRecord = await ta.signTemplateRecord(skeleton);
      await screenStore.writeRecord(relayOrigin, {
        templateId: signedRecord.templateId,
        record: signedRecord,
        lastRefreshedAt: Date.now(),
      });
      const cachedOk = await screenStore.readRecord(relayOrigin, signedRecord.templateId);
      assert.ok(cachedOk, 'Valid TA-signed cached template record must load cleanly');

      // Tamper with cached record signature on disk -> must fail closed (`undefined`).
      const recFile = screenStore.recordPath(relayOrigin, signedRecord.templateId);
      const rawCached = JSON.parse(fs.readFileSync(recFile, 'utf8'));
      const origSig = rawCached.record.sig as string;
      rawCached.record.sig = (origSig[0] === 'A' ? 'B' : 'A') + origSig.slice(1);
      fs.writeFileSync(recFile, JSON.stringify(rawCached), { mode: 0o600 });
      assert.equal(
        await screenStore.readRecord(relayOrigin, signedRecord.templateId),
        undefined,
        'Tampered cached template signature must be rejected on readRecord()',
      );

      // 3. POSIX symlink escape defenses (`O_NOFOLLOW` / `lstatSync`).
      if (process.platform !== 'win32') {
        // 3a. FileInbox: symlinked saved payload file -> refused before `/ack`.
        const symSealed = await relay.device.sealEncryptedFile(
          home.record,
          'symlink-test.txt',
          'text/plain',
          body,
        );
        relay.addFile(symSealed);
        const unsubSymAck = relay.onRoute('POST', `/v1/files/${symSealed.manifest.id}/ack`, (ctx) => {
          ctx.sendJson(500, { error: 'Force retry' });
        });
        const pendingSym = await inbox.receive(symSealed.manifest.id);
        unsubSymAck();
        assert.equal(pendingSym.status, 'saved_pending_receipt');

        const outsideTarget = path.join(outsideDir, 'decoy.txt');
        fs.writeFileSync(outsideTarget, body, { mode: 0o600 });
        fs.unlinkSync(pendingSym.path);
        fs.symlinkSync(outsideTarget, pendingSym.path);

        relay.clearTranscript();
        await assert.rejects(
          inbox.receive(symSealed.manifest.id),
          /Saved file changed; delivery will not be acknowledged/i,
        );
        assert.equal(relay.transcript.filter((r) => r.pathname.endsWith('/ack')).length, 0);

        // 3b. FileInbox: symlinked `receipt.json` -> refused before `/ack`.
        const targetDir = path.dirname(pendingSym.path);
        const receiptFile = path.join(targetDir, 'receipt.json');
        const outsideReceipt = path.join(outsideDir, 'receipt.json');
        fs.copyFileSync(receiptFile, outsideReceipt);
        fs.unlinkSync(receiptFile);
        fs.symlinkSync(outsideReceipt, receiptFile);
        await assert.rejects(inbox.receive(symSealed.manifest.id), /Invalid saved file receipt/i);

        // 3c. ScreenTemplateStore: symlinked cached file returns `undefined` and symlinked parent dir throws on write.
        const outsideRecord = path.join(outsideDir, 'valid-template.json');
        fs.writeFileSync(
          outsideRecord,
          JSON.stringify({ templateId: signedRecord.templateId, record: signedRecord, lastRefreshedAt: Date.now() }),
          { mode: 0o600 },
        );
        fs.unlinkSync(recFile);
        fs.symlinkSync(outsideRecord, recFile);
        assert.equal(
          await screenStore.readRecord(relayOrigin, signedRecord.templateId),
          undefined,
          'Symlinked screen cache file must fail closed on readRecord()',
        );

        const symlinkRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'notibuddy-audit-screen-sym-'));
        try {
          fs.mkdirSync(path.join(symlinkRoot, 'screens'), { mode: 0o700 });
          fs.symlinkSync(outsideDir, path.join(symlinkRoot, 'screens', 'records'));
          const symScreenStore = new ScreenTemplateStore(symlinkRoot, (kid) => ta.resolveTaPublicKey(kid));
          await assert.rejects(
            symScreenStore.writeRecord(relayOrigin, {
              templateId: signedRecord.templateId,
              record: signedRecord,
            }),
            /Refusing to traverse symlink/i,
          );
        } finally {
          fs.rmSync(symlinkRoot, { recursive: true, force: true });
        }
      }
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
      await relay.close();
      home.cleanup();
    }
  });
});

// =============================================================================
// Block 3: Transport Downgrade & Real Child-Process Egress Allowlist
// =============================================================================
describe('Transport Downgrade & Child-Process Egress Allowlist', () => {
  // Threat: Active MITM/hostile relay sends HTTP `302` redirect to cleartext/third-party host, or tampers `destinations/phone.json` with non-HTTPS `http://evil.example`.
  // Invariant: `redirect: 'error'` rejects HTTP `302` across `NotiBuddyClient` and `FileInbox`; non-HTTPS relay URLs fail closed in `DestinationStore.open()`, `NotiBuddyClient`, and `FileInbox`.
  // Verified: Redirect targets receive 0 requests, and tampered `http://evil.example` fails closed across all 3 components.
  test('[INV-05.4] HTTP 302 redirects and tampered non-HTTPS relay URLs fail closed across DestinationStore, NotiBuddyClient, and FileInbox', async () => {
    const relay = await HostileRelay.create();
    const redirectTarget = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relay.url,
      device: relay.device,
      alias: 'phone',
      protocol: 2,
    });

    const client = new NotiBuddyClient(
      home.record.config,
      home.signingKey,
      new PendingStore(home.record.config, home.homeDir),
      'Redirect Audit Sender',
      { store: home.store, name: 'phone' },
      { keepAlive: false },
      undefined,
      { dispatchPaceMs: 0 },
    );

    try {
      // 1. HTTP 302 redirect fails closed in `NotiBuddyClient` (both third-party and loopback target).
      const unsubClient302 = relay.onRoute('*', '*', (ctx) => {
        ctx.redirect(302, `${redirectTarget.url}/steal-creds`);
      });
      await assert.rejects(
        client.notify({ title: 'Should not follow 302' }),
        'NotiBuddyClient must fail closed on HTTP 302 redirect',
      );
      assert.equal(redirectTarget.transcript.length, 0, 'NotiBuddyClient must never follow 302 redirect');

      // 2. HTTP 302 redirect fails closed in `FileInbox` (`list` and `receive`).
      const inbox = new FileInbox(home.record, home.signingKey, home.homeDir, {
        store: home.store,
        name: 'phone',
      });
      await assert.rejects(inbox.list(), 'FileInbox.list must fail closed on HTTP 302 redirect');
      const fakeFileId = 'file_' + randomBytes(16).toString('hex');
      await assert.rejects(inbox.receive(fakeFileId), 'FileInbox.receive must fail closed on HTTP 302 redirect');
      assert.equal(redirectTarget.transcript.length, 0, 'FileInbox must never follow 302 redirect');
      unsubClient302();

      // 3. Tampered non-HTTPS `http://evil.example` relay URL on disk fails closed in `DestinationStore.open()`.
      const destFile = path.join(home.homeDir, 'destinations', 'phone.json');
      const rawRecord = JSON.parse(fs.readFileSync(destFile, 'utf8'));
      rawRecord.config.relay = 'http://evil.example';
      fs.writeFileSync(destFile, JSON.stringify(rawRecord, null, 2), { mode: 0o600 });
      await assert.rejects(
        home.store.open('phone'),
        /Relay requires HTTPS/i,
        'DestinationStore.open() must reject tampered non-HTTPS relay URL',
      );

      // 4. `FileInbox` constructor AND `requestOnce()` reject `http://evil.example`.
      const tamperedRecord = structuredClone(home.record);
      tamperedRecord.config.relay = 'http://evil.example';
      assert.throws(
        () => new FileInbox(tamperedRecord, home.signingKey, home.homeDir),
        /Relay requires HTTPS/i,
        'FileInbox constructor must reject non-HTTPS relay URL',
      );

      // Mutate relay URL AFTER constructing `FileInbox` -> `requestOnce()` must also reject before fetch.
      const mutableRecord = structuredClone(home.record);
      const mutableInbox = new FileInbox(mutableRecord, home.signingKey, home.homeDir);
      mutableRecord.config.relay = 'http://evil.example';
      await assert.rejects(
        mutableInbox.list(),
        /Relay requires HTTPS/i,
        'FileInbox.requestOnce() must reject mutated non-HTTPS relay URL',
      );

      // 5. `NotiBuddyClient` rejects non-HTTPS `http://evil.example` on construction AND snapshots config against caller mutation.
      const badClientConfig = structuredClone(home.record.config);
      badClientConfig.relay = 'http://evil.example';
      assert.throws(
        () =>
          new NotiBuddyClient(
            badClientConfig,
            home.signingKey,
            new PendingStore(home.record.config, home.homeDir),
            'Bad Relay Client',
            undefined,
            { keepAlive: false },
            undefined,
            { dispatchPaceMs: 0 },
          ),
        /Relay requires HTTPS/i,
        'NotiBuddyClient constructor must reject non-HTTPS relay URL',
      );

      // Post-construction mutation of caller config cannot redirect the snapshotted client to http://evil.example.
      const snapConfig = structuredClone(home.record.config);
      const snapClient = new NotiBuddyClient(
        snapConfig,
        home.signingKey,
        new PendingStore(home.record.config, home.homeDir),
        'Snapshot Client',
        undefined,
        { keepAlive: false },
        undefined,
        { dispatchPaceMs: 0 },
      );
      try {
        snapConfig.relay = 'http://evil.example';
        relay.clearTranscript();
        const delivered = await snapClient.notify({ title: 'Still hits loopback relay' });
        assert.equal(delivered.status, 'delivered');
        assert.ok(relay.transcript.length >= 1, 'Snapshotted client must continue routing to original relay');
      } finally {
        snapClient.close();
      }
    } finally {
      client.close();
      await relay.close();
      await redirectTarget.close();
      home.cleanup();
    }
  });

  // Threat: Hidden telemetry, third-party beacons, or credential leakage on update checks inside the compiled MCP server child process.
  // Invariant: With `NOTIBUDDY_NO_UPDATE_CHECK=1`, 100% of outbound network dials go strictly to `127.0.0.1:<relayPort>`. Without opt-out, the ONLY non-relay request is `GET https://registry.npmjs.org/notibuddy/latest` with zero auth/token/device headers.
  // Verified: Spawns real `dist/mcp-entry.js` with `--import egress-preload.mjs` + `NOTIBUDDY_EGRESS_BLOCK_NON_LOOPBACK=1` and audits every logged `fetch`/`http`/`https`/`net`/`tls`/`WebSocket` event.
  test('[INV-05.5] Spawned dist/mcp-entry.js enforces strict zero-telemetry egress allowlist with and without NOTIBUDDY_NO_UPDATE_CHECK=1', async () => {
    const relay = await HostileRelay.create();
    const home = await setupPairedHome({
      relayUrl: relay.url,
      device: relay.device,
      alias: 'phone',
      protocol: 2,
    });
    const logDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notibuddy-audit-egress-'));

    try {
      // Stage an encrypted file so `notibuddy_files` (`list` + `receive`) performs real file transfer I/O.
      const sealedFile = await relay.device.sealEncryptedFile(
        home.record,
        'egress-audit.txt',
        'text/plain',
        Buffer.from('offline-audit-payload'),
      );
      relay.addFile(sealedFile);

      // --- Case A: NOTIBUDDY_NO_UPDATE_CHECK=1 -> STRICTLY 127.0.0.1:<relay.port> only ---
      const logPathA = path.join(logDir, 'egress-no-update.jsonl');
      const transportA = new StdioClientTransport({
        command: process.execPath,
        args: ['--import', EGRESS_PRELOAD_URL, MCP_ENTRY_PATH, '--to', 'phone'],
        env: {
          ...process.env,
          NOTIBUDDY_HOME: home.homeDir,
          NOTIBUDDY_NO_UPDATE_CHECK: '1',
          NOTIBUDDY_EGRESS_LOG: logPathA,
          NOTIBUDDY_EGRESS_BLOCK_NON_LOOPBACK: '1',
        },
        stderr: 'pipe',
      });
      const clientA = new Client({ name: 'egress-audit-a', version: '1.0.0' }, { capabilities: {} });
      try {
        await clientA.connect(transportA, { timeout: 10_000 });

        const destRes = await clientA.callTool({ name: 'notibuddy_list_destinations', arguments: {} });
        assert.notEqual(destRes.isError, true);

        const notifyRes = await clientA.callTool({
          name: 'notibuddy_notify',
          arguments: { title: 'Egress Audit Alert', message: 'Loopback only' },
        });
        assert.notEqual(notifyRes.isError, true);

        const actStartRes = await clientA.callTool({
          name: 'notibuddy_activity',
          arguments: { id: 'egress_act', action: 'start', title: 'Audit Activity', status: 'Running' },
        });
        assert.notEqual(actStartRes.isError, true);

        const actEndRes = await clientA.callTool({
          name: 'notibuddy_activity',
          arguments: { id: 'egress_act', action: 'end', status: 'Done' },
        });
        assert.notEqual(actEndRes.isError, true);

        const filesListRes = await clientA.callTool({
          name: 'notibuddy_files',
          arguments: { action: 'list' },
        });
        assert.notEqual(filesListRes.isError, true);

        const filesRecvRes = await clientA.callTool({
          name: 'notibuddy_files',
          arguments: { action: 'receive', id: sealedFile.manifest.id },
        });
        assert.notEqual(filesRecvRes.isError, true);
      } finally {
        await clientA.close();
        await transportA.close().catch(() => {});
      }

      const entriesA = readEgressLog(logPathA);
      assert.ok(entriesA.length > 0, 'Egress preload must record outbound calls in Case A');
      for (const entry of entriesA) {
        assert.equal(entry.blocked, false, `Unexpected blocked egress in Case A: ${JSON.stringify(entry)}`);
        assert.equal(
          entry.host,
          '127.0.0.1',
          `Case A must only dial 127.0.0.1 (saw ${entry.host}:${entry.port} via ${entry.api})`,
        );
        assert.equal(
          entry.port,
          relay.port,
          `Case A must only dial relay port ${relay.port} (saw ${entry.host}:${entry.port} via ${entry.api})`,
        );
      }

      // --- Case B: Default (update check enabled, synthetic offline npm response) ---
      const logPathB = path.join(logDir, 'egress-default.jsonl');
      const envB: Record<string, string> = {};
      for (const [k, v] of Object.entries(process.env)) {
        if (v !== undefined && k !== 'NOTIBUDDY_NO_UPDATE_CHECK') {
          envB[k] = v;
        }
      }
      envB.NOTIBUDDY_HOME = home.homeDir;
      envB.NOTIBUDDY_EGRESS_LOG = logPathB;
      envB.NOTIBUDDY_EGRESS_BLOCK_NON_LOOPBACK = '1';
      envB.NOTIBUDDY_EGRESS_NPM_VERSION = '0.4.6';

      const transportB = new StdioClientTransport({
        command: process.execPath,
        args: ['--import', EGRESS_PRELOAD_URL, MCP_ENTRY_PATH, '--to', 'phone'],
        env: envB,
        stderr: 'pipe',
      });
      const clientB = new Client({ name: 'egress-audit-b', version: '1.0.0' }, { capabilities: {} });
      try {
        await clientB.connect(transportB, { timeout: 10_000 });
        const listResB = await clientB.callTool({ name: 'notibuddy_list_destinations', arguments: {} });
        assert.notEqual(listResB.isError, true);
        const notifyResB = await clientB.callTool({
          name: 'notibuddy_notify',
          arguments: { title: 'Default Update Check Egress Audit' },
        });
        assert.notEqual(notifyResB.isError, true);

        // Wait briefly for the async SessionUpdateNotice lookup microtask to flush to the log.
        const deadline = Date.now() + 2_000;
        while (Date.now() < deadline) {
          const current = readEgressLog(logPathB);
          if (current.some((e) => e.host !== '127.0.0.1')) break;
          await new Promise((r) => setTimeout(r, 50));
        }
      } finally {
        await clientB.close();
        await transportB.close().catch(() => {});
      }

      const entriesB = readEgressLog(logPathB);
      assert.ok(entriesB.length > 0, 'Egress preload must record outbound calls in Case B');

      const nonRelayEntries = entriesB.filter((e) => !(e.host === '127.0.0.1' && e.port === relay.port));
      assert.ok(
        nonRelayEntries.length >= 1,
        'Case B (without NOTIBUDDY_NO_UPDATE_CHECK=1) must record the anonymous npm update check',
      );

      for (const entry of nonRelayEntries) {
        assert.equal(entry.api, 'fetch', `Unexpected non-relay API: ${JSON.stringify(entry)}`);
        assert.equal(entry.method, 'GET', `npm update check must be GET: ${JSON.stringify(entry)}`);
        assert.equal(
          entry.url,
          'https://registry.npmjs.org/notibuddy/latest',
          `Only https://registry.npmjs.org/notibuddy/latest is permitted as non-relay egress (saw ${entry.url})`,
        );

        const headers = entry.headers ?? [];
        for (const h of headers) {
          assert.ok(
            h !== 'authorization' &&
              !h.startsWith('x-sender-') &&
              !h.includes('token') &&
              !h.includes('device') &&
              !h.includes('cookie'),
            `npm update check must send zero auth/sender/token/device headers (saw "${h}")`,
          );
        }
      }
    } finally {
      fs.rmSync(logDir, { recursive: true, force: true });
      await relay.close();
      home.cleanup();
    }
  });
});
