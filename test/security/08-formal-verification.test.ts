/**
 * ============================================================================
 * AUDIT GUIDE — [INV-08] Formal Verification & Model-to-TypeScript Conformance
 * ============================================================================
 *
 * Why Four Independent Verification Layers Are Combined Here:
 *   Formal proofs alone can silently become vacuous if an unverified escape
 *   hatch sneaks into a specification, if a lemma's precondition becomes
 *   unsatisfiable, or if production TypeScript drifts away from the modeled
 *   state machine. `[INV-08]` closes every one of those gaps:
 *
 *     1. [INV-08.1] Proof Governance & Zero Trusted Escape Hatches:
 *        Static scan of all `formal/*.dfy` models (zero `assume`, `{:axiom}`,
 *        `{:verify false}`, `{:extern}`, `expect`) and CI/package scripts
 *        (zero `--no-verify`), plus `dafny audit --warn-shadowing` on every
 *        model AND a positive-control axiom fixture proving our audit gate
 *        fails loudly when an axiom is present.
 *     2. [INV-08.2] Full SMT Proof Discharge (`dafny verify`):
 *        Discharges every obligation across all 4 formal state machines
 *        (`approval_gate.dfy`, `group_roster.dfy`, `credential_monotonicity.dfy`,
 *        `draft_policy.dfy`) with zero errors and minimum verified-obligation
 *        floors so proofs cannot be silently deleted or emptied.
 *     3. [INV-08.3] Adversarial Mutation Testing (Non-Vacuity Proofs):
 *        Injects 19 subtle, realistic security regressions into temporary
 *        copies of the 4 Dafny models and asserts that `dafny verify` REJECTS
 *        every single mutation. This proves the lemmas are non-vacuous and
 *        actively constrain the modeled transition functions.
 *     4. [INV-08.4] Independent Blind Model-to-TypeScript Conformance Suite:
 *        Exercises the real production TypeScript modules (`src/approval.ts`,
 *        `src/gate.ts`, `src/hook.ts`, `src/hook-agents.ts`,
 *        `src/screen-client.ts`, `src/client.ts`, `src/groups.ts`,
 *        `src/recipient-store.ts`, `src/credential-recovery.ts`,
 *        `src/config.ts`, `src/mcp.ts`) at every exact boundary, precedence
 *        rule, concurrency race, and routing invariant modeled in Dafny.
 *
 * Inside vs. Outside the Dafny Models (Honest Scope):
 *   - INSIDE the Dafny models (mathematically proven over all finite traces):
 *     * Machine 1 (`formal/approval_gate.dfy`): fail-closed approval state
 *       machine, terminal-state irreversibility, strict `requiresAuth`, exact
 *       diff approve action (`"approve"`), `judge()` branch precedence, exact
 *       reply timestamp boundaries (`createdAt - 120`, `< expiresAt`,
 *       `<= now + 120`), gate exit codes, hook verdict mapping, and certified
 *       screen 3-trigger authentication + unavailable-dismiss handling.
 *     * Machine 2 (`formal/group_roster.dfy`): monotonic v2 recipient
 *       checkpoints, same-generation no-equivocation, dual-signature companion
 *       admission, generation-0 ban, full cross-slot key disjointness,
 *       enrollment-deadline non-TTL semantics, Watch primitive confinement,
 *       receipt delivery membership, and in-flight snapshot pinning.
 *     * Machine 3 (`formal/credential_monotonicity.dfy`): strict credential
 *       epoch monotonicity, immutable `pairingToken` preservation, protocol
 *       and `minRecipientGen` anti-downgrade, locked concurrent-winner
 *       convergence, and repair preservation of rotated credentials.
 *     * Machine 4 (`formal/draft_policy.dfy`): bounded 8-entry MCP dry-run
 *       draft cache, prune-before-evict preservation of live drafts, exact
 *       TTL expiry boundary, single-use consumption across arbitrary traces,
 *       anti-downgrade of `requiresAuth`/`sensitive`, canonical destination
 *       binding, and preservation across rejected tampering.
 *   - OUTSIDE the Dafny models (verified by `[INV-01]`..`[INV-06]` + `[INV-08.4]`):
 *     * P-256 ECDSA / HPKE cryptographic primitives and constant-time behavior,
 *     * Canonical JSON/base64url wire parsing and schema validation,
 *     * OS wall-clock accuracy, POSIX file-lock atomicity, `fsync` durability,
 *     * Process signal delivery and Node.js runtime / MCP transport framing.
 * ============================================================================
 */

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { judge, type DecisionOutcome } from '../../src/approval.js';
import { writeClientBinding } from '../../src/client-binding.js';
import { NotiBuddyClient, type AskResult } from '../../src/client.js';
import type { CompanionGrant } from '../../src/companion-grant.js';
import { DestinationStore } from '../../src/config.js';
import {
  accountIdOf,
  bindCredentials,
  CredentialRecoveryError,
  recoverCredentials,
} from '../../src/credential-recovery.js';
import {
  deriveDeviceId,
  ecdsaSign,
  generateReplyKeyPair,
  generateSenderSigningKeyPair,
  toB64u,
} from '../../src/crypto.js';
import { gateExitCode } from '../../src/gate.js';
import {
  openGroupResponse,
  openGroupResponsePlaintext,
  recipientCheckpoint,
  sealGroupRequest,
  verifyRecipients,
} from '../../src/groups.js';
import { runHook } from '../../src/hook.js';
import { renderClaudePermission, type HookVerdict } from '../../src/hook-agents.js';
import { createMcpServer } from '../../src/mcp.js';
import { PendingStore } from '../../src/pending-store.js';
import { RecipientStore } from '../../src/recipient-store.js';
import { SCREEN_CATALOG_BY_SLUG, type ScreenSignedTemplateRecord } from '../../src/screen-catalog.js';
import { verifyScreenSettlement, type PendingScreenContext } from '../../src/screen-client.js';
import type { ScreenActionRole, ScreenSkeleton } from '../../src/screen-types.js';
import {
  buildScreenRenderedAnswer,
  buildScreenUnavailableAnswer,
  computeScreenContextDigest,
  computeScreenRenderDigest,
} from '../../src/screen-wire.js';
import type { NotiBuddyConfig, PairingBundle } from '../../src/types.js';
import {
  createTestDevice,
  HostileRelay,
  makeDynamicToken,
  setupPairedHome,
  type CompanionManifestEntry,
  type TestDevice,
} from './helpers/hostile-relay.js';

process.env.NOTIBUDDY_NO_UPDATE_CHECK = '1';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const FORMAL_DIR = path.join(REPO_ROOT, 'formal');
const WORKFLOWS_DIR = path.join(REPO_ROOT, '.github', 'workflows');
const REQUIRE_DAFNY = process.env.NOTIBUDDY_REQUIRE_DAFNY === '1';

const EXPECTED_FORMAL_MODELS = [
  { file: 'approval_gate.dfy', minVerified: 25 },
  { file: 'group_roster.dfy', minVerified: 11 },
  { file: 'credential_monotonicity.dfy', minVerified: 13 },
  { file: 'draft_policy.dfy', minVerified: 44 },
] as const;

const DAFNY_CONCURRENCY = 4;
const DAFNY_VERIFY_LIMIT_SEC = 30;
const DAFNY_EXEC_TIMEOUT_MS = 90_000;

// ---------------------------------------------------------------------------
// Dafny Binary Resolution & Process Helpers
// ---------------------------------------------------------------------------

function isExecutableFile(candidate: string): boolean {
  try {
    const stat = fs.statSync(candidate);
    if (!stat.isFile()) return false;
    fs.accessSync(candidate, process.platform === 'win32' ? fs.constants.F_OK : fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function resolveDafnyBinary(): string | null {
  const exeName = process.platform === 'win32' ? 'dafny.exe' : 'dafny';

  const envBin = process.env.DAFNY_BIN?.trim();
  if (envBin) {
    return isExecutableFile(envBin) ? envBin : null;
  }

  const pathEnv = process.env.PATH ?? '';
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, exeName);
    if (isExecutableFile(candidate)) return candidate;
  }

  const localDefault = path.join(os.homedir(), '.local', 'dafny', exeName);
  if (isExecutableFile(localDefault)) return localDefault;

  return null;
}

const DAFNY_BIN = resolveDafnyBinary();
if (REQUIRE_DAFNY && !DAFNY_BIN) {
  throw new Error(
    'NOTIBUDDY_REQUIRE_DAFNY=1 is set, but no Dafny binary was found in DAFNY_BIN, PATH, or ~/.local/dafny/dafny.',
  );
}
const DAFNY_SKIP_REASON = DAFNY_BIN
  ? false
  : 'Dafny binary not found (set DAFNY_BIN, add dafny to PATH, or install to ~/.local/dafny/dafny)';

interface DafnyExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

async function runDafny(args: string[]): Promise<DafnyExecResult> {
  assert.ok(DAFNY_BIN, 'Dafny binary must be resolved before calling runDafny');
  try {
    const { stdout, stderr } = await execFileAsync(DAFNY_BIN, args, {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      timeout: DAFNY_EXEC_TIMEOUT_MS,
    });
    return { exitCode: 0, stdout, stderr };
  } catch (err: any) {
    const exitCode = typeof err?.code === 'number' ? err.code : 1;
    return {
      exitCode,
      stdout: typeof err?.stdout === 'string' ? err.stdout : '',
      stderr: typeof err?.stderr === 'string' ? err.stderr : String(err?.message ?? ''),
    };
  }
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  const runWorker = async (): Promise<void> => {
    while (true) {
      const idx = nextIndex++;
      if (idx >= items.length) return;
      results[idx] = await worker(items[idx], idx);
    }
  };

  const workerCount = Math.min(Math.max(1, concurrency), items.length);
  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
  return results;
}

function stripDafnyComments(source: string): string {
  // Strip /* ... */ block comments and // ... line comments while preserving line count.
  return source
    .replace(/\/\*[\s\S]*?\*\//g, (block) => block.replace(/[^\n]/g, ' '))
    .replace(/\/\/[^\n]*/g, '');
}

function checkDafnyAuditClean(result: DafnyExecResult): { ok: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const combined = `${result.stdout}\n${result.stderr}`;
  if (result.exitCode !== 0) {
    reasons.push(`non-zero exit code (${result.exitCode})`);
  }
  if (!result.stdout.includes('Dafny auditor completed with 0 findings')) {
    reasons.push('missing "Dafny auditor completed with 0 findings"');
  }
  const diagLines = combined
    .split(/\r?\n/)
    .filter((line) => /(?:^|:\s*)(?:Warning|Error):/i.test(line));
  if (diagLines.length > 0) {
    reasons.push(`unexpected Warning/Error diagnostics: ${diagLines.join(' | ')}`);
  }
  return { ok: reasons.length === 0, reasons };
}

// ---------------------------------------------------------------------------
// Shared Conformance Fixtures
// ---------------------------------------------------------------------------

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

const BESPOKE_INLINE_TEMPLATE = {
  v: 1,
  root: {
    kind: 'card',
    header: 'Release Gate',
    children: [{ kind: 'text', style: 'body', text: 'Promote canary to 100%?' }],
  },
  actions: [{ id: 'a0', label: 'Promote', role: 'primary', requireBio: false }],
};

// Public offline-signed template record from pinned `ta-attest-v2` (same public record used in screen-mcp.test.ts).
const PUBLIC_ATTEST_V2_RECORD: ScreenSignedTemplateRecord = JSON.parse(
  '{"kid":"ta-attest-v2","sig":"WP5g9teZKHlK8WU_2Nv_HkEXYYdlOw6YHomxMWFCmwkN-YZdL8GM0tkU8dtPSQh2s4znfdCj5hFaNQ5h3swRRA","skeleton":{"actions":[{"id":"a0","label":{"maxBytes":128,"maxGraphemes":32,"slot":"s2"},"requireBio":false,"role":"primary"}],"root":{"children":[{"kind":"text","style":"body","text":{"maxBytes":512,"maxGraphemes":128,"slot":"s1"}}],"header":{"maxBytes":256,"maxGraphemes":64,"slot":"s0"},"kind":"card"},"v":1},"templateId":"tpl_77bc1d9d1f9b3511d98ed6e80bb2abef41cd8ac700484783ccb2a074c315b264","v":1}',
);

async function connectInMemoryMcp(
  options: Parameters<typeof createMcpServer>[0],
  store: DestinationStore,
): Promise<{ client: Client; close: () => Promise<void> }> {
  const server = await createMcpServer(options, store, async () => ({ ok: false }));
  const client = new Client({ name: 'inv08-conformance-mcp', version: '1.0.0' }, { capabilities: {} });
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

function parseMcpToolOutput(result: any): { isError: boolean; text: string; json?: any } {
  const text = String((result?.content?.[0] as any)?.text ?? '');
  const isError = result?.isError === true;
  if (isError) return { isError, text };
  try {
    return { isError: false, text, json: JSON.parse(text) };
  } catch {
    return { isError: false, text };
  }
}

function makeRecipientsManifest(
  device: TestDevice,
  generation: number,
  companions: CompanionManifestEntry[] = [],
) {
  return {
    v: 2 as const,
    deviceId: device.deviceId,
    generation,
    primary: {
      deviceId: device.deviceId,
      encPub: device.encPub,
      sigPub: device.sigPub,
    },
    companions,
  };
}

async function exportPrivateJwkAsEcdsaSignKey(ecdhPrivateKey: CryptoKey): Promise<CryptoKey> {
  const jwk = await crypto.subtle.exportKey('jwk', ecdhPrivateKey);
  return crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
}

async function withMockedDateNow<T>(initialMs: number, fn: (clock: { get: () => number; set: (ms: number) => void }) => Promise<T>): Promise<T> {
  const realDateNow = Date.now;
  let currentMs = initialMs;
  Date.now = () => currentMs;
  try {
    return await fn({
      get: () => currentMs,
      set: (ms: number) => {
        currentMs = ms;
      },
    });
  } finally {
    Date.now = realDateNow;
  }
}

// ============================================================================
// [INV-08.1] Proof Governance & Zero Trusted Escape Hatches
// ============================================================================

describe('[INV-08.1] Proof Governance & Zero Trusted Escape Hatches', () => {
  test('[INV-08.1a] static scan: zero trusted escape hatches in formal/*.dfy and zero --no-verify in CI/package.json', () => {
    const dfyFiles = fs
      .readdirSync(FORMAL_DIR)
      .filter((name) => name.endsWith('.dfy'))
      .sort();
    assert.deepEqual(
      dfyFiles,
      EXPECTED_FORMAL_MODELS.map((m) => m.file).sort(),
      'formal/ must contain exactly the expected 4 Dafny model files',
    );

    const escapeHatchPatterns: Array<{ label: string; regex: RegExp }> = [
      { label: 'assume', regex: /\bassume\b/ },
      { label: '{:axiom}', regex: /\{:\s*axiom\b/ },
      { label: '{:verify false}', regex: /\{:\s*verify\s+false\s*\}/ },
      { label: '{:extern}', regex: /\{:\s*extern\b/ },
      { label: 'expect', regex: /\bexpect\b/ },
    ];

    for (const file of dfyFiles) {
      const fullPath = path.join(FORMAL_DIR, file);
      const raw = fs.readFileSync(fullPath, 'utf8');
      const stripped = stripDafnyComments(raw);
      for (const { label, regex } of escapeHatchPatterns) {
        assert.equal(
          regex.test(stripped),
          false,
          `Forbidden proof escape hatch "${label}" found in formal/${file}`,
        );
      }
      // Also guard against hidden attribute annotations anywhere in raw text.
      assert.equal(/\{:\s*(?:axiom|verify\s+false|extern)\b/.test(raw), false, `Forbidden attribute in formal/${file}`);
    }

    const workflowFiles = fs
      .readdirSync(WORKFLOWS_DIR)
      .filter((name) => name.endsWith('.yml') || name.endsWith('.yaml'))
      .sort();
    assert.ok(workflowFiles.length > 0, 'Expected at least one workflow file under .github/workflows/');

    for (const wf of workflowFiles) {
      const content = fs.readFileSync(path.join(WORKFLOWS_DIR, wf), 'utf8');
      assert.equal(
        /(?:^|\s)--no-verify(?:\s|$|=)/.test(content),
        false,
        `Forbidden --no-verify flag found in .github/workflows/${wf}`,
      );
    }

    const pkgJson = fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8');
    assert.equal(
      /(?:^|[\s"'`])--no-verify(?=$|[\s"'`=])/.test(pkgJson),
      false,
      'Forbidden --no-verify flag found in package.json',
    );
  });

  test('[INV-08.1b] dafny audit --warn-shadowing reports 0 findings and 0 warnings/errors on all formal/*.dfy', { skip: DAFNY_SKIP_REASON }, async () => {
    const results = await mapWithConcurrency(
      EXPECTED_FORMAL_MODELS,
      DAFNY_CONCURRENCY,
      async (model) => {
        const modelPath = path.join(FORMAL_DIR, model.file);
        const execResult = await runDafny(['audit', '--warn-shadowing', modelPath]);
        return { model, execResult };
      },
    );

    for (const { model, execResult } of results) {
      const verdict = checkDafnyAuditClean(execResult);
      assert.equal(
        verdict.ok,
        true,
        `dafny audit failed for formal/${model.file}: ${verdict.reasons.join('; ')}\nSTDOUT:\n${execResult.stdout}\nSTDERR:\n${execResult.stderr}`,
      );
    }
  });

  test('[INV-08.1c] positive control: dafny audit checker rejects a temporary .dfy containing assume {:axiom}', { skip: DAFNY_SKIP_REASON }, async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notibuddy-dafny-audit-ctrl-'));
    const bogusFile = path.join(tmpDir, 'positive_control_axiom.dfy');
    try {
      fs.writeFileSync(
        bogusFile,
        [
          'module PositiveControlAxiom {',
          '  lemma UnprovenClaim(x: int)',
          '    ensures x > 0',
          '  {',
          '    assume {:axiom} x > 0;',
          '  }',
          '}',
          '',
        ].join('\n'),
        'utf8',
      );
      const execResult = await runDafny(['audit', '--warn-shadowing', bogusFile]);
      const verdict = checkDafnyAuditClean(execResult);
      assert.equal(
        verdict.ok,
        false,
        `Positive control MUST be rejected by checkDafnyAuditClean! STDOUT:\n${execResult.stdout}\nSTDERR:\n${execResult.stderr}`,
      );
      assert.match(
        `${execResult.stdout}\n${execResult.stderr}`,
        /assume \{:axiom\}|completed with [1-9]\d* findings/i,
        'Expected dafny audit to report the injected axiom finding',
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

// ============================================================================
// [INV-08.2] Full SMT Proof Discharge (`dafny verify`)
// ============================================================================

describe('[INV-08.2] Full SMT Proof Discharge (dafny verify)', () => {
  test('[INV-08.2] all 4 formal/*.dfy models discharge with 0 errors and meet minimum verified-obligation floors', { skip: DAFNY_SKIP_REASON }, async () => {
    const results = await mapWithConcurrency(
      EXPECTED_FORMAL_MODELS,
      DAFNY_CONCURRENCY,
      async (model) => {
        const modelPath = path.join(FORMAL_DIR, model.file);
        const execResult = await runDafny([
          'verify',
          '--verification-time-limit',
          String(DAFNY_VERIFY_LIMIT_SEC),
          modelPath,
        ]);
        return { model, execResult };
      },
    );

    const summaryPattern = /Dafny program verifier finished with (\d+) verified, (\d+) errors/;
    for (const { model, execResult } of results) {
      assert.equal(
        execResult.exitCode,
        0,
        `dafny verify failed for formal/${model.file} (exit=${execResult.exitCode}):\nSTDOUT:\n${execResult.stdout}\nSTDERR:\n${execResult.stderr}`,
      );
      const match = summaryPattern.exec(`${execResult.stdout}\n${execResult.stderr}`);
      assert.ok(
        match,
        `Could not parse verifier summary for formal/${model.file}:\nSTDOUT:\n${execResult.stdout}\nSTDERR:\n${execResult.stderr}`,
      );
      const verified = Number(match[1]);
      const errors = Number(match[2]);
      assert.equal(errors, 0, `formal/${model.file} reported ${errors} verification errors`);
      assert.ok(
        verified >= model.minVerified,
        `formal/${model.file} verified ${verified} obligations, below required floor ${model.minVerified}`,
      );
    }
  });
});

// ============================================================================
// [INV-08.3] Adversarial Mutation Testing (Non-Vacuity Proofs — 19 Mutations)
// ============================================================================

interface FormalMutationSpec {
  id: string;
  modelFile: string;
  description: string;
  mutate: (source: string) => string;
}

function replaceExactOnce(source: string, target: string, replacement: string, label: string): string {
  const firstIdx = source.indexOf(target);
  assert.notEqual(firstIdx, -1, `Mutation "${label}" target snippet not found`);
  const secondIdx = source.indexOf(target, firstIdx + target.length);
  assert.equal(secondIdx, -1, `Mutation "${label}" target snippet matched multiple times`);
  const mutated = source.slice(0, firstIdx) + replacement + source.slice(firstIdx + target.length);
  assert.notEqual(mutated, source, `Mutation "${label}" produced no change`);
  return mutated;
}

const ADVERSARIAL_MUTATIONS: readonly FormalMutationSpec[] = [
  // --- approval_gate.dfy (7 mutations) ---
  {
    id: 'M01',
    modelFile: 'approval_gate.dfy',
    description: 'Skip requiresAuth check in Step',
    mutate: (src) =>
      replaceExactOnce(
        src,
        'else if p.requiresAuth && !r.authenticated then\n              Rejected(MissingAuth)',
        'else if false then\n              Rejected(MissingAuth)',
        'M01',
      ),
  },
  {
    id: 'M02',
    modelFile: 'approval_gate.dfy',
    description: 'Allow Cancel to flip Approved state',
    mutate: (src) =>
      replaceExactOnce(
        src,
        'case Approved(_, _, _) => s',
        'case Approved(_, _, _) => if e.Cancel? then Rejected(Cancelled) else s',
        'M02',
      ),
  },
  {
    id: 'M03',
    modelFile: 'approval_gate.dfy',
    description: 'Accept ApproveLabel when p.isDiff is true',
    mutate: (src) =>
      replaceExactOnce(
        src,
        'if p.isDiff then LowercaseApprove else ApproveLabel',
        'ApproveLabel',
        'M03',
      ),
  },
  {
    id: 'M04',
    modelFile: 'approval_gate.dfy',
    description: 'Change strict < p.deadlineSec to <= p.deadlineSec',
    mutate: (src) => {
      const step1 = replaceExactOnce(
        src,
        '    r.createdAtSec + CLOCK_SKEW_SEC >= p.createdAtSec &&\n    r.createdAtSec < p.deadlineSec &&',
        '    r.createdAtSec + CLOCK_SKEW_SEC >= p.createdAtSec &&\n    r.createdAtSec <= p.deadlineSec &&',
        'M04-pred',
      );
      return replaceExactOnce(
        step1,
        'else if r.createdAtSec >= p.deadlineSec then',
        'else if r.createdAtSec > p.deadlineSec then',
        'M04-step',
      );
    },
  },
  {
    id: 'M05',
    modelFile: 'approval_gate.dfy',
    description: 'Swap judge() branch order (check MissingAuth before action != ExpectedApproveAction)',
    mutate: (src) =>
      replaceExactOnce(
        src,
        [
          '            else if r.action != ExpectedApproveAction(p) then',
          '              Rejected(if IsNonEmptyAction(r.action) then UserDeclined else WrongAction)',
          '            else if p.requiresAuth && !r.authenticated then',
          '              Rejected(MissingAuth)',
        ].join('\n'),
        [
          '            else if p.requiresAuth && !r.authenticated then',
          '              Rejected(MissingAuth)',
          '            else if r.action != ExpectedApproveAction(p) then',
          '              Rejected(if IsNonEmptyAction(r.action) then UserDeclined else WrongAction)',
        ].join('\n'),
        'M05',
      ),
  },
  {
    id: 'M06',
    modelFile: 'approval_gate.dfy',
    description: 'Drop sp.sensitive from ScreenAuthRequired',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '(sp.sensitive || sp.requiresAuth || sp.requireBio)',
        '(sp.requiresAuth || sp.requireBio)',
        'M06',
      ),
  },
  {
    id: 'M07',
    modelFile: 'approval_gate.dfy',
    description: 'Resolve ScreenResolved when inp.isUnavailable is true',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '    else if inp.isUnavailable then\n      ScreenUnavailable',
        '    else if inp.isUnavailable then\n      ScreenResolved(inp.authenticated)',
        'M07',
      ),
  },

  // --- group_roster.dfy (5 mutations) ---
  {
    id: 'M08',
    modelFile: 'group_roster.dfy',
    description: 'Drop m.generation >= st.checkpoint.generation rollback guard',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '      m.generation >= st.checkpoint.generation &&',
        '      true &&',
        'M08',
      ),
  },
  {
    id: 'M09',
    modelFile: 'group_roster.dfy',
    description: 'Drop same-generation fingerprint equality check',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '      (m.generation == st.checkpoint.generation ==> m.fingerprint == st.checkpoint.fingerprint)',
        '      true',
        'M09',
      ),
  },
  {
    id: 'M10',
    modelFile: 'group_roster.dfy',
    description: 'Drop cross-slot primary key disjointness (compEncKey != primarySigKey)',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '    compEncKey != primarySigKey &&',
        '    true &&',
        'M10',
      ),
  },
  {
    id: 'M11',
    modelFile: 'group_roster.dfy',
    description: 'Allow companion Watch to settle Diff',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '      case Diff => false',
        '      case Diff => true',
        'M11',
      ),
  },
  {
    id: 'M12',
    modelFile: 'group_roster.dfy',
    description: 'Drop r.receiptsInDeliveries check in AcceptResponse',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '    r.receiptsInDeliveries &&',
        '    true &&',
        'M12',
      ),
  },

  // --- credential_monotonicity.dfy (3 mutations) ---
  {
    id: 'M13',
    modelFile: 'credential_monotonicity.dfy',
    description: 'Change r.epoch > s.credentialEpoch to >= (allow epoch replay)',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '    r.epoch > s.credentialEpoch',
        '    r.epoch >= s.credentialEpoch',
        'M13',
      ),
  },
  {
    id: 'M14',
    modelFile: 'credential_monotonicity.dfy',
    description: 'Clobber pairingToken on rotation (pairingToken := s.token)',
    mutate: (src) =>
      replaceExactOnce(
        src,
        [
          '      s.(',
          '        token := r.nextToken,',
          '        credentialEpoch := r.epoch',
          '      )',
        ].join('\n'),
        [
          '      s.(',
          '        token := r.nextToken,',
          '        pairingToken := s.token,',
          '        credentialEpoch := r.epoch',
          '      )',
        ].join('\n'),
        'M14',
      ),
  },
  {
    id: 'M15',
    modelFile: 'credential_monotonicity.dfy',
    description: 'Allow requestProtocol downgrade (2 -> 1) in ApplyRepair',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '    b.requestProtocol >= s.requestProtocol &&',
        '    true &&',
        'M15',
      ),
  },

  // --- draft_policy.dfy (4 mutations) ---
  {
    id: 'M16',
    modelFile: 'draft_policy.dfy',
    description: 'Allow requiresAuth downgrade (true -> false) in CanRedeem',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '    !(d.requiresAuth && req.reqRequiresAuth == Some(false)) &&',
        '    true &&',
        'M16',
      ),
  },
  {
    id: 'M17',
    modelFile: 'draft_policy.dfy',
    description: 'Allow sensitive downgrade (true -> false) in CanRedeem',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '    !(d.sensitive && req.reqSensitive == Some(false)) &&',
        '    true &&',
        'M17',
      ),
  },
  {
    id: 'M18',
    modelFile: 'draft_policy.dfy',
    description: 'Omit removing redeemed draft from entries (allow single-use replay)',
    mutate: (src) =>
      replaceExactOnce(
        src,
        '            entries := RemoveById(pruned, d.id),',
        '            entries := pruned,',
        'M18',
      ),
  },
  {
    id: 'M19',
    modelFile: 'draft_policy.dfy',
    description: 'Evict oldest entry BEFORE pruning expired entries in StoreDraft',
    mutate: (src) =>
      replaceExactOnce(
        src,
        [
          '    var pruned := PruneExpired(st.entries, now);',
          '    if d.id in st.redeemed || ContainsId(pruned, d.id) then',
          '      st.(',
          '        entries := pruned,',
          '        lastResolved := None,',
          '        lastRedeemedId := None,',
          '        lastRedeemedSource := None',
          '      )',
          '    else',
          '      var trimmed := EvictOldestToCap(pruned, MAX_DRAFTS - 1);',
          '      st.(',
          '        entries := trimmed + [d],',
          '        lastResolved := None,',
          '        lastRedeemedId := None,',
          '        lastRedeemedSource := None',
          '      )',
        ].join('\n'),
        [
          '    if d.id in st.redeemed || ContainsId(st.entries, d.id) then',
          '      st.(',
          '        entries := PruneExpired(st.entries, now),',
          '        lastResolved := None,',
          '        lastRedeemedId := None,',
          '        lastRedeemedSource := None',
          '      )',
          '    else',
          '      var evicted := EvictOldestToCap(st.entries, MAX_DRAFTS - 1);',
          '      var pruned := PruneExpired(evicted, now);',
          '      st.(',
          '        entries := pruned + [d],',
          '        lastResolved := None,',
          '        lastRedeemedId := None,',
          '        lastRedeemedSource := None',
          '      )',
        ].join('\n'),
        'M19',
      ),
  },
];

describe('[INV-08.3] Adversarial Mutation Testing (Non-Vacuity Proofs — 19 Subtle Mutations)', () => {
  test('[INV-08.3] every subtle mutation across all 4 formal models is rejected by dafny verify', { skip: DAFNY_SKIP_REASON }, async () => {
    assert.ok(ADVERSARIAL_MUTATIONS.length >= 19, 'Expected at least 19 adversarial mutations');

    const sources = new Map<string, string>();
    for (const { file } of EXPECTED_FORMAL_MODELS) {
      sources.set(file, fs.readFileSync(path.join(FORMAL_DIR, file), 'utf8'));
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'notibuddy-dafny-mut-'));
    try {
      const prepared = ADVERSARIAL_MUTATIONS.map((spec) => {
        const original = sources.get(spec.modelFile);
        assert.ok(original, `Missing source for ${spec.modelFile}`);
        const mutated = spec.mutate(original);
        assert.notEqual(mutated, original, `Mutation ${spec.id} did not alter ${spec.modelFile}`);
        const tmpFile = path.join(tmpDir, `${spec.id}_${spec.modelFile}`);
        fs.writeFileSync(tmpFile, mutated, 'utf8');
        return { spec, tmpFile };
      });

      const outcomes = await mapWithConcurrency(
        prepared,
        DAFNY_CONCURRENCY,
        async ({ spec, tmpFile }) => {
          const execResult = await runDafny([
            'verify',
            '--verification-time-limit',
            String(DAFNY_VERIFY_LIMIT_SEC),
            tmpFile,
          ]);
          return { spec, execResult };
        },
      );

      for (const { spec, execResult } of outcomes) {
        const combined = `${execResult.stdout}\n${execResult.stderr}`;
        assert.notEqual(
          execResult.exitCode,
          0,
          `Mutation ${spec.id} (${spec.modelFile}: ${spec.description}) unexpectedly PASSED verification!\nOUTPUT:\n${combined}`,
        );
        assert.match(
          combined,
          /[1-9]\d*\s+errors?/i,
          `Mutation ${spec.id} (${spec.modelFile}: ${spec.description}) failed without reporting verification errors:\nOUTPUT:\n${combined}`,
        );
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

// ============================================================================
// [INV-08.4] Independent Blind Model-to-TypeScript Conformance Suite
// ============================================================================

describe('[INV-08.4] Independent Blind Model-to-TypeScript Conformance Suite', () => {
  // --------------------------------------------------------------------------
  // [INV-08.4a] Machine 1 Conformance: Approval / Gate / Hook / Screen Settlement
  // --------------------------------------------------------------------------
  test('[INV-08.4a] Machine 1: judge() strict auth & precedence, gate/hook verdicts, 64-cell screen auth matrix, and exact v1/v2 timestamp boundaries', async () => {
    // 1. judge() strict `authenticated === true`
    const authSpec = { approveAction: 'Approve', requiresAuth: true };
    const mkResolved = (action: unknown, authenticated: unknown): AskResult => ({
      status: 'resolved',
      requestId: 'req_m1_judge',
      answer: { action, authenticated } as any,
    });

    const okAuth = judge(mkResolved('Approve', true), authSpec);
    assert.deepEqual(okAuth, {
      outcome: 'approved',
      requestId: 'req_m1_judge',
      action: 'Approve',
      authenticated: true,
    });

    for (const badAuth of [false, undefined, 1, 'true', null, {}]) {
      const res = judge(mkResolved('Approve', badAuth), authSpec);
      assert.equal(res.outcome, 'rejected', `authenticated=${String(badAuth)} must fail closed`);
      if (res.outcome === 'rejected') {
        assert.equal(res.reason, 'unauthenticated', `authenticated=${String(badAuth)} must yield unauthenticated`);
        assert.equal(res.authenticated, false);
      }
    }

    // Diff spec rejects "Approve" and "Apply", accepts only exact lowercase "approve"
    const diffSpec = { approveAction: 'approve', requiresAuth: true };
    for (const wrongDiffAction of ['Approve', 'Apply', 'APPROVE']) {
      const res = judge(mkResolved(wrongDiffAction, true), diffSpec);
      assert.equal(res.outcome, 'rejected');
      if (res.outcome === 'rejected') assert.equal(res.reason, 'declined');
    }
    assert.equal(judge(mkResolved('approve', true), diffSpec).outcome, 'approved');

    // 2. judge() branch precedence: action !== approveAction checked BEFORE requiresAuth
    const declinedNoAuth = judge(mkResolved('Reject', false), authSpec);
    assert.deepEqual(declinedNoAuth, {
      outcome: 'rejected',
      requestId: 'req_m1_judge',
      reason: 'declined',
      action: 'Reject',
      authenticated: false,
    });

    for (const emptyAction of ['', undefined]) {
      const emptyRes = judge(mkResolved(emptyAction, false), authSpec);
      assert.equal(emptyRes.outcome, 'rejected');
      if (emptyRes.outcome === 'rejected') {
        assert.equal(emptyRes.reason, 'unexpected_action');
        assert.equal(emptyRes.authenticated, false);
      }
    }

    // 3. gateExitCode() + renderClaudePermission() + runHook() verdict mapping
    assert.equal(gateExitCode('approved'), 0);
    assert.equal(gateExitCode('rejected'), 2);
    assert.equal(gateExitCode('expired'), 3);
    assert.equal(gateExitCode('error'), 1);

    const directVerdicts: Array<{ verdict: HookVerdict; expectedBehavior?: 'allow' | 'deny' }> = [
      { verdict: { kind: 'allow' }, expectedBehavior: 'allow' },
      { verdict: { kind: 'deny', reason: 'Rejected on NotiBuddy device' }, expectedBehavior: 'deny' },
      { verdict: { kind: 'passthrough', cause: 'rejected_unauthenticated' } },
    ];
    for (const { verdict, expectedBehavior } of directVerdicts) {
      const rendered = renderClaudePermission(verdict);
      assert.equal(rendered.exitCode, 0);
      assert.equal(rendered.stdout.includes('updatedInput'), false);
      assert.equal(rendered.stdout.includes('updatedPermissions'), false);
      assert.equal(rendered.stdout.includes('interrupt'), false);
      if (expectedBehavior) {
        const parsed = JSON.parse(rendered.stdout);
        assert.equal(parsed.hookSpecificOutput.decision.behavior, expectedBehavior);
        assert.equal('updatedInput' in parsed.hookSpecificOutput.decision, false);
        assert.equal('updatedPermissions' in parsed.hookSpecificOutput.decision, false);
        assert.equal('interrupt' in parsed.hookSpecificOutput.decision, false);
      } else {
        assert.equal(rendered.stdout, '');
      }
    }

    // Full runHook() verdict mapping across all 6 DecisionOutcome variants
    const hookDevice = await createTestDevice('Hook Conformance iPhone');
    const hookHome = await setupPairedHome({ relayUrl: 'http://127.0.0.1:1', device: hookDevice });
    try {
      const stdinPayload = JSON.stringify({
        hook_event_name: 'PermissionRequest',
        tool_name: 'Bash',
        tool_input: { command: 'echo hello' },
      });

      const outcomeCases: Array<{
        label: string;
        decision: DecisionOutcome;
        expected: 'allow' | 'deny' | 'passthrough';
      }> = [
        {
          label: 'approved',
          decision: { outcome: 'approved', requestId: 'req_h1', action: 'Approve', authenticated: true },
          expected: 'allow',
        },
        {
          label: 'declined',
          decision: { outcome: 'rejected', requestId: 'req_h2', reason: 'declined', action: 'Reject', authenticated: false },
          expected: 'deny',
        },
        {
          label: 'unauthenticated',
          decision: { outcome: 'rejected', requestId: 'req_h3', reason: 'unauthenticated', action: 'Approve', authenticated: false },
          expected: 'passthrough',
        },
        {
          label: 'unexpected_action',
          decision: { outcome: 'rejected', requestId: 'req_h4', reason: 'unexpected_action', authenticated: false },
          expected: 'passthrough',
        },
        {
          label: 'expired',
          decision: { outcome: 'expired', requestId: 'req_h5' },
          expected: 'passthrough',
        },
        {
          label: 'error',
          decision: { outcome: 'error', requestId: 'req_h6', errorCode: 'NETWORK_ERROR', message: 'boom' },
          expected: 'passthrough',
        },
      ];

      for (const tc of outcomeCases) {
        let writtenStdout = '';
        const out = await runHook(['claude', 'PermissionRequest', '--to', hookHome.alias, '--grace', '0'], {
          root: hookHome.homeDir,
          readStdin: async () => ({ ok: true, text: stdinPayload }),
          writeStdout: (s) => {
            writtenStdout += s;
          },
          writeStderr: () => {},
          dispatch: async () => tc.decision,
        });
        assert.equal(out.exitCode, 0, `hook case ${tc.label} must exit 0`);
        assert.equal(writtenStdout, out.stdout);
        assert.equal(out.stdout.includes('updatedInput'), false);
        assert.equal(out.stdout.includes('updatedPermissions'), false);
        assert.equal(out.stdout.includes('interrupt'), false);

        if (tc.expected === 'passthrough') {
          assert.equal(out.stdout, '', `hook case ${tc.label} must passthrough with empty stdout`);
        } else {
          const parsed = JSON.parse(out.stdout);
          assert.equal(parsed.hookSpecificOutput.decision.behavior, tc.expected);
          if (tc.expected === 'deny') {
            assert.equal(typeof parsed.hookSpecificOutput.decision.message, 'string');
          }
        }
      }
    } finally {
      hookHome.cleanup();
    }

    // 4. Exhaustive 64-cell (2x2x2x4x2, strict superset of 24-cell) verifyScreenSettlement auth matrix
    //    + unavailable/dismiss + cross-variant + flipped digest
    const contextDigest = await computeScreenContextDigest(
      'req_screen_matrix_01',
      new TextEncoder().encode('{"type":"ask","title":"Matrix"}'),
    );
    const roles: readonly ScreenActionRole[] = ['primary', 'secondary', 'destructive', 'decline'];
    let matrixCells = 0;

    for (const sensitive of [false, true]) {
      for (const requiresAuth of [false, true]) {
        for (const requireBio of [false, true]) {
          for (const role of roles) {
            const skeleton: ScreenSkeleton = {
              v: 1,
              root: {
                kind: 'card',
                children: [{ kind: 'text', style: 'body', text: { slot: 's0', maxGraphemes: 64, maxBytes: 256 } }],
              },
              actions: [
                {
                  id: 'a0',
                  label: { slot: 's1', maxGraphemes: 32, maxBytes: 128 },
                  role,
                  requireBio,
                },
              ],
            };
            const pending: PendingScreenContext = {
              templateId: PUBLIC_ATTEST_V2_RECORD.templateId,
              contextDigest,
              skeleton,
              checklistCounts: {},
              pickerOptionCounts: {},
              sensitive,
              requiresAuth,
            };
            const authRequired = role !== 'decline' && (sensitive || requiresAuth || requireBio);

            for (const authenticated of [false, true]) {
              matrixCells += 1;
              const answer = await buildScreenRenderedAnswer(contextDigest, 'a0', {}, authenticated);
              const res = await verifyScreenSettlement(pending, answer);
              if (authRequired && !authenticated) {
                assert.equal(
                  res.status,
                  'error',
                  `Expected auth failure for sensitive=${sensitive} requiresAuth=${requiresAuth} requireBio=${requireBio} role=${role}`,
                );
                if (res.status === 'error') {
                  assert.equal(res.errorCode, 'SETTLEMENT_UNVERIFIED');
                }
              } else {
                assert.equal(
                  res.status,
                  'resolved',
                  `Expected resolved for sensitive=${sensitive} requiresAuth=${requiresAuth} requireBio=${requireBio} role=${role} authenticated=${authenticated}`,
                );
                if (res.status === 'resolved') {
                  assert.equal(res.answer.action, 'a0');
                  assert.equal(res.answer.authenticated, authenticated);
                }
              }
            }
          }
        }
      }
    }
    assert.equal(matrixCells, 64, 'Must execute all 64 cells of sensitive x requiresAuth x requireBio x role x authenticated');

    // Unavailable/dismiss, cross-variant, and flipped renderDigest checks
    const strictPending: PendingScreenContext = {
      templateId: PUBLIC_ATTEST_V2_RECORD.templateId,
      contextDigest,
      skeleton: {
        v: 1,
        root: {
          kind: 'card',
          children: [{ kind: 'text', style: 'body', text: { slot: 's0', maxGraphemes: 64, maxBytes: 256 } }],
        },
        actions: [{ id: 'a0', label: { slot: 's1', maxGraphemes: 32, maxBytes: 128 }, role: 'primary', requireBio: true }],
      },
      checklistCounts: {},
      pickerOptionCounts: {},
      sensitive: true,
      requiresAuth: true,
    };

    for (const authFlag of [false, true, undefined]) {
      const unavail = await verifyScreenSettlement(strictPending, buildScreenUnavailableAnswer(authFlag));
      assert.equal(unavail.status, 'error');
      if (unavail.status === 'error') {
        assert.equal(unavail.errorCode, 'TEMPLATE_UNAVAILABLE_ON_DEVICE');
      }
    }

    const validDigest = await computeScreenRenderDigest(contextDigest, 'a0', {});
    const flippedDigest = (validDigest[0] === '0' ? '1' : '0') + validDigest.slice(1);

    const invalidScreenAnswers: unknown[] = [
      // Cross-variant 1: action ordinal paired with unavailable render payload
      { action: 'a0', values: { render: { v: 1, unavailable: true } }, authenticated: true },
      // Cross-variant 2: dismiss action paired with rendered digest payload
      { action: 'dismiss', values: { form: {}, render: { v: 1, digest: validDigest } }, authenticated: true },
      // Flipped renderDigest
      { action: 'a0', values: { form: {}, render: { v: 1, digest: flippedDigest } }, authenticated: true },
      // Missing authenticated when authRequired === true
      { action: 'a0', values: { form: {}, render: { v: 1, digest: validDigest } } },
    ];
    for (const badAnswer of invalidScreenAnswers) {
      const badRes = await verifyScreenSettlement(strictPending, badAnswer);
      assert.equal(badRes.status, 'error');
      if (badRes.status === 'error') {
        assert.equal(badRes.errorCode, 'SETTLEMENT_UNVERIFIED');
      }
    }

    // 5. Exact v1 (NotiBuddyClient) & v2 (openGroupResponse) reply timestamp boundaries
    const BASE_NOW_SEC = 1_800_000_000;
    const TIMEOUT_SEC = 300;
    const relay = await HostileRelay.create();
    const homeV1 = await setupPairedHome({ relayUrl: relay.url, device: relay.device, protocol: 1 });
    try {
      await withMockedDateNow(BASE_NOW_SEC * 1000, async (clock) => {
        const pendingStore = new PendingStore(homeV1.record.config, homeV1.homeDir);
        const client = new NotiBuddyClient(
          homeV1.record.config,
          homeV1.signingKey,
          pendingStore,
          'M1 Timestamp',
          undefined,
          undefined,
          undefined,
          { dispatchPaceMs: 0 },
        );

        try {
          const v1Cases: Array<{
            label: string;
            nowOffsetSec: number;
            replyCreatedAt: (createdAt: number, expiresAt: number, nowSec: number) => number;
            expectAccepted: boolean;
          }> = [
            { label: 'v1 createdAt - 120', nowOffsetSec: 0, replyCreatedAt: (c) => c - 120, expectAccepted: true },
            { label: 'v1 createdAt - 121', nowOffsetSec: 0, replyCreatedAt: (c) => c - 121, expectAccepted: false },
            { label: 'v1 now + 120', nowOffsetSec: 0, replyCreatedAt: (_c, _e, n) => n + 120, expectAccepted: true },
            { label: 'v1 now + 121', nowOffsetSec: 0, replyCreatedAt: (_c, _e, n) => n + 121, expectAccepted: false },
            // Advance now so expiresAt is within now+120, isolating the `< expiresAt` check from `<= now+120`.
            { label: 'v1 expiresAt - 1', nowOffsetSec: 200, replyCreatedAt: (_c, e) => e - 1, expectAccepted: true },
            { label: 'v1 expiresAt', nowOffsetSec: 200, replyCreatedAt: (_c, e) => e, expectAccepted: false },
          ];

          for (const tc of v1Cases) {
            clock.set(BASE_NOW_SEC * 1000);
            const sent = await client.ask({
              title: tc.label,
              options: ['Approve', 'Reject'],
              timeoutSeconds: TIMEOUT_SEC,
              waitSeconds: 0,
            });
            assert.equal(sent.status, 'pending');
            const reqEnv = relay.v1Requests.get(sent.requestId);
            assert.ok(reqEnv, `Missing v1 request on relay for ${tc.label}`);
            const { parsed } = await relay.device.decryptV1Request(reqEnv);

            const evalNowSec = BASE_NOW_SEC + tc.nowOffsetSec;
            clock.set(evalNowSec * 1000);
            const replyCreatedAt = tc.replyCreatedAt(reqEnv.createdAt, reqEnv.expiresAt, evalNowSec);
            const replyEnv = await relay.device.signV1Reply(
              reqEnv.requestId,
              parsed.replyPub,
              { action: 'Approve', authenticated: true },
              { createdAt: replyCreatedAt },
            );
            relay.setV1Reply(reqEnv.requestId, replyEnv);

            const resumed = await client.ask({ resumeId: reqEnv.requestId, waitSeconds: 0 });
            if (tc.expectAccepted) {
              assert.equal(resumed.status, 'resolved', `${tc.label} must be ACCEPTED`);
              assert.equal(resumed.answer?.action, 'Approve');
            } else {
              assert.equal(resumed.status, 'pending', `${tc.label} must be REJECTED (fail closed to pending)`);
              assert.equal(resumed.errorCode, 'RETRY_REQUIRED');
            }
          }

          // Exact same 6 boundary points directly on v2 openGroupResponse()
          clock.set(BASE_NOW_SEC * 1000);
          const v2Config: NotiBuddyConfig = {
            ...homeV1.record.config,
            requestProtocol: 2,
          };
          const verifiedV2 = await verifyRecipients(makeRecipientsManifest(relay.device, 1), v2Config);
          const replyKp = await generateReplyKeyPair();
          const v2Req = await sealGroupRequest({
            requestId: 'req_v2_ts_bounds',
            senderKeyId: v2Config.senderKeyId,
            signingKey: homeV1.signingKey,
            recipients: verifiedV2,
            primitive: 'approval',
            payload: {
              type: 'ask',
              source: { label: 'M1 v2' },
              replyPub: replyKp.publicKeyB64u,
              title: 'Timestamp Boundary',
              options: ['Approve', 'Reject'],
            },
            timeoutSeconds: TIMEOUT_SEC,
          });

          const v2Cases: Array<{
            label: string;
            nowOffsetSec: number;
            replyCreatedAt: number;
            expectAccepted: boolean;
          }> = [
            { label: 'v2 createdAt - 120', nowOffsetSec: 0, replyCreatedAt: v2Req.createdAt - 120, expectAccepted: true },
            { label: 'v2 createdAt - 121', nowOffsetSec: 0, replyCreatedAt: v2Req.createdAt - 121, expectAccepted: false },
            { label: 'v2 now + 120', nowOffsetSec: 0, replyCreatedAt: BASE_NOW_SEC + 120, expectAccepted: true },
            { label: 'v2 now + 121', nowOffsetSec: 0, replyCreatedAt: BASE_NOW_SEC + 121, expectAccepted: false },
            { label: 'v2 expiresAt - 1', nowOffsetSec: 200, replyCreatedAt: v2Req.expiresAt - 1, expectAccepted: true },
            { label: 'v2 expiresAt', nowOffsetSec: 200, replyCreatedAt: v2Req.expiresAt, expectAccepted: false },
          ];

          for (const tc of v2Cases) {
            clock.set((BASE_NOW_SEC + tc.nowOffsetSec) * 1000);
            const v2Reply = await relay.device.signV2Reply(
              v2Req,
              replyKp.publicKeyB64u,
              { action: 'Approve', authenticated: true },
              { createdAt: tc.replyCreatedAt },
            );
            if (tc.expectAccepted) {
              const opened = await openGroupResponse({
                input: v2Reply,
                request: v2Req,
                recipients: verifiedV2,
                replyKey: replyKp.privateKey,
              });
              assert.equal(opened.action, 'Approve', `${tc.label} must be ACCEPTED`);
            } else {
              await assert.rejects(
                openGroupResponse({
                  input: v2Reply,
                  request: v2Req,
                  recipients: verifiedV2,
                  replyKey: replyKp.privateKey,
                }),
                /does not match the saved group request/i,
                `${tc.label} must be REJECTED`,
              );
            }
          }
        } finally {
          client.close();
        }
      });
    } finally {
      homeV1.cleanup();
      await relay.close();
    }
  });

  // --------------------------------------------------------------------------
  // [INV-08.4b] Machine 2 Conformance: v2 Group Roster, Checkpoints & Snapshot Isolation
  // --------------------------------------------------------------------------
  test('[INV-08.4b] Machine 2: multi-step checkpoints, key confusion, enrollment non-TTL, Watch capability matrix, corrupt checkpoint, and in-flight snapshot pinning', async () => {
    const relay = await HostileRelay.create({ recipientsGeneration: 0 });
    const home = await setupPairedHome({ relayUrl: relay.url, device: relay.device, protocol: 2 });
    const config = home.record.config;
    const accountId = accountIdOf(config.token);

    try {
      const recipientStore = new RecipientStore(config, home.homeDir);

      // 1. Multi-step gen 0 -> gen 1 (watch1) -> gen 2 (primary only)
      const manifestGen0 = makeRecipientsManifest(relay.device, 0, []);
      const r0 = await verifyRecipients(manifestGen0, config, recipientStore.read());
      assert.equal(r0.generation, 0);
      assert.equal(r0.recipients.length, 1);
      recipientStore.remember(r0, manifestGen0);
      assert.deepEqual(recipientStore.read(), recipientCheckpoint(r0));

      const watch1 = await relay.device.createCompanionWatch(accountId, 1, ['approval', 'text_input', 'timer_control']);
      const manifestGen1 = makeRecipientsManifest(relay.device, 1, [watch1.record]);
      const r1 = await verifyRecipients(manifestGen1, config, recipientStore.read());
      assert.equal(r1.generation, 1);
      assert.equal(r1.recipients.length, 2);
      recipientStore.remember(r1, manifestGen1);
      assert.deepEqual(recipientStore.read(), recipientCheckpoint(r1));

      const manifestGen2Primary = makeRecipientsManifest(relay.device, 2, []);
      const r2 = await verifyRecipients(manifestGen2Primary, config, recipientStore.read());
      assert.equal(r2.generation, 2);
      assert.equal(r2.recipients.length, 1);
      recipientStore.remember(r2, manifestGen2Primary);
      assert.deepEqual(recipientStore.read(), recipientCheckpoint(r2));

      // Replay gen 1 fails against gen 2 checkpoint
      await assert.rejects(
        verifyRecipients(manifestGen1, config, recipientStore.read()),
        /verification failed/i,
      );
      assert.throws(() => recipientStore.remember(r1), /changed while verifying/i);

      // Equivocate gen 2 (same generation, different membership/fingerprint) fails
      const watch2AtGen2 = await relay.device.createCompanionWatch(accountId, 2);
      const manifestGen2Equiv = makeRecipientsManifest(relay.device, 2, [watch2AtGen2.record]);
      await assert.rejects(
        verifyRecipients(manifestGen2Equiv, config, recipientStore.read()),
        /verification failed/i,
      );
      const r2EquivUnchecked = await verifyRecipients(manifestGen2Equiv, config);
      assert.throws(() => recipientStore.remember(r2EquivUnchecked), /changed while verifying/i);

      // 2. gen 0 companion & companions.length === 2 fail
      // companionGrantInput itself enforces generation >= 1, so test BOTH a gen-0 manifest
      // carrying a mutated generation:0 grant and one carrying a validly signed gen-1 grant.
      const watchAtGen0Record: CompanionManifestEntry = {
        ...watch1.record,
        grant: { ...watch1.record.grant, generation: 0 },
      };
      await assert.rejects(
        verifyRecipients(makeRecipientsManifest(relay.device, 0, [watchAtGen0Record]), config),
        /verification failed/i,
      );
      await assert.rejects(
        verifyRecipients(makeRecipientsManifest(relay.device, 0, [watch1.record]), config),
        /verification failed/i,
      );
      const watch1b = await relay.device.createCompanionWatch(accountId, 1);
      await assert.rejects(
        verifyRecipients(makeRecipientsManifest(relay.device, 1, [watch1.record, watch1b.record]), config),
        /verification failed/i,
      );

      // 3. All 6 companion key-confusion vectors fail (even with valid parent + child signatures!)
      const primaryEncAsEcdsa = await exportPrivateJwkAsEcdsaSignKey(relay.device.encPrivateKey);
      const freshEnc = await generateReplyKeyPair();
      const freshSig = await generateSenderSigningKeyPair();

      const rawCompanionGrantInput = (g: CompanionGrant, role: 'parent' | 'child'): Uint8Array =>
        new TextEncoder().encode(
          `nb1|companion-${role}|${g.accountId}|${g.parentDeviceId}|${g.deviceId}|${g.encPub}|${g.sigPub}|${g.credentialHash}|${g.capabilities.join(',')}|${g.generation}|${g.nonce}|${g.expiresAt}`,
        );

      const buildSignedCompanionEntry = async (
        encPub: string,
        sigPub: string,
        childSignKey: CryptoKey,
        overrideDeviceId?: string,
      ): Promise<CompanionManifestEntry> => {
        const compDeviceId = overrideDeviceId ?? (await deriveDeviceId(encPub, sigPub));
        const grant: CompanionGrant = {
          v: 1,
          accountId,
          parentDeviceId: relay.device.deviceId,
          deviceId: compDeviceId,
          encPub,
          sigPub,
          credentialHash: 'a'.repeat(64),
          capabilities: ['approval'],
          generation: 3,
          nonce: toB64u(randomBytes(32)),
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
        };
        const parentSignature = await ecdsaSign(relay.device.sigPrivateKey, rawCompanionGrantInput(grant, 'parent'));
        const childSignature = await ecdsaSign(childSignKey, rawCompanionGrantInput(grant, 'child'));
        return { grant, parentSignature, childSignature };
      };

      const keyConfusionVectors: Array<{ label: string; entry: CompanionManifestEntry }> = [
        // 1) comp.encPub === comp.sigPub
        {
          label: 'comp.encPub === comp.sigPub',
          entry: await buildSignedCompanionEntry(freshSig.publicKeyB64u, freshSig.publicKeyB64u, freshSig.privateKey),
        },
        // 2) comp.encPub === primary.encPub
        {
          label: 'comp.encPub === primary.encPub',
          entry: await buildSignedCompanionEntry(relay.device.encPub, freshSig.publicKeyB64u, freshSig.privateKey),
        },
        // 3) comp.encPub === primary.sigPub (cross-slot!)
        {
          label: 'comp.encPub === primary.sigPub (cross-slot)',
          entry: await buildSignedCompanionEntry(relay.device.sigPub, freshSig.publicKeyB64u, freshSig.privateKey),
        },
        // 4) comp.sigPub === primary.encPub (cross-slot!)
        {
          label: 'comp.sigPub === primary.encPub (cross-slot)',
          entry: await buildSignedCompanionEntry(freshEnc.publicKeyB64u, relay.device.encPub, primaryEncAsEcdsa),
        },
        // 5) comp.sigPub === primary.sigPub
        {
          label: 'comp.sigPub === primary.sigPub',
          entry: await buildSignedCompanionEntry(freshEnc.publicKeyB64u, relay.device.sigPub, relay.device.sigPrivateKey),
        },
        // 6) comp.deviceId === primary.deviceId
        {
          label: 'comp.deviceId === primary.deviceId',
          entry: await buildSignedCompanionEntry(
            freshEnc.publicKeyB64u,
            freshSig.publicKeyB64u,
            freshSig.privateKey,
            relay.device.deviceId,
          ),
        },
      ];

      for (const vec of keyConfusionVectors) {
        await assert.rejects(
          verifyRecipients(makeRecipientsManifest(relay.device, 3, [vec.entry]), config),
          /verification failed/i,
          `Key confusion vector "${vec.label}" must be rejected`,
        );
      }

      // 4. Active companion with past expiresAt: 1 is ACCEPTED (enrollment deadline != active TTL)
      const pastExpiryWatch = await relay.device.createCompanionWatch(accountId, 3, ['approval'], { expiresAt: 1 });
      const verifiedPastExpiry = await verifyRecipients(
        makeRecipientsManifest(relay.device, 3, [pastExpiryWatch.record]),
        config,
      );
      assert.equal(verifiedPastExpiry.recipients.length, 2);
      assert.ok(verifiedPastExpiry.recipients.some((r) => r.deviceId === pastExpiryWatch.deviceId));

      // 5. Watch capability matrix + unrecognized peer receipt rejection
      const replyKp = await generateReplyKeyPair();
      const sealForPrim = async (primitive: 'approval' | 'text_input' | 'activity_start' | 'form' | 'diff' | 'screen') => {
        const payload: any =
          primitive === 'activity_start'
            ? { type: 'activity', activityId: 'act_watch_1', revision: 1, title: 'Build', source: { label: 'M2' }, replyPub: replyKp.publicKeyB64u }
            : { type: 'ask', source: { label: 'M2' }, replyPub: replyKp.publicKeyB64u, title: `Prim ${primitive}` };
        return sealGroupRequest({
          requestId: `req_watch_${primitive}`,
          senderKeyId: config.senderKeyId,
          signingKey: home.signingKey,
          recipients: r1,
          primitive,
          payload,
          timeoutSeconds: 300,
        });
      };

      // Allowed Watch primitives: approval, text_input, activity_start
      for (const allowedPrim of ['approval', 'text_input', 'activity_start'] as const) {
        const req = await sealForPrim(allowedPrim);
        const watchResp = await relay.device.signV2Reply(
          req,
          replyKp.publicKeyB64u,
          allowedPrim === 'text_input' ? { action: 'reply', text: 'ok' } : { action: 'Approve', authenticated: true },
          { responder: watch1, receiptPeers: [{ deviceId: relay.device.deviceId, encPub: relay.device.encPub }] },
        );
        const opened = await openGroupResponse({
          input: watchResp,
          request: req,
          recipients: r1,
          replyKey: replyKp.privateKey,
        });
        assert.ok(opened, `Watch must be allowed to settle ${allowedPrim}`);
      }

      // Forbidden Watch primitives: form, diff, screen (even with ALL 3 Watch caps!)
      for (const forbiddenPrim of ['form', 'diff', 'screen'] as const) {
        const req = await sealForPrim(forbiddenPrim);
        const watchResp = await relay.device.signV2Reply(
          req,
          replyKp.publicKeyB64u,
          { action: 'approve', authenticated: true },
          { responder: watch1 },
        );
        await assert.rejects(
          openGroupResponsePlaintext({
            input: watchResp,
            request: req,
            recipients: r1,
            replyKey: replyKp.privateKey,
          }),
          /Companion cannot answer this request/i,
          `Watch must NEVER settle ${forbiddenPrim}`,
        );
      }

      // Unrecognized peer receipt rejected
      const rogueDevice = await createTestDevice('Rogue Peer');
      const approvalReq = await sealForPrim('approval');
      const rogueReceiptResp = await relay.device.signV2Reply(
        approvalReq,
        replyKp.publicKeyB64u,
        { action: 'Approve', authenticated: true },
        { receiptPeers: [{ deviceId: rogueDevice.deviceId, encPub: rogueDevice.encPub }] },
      );
      await assert.rejects(
        openGroupResponse({
          input: rogueReceiptResp,
          request: approvalReq,
          recipients: r1,
          replyKey: replyKp.privateKey,
        }),
        /Unrecognized group response device/i,
      );

      // 6. Corrupt checkpoint file fails closed (never auto-resets)
      const corruptHome = fs.mkdtempSync(path.join(os.tmpdir(), 'notibuddy-corrupt-ckpt-'));
      try {
        const corruptStore = new RecipientStore(config, corruptHome);
        corruptStore.remember(r1, manifestGen1);
        const recDir = path.join(corruptHome, 'recipients');
        const ckptFile = fs.readdirSync(recDir).find((f) => f.endsWith('.json'));
        assert.ok(ckptFile, 'Expected checkpoint .json file');
        const fullCkpt = path.join(recDir, ckptFile);

        fs.writeFileSync(fullCkpt, '{not valid json', 'utf8');
        assert.throws(() => corruptStore.read(), /unreadable/i);

        fs.writeFileSync(fullCkpt, JSON.stringify({ generation: -1, fingerprint: 'a'.repeat(64) }), 'utf8');
        assert.throws(() => corruptStore.read(), /Invalid recipient checkpoint/i);
      } finally {
        fs.rmSync(corruptHome, { recursive: true, force: true });
      }

      // 7. In-flight saved.recipients pinning: live gen 1 (watch1) -> gen 2 (watch2)
      const pinHome = await setupPairedHome({ relayUrl: relay.url, device: relay.device, protocol: 2 });
      try {
        const pinAccount = accountIdOf(pinHome.record.config.token);
        const pinWatch1 = await relay.device.createCompanionWatch(pinAccount, 1, ['approval']);
        const pinWatch2 = await relay.device.createCompanionWatch(pinAccount, 2, ['approval']);

        relay.setRecipients(1, [pinWatch1.record]);
        const pinClient = new NotiBuddyClient(
          pinHome.record.config,
          pinHome.signingKey,
          new PendingStore(pinHome.record.config, pinHome.homeDir),
          'M2 Pin',
          undefined,
          undefined,
          undefined,
          { dispatchPaceMs: 0 },
        );
        try {
          const sentR1 = await pinClient.ask({
            title: 'Pinned R1',
            options: ['Approve', 'Reject'],
            timeoutSeconds: 300,
            waitSeconds: 0,
          });
          assert.equal(sentR1.status, 'pending');
          const r1Env = relay.v2Requests.get(sentR1.requestId);
          assert.ok(r1Env, 'R1 must be posted on relay');
          assert.equal(r1Env.generation, 1);
          const { parsed: r1Plain } = await relay.device.decryptV2Request(r1Env);

          // Advance relay & live RecipientStore checkpoint to gen 2 (watch2) via doctor() + R2
          relay.setRecipients(2, [pinWatch2.record]);
          const liveRecStore = new RecipientStore(pinHome.record.config, pinHome.homeDir);
          await pinClient.doctor();
          const sentR2 = await pinClient.ask({
            title: 'Live R2',
            options: ['Approve', 'Reject'],
            timeoutSeconds: 300,
            waitSeconds: 0,
          });
          assert.equal(sentR2.status, 'pending');
          assert.equal(relay.v2Requests.get(sentR2.requestId)?.generation, 2);
          assert.equal(liveRecStore.read()?.generation, 2, 'Live checkpoint must advance to gen 2');

          // Attempt to settle R1 with watch2 (gen 1 and gen 2) -> both REJECTED!
          for (const spoofGen of [1, 2]) {
            const watch2Reply = await relay.device.signV2Reply(
              r1Env,
              r1Plain.replyPub,
              { action: 'Approve', authenticated: true },
              { responder: pinWatch2, generation: spoofGen },
            );
            relay.setV2Reply(r1Env.requestId, watch2Reply);
            const attempt = await pinClient.ask({ resumeId: r1Env.requestId, waitSeconds: 0 });
            assert.equal(attempt.status, 'pending', `watch2 (gen=${spoofGen}) must NOT settle R1 pinned to gen 1`);
          }

          // Now settle R1 with pinned watch1 -> ACCEPTED!
          const watch1Reply = await relay.device.signV2Reply(
            r1Env,
            r1Plain.replyPub,
            { action: 'Approve', authenticated: true },
            { responder: pinWatch1, generation: 1 },
          );
          relay.setV2Reply(r1Env.requestId, watch1Reply);
          const settled = await pinClient.ask({ resumeId: r1Env.requestId, waitSeconds: 0 });
          assert.equal(settled.status, 'resolved', 'Pinned watch1 must still settle R1 after live roster advanced to gen 2');
          assert.equal(settled.answer?.action, 'Approve');
        } finally {
          pinClient.close();
        }
      } finally {
        pinHome.cleanup();
      }
    } finally {
      home.cleanup();
      await relay.close();
    }
  });

  // --------------------------------------------------------------------------
  // [INV-08.4c] Machine 3 Conformance: Credential Rotation, Concurrency & Cross-Machine Scope
  // --------------------------------------------------------------------------
  test('[INV-08.4c] Machine 3: multi-epoch monotonicity, immutable pairingToken cross-machine checkpoint scope, concurrent convergence, re-pair TOCTOU, and prepare() upgrade/anti-downgrade', async () => {
    const relay = await HostileRelay.create();
    const home = await setupPairedHome({ relayUrl: relay.url, device: relay.device, protocol: 2 });
    const { store, alias, signingKey } = home;
    const initialToken = home.token;
    const initialAccountId = accountIdOf(initialToken);

    try {
      // Seed Machine 2 checkpoint (gen 2, F2) BEFORE any credential rotation!
      const preRotConfig = store.read(alias).config;
      const preRotRecipientStore = new RecipientStore(preRotConfig, home.homeDir);
      const watchGen1 = await relay.device.createCompanionWatch(initialAccountId, 1);
      const manifestGen1 = makeRecipientsManifest(relay.device, 1, [watchGen1.record]);
      const manifestGen2 = makeRecipientsManifest(relay.device, 2, []);
      const r1 = await verifyRecipients(manifestGen1, preRotConfig);
      preRotRecipientStore.remember(r1, manifestGen1);
      const r2 = await verifyRecipients(manifestGen2, preRotConfig, preRotRecipientStore.read());
      preRotRecipientStore.remember(r2, manifestGen2);
      const expectedCheckpoint = recipientCheckpoint(r2);
      assert.equal(expectedCheckpoint.generation, 2);

      // 1. Multi-epoch 0 -> 1 -> 2 with immutable pairingToken & preserved accountIdOf
      const liveConfig = store.read(alias).config;
      const pubKeyB64u = store.read(alias).keys.publicKeyB64u;
      bindCredentials(liveConfig, { store, name: alias, signingKey });

      const rot1 = await relay.device.sealCredentialRotation(liveConfig, pubKeyB64u, randomBytes(32), 1);
      const ok1 = await recoverCredentials(liveConfig, async () => ({ status: 200, body: rot1.body }));
      assert.equal(ok1, true);
      assert.equal(liveConfig.credentialEpoch, 1);
      assert.equal(liveConfig.token, rot1.newToken);
      assert.equal(liveConfig.pairingToken, initialToken);
      assert.equal(accountIdOf(liveConfig.token), initialAccountId);

      const rot2 = await relay.device.sealCredentialRotation(liveConfig, pubKeyB64u, randomBytes(32), 2);
      const ok2 = await recoverCredentials(liveConfig, async () => ({ status: 200, body: rot2.body }));
      assert.equal(ok2, true);
      assert.equal(liveConfig.credentialEpoch, 2);
      assert.equal(liveConfig.token, rot2.newToken);
      assert.equal(liveConfig.pairingToken, initialToken, 'pairingToken must remain the immutable epoch-0 token');
      assert.equal(accountIdOf(liveConfig.token), initialAccountId);

      // Replay of epoch 2 and epoch 1 both throw CredentialRecoveryError
      await assert.rejects(
        recoverCredentials(liveConfig, async () => ({ status: 200, body: rot2.body })),
        CredentialRecoveryError,
      );
      await assert.rejects(
        recoverCredentials(liveConfig, async () => ({ status: 200, body: rot1.body })),
        CredentialRecoveryError,
      );
      assert.equal(store.read(alias).config.credentialEpoch, 2);
      assert.equal(store.read(alias).config.token, rot2.newToken);
      assert.equal(store.read(alias).config.pairingToken, initialToken);

      // 2. Cross-machine scope check: RecipientStore retains (gen 2, F2) across credential rotation!
      const postRotConfig = store.read(alias).config;
      const postRotRecipientStore = new RecipientStore(postRotConfig, home.homeDir);
      assert.deepEqual(
        postRotRecipientStore.read(),
        expectedCheckpoint,
        'RecipientStore MUST retain rollback checkpoint (gen 2, F2) across credential rotation via immutable pairingToken',
      );
      await assert.rejects(
        verifyRecipients(manifestGen1, postRotConfig, postRotRecipientStore.read()),
        /verification failed/i,
        'Gen 1 replay must still be blocked after credential rotation',
      );

      // 3. Concurrent rotation winner convergence + 404-adopts-disk vs 500-throws
      const tokenEpoch3 = `nb_snd_${initialAccountId}.${toB64u(randomBytes(32))}`;
      const tokenEpoch2Loser = `nb_snd_${initialAccountId}.${toB64u(randomBytes(32))}`;
      const tokenEpoch3Loser = `nb_snd_${initialAccountId}.${toB64u(randomBytes(32))}`;

      const winRec = await store.rotateCredentials(alias, {
        senderKeyId: liveConfig.senderKeyId,
        token: tokenEpoch3,
        epoch: 3,
      });
      assert.equal(winRec.config.credentialEpoch, 3);
      assert.equal(winRec.config.token, tokenEpoch3);

      // Loser at epoch 2 and same-epoch 3 leave disk untouched and converge to winner
      const loseRec2 = await store.rotateCredentials(alias, {
        senderKeyId: liveConfig.senderKeyId,
        token: tokenEpoch2Loser,
        epoch: 2,
      });
      assert.equal(loseRec2.config.credentialEpoch, 3);
      assert.equal(loseRec2.config.token, tokenEpoch3);
      assert.equal(loseRec2.config.pairingToken, initialToken);

      const loseRec3 = await store.rotateCredentials(alias, {
        senderKeyId: liveConfig.senderKeyId,
        token: tokenEpoch3Loser,
        epoch: 3,
      });
      assert.equal(loseRec3.config.credentialEpoch, 3);
      assert.equal(loseRec3.config.token, tokenEpoch3);
      assert.equal(store.read(alias).config.token, tokenEpoch3);

      // 404 adopts higher disk epoch written during fetchRecord(); 500 throws even if disk advanced!
      const cfg404: NotiBuddyConfig = structuredClone(store.read(alias).config);
      bindCredentials(cfg404, { store, name: alias, signingKey });
      const tokenEpoch4 = `nb_snd_${initialAccountId}.${toB64u(randomBytes(32))}`;
      const adoptedOn404 = await recoverCredentials(cfg404, async () => {
        await store.rotateCredentials(alias, {
          senderKeyId: cfg404.senderKeyId,
          token: tokenEpoch4,
          epoch: 4,
        });
        return { status: 404, body: { code: 'SENDER_NOT_FOUND' } };
      });
      assert.equal(adoptedOn404, true);
      assert.equal(cfg404.credentialEpoch, 4);
      assert.equal(cfg404.token, tokenEpoch4);

      const cfg500: NotiBuddyConfig = structuredClone(store.read(alias).config);
      bindCredentials(cfg500, { store, name: alias, signingKey });
      const tokenEpoch5 = `nb_snd_${initialAccountId}.${toB64u(randomBytes(32))}`;
      await assert.rejects(
        recoverCredentials(cfg500, async () => {
          await store.rotateCredentials(alias, {
            senderKeyId: cfg500.senderKeyId,
            token: tokenEpoch5,
            epoch: 5,
          });
          return { status: 500, body: { error: 'relay failure' } };
        }),
        CredentialRecoveryError,
        'HTTP 500 during credential recovery must throw, not silently adopt',
      );
      assert.equal(cfg500.credentialEpoch, 4, 'Failed 500 recovery must not mutate caller config');

      // 4. Re-pair TOCTOU: senderKeyId mismatch throws without overwriting disk or adopting token
      const staleConfig: NotiBuddyConfig = structuredClone(store.read(alias).config);
      bindCredentials(staleConfig, { store, name: alias, signingKey });
      const staleTokenBefore = staleConfig.token;

      store.forget(alias);
      const freshToken = makeDynamicToken();
      const freshBundle: PairingBundle = {
        v: 1,
        relay: relay.url,
        token: freshToken,
        pairSecret: toB64u(randomBytes(32)),
        device: relay.device.deviceInfo,
        requestProtocol: 2,
      };
      const repaired = await store.prepare(alias, freshBundle, 'Fresh Sender');
      assert.notEqual(repaired.record.config.senderKeyId, staleConfig.senderKeyId);

      let fetchCalled = false;
      await assert.rejects(
        recoverCredentials(staleConfig, async () => {
          fetchCalled = true;
          return { status: 200, body: {} };
        }),
        CredentialRecoveryError,
      );
      assert.equal(fetchCalled, false, 'Re-paired senderKeyId mismatch must fail before fetching');
      assert.equal(staleConfig.token, staleTokenBefore, 'Stale config must not adopt new pairing token');

      await assert.rejects(
        store.rotateCredentials(alias, {
          senderKeyId: staleConfig.senderKeyId,
          token: makeDynamicToken(),
          epoch: 9,
        }),
        /belongs to a different sender key/i,
      );
      assert.equal(store.read(alias).config.token, freshToken, 'Disk must remain untouched after stale senderKeyId rotation attempt');
      assert.equal(store.read(alias).config.senderKeyId, repaired.record.config.senderKeyId);

      // 5. prepare() re-sharing original pairingToken bundle upgrades requestProtocol 1 -> 2
      //    while preserving rotated token & credentialEpoch, and refuses 2 -> 1 downgrade.
      const upgradeHome = await setupPairedHome({
        relayUrl: relay.url,
        device: relay.device,
        protocol: 1,
        alias: 'upg',
        label: 'Upgrade Sender',
      });
      try {
        const t0 = upgradeHome.token;
        const accId = accountIdOf(t0);
        const t1 = `nb_snd_${accId}.${toB64u(randomBytes(32))}`;
        await upgradeHome.store.rotateCredentials('upg', {
          senderKeyId: upgradeHome.record.config.senderKeyId,
          token: t1,
          epoch: 1,
        });

        const upgraded = await upgradeHome.store.prepare(
          'upg',
          {
            ...upgradeHome.bundle,
            token: t0,
            requestProtocol: 2,
            minimumRecipientGeneration: 1,
          },
          'Upgrade Sender',
        );
        assert.equal(upgraded.record.config.requestProtocol, 2);
        assert.equal(upgraded.record.config.minimumRecipientGeneration, 1);
        assert.equal(upgraded.record.config.token, t1, 'Rotated token must be preserved across prepare() upgrade');
        assert.equal(upgraded.record.config.credentialEpoch, 1, 'Rotated credentialEpoch must be preserved');
        assert.equal(upgraded.record.config.pairingToken, t0, 'Original pairingToken must be preserved');

        // Downgrade 2 -> 1 must be refused
        await assert.rejects(
          upgradeHome.store.prepare(
            'upg',
            {
              ...upgradeHome.bundle,
              token: t0,
              requestProtocol: 1,
            },
            'Upgrade Sender',
          ),
          /downgrade the destination/i,
        );
        const afterDowngrade = upgradeHome.store.read('upg').config;
        assert.equal(afterDowngrade.requestProtocol, 2);
        assert.equal(afterDowngrade.minimumRecipientGeneration, 1);
        assert.equal(afterDowngrade.token, t1);
        assert.equal(afterDowngrade.credentialEpoch, 1);
      } finally {
        upgradeHome.cleanup();
      }
    } finally {
      home.cleanup();
      await relay.close();
    }
  });

  // --------------------------------------------------------------------------
  // [INV-08.4d] Machine 4 Conformance: MCP dry_run / draft_id Lifecycle & Fixed Routing
  // --------------------------------------------------------------------------
  test('[INV-08.4d] Machine 4: TTL boundaries (600_999/601_000), prune-before-evict, preservation+burn, policy upgrades+canonical equivalence, hoisting, invalid dry_run, and --allow-to/--to/--client routing', async () => {
    const relayAlpha = await HostileRelay.create({ recipientsGeneration: 1 });
    const relayBeta = await HostileRelay.create({ recipientsGeneration: 1 });

    // Allow bespoke template certification using the pinned offline-signed public record
    relayAlpha.onRoute('POST', '/v2/templates', (ctx) => {
      ctx.sendJson(200, {
        status: 'certified',
        repaired: false,
        templateId: PUBLIC_ATTEST_V2_RECORD.templateId,
        record: PUBLIC_ATTEST_V2_RECORD,
        changes: [],
      });
    });

    const home = await setupPairedHome({
      relayUrl: relayAlpha.url,
      device: relayAlpha.device,
      protocol: 2,
      alias: 'alpha',
      label: 'Alpha Sender',
    });
    const betaBundle: PairingBundle = {
      v: 1,
      relay: relayBeta.url,
      token: makeDynamicToken(),
      pairSecret: toB64u(randomBytes(32)),
      device: relayBeta.device.deviceInfo,
      requestProtocol: 2,
    };
    const { record: betaRecord } = await home.store.prepare('beta', betaBundle, 'Beta Sender');

    try {
      // --- Part 1: Deterministic Date.now() TTL boundary (600_999 succeeds, 601_000 fails)
      //     + FIFO prune-before-evict keeping all 7 live drafts ---
      await withMockedDateNow(1_000, async (clock) => {
        const mcp = await connectInMemoryMcp({ to: 'alpha' }, home.store);
        try {
          const dryRunDraft = async (title: string, extra: Record<string, unknown> = {}): Promise<string> => {
            const raw = await mcp.client.callTool({
              name: 'notibuddy_notify',
              arguments: {
                title,
                dry_run: true,
                screen: KPI_STATUS_SCREEN,
                ...extra,
              },
            });
            const parsed = parseMcpToolOutput(raw);
            assert.equal(parsed.isError, false, `dry_run failed: ${parsed.text}`);
            assert.equal(parsed.json.status, 'dry_run');
            assert.equal(parsed.json.valid, true);
            assert.match(parsed.json.draft_id, /^drf_[0-9a-f]{16}$/);
            return parsed.json.draft_id;
          };

          // Exact TTL boundary: stored at 1_000 -> expiresAtMs = 601_000
          clock.set(1_000);
          const draftLiveAtBoundary = await dryRunDraft('TTL Live');
          const draftExpiredAtBoundary = await dryRunDraft('TTL Expired');

          clock.set(600_999);
          const liveRedeem = parseMcpToolOutput(
            await mcp.client.callTool({
              name: 'notibuddy_notify',
              arguments: { draft_id: draftLiveAtBoundary, wait_seconds: 0 },
            }),
          );
          assert.equal(liveRedeem.isError, false, `Redemption at 600_999ms must succeed: ${liveRedeem.text}`);
          assert.equal(liveRedeem.json.status, 'pending');

          clock.set(601_000);
          const expiredRedeem = parseMcpToolOutput(
            await mcp.client.callTool({
              name: 'notibuddy_notify',
              arguments: { draft_id: draftExpiredAtBoundary, wait_seconds: 0 },
            }),
          );
          assert.equal(expiredRedeem.isError, true, 'Redemption at exact expiry 601_000ms must fail');
          assert.match(expiredRedeem.text, /not found or has expired/i);

          // FIFO prune-before-evict: 1 oldest expired + 7 live + store 9th -> all 7 live + 9th preserved!
          clock.set(1_000_000);
          const d0Expired = await dryRunDraft('Slot 0 oldest');
          clock.set(1_100_000);
          const liveIds: string[] = [];
          for (let i = 1; i <= 7; i += 1) {
            liveIds.push(await dryRunDraft(`Slot ${i} live`));
          }
          // At 1_600_000, d0Expired (expiresAtMs=1_600_000) is expired, while d1..d7 (expiresAtMs=1_700_000) are live!
          clock.set(1_600_000);
          const d8New = await dryRunDraft('Slot 8 new');

          const d0Attempt = parseMcpToolOutput(
            await mcp.client.callTool({
              name: 'notibuddy_notify',
              arguments: { draft_id: d0Expired, wait_seconds: 0 },
            }),
          );
          assert.equal(d0Attempt.isError, true, 'Expired oldest draft must be pruned');

          // All 7 live drafts + d8New must still be redeemable!
          for (const id of [...liveIds, d8New]) {
            clock.set(clock.get() + 4_000);
            const r = parseMcpToolOutput(
              await mcp.client.callTool({
                name: 'notibuddy_notify',
                arguments: { draft_id: id, wait_seconds: 0 },
              }),
            );
            assert.equal(r.isError, false, `Live draft ${id} must survive prune-before-evict: ${r.text}`);
            assert.equal(r.json.status, 'pending');
          }

          // Invalid dry_run must preserve all 8 live drafts (zero eviction on valid:false)
          clock.set(2_000_000);
          const eightLive: string[] = [];
          for (let i = 0; i < 8; i += 1) {
            eightLive.push(await dryRunDraft(`Full8 #${i}`));
          }
          const badDry = parseMcpToolOutput(
            await mcp.client.callTool({
              name: 'notibuddy_notify',
              arguments: {
                title: 'Invalid Dry Run',
                dry_run: true,
                screen: { templateId: 'deployment_gate', slots: { nonexistentSlot: 'bad' } },
              },
            }),
          );
          assert.equal(badDry.isError, false);
          assert.equal(badDry.json.valid, false);
          assert.equal(badDry.json.draft_id, undefined);

          for (const id of eightLive) {
            clock.set(clock.get() + 4_000);
            const r = parseMcpToolOutput(
              await mcp.client.callTool({
                name: 'notibuddy_notify',
                arguments: { draft_id: id, wait_seconds: 0 },
              }),
            );
            assert.equal(r.isError, false, `Invalid dry_run must not evict live draft ${id}: ${r.text}`);
          }
        } finally {
          await mcp.close();
        }
      });

      // --- Part 2 & Part 3: Tampering preservation + burn, upgrades + canonical equivalence,
      //     hoisting, and full --allow-to / --to / --client routing regression suite ---
      await withMockedDateNow(1_800_000_000_000, async (clock) => {
        const tickForDispatch = () => {
          clock.set(clock.get() + 4_000);
        };

        // Part 2: Preservation across tampering + single-use burn, policy upgrades + canonical
        //         key-order invariance, preset slug<->hash hoisting vs bespoke hoisting rejection
        const mcpSingle = await connectInMemoryMcp({ to: 'alpha' }, home.store);
        try {
          // Preservation across rejected tampering + single-use burn
          const strictDry = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: {
                title: 'Strict Draft',
                dry_run: true,
                requires_auth: true,
                sensitive: true,
                screen: KPI_STATUS_SCREEN,
              },
            }),
          );
          assert.equal(strictDry.isError, false);
          const strictDraftId: string = strictDry.json.draft_id;

          const tamperAttempts: Array<{ label: string; args: Record<string, unknown>; match: RegExp }> = [
            {
              label: 'downgrade requires_auth',
              args: { draft_id: strictDraftId, requires_auth: false, wait_seconds: 0 },
              match: /Cannot downgrade requires_auth/i,
            },
            {
              label: 'downgrade sensitive',
              args: { draft_id: strictDraftId, sensitive: false, wait_seconds: 0 },
              match: /Cannot downgrade sensitive/i,
            },
            {
              label: 'override title',
              args: { draft_id: strictDraftId, title: 'Bait-and-Switch Title', wait_seconds: 0 },
              match: /Cannot override title/i,
            },
            {
              label: 'add unpreviewed presentation',
              args: { draft_id: strictDraftId, presentation: { shortTitle: 'Spoofed' }, wait_seconds: 0 },
              match: /Cannot override presentation/i,
            },
            {
              label: 'modified screen',
              args: {
                draft_id: strictDraftId,
                screen: { ...KPI_STATUS_SCREEN, labels: { ...KPI_STATUS_SCREEN.labels, s1: 'Tampered' } },
                wait_seconds: 0,
              },
              match: /modified screen/i,
            },
            {
              label: 'combine with dry_run',
              args: { draft_id: strictDraftId, dry_run: true },
              match: /Cannot combine draft_id with dry_run/i,
            },
          ];

          const reqCountBeforeTamper = relayAlpha.v2Requests.size;
          for (const attempt of tamperAttempts) {
            const res = parseMcpToolOutput(
              await mcpSingle.client.callTool({ name: 'notibuddy_notify', arguments: attempt.args }),
            );
            assert.equal(res.isError, true, `Tamper "${attempt.label}" must fail`);
            assert.match(res.text, attempt.match);
          }
          assert.equal(relayAlpha.v2Requests.size, reqCountBeforeTamper, 'Rejected tamper attempts must not dispatch');

          // Draft still intact -> redeem succeeds once, replay fails (single-use burn)
          tickForDispatch();
          const okRedeem = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: { draft_id: strictDraftId, wait_seconds: 0 },
            }),
          );
          assert.equal(okRedeem.isError, false, `Preserved draft must redeem cleanly: ${okRedeem.text}`);
          assert.equal(okRedeem.json.status, 'pending');

          const replayRedeem = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: { draft_id: strictDraftId, wait_seconds: 0 },
            }),
          );
          assert.equal(replayRedeem.isError, true, 'Replaying consumed draft_id must fail');
          assert.match(replayRedeem.text, /not found or has expired/i);

          // judge() resolves decoded.action.id over raw wire answer.action ("a0")
          const semanticScreenReply: AskResult = {
            status: 'resolved',
            requestId: 'req_semantic_judge_1',
            answer: { action: 'a0', authenticated: true, timestamp: '2026-12-16T00:00:00Z' },
            decoded: { action: { id: 'promote', label: 'Promote', role: 'primary' } },
          };
          assert.deepEqual(judge(semanticScreenReply, { approveAction: 'promote', requiresAuth: true }), {
            outcome: 'approved',
            requestId: 'req_semantic_judge_1',
            action: 'promote',
            authenticated: true,
          });
          assert.deepEqual(judge(semanticScreenReply, { approveAction: 'a0', requiresAuth: true }), {
            outcome: 'rejected',
            requestId: 'req_semantic_judge_1',
            reason: 'declined',
            action: 'promote',
            authenticated: true,
          });

          // Valid policy upgrades (false -> true) + canonical key-order-invariant screen equivalence
          const upgradeDry = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: {
                title: 'Policy Upgrade',
                dry_run: true,
                requires_auth: false,
                sensitive: false,
                screen: KPI_STATUS_SCREEN,
              },
            }),
          );
          const reorderedScreen = {
            data: {
              s6: [{ value: 'us-east-1', key: 'Region' }],
              s3: [{ value: 0, label: 'Errors' }],
            },
            labels: {
              s8: 'Snooze',
              s7: 'Acknowledge',
              s5: 'Details',
              s4: 'All regions nominal.',
              s2: 'Healthy',
              s1: 'Production API',
              s0: 'Service Health',
            },
            templateId: 'kpi_status_card',
          };
          tickForDispatch();
          const upgradedRedeem = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: {
                draft_id: upgradeDry.json.draft_id,
                requires_auth: true,
                sensitive: true,
                screen: reorderedScreen,
                wait_seconds: 0,
              },
            }),
          );
          assert.equal(upgradedRedeem.isError, false, `Policy upgrade + reordered screen must succeed: ${upgradedRedeem.text}`);
          const sentUpgradeEnv = relayAlpha.v2Requests.get(upgradedRedeem.json.requestId);
          assert.ok(sentUpgradeEnv);
          const { parsed: sentUpgradePlain } = await relayAlpha.device.decryptV2Request(sentUpgradeEnv);
          assert.equal(sentUpgradePlain.requiresAuth, true);
          assert.equal(sentUpgradePlain.sensitive, true);

          // Preset catalog slug <-> hash hoisting
          const kpiHash = SCREEN_CATALOG_BY_SLUG.kpi_status_card.templateId;
          const slugDry = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: { title: 'Slug Hoist', dry_run: true, screen: KPI_STATUS_SCREEN },
            }),
          );
          // Mismatched templateId rejected and preserves draft
          const badHoist = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: { screen: { templateId: 'deployment_gate', draft_id: slugDry.json.draft_id }, wait_seconds: 0 },
            }),
          );
          assert.equal(badHoist.isError, true);
          assert.match(badHoist.text, /templateId does not match/i);

          // Hoist using 64-hex hash matching slug
          tickForDispatch();
          const slugToHash = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: { screen: { templateId: kpiHash, draft_id: slugDry.json.draft_id }, wait_seconds: 0 },
            }),
          );
          assert.equal(slugToHash.isError, false, `Slug->hash hoisting must succeed: ${slugToHash.text}`);

          // Hash -> slug hoisting
          const hashDry = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: {
                title: 'Hash Hoist',
                dry_run: true,
                screen: { ...KPI_STATUS_SCREEN, templateId: kpiHash },
              },
            }),
          );
          tickForDispatch();
          const hashToSlug = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: { screen: { templateId: 'kpi_status_card', draft_id: hashDry.json.draft_id }, wait_seconds: 0 },
            }),
          );
          assert.equal(hashToSlug.isError, false, `Hash->slug hoisting must succeed: ${hashToSlug.text}`);

          // Bespoke hoisting rejection (both nested templateId and nested template+draft_id rejected, draft preserved!)
          const bespokeDry = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: {
                title: 'Bespoke Draft',
                dry_run: true,
                screen: { template: BESPOKE_INLINE_TEMPLATE },
              },
            }),
          );
          assert.equal(bespokeDry.isError, false);
          const bespokeDraftId: string = bespokeDry.json.draft_id;

          const bespokeHoistTplId = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: { screen: { templateId: 'kpi_status_card', draft_id: bespokeDraftId }, wait_seconds: 0 },
            }),
          );
          assert.equal(bespokeHoistTplId.isError, true);
          assert.match(bespokeHoistTplId.text, /templateId does not match/i);

          const bespokeHoistNested = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: {
                screen: { template: BESPOKE_INLINE_TEMPLATE, draft_id: bespokeDraftId },
                wait_seconds: 0,
              },
            }),
          );
          assert.equal(bespokeHoistNested.isError, true);
          assert.match(bespokeHoistNested.text, /Move "draft_id" to top-level/i);

          // Top-level redemption of preserved bespoke draft succeeds (consumes draft & dispatches)
          tickForDispatch();
          const bespokeTopLevel = parseMcpToolOutput(
            await mcpSingle.client.callTool({
              name: 'notibuddy_notify',
              arguments: { draft_id: bespokeDraftId, wait_seconds: 0 },
            }),
          );
          assert.equal(bespokeTopLevel.isError, false, `Top-level bespoke redemption must succeed: ${bespokeTopLevel.text}`);
          assert.equal(bespokeTopLevel.json.status, 'pending');
        } finally {
          await mcpSingle.close();
        }

        // Part 3: Full routing regression suite (--allow-to, --to, and --client)

        // 3a. --allow-to ['alpha', 'beta']
        const mcpAllowTo = await connectInMemoryMcp({ allowTo: ['alpha', 'beta'] }, home.store);
        try {
          const dAllow1 = parseMcpToolOutput(
            await mcpAllowTo.client.callTool({
              name: 'notibuddy_notify',
              arguments: { to: 'alpha', title: 'AllowTo 1', dry_run: true, screen: KPI_STATUS_SCREEN },
            }),
          );
          const betaCountBefore = relayBeta.v2Requests.size;
          // Explicit redirect to beta fails & preserves draft
          const redirBeta = parseMcpToolOutput(
            await mcpAllowTo.client.callTool({
              name: 'notibuddy_notify',
              arguments: { to: 'beta', draft_id: dAllow1.json.draft_id, wait_seconds: 0 },
            }),
          );
          assert.equal(redirBeta.isError, true);
          assert.match(redirBeta.text, /Cannot redirect a validated dry-run draft/i);
          assert.equal(relayBeta.v2Requests.size, betaCountBefore);

          // Omitted `to` succeeds and routes to canonical draftRouteName ('alpha')
          const alphaCountBefore = relayAlpha.v2Requests.size;
          tickForDispatch();
          const omittedToOk = parseMcpToolOutput(
            await mcpAllowTo.client.callTool({
              name: 'notibuddy_notify',
              arguments: { draft_id: dAllow1.json.draft_id, wait_seconds: 0 },
            }),
          );
          assert.equal(omittedToOk.isError, false, `--allow-to omitted-to redeem must succeed: ${omittedToOk.text}`);
          assert.equal(omittedToOk.json.to, 'alpha');
          assert.equal(relayAlpha.v2Requests.size, alphaCountBefore + 1);
          assert.equal(relayBeta.v2Requests.size, betaCountBefore);

          // Explicit matching `to: 'alpha'` also succeeds
          const dAllow2 = parseMcpToolOutput(
            await mcpAllowTo.client.callTool({
              name: 'notibuddy_notify',
              arguments: { to: 'alpha', title: 'AllowTo 2', dry_run: true, screen: KPI_STATUS_SCREEN },
            }),
          );
          tickForDispatch();
          const explicitToOk = parseMcpToolOutput(
            await mcpAllowTo.client.callTool({
              name: 'notibuddy_notify',
              arguments: { to: 'alpha', draft_id: dAllow2.json.draft_id, wait_seconds: 0 },
            }),
          );
          assert.equal(explicitToOk.isError, false);
          assert.equal(explicitToOk.json.to, 'alpha');
        } finally {
          await mcpAllowTo.close();
        }

        // 3b. --to 'alpha'
        const mcpPinnedTo = await connectInMemoryMcp({ to: 'alpha' }, home.store);
        try {
          const dPin1 = parseMcpToolOutput(
            await mcpPinnedTo.client.callTool({
              name: 'notibuddy_notify',
              arguments: { title: 'PinnedTo 1', dry_run: true, screen: KPI_STATUS_SCREEN },
            }),
          );
          // Explicit `to: 'beta'` fails & preserves draft
          const pinRedir = parseMcpToolOutput(
            await mcpPinnedTo.client.callTool({
              name: 'notibuddy_notify',
              arguments: { to: 'beta', draft_id: dPin1.json.draft_id, wait_seconds: 0 },
            }),
          );
          assert.equal(pinRedir.isError, true);
          assert.match(pinRedir.text, /Cannot redirect a validated dry-run draft/i);

          // Omitted `to` succeeds on 'alpha'
          tickForDispatch();
          const pinOmitted = parseMcpToolOutput(
            await mcpPinnedTo.client.callTool({
              name: 'notibuddy_notify',
              arguments: { draft_id: dPin1.json.draft_id, wait_seconds: 0 },
            }),
          );
          assert.equal(pinOmitted.isError, false);
          assert.equal(pinOmitted.json.to, 'alpha');

          // Explicit matching `to: 'alpha'` succeeds on 'alpha'
          const dPin2 = parseMcpToolOutput(
            await mcpPinnedTo.client.callTool({
              name: 'notibuddy_notify',
              arguments: { title: 'PinnedTo 2', dry_run: true, screen: KPI_STATUS_SCREEN },
            }),
          );
          tickForDispatch();
          const pinExplicit = parseMcpToolOutput(
            await mcpPinnedTo.client.callTool({
              name: 'notibuddy_notify',
              arguments: { to: 'alpha', draft_id: dPin2.json.draft_id, wait_seconds: 0 },
            }),
          );
          assert.equal(pinExplicit.isError, false);
          assert.equal(pinExplicit.json.to, 'alpha');
        } finally {
          await mcpPinnedTo.close();
        }

        // 3c. --client 'claude-inv08' (omitted-to + explicit-to redirect + explicit same-name rejection + mid-session rebind refusal)
        const clientId = 'claude-inv08';
        writeClientBinding(clientId, 'alpha', home.record.connectionId, home.homeDir);
        const mcpClient = await connectInMemoryMcp({ client: clientId }, home.store);
        try {
          const dCli1 = parseMcpToolOutput(
            await mcpClient.client.callTool({
              name: 'notibuddy_notify',
              arguments: { title: 'Client Draft 1', dry_run: true, screen: KPI_STATUS_SCREEN },
            }),
          );
          assert.equal(dCli1.isError, false);

          // Explicit `to: 'beta'` rejected as redirect (preserves draft)
          const cliRedirBeta = parseMcpToolOutput(
            await mcpClient.client.callTool({
              name: 'notibuddy_notify',
              arguments: { to: 'beta', draft_id: dCli1.json.draft_id, wait_seconds: 0 },
            }),
          );
          assert.equal(cliRedirBeta.isError, true);
          assert.match(cliRedirBeta.text, /Cannot redirect a validated dry-run draft/i);

          // Explicit `to: 'alpha'` rejected because --client forbids per-call `to` (preserves draft)
          const cliExplicitAlpha = parseMcpToolOutput(
            await mcpClient.client.callTool({
              name: 'notibuddy_notify',
              arguments: { to: 'alpha', draft_id: dCli1.json.draft_id, wait_seconds: 0 },
            }),
          );
          assert.equal(cliExplicitAlpha.isError, true);
          assert.match(cliExplicitAlpha.text, /does not accept a per-call 'to' parameter/i);

          // Omitted `to` succeeds and dispatches to 'alpha'
          const alphaBeforeCli = relayAlpha.v2Requests.size;
          tickForDispatch();
          const cliOmittedOk = parseMcpToolOutput(
            await mcpClient.client.callTool({
              name: 'notibuddy_notify',
              arguments: { draft_id: dCli1.json.draft_id, wait_seconds: 0 },
            }),
          );
          assert.equal(cliOmittedOk.isError, false, `--client omitted-to redeem must succeed: ${cliOmittedOk.text}`);
          assert.equal(cliOmittedOk.json.to, 'alpha');
          assert.equal(relayAlpha.v2Requests.size, alphaBeforeCli + 1);

          // Re-binding --client to 'beta' mid-session refuses redeeming an 'alpha'-bound draft
          const dCli2 = parseMcpToolOutput(
            await mcpClient.client.callTool({
              name: 'notibuddy_notify',
              arguments: { title: 'Client Draft 2', dry_run: true, screen: KPI_STATUS_SCREEN },
            }),
          );
          const betaBeforeRebind = relayBeta.v2Requests.size;
          writeClientBinding(clientId, 'beta', betaRecord.connectionId, home.homeDir);
          tickForDispatch();
          const cliAfterRebind = parseMcpToolOutput(
            await mcpClient.client.callTool({
              name: 'notibuddy_notify',
              arguments: { draft_id: dCli2.json.draft_id, wait_seconds: 0 },
            }),
          );
          assert.equal(cliAfterRebind.isError, true, 'Mid-session --client rebind must refuse draft redemption');
          assert.equal(relayBeta.v2Requests.size, betaBeforeRebind, 'Zero requests may reach beta after mid-session rebind');
        } finally {
          await mcpClient.close();
        }
      });
    } finally {
      home.cleanup();
      await relayAlpha.close();
      await relayBeta.close();
    }
  });
});
