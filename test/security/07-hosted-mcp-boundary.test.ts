/**
 * ============================================================================
 * AUDIT GUIDE — [INV-07] Hosted Remote MCP Trust Boundary Contracts & Probes
 * ============================================================================
 *
 * Threat Model:
 *   NotiBuddy offers two deployment tiers with distinct cryptographic trust
 *   boundaries:
 *     1. Local desktop client (`nb` CLI / local `stdio` `nb mcp`): true E2EE
 *        from the user's computer to their paired Apple device.
 *     2. Hosted remote MCP (`https://mcp.notibuddy.app/mcp`): convenience tier
 *        for cloud/web/mobile MCP hosts where per-connection keys are encrypted
 *        at rest and unlocked in memory per verified OAuth token, while
 *        connector-to-phone traffic remains HPKE-encrypted. Because the hosted
 *        connector handles plaintext transiently in memory, representing it as
 *        "end-to-end encrypted" would mislead users about its trust boundary.
 *
 * Honest Scope & Anti-Theater Labeling:
 *   - Section A (**Offline Documentation & Manifest Contract Verification**)
 *     ALWAYS runs in CI and proves that published plugin manifests, skills,
 *     and security documentation accurately configure the hosted endpoint and
 *     do NOT overclaim E2EE or hide the `secret` field guardrail. Section A
 *     explicitly does NOT prove live server internals.
 *   - Section B (**Opt-In Live Black-Box Guardrail Probe**, gated on
 *     `NOTIBUDDY_LIVE_HOSTED_TEST=1`) is cleanly skipped in offline CI and
 *     verifies observable black-box HTTP/OAuth guardrails against
 *     `https://mcp.notibuddy.app/mcp` (fail-closed `401` on unauthenticated
 *     calls, HTTPS-only OAuth 2.1 discovery with PKCE `S256` and revocation).
 *
 * Audit Chunks:
 *   Section A — Offline Documentation & Manifest Contract Verification:
 *     - [INV-07.1] Directory `.mcp.json` targets strictly `https://mcp.notibuddy.app/mcp`
 *                  (HTTPS-only, no query/fragment/credentials, zero stdio commands).
 *     - [INV-07.2] `plugins/claude-code/notibuddy-directory/README.md`, `README.md`,
 *                  and `SECURITY.md` disclose transient in-memory plaintext handling,
 *                  local desktop requirement for strict E2EE, and disabled `secret` fields.
 *     - [INV-07.3] Zero E2EE overclaim across `plugins/claude-code/notibuddy-directory/**`
 *                  and `plugin-src/skills/notibuddy/references/screens.md`.
 *     - [INV-07.4] `SECURITY.md` Threat-to-Test Verification Matrix references all
 *                  8 `test/security/` files and includes an explicit
 *                  "What this suite does NOT prove" section.
 *     - [INV-07.4b] Audit guide & CI badge anti-drift: `AUDIT.md` links all 8
 *                  invariant guides + `formal/`, every `test/security/0X-*.test.ts`
 *                  has a sibling `0X-*.md` guide, `SECURITY.md` links `AUDIT.md`
 *                  and all 8 guides, and every `nameFilter=` badge URL in `README.md`
 *                  matches an actual CI job name in `.github/workflows/security-invariants.yml`.
 *
 *   Section B — Opt-In Live Black-Box Guardrail Probe (`NOTIBUDDY_LIVE_HOSTED_TEST=1`):
 *     - [INV-07.5] Unauthenticated `POST https://mcp.notibuddy.app/mcp` fails closed
 *                  with HTTP `401`, OAuth `WWW-Authenticate` challenge, and no leaks.
 *     - [INV-07.6] OAuth protected-resource & authorization-server discovery is
 *                  HTTPS-only, advertises PKCE `S256`, and exposes revocation.
 * ============================================================================
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const DIRECTORY_PLUGIN_ROOT = path.join(REPO_ROOT, 'plugins/claude-code/notibuddy-directory');
const EXPECTED_HOSTED_MCP_URL = 'https://mcp.notibuddy.app/mcp';
const EXPECTED_HOSTED_ORIGIN = 'https://mcp.notibuddy.app';
const SKIP_LIVE_HOSTED_PROBE = process.env.NOTIBUDDY_LIVE_HOSTED_TEST !== '1';

function readRepoFile(relPath: string): string {
  return fs.readFileSync(path.join(REPO_ROOT, relPath), 'utf8');
}

function collectTextFiles(dir: string): Array<{ relPath: string; content: string }> {
  const results: Array<{ relPath: string; content: string }> = [];
  const textExtensions = new Set(['.md', '.json', '.txt', '.yml', '.yaml']);

  const walk = (current: string): void => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile() && textExtensions.has(path.extname(entry.name).toLowerCase())) {
        results.push({
          relPath: path.relative(REPO_ROOT, fullPath).replace(/\\/g, '/'),
          content: fs.readFileSync(fullPath, 'utf8'),
        });
      }
    }
  };

  walk(dir);
  results.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return results;
}

/** Extracts sentences containing an E2EE reference for precise overclaim auditing. */
function extractE2eeSentences(text: string): string[] {
  const e2eeRe = /end-to-end\s+encrypt\w*|\be2ee\b/i;
  const findings: string[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    if (!e2eeRe.test(rawLine)) continue;
    const sentences = rawLine.split(/(?<=[.!?])\s+/);
    for (const sentence of sentences) {
      if (e2eeRe.test(sentence)) {
        findings.push(sentence.trim());
      }
    }
  }
  return findings;
}

// ===========================================================================
// Section A — Offline Documentation & Manifest Contract Verification
// (Always runs in CI; proves manifest/doc accuracy, NOT live server internals)
// ===========================================================================

describe('[INV-07] Section A — Offline Documentation & Manifest Contract Verification (not live server internals)', () => {
  test('[INV-07.1] Directory .mcp.json points strictly to https://mcp.notibuddy.app/mcp with zero local stdio commands', () => {
    // Threat: Tampered or misconfigured directory plugin manifest redirects cloud users to non-HTTPS endpoints, injects credentials/query params, or invokes local shell commands.
    // Invariant: `plugins/claude-code/notibuddy-directory/.mcp.json` declares only an HTTP MCP server at exact URL `https://mcp.notibuddy.app/mcp` with zero stdio `command`/`args`/`env`.
    // Verified: Parses `.mcp.json`, checks strict key set, exact HTTPS URL with empty username/password/search/hash, and absence of stdio fields.
    const raw = readRepoFile('plugins/claude-code/notibuddy-directory/.mcp.json');
    const manifest = JSON.parse(raw) as { mcpServers?: Record<string, Record<string, unknown>> };

    assert.ok(manifest.mcpServers && typeof manifest.mcpServers === 'object', '.mcp.json must define mcpServers');
    const serverNames = Object.keys(manifest.mcpServers);
    assert.deepEqual(serverNames, ['notibuddy'], '.mcp.json must expose only the "notibuddy" server');

    const server = manifest.mcpServers.notibuddy;
    assert.deepEqual(
      Object.keys(server).sort(),
      ['type', 'url'],
      'Hosted directory .mcp.json entry must contain strictly "type" and "url" (no command/args/env)',
    );
    assert.equal(server.type, 'http', 'Hosted directory connector must use "http" transport (never "stdio")');
    assert.equal(server.url, EXPECTED_HOSTED_MCP_URL);
    assert.equal('command' in server, false);
    assert.equal('args' in server, false);
    assert.equal('env' in server, false);

    const parsedUrl = new URL(String(server.url));
    assert.equal(parsedUrl.protocol, 'https:');
    assert.equal(parsedUrl.origin, EXPECTED_HOSTED_ORIGIN);
    assert.equal(parsedUrl.pathname, '/mcp');
    assert.equal(parsedUrl.username, '');
    assert.equal(parsedUrl.password, '');
    assert.equal(parsedUrl.search, '');
    assert.equal(parsedUrl.hash, '');
  });

  test('[INV-07.2] Directory README, root README, and SECURITY.md all disclose hosted plaintext handling, local E2EE requirement, and disabled secret fields', () => {
    // Threat: Users assume the hosted remote MCP has identical zero-knowledge properties to the local desktop CLI or attempt to collect secrets through it.
    // Invariant: All three published trust-boundary documents explicitly state (a) transient in-memory plaintext handling with keys encrypted at rest & unlocked per OAuth token, (b) strict E2EE requires the local desktop client, and (c) `type: "secret"` / `fieldType: "secret"` is disabled on the hosted connector.
    // Verified: Asserts all three disclosures are present in `plugins/claude-code/notibuddy-directory/README.md`, `README.md`, and `SECURITY.md`.
    const docs = [
      'plugins/claude-code/notibuddy-directory/README.md',
      'README.md',
      'SECURITY.md',
    ];

    for (const relPath of docs) {
      const content = readRepoFile(relPath);

      // (a) Transient in-memory plaintext + keys encrypted at rest + OAuth token unlock
      assert.match(
        content,
        /plaintext\s+transiently\s+in\s+memory/i,
        `${relPath} must disclose that the hosted connector handles plaintext transiently in memory`,
      );
      assert.match(
        content,
        /encrypted\s+at\s+rest[\s\S]{0,160}OAuth\s+token/i,
        `${relPath} must disclose that per-connection keys are encrypted at rest and unlocked per verified OAuth token`,
      );

      // (b) Strict E2EE requires local desktop client
      assert.match(
        content,
        /strict\s+end-to-end\s+encryption[\s\S]{0,100}local\s+desktop/i,
        `${relPath} must direct users requiring strict E2EE to the local desktop client`,
      );

      // (c) `type: "secret"` / `fieldType: "secret"` disabled on hosted connector
      assert.match(
        content,
        /`type:\s*"secret"`[\s\S]{0,40}`fieldType:\s*"secret"`/i,
        `${relPath} must mention both type: "secret" and fieldType: "secret"`,
      );
      assert.match(
        content,
        /(?:blocks|disabled)[\s\S]{0,120}(?:`type:\s*"secret"`|hosted)|`fieldType:\s*"secret"`[\s\S]{0,80}(?:disabled|blocked)/i,
        `${relPath} must disclose that secret form fields are blocked/disabled on the hosted connector`,
      );
    }
  });

  test('[INV-07.3] Zero E2EE overclaim across plugins/claude-code/notibuddy-directory/** and plugin-src/skills/notibuddy/references/screens.md', () => {
    // Threat: Directory plugin skills, references, or metadata accidentally claim the hosted remote MCP connector is "end-to-end encrypted".
    // Invariant: No file under `plugins/claude-code/notibuddy-directory/**` claims E2EE for the hosted connector (only mentioning E2EE to direct users to the local desktop client), and `plugin-src/skills/notibuddy/references/screens.md` strictly scopes E2EE to local sessions.
    // Verified: Scans every text/markdown/JSON file in the directory plugin tree and `screens.md`, auditing every E2EE mention.
    const directoryFiles = collectTextFiles(DIRECTORY_PLUGIN_ROOT);
    assert.ok(directoryFiles.length >= 5, 'Expected directory plugin manifest, README, and skill files');

    for (const file of directoryFiles) {
      const e2eeSentences = extractE2eeSentences(file.content);
      for (const sentence of e2eeSentences) {
        assert.match(
          sentence,
          /strict\s+end-to-end\s+encryption\s+should\s+use\s+the\s+local\s+desktop/i,
          `Unexpected E2EE claim in hosted directory file ${file.relPath}: "${sentence}"`,
        );
      }
    }

    const screensRef = readRepoFile('plugin-src/skills/notibuddy/references/screens.md');
    const screensE2eeSentences = extractE2eeSentences(screensRef);
    assert.ok(screensE2eeSentences.length >= 1, 'Expected local-session E2EE scoping statement in screens.md');
    for (const sentence of screensE2eeSentences) {
      assert.match(
        sentence,
        /end-to-end\s+encrypted\s+on\s+local\s+sessions/i,
        `screens.md must scope E2EE strictly to local sessions, got: "${sentence}"`,
      );
      assert.match(
        sentence,
        /encrypted\s+between\s+the\s+hosted\s+connector\s+and\s+your\s+paired\s+device/i,
        `screens.md must explicitly distinguish hosted connector-to-device encryption, got: "${sentence}"`,
      );
    }
  });

  test('[INV-07.4] SECURITY.md Threat-to-Test Verification Matrix references all 8 security test files and an explicit non-goals section', () => {
    // Threat: Security matrix silently drifts from the test suite or omits honest disclosure of what the open-source tests do NOT prove.
    // Invariant: `SECURITY.md` maps `[INV-01]`..`[INV-08]` to all 8 numbered `test/security/*.test.ts` files and contains an explicit "What this suite does NOT prove" section covering closed-source apps and live deployments.
    // Verified: Verifies every invariant ID, test file path, and non-goal disclosure in `SECURITY.md`.
    const securityMd = readRepoFile('SECURITY.md');

    const expectedEntries: Array<[string, string]> = [
      ['[INV-01]', 'test/security/01-wire-confidentiality.test.ts'],
      ['[INV-02]', 'test/security/02-hostile-relay-integrity.test.ts'],
      ['[INV-03]', 'test/security/03-routing-hook-and-gate-policy.test.ts'],
      ['[INV-04]', 'test/security/04-pairing-and-invitation-security.test.ts'],
      ['[INV-05]', 'test/security/05-local-storage-files-and-egress.test.ts'],
      ['[INV-06]', 'test/security/06-independent-crypto-verification.test.ts'],
      ['[INV-07]', 'test/security/07-hosted-mcp-boundary.test.ts'],
      ['[INV-08]', 'test/security/08-formal-verification.test.ts'],
    ];

    assert.match(securityMd, /###\s+Threat-to-Test Verification Matrix/);
    for (const [invId, filePath] of expectedEntries) {
      assert.ok(securityMd.includes(invId), `SECURITY.md matrix must include ${invId}`);
      assert.ok(securityMd.includes(filePath), `SECURITY.md matrix must reference ${filePath}`);
    }

    assert.match(
      securityMd,
      /What this suite does NOT prove/i,
      'SECURITY.md must include an explicit "What this suite does NOT prove" section',
    );
    assert.match(
      securityMd,
      /closed-source[\s\S]{0,200}(?:iOS|App Store)/i,
      'SECURITY.md non-goals must clarify that closed-source Apple binaries are outside suite scope',
    );
    assert.match(
      securityMd,
      /https:\/\/mcp\.notibuddy\.app\/mcp/,
      'SECURITY.md non-goals must reference the live hosted remote MCP deployment boundary',
    );
  });

  test('[INV-07.4b] AUDIT.md, sibling invariant guides, SECURITY.md guide links, and README CI check-run badges stay in sync', () => {
    // Threat: Audit documentation silently drifts from security tests, or README Shields.io check-run badges break silently when a CI job is renamed.
    // Invariant: `AUDIT.md` exists at repo root and links all 8 invariant guides + `formal/`; every `test/security/0X-*.test.ts` has a non-empty sibling `0X-*.md` guide; `SECURITY.md` links `AUDIT.md` and all 8 guides; and every `nameFilter=` badge URL in `README.md` matches an actual CI check run name in `.github/workflows/security-invariants.yml` (and every `INV-0X` workflow check has a README badge).
    // Verified: Inspects `AUDIT.md`, `test/security/`, `SECURITY.md`, `README.md`, and `.github/workflows/security-invariants.yml`.
    const auditMdPath = path.join(REPO_ROOT, 'AUDIT.md');
    assert.ok(fs.existsSync(auditMdPath), 'AUDIT.md must exist at repo root');
    const auditMd = readRepoFile('AUDIT.md');
    assert.ok(auditMd.includes('formal/'), 'AUDIT.md must link to formal/');

    const securityDir = path.join(REPO_ROOT, 'test', 'security');
    const securityTests = fs
      .readdirSync(securityDir)
      .filter((name) => /^0[1-8]-.*\.test\.ts$/.test(name))
      .sort();
    assert.equal(securityTests.length, 8, `Expected 8 numbered test/security/0X-*.test.ts files, found ${securityTests.length}`);

    const securityMd = readRepoFile('SECURITY.md');
    assert.ok(securityMd.includes('AUDIT.md'), 'SECURITY.md must link to AUDIT.md');

    for (const testFile of securityTests) {
      const guideRelPath = `test/security/${testFile.replace(/\.test\.ts$/, '.md')}`;
      const guideAbsPath = path.join(REPO_ROOT, guideRelPath);
      assert.ok(fs.existsSync(guideAbsPath), `Missing sibling invariant guide for ${testFile}: ${guideRelPath}`);
      assert.ok(
        fs.readFileSync(guideAbsPath, 'utf8').trim().length > 0,
        `Sibling invariant guide must not be empty: ${guideRelPath}`,
      );
      assert.ok(auditMd.includes(guideRelPath), `AUDIT.md must link to ${guideRelPath}`);
      assert.ok(securityMd.includes(guideRelPath), `SECURITY.md must link to ${guideRelPath}`);
    }

    // Parse emitted CI check-run names from .github/workflows/security-invariants.yml
    const workflowYml = readRepoFile('.github/workflows/security-invariants.yml');
    const workflowCheckNames = new Set<string>();
    for (const line of workflowYml.split(/\r?\n/)) {
      // Static job-level `name:` entries (2-space job key -> 4-space `name:`)
      const jobNameMatch = /^    name:\s*(.+?)\s*$/.exec(line);
      if (jobNameMatch) {
        const raw = jobNameMatch[1].replace(/^['"]|['"]$/g, '');
        if (!raw.includes('${{')) {
          workflowCheckNames.add(raw);
        }
      }
      // Matrix `check:` entries feeding `name: ${{ matrix.check }}`
      const matrixCheckMatch = /^\s*-\s*check:\s*(.+?)\s*$/.exec(line);
      if (matrixCheckMatch) {
        workflowCheckNames.add(matrixCheckMatch[1].replace(/^['"]|['"]$/g, ''));
      }
    }

    // Verify every `nameFilter=` badge URL in README.md matches a real CI check-run name
    const readmeMd = readRepoFile('README.md');
    const badgeUrlRe = /https:\/\/img\.shields\.io\/github\/check-runs\/[^\s)"'>]+/g;
    const badgeUrls = readmeMd.match(badgeUrlRe) ?? [];
    assert.ok(badgeUrls.length >= 8, `Expected at least 8 check-run badges in README.md, found ${badgeUrls.length}`);

    const badgedCheckNames = new Set<string>();
    for (const rawUrl of badgeUrls) {
      const parsed = new URL(rawUrl);
      const nameFilter = parsed.searchParams.get('nameFilter');
      assert.ok(nameFilter && nameFilter.length > 0, `Check-run badge URL must include non-empty nameFilter: ${rawUrl}`);
      assert.ok(
        workflowCheckNames.has(nameFilter),
        `README.md badge nameFilter="${nameFilter}" does not match any CI job name in .github/workflows/security-invariants.yml (known: ${[...workflowCheckNames].join(', ')})`,
      );
      badgedCheckNames.add(nameFilter);
    }

    // Also ensure every INV-0X check run emitted by security-invariants.yml has a README badge
    const workflowInvChecks = [...workflowCheckNames].filter((name) => /^INV-0[1-8]\b/.test(name)).sort();
    assert.equal(
      workflowInvChecks.length,
      8,
      `Expected 8 INV-01..INV-08 check runs in .github/workflows/security-invariants.yml, found ${workflowInvChecks.length}`,
    );
    for (const checkName of workflowInvChecks) {
      assert.ok(
        badgedCheckNames.has(checkName),
        `CI check run "${checkName}" in security-invariants.yml is missing a live badge in README.md`,
      );
    }
  });
});

// ===========================================================================
// Section B — Opt-In Live Black-Box Guardrail Probe
// (Skipped cleanly by default in offline CI; enable via NOTIBUDDY_LIVE_HOSTED_TEST=1)
// ===========================================================================

describe(
  '[INV-07] Section B — Opt-In Live Black-Box Guardrail Probe (NOTIBUDDY_LIVE_HOSTED_TEST=1)',
  { skip: SKIP_LIVE_HOSTED_PROBE },
  () => {
    test('[INV-07.5] Unauthenticated POST https://mcp.notibuddy.app/mcp fails closed with HTTP 401 and OAuth challenge', async () => {
      // Threat: Unauthenticated callers reach hosted MCP tool execution or elicit verbose internal stack traces / credential leaks.
      // Invariant: `POST https://mcp.notibuddy.app/mcp` without an OAuth bearer token MUST return HTTP `401` (never `200`), include a `WWW-Authenticate` OAuth challenge, and leak zero stack traces or secrets.
      // Verified: Issues a live unauthenticated JSON-RPC `initialize` POST and inspects status, `WWW-Authenticate`, and response body.
      const res = await fetch(EXPECTED_HOSTED_MCP_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'notibuddy-security-probe', version: '0.0.0' },
          },
        }),
        redirect: 'manual',
        signal: AbortSignal.timeout(15_000),
      });

      const bodyText = await res.text();
      assert.equal(res.status, 401, `Unauthenticated hosted MCP POST must fail closed with 401, got ${res.status}`);

      const wwwAuth = res.headers.get('www-authenticate') ?? '';
      assert.ok(wwwAuth.length > 0, '401 response must include a WWW-Authenticate OAuth challenge header');
      assert.match(wwwAuth, /bearer/i, `Expected Bearer OAuth challenge in WWW-Authenticate, got "${wwwAuth}"`);

      // Must not leak internal stack traces, source paths, or private key material
      assert.doesNotMatch(bodyText, /\bat\s+\S+\s+\([^)]+:\d+:\d+\)/, 'Response body must not leak JS stack traces');
      assert.doesNotMatch(bodyText, /node_modules\//i, 'Response body must not leak internal dependency paths');
      assert.doesNotMatch(bodyText, /BEGIN\s+[A-Z ]*PRIVATE KEY/, 'Response body must not leak key material');
    });

    test('[INV-07.6] OAuth protected-resource & authorization-server discovery enforces HTTPS, PKCE S256, and revocation', async () => {
      // Threat: Hosted MCP OAuth discovery downgrades to HTTP, omits PKCE `S256`, or lacks a token revocation endpoint.
      // Invariant: `/.well-known/oauth-protected-resource` resolves to an HTTPS authorization server whose `/.well-known/oauth-authorization-server` advertises HTTPS-only endpoints, `code_challenge_methods_supported` containing `"S256"`, and a `revocation_endpoint`.
      // Verified: Fetches both OAuth discovery documents live and validates HTTPS origins, PKCE `S256`, and revocation endpoint presence.
      const prUrl = `${EXPECTED_HOSTED_ORIGIN}/.well-known/oauth-protected-resource`;
      const prRes = await fetch(prUrl, {
        headers: { Accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      assert.equal(prRes.status, 200, `Expected 200 from ${prUrl}, got ${prRes.status}`);
      const prMeta = (await prRes.json()) as {
        resource?: string;
        authorization_servers?: string[];
      };

      assert.ok(
        Array.isArray(prMeta.authorization_servers) && prMeta.authorization_servers.length > 0,
        'Protected resource metadata must advertise at least one authorization_server',
      );
      for (const asUrl of prMeta.authorization_servers) {
        assert.equal(new URL(asUrl).protocol, 'https:', `Authorization server must be HTTPS: ${asUrl}`);
      }

      const authServer = prMeta.authorization_servers[0].replace(/\/+$/, '');
      const asUrl = new URL(authServer);
      const discoveryUrl =
        asUrl.pathname && asUrl.pathname !== '/'
          ? `${asUrl.origin}/.well-known/oauth-authorization-server${asUrl.pathname}`
          : `${asUrl.origin}/.well-known/oauth-authorization-server`;

      const asRes = await fetch(discoveryUrl, {
        headers: { Accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      assert.equal(asRes.status, 200, `Expected 200 from ${discoveryUrl}, got ${asRes.status}`);
      const asMeta = (await asRes.json()) as {
        issuer?: string;
        authorization_endpoint?: string;
        token_endpoint?: string;
        revocation_endpoint?: string;
        code_challenge_methods_supported?: string[];
      };

      for (const field of ['issuer', 'authorization_endpoint', 'token_endpoint', 'revocation_endpoint'] as const) {
        const value = asMeta[field];
        assert.equal(typeof value, 'string', `Authorization server metadata must include "${field}"`);
        assert.equal(new URL(value!).protocol, 'https:', `Metadata "${field}" must use HTTPS: ${value}`);
      }

      assert.ok(
        Array.isArray(asMeta.code_challenge_methods_supported) &&
          asMeta.code_challenge_methods_supported.includes('S256'),
        'Authorization server must advertise PKCE S256 in code_challenge_methods_supported',
      );
    });
  },
);
