import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PassThrough } from 'node:stream';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { MAX_SETUP_CODE_BYTES, SETUP_CODE_PROMPT, extractSetupCode, readSetupCode, type SetupCodeInput } from '../src/setup-code.js';
process.env.NOTIBUDDY_NO_UPDATE_CHECK = '1'; // tests never contact the npm registry

function fakeTerminal() {
  const input = new PassThrough() as PassThrough & SetupCodeInput & { raw: boolean[] };
  input.isTTY = true; input.raw = [];
  input.setRawMode = (mode: boolean) => { input.raw.push(mode); return input; };
  const output = new PassThrough(); let written = ''; output.on('data', chunk => { written += chunk; });
  return { input, output, written: () => written };
}

test('a TTY prompts on the output stream, reads one line without echo and restores the terminal', async () => {
  const { input, output, written } = fakeTerminal();
  const pending = readSetupCode(input, output);
  input.write('nbpair1.abc'); input.write('def\r');
  assert.equal(await pending, 'nbpair1.abcdef');
  assert.deepEqual(input.raw, [true, false]);
  assert.equal(written(), SETUP_CODE_PROMPT + '\n');
  assert(!written().includes('nbpair1'), 'the typed code is never echoed');
});

test('TTY input honours backspace and trims, and Ctrl-C restores the terminal and aborts', async () => {
  const first = fakeTerminal(); const pending = readSetupCode(first.input, first.output);
  first.input.write('  xyz\u007f\u007f ok \n'); assert.equal(await pending, 'x ok');
  const second = fakeTerminal(); const interrupted = readSetupCode(second.input, second.output);
  const previousExit = process.exitCode;
  second.input.write('abc\u0003');
  await assert.rejects(interrupted, /Interrupted/);
  process.exitCode = previousExit;
  assert.deepEqual(second.input.raw, [true, false]);
});

test('TTY input rejects an empty or oversized code', async () => {
  const empty = fakeTerminal(); const none = readSetupCode(empty.input, empty.output);
  empty.input.write('\r'); await assert.rejects(none, /No setup code received/);
  const big = fakeTerminal(); const huge = readSetupCode(big.input, big.output);
  big.input.write('a'.repeat(MAX_SETUP_CODE_BYTES + 1)); await assert.rejects(huge, /longer than 64 KiB/);
  assert.deepEqual(big.input.raw, [true, false]);
});

test('piped input is read whole, trimmed, size-limited, and prompts nothing', async () => {
  const output = new PassThrough(); let written = ''; output.on('data', chunk => { written += chunk; });
  const piped = new PassThrough(); piped.end('  nbpair1.piped\n');
  assert.equal(await readSetupCode(piped, output), 'nbpair1.piped'); assert.equal(written, '');
  const blank = new PassThrough(); blank.end('  \n');
  await assert.rejects(readSetupCode(blank, output), /No setup code received/);
  const large = new PassThrough(); large.end('a'.repeat(MAX_SETUP_CODE_BYTES + 1));
  await assert.rejects(readSetupCode(large, output), /longer than 64 KiB/);
});

// The CLI parses the bundle after obtaining it, so a malformed code reaches the same
// stage for stdin and argv. The argv path must also warn about shell history.
function runCli(args: string[], stdin?: string) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'notibuddy-setup-code-'));
  return new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', import.meta.resolve('tsx'), fileURLToPath(new URL('../src/cli.ts', import.meta.url)), ...args], {
      env: { ...process.env, NOTIBUDDY_HOME: path.join(root, 'profile') }, cwd: root, stdio: ['pipe', 'pipe', 'pipe'], timeout: 15_000 });
    let stdout = '', stderr = '';
    child.stdout.on('data', c => { stdout += c; }); child.stderr.on('data', c => { stderr += c; });
    child.once('error', reject);
    child.once('exit', code => { fs.rmSync(root, { recursive: true, force: true }); resolve({ code, stdout, stderr }); });
    child.stdin.end(stdin ?? '');
  });
}

test('nb pair reads the setup code from stdin and does not warn', async () => {
  const result = await runCli(['pair', '--to', 'phone'], 'not-a-real-setup-code\n');
  assert.notEqual(result.code, 0);
  assert.doesNotMatch(result.stderr, /shell history/);
  assert.doesNotMatch(result.stderr, /No setup code received/);
  assert.match(result.stderr, /setup|bundle|pairing/i); // parser rejected the piped text
});

test('nb pair with no code on stdin explains what to do', async () => {
  const result = await runCli(['pair', '--to', 'phone'], '');
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /No setup code received/);
});

test('nb pair accepts a command-line code but warns about shell history', async () => {
  const result = await runCli(['pair', 'not-a-real-setup-code', '--to', 'phone']);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /Warning: a setup code on the command line can be saved in shell history\. Run `nb pair --to phone` and paste it when asked instead\./);
  assert.doesNotMatch(result.stderr, /No setup code received/);
});

function sampleSetupInstructions(code: string, destination = 'personal', client = 'notibuddy@0.4.4'): string {
  return [
    'NotiBuddy setup',
    '',
    `Already saved this phone or tablet? Run \`npx -y ${client} devices list\` first. Replace "${destination}" after --to in the pairing command and MCP settings below with its EXISTING destination name. This keeps the same keys and pending replies. Use a new name only for a new destination.`,
    '',
    `1. Save this device as destination "${destination}". First copy this setup code:`,
    code,
    '',
    'Then run this command in Terminal and paste the setup code when asked:',
    `npx -y ${client} pair --to ${destination}`,
    '',
    'On a Mac you can instead run this after copying the setup code:',
    `pbpaste | npx -y ${client} pair --to ${destination}`,
    '',
    '2. This private setup includes a single-use automatic connection code, expiring at 2026-11-28T18:30:00Z.',
    '',
    "3. Configure your AI agent's MCP server:",
    `{"mcpServers":{"notibuddy":{"command":"npx","args":["-y","${client}","mcp","--to","${destination}"]}}}`,
    '',
    'Setup help: https://notibuddy.app/setup',
    'Keep this message private. It allows a sender to request access to this destination.',
  ].join('\n');
}

test('extractSetupCode parses setup codes out of full instructions, Markdown, quotes, wrapped lines, and rejects ambiguity', () => {
  const bundleJson = JSON.stringify({
    v: 1,
    relay: 'https://relay.notibuddy.test',
    token: 'nb_snd_synthetic_extract_test_token',
    pairSecret: Buffer.alloc(32, 7).toString('base64url'),
    device: { id: 'dev_0123456789abcdef01234567', encPub: 'B' + 'A'.repeat(86), sigPub: 'B' + 'C'.repeat(86), name: 'My iPhone' },
    requestProtocol: 2,
    minimumRecipientGeneration: 0,
  });
  const code = 'nbpair1.' + Buffer.from(bundleJson).toString('base64url');

  // Bare code & whitespace
  assert.equal(extractSetupCode(code), code);
  assert.equal(extractSetupCode(`  \r\n${code}\r\n  `), code);

  // Full copied setup instructions block (no trailing newline, matching mobile export)
  assert.equal(extractSetupCode(sampleSetupInstructions(code)), code);

  // Prose mentioning bare `nbpair1.` or `nbpair1...` alongside the real code
  assert.equal(
    extractSetupCode(`Transfer the \`nbpair1.\` bundle (shown as \`nbpair1...\`): "${code}".`),
    code,
  );

  // Markdown code fences, inline backticks, parentheses, angle brackets, JSON strings, and bracketed paste escapes
  for (const wrapped of [
    `\`\`\`text\n${code}\n\`\`\``,
    `Use \`${code}\`, then approve.`,
    `(${code})`,
    `<${code}>`,
    JSON.stringify({ setup: code }),
    `\u001b[200~${sampleSetupInstructions(code)}\u001b[201~`,
  ]) {
    assert.equal(extractSetupCode(wrapped), code);
  }

  // Hard line-wrapped bundle (e.g. 76-col email wrap or 80-col terminal copy, including `> ` blockquotes)
  const lines76 = code.match(/.{1,76}/g)!;
  assert.ok(lines76.length >= 3);
  assert.equal(extractSetupCode(sampleSetupInstructions(lines76.join('\n'))), code);
  const quotedWrapped = lines76.map(line => `> ${line}`).join('\r\n');
  assert.equal(extractSetupCode(`> Forwarded setup:\r\n${quotedWrapped}\r\n>\r\n> Run pair now.`), code);

  // Duplicate identical occurrence is unambiguous, whereas two distinct codes fail closed
  assert.equal(extractSetupCode(`${code}\n\nRepeated:\n${code}`), code);
  const otherCode = 'nbpair1.' + Buffer.from(JSON.stringify({ v: 1, relay: 'https://other.test' })).toString('base64url');
  assert.throws(() => extractSetupCode(`${code}\n${otherCode}`), /Multiple setup codes/);

  // Missing code (e.g. user accidentally had the CLI command itself on the clipboard)
  assert.throws(
    () => extractSetupCode('pbpaste | npx -y notibuddy@^0.4.4 pair --to personal'),
    /No NotiBuddy setup code/,
  );
  assert.throws(() => extractSetupCode('   \n  '), /No setup code received/);
  assert.throws(() => extractSetupCode('x'.repeat(MAX_SETUP_CODE_BYTES + 1)), /longer than 64 KiB/);
});

test('TTY input accepts a multiline setup instructions paste across multiple chunks without echoing', async () => {
  const code = 'nbpair1.' + Buffer.from(JSON.stringify({ v: 1, relay: 'https://tty.fixture.invalid' })).toString('base64url');
  const instructions = sampleSetupInstructions(code);

  // Case 1: Paste without trailing newline (as exported by the app), split across chunks, followed by Return
  const first = fakeTerminal();
  const pendingFirst = readSetupCode(first.input, first.output);
  const mid = Math.floor(instructions.length / 2);
  first.input.write(instructions.slice(0, mid));
  first.input.write(instructions.slice(mid));
  first.input.write('\r');
  const capturedFirst = await pendingFirst;
  assert.equal(extractSetupCode(capturedFirst), code);
  assert.deepEqual(first.input.raw, [true, false]);
  assert(!first.written().includes('nbpair1.'), 'pasted instructions are never echoed');

  // Case 2: Multiline paste that already ends with a newline settles automatically across chunks
  const second = fakeTerminal();
  const pendingSecond = readSetupCode(second.input, second.output);
  const firstNewline = instructions.indexOf('\n') + 1;
  second.input.write(instructions.slice(0, firstNewline));
  second.input.write(instructions.slice(firstNewline) + '\r\n');
  const capturedSecond = await pendingSecond;
  assert.equal(extractSetupCode(capturedSecond), code);
  assert.deepEqual(second.input.raw, [true, false]);
});
