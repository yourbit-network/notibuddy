import { Buffer } from 'node:buffer';
import type { Readable, Writable } from 'node:stream';

/** Upper bound for a pasted or piped setup code or setup instructions block; real bundles are a few KiB. */
export const MAX_SETUP_CODE_BYTES = 64 * 1024;
export const SETUP_CODE_PROMPT = 'Paste the setup code from NotiBuddy, then press Return: ';

const MAX_BUNDLE_RAW_BYTES = 16 * 1024;
const MAX_BUNDLE_B64U_CHARS = Math.ceil((MAX_BUNDLE_RAW_BYTES * 4) / 3);
const B64U_RE = /^[A-Za-z0-9_-]+$/;
const SETUP_CODE_CANDIDATE_RE = /(?<![A-Za-z0-9_-])nbpair1\.([A-Za-z0-9_-]+)/g;
const WRAPPED_CONTINUATION_LINE_RE = /^[ \t>]*([A-Za-z0-9_-]+)([`'").,;:!?\]>]*)[ \t]*$/;
const TTY_PASTE_SETTLE_MS = 20;
const utf8FatalDecoder = new TextDecoder('utf-8', { fatal: true });

export type SetupCodeInput = Readable & { isTTY?: boolean; setRawMode?: (mode: boolean) => unknown };

function tooLarge(): Error { return new Error(`The setup code is longer than ${MAX_SETUP_CODE_BYTES / 1024} KiB. Copy it again from NotiBuddy.`); }
function empty(): Error { return new Error('No setup code received. Copy it from NotiBuddy and paste it when asked.'); }
function notFound(): Error {
  return new Error(
    'No NotiBuddy setup code (nbpair1...) found in input. Copy the setup code or setup instructions from NotiBuddy and try again.',
  );
}
function multipleFound(): Error {
  return new Error('Multiple setup codes found in input. Copy only the setup code you want to use and try again.');
}

function isCompleteBundlePayload(payload: string): boolean {
  if (!payload || payload.length > MAX_BUNDLE_B64U_CHARS || !B64U_RE.test(payload)) return false;
  try {
    const bytes = Buffer.from(payload, 'base64url');
    if (bytes.length < 2 || bytes.length > MAX_BUNDLE_RAW_BYTES || bytes.toString('base64url') !== payload) return false;
    const json = utf8FatalDecoder.decode(bytes);
    const parsed: unknown = JSON.parse(json);
    return Boolean(parsed && typeof parsed === 'object' && !Array.isArray(parsed));
  } catch {
    return false;
  }
}

/**
 * Extracts a single `nbpair1.<b64u>` setup code from either a bare code or an arbitrary
 * text block (such as the full setup message copied from NotiBuddy, Markdown/quotes,
 * or hard-wrapped lines). Fails closed when zero or multiple distinct codes are present.
 */
export function extractSetupCode(text: string): string {
  if (typeof text !== 'string') throw new Error('Pairing data is too large or is not text');
  if (Buffer.byteLength(text, 'utf8') > MAX_SETUP_CODE_BYTES) throw tooLarge();
  const trimmed = text.trim();
  if (!trimmed) throw empty();
  if (trimmed.startsWith('nbpair1.') && !/\s/.test(trimmed) && /^[A-Za-z0-9_+/=-]+$/.test(trimmed.slice('nbpair1.'.length))) {
    return trimmed;
  }

  const normalized = text.replace(/\r\n?/g, '\n');
  const candidates = new Set<string>();
  const re = new RegExp(SETUP_CODE_CANDIDATE_RE.source, 'g');
  let match: RegExpExecArray | null;

  while ((match = re.exec(normalized)) !== null) {
    let payload = match[1];
    const matchEnd = match.index + match[0].length;

    if (!isCompleteBundlePayload(payload)) {
      const nextNewline = normalized.indexOf('\n', matchEnd);
      if (nextNewline !== -1 && /^[ \t]*$/.test(normalized.slice(matchEnd, nextNewline))) {
        let cursor = nextNewline + 1;
        let acc = payload;
        while (cursor <= normalized.length) {
          const lineEnd = normalized.indexOf('\n', cursor);
          const end = lineEnd === -1 ? normalized.length : lineEnd;
          const line = normalized.slice(cursor, end);
          const stripped = line.replace(/^[ \t>]+/, '').trim();
          if (!stripped || stripped.startsWith('nbpair1.')) break;
          const cont = WRAPPED_CONTINUATION_LINE_RE.exec(line);
          if (!cont) break;
          const [, segment, trailingPunct] = cont;
          if (acc.length + segment.length > MAX_BUNDLE_B64U_CHARS) break;
          acc += segment;
          const nextCursor = lineEnd === -1 ? normalized.length + 1 : lineEnd + 1;
          if (isCompleteBundlePayload(acc)) {
            payload = acc;
            re.lastIndex = Math.min(nextCursor, normalized.length);
            break;
          }
          if (trailingPunct) break;
          cursor = nextCursor;
        }
      }
    }

    candidates.add('nbpair1.' + payload);
    if (candidates.size > 1) throw multipleFound();
  }

  if (candidates.size === 0) throw notFound();
  return [...candidates][0];
}

async function readPiped(input: Readable): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of input) {
    const buffer = typeof chunk === 'string' ? Buffer.from(chunk) : chunk as Buffer;
    size += buffer.length;
    if (size > MAX_SETUP_CODE_BYTES) throw tooLarge();
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function readHidden(input: SetupCodeInput, output: Writable): Promise<string> {
  return new Promise((resolve, reject) => {
    const decoder = new TextDecoder();
    let text = '';
    let finished = false;
    let settleTimer: ReturnType<typeof setTimeout> | undefined;
    const clearSettle = () => {
      if (settleTimer !== undefined) {
        clearTimeout(settleTimer);
        settleTimer = undefined;
      }
    };
    const finish = (error?: Error) => {
      if (finished) return;
      finished = true;
      clearSettle();
      input.off('data', onData); input.off('end', onEnd); input.off('error', onError);
      try { input.setRawMode?.(false); } catch { /* terminal already closed */ }
      input.pause();
      output.write('\n');
      if (error) reject(error); else resolve(text);
    };
    const onData = (chunk: Buffer | string) => {
      clearSettle();
      const decoded = typeof chunk === 'string' ? chunk : decoder.decode(chunk, { stream: true });
      const chars = Array.from(decoded);
      for (let i = 0; i < chars.length; i++) {
        const char = chars[i];
        if (char === '\u0003') { process.exitCode = 130; return finish(Object.assign(new Error('Interrupted'), { name: 'AbortError' })); }
        if (char === '\u0004') return finish();
        if (char === '\u007f' || char === '\b') { text = text.slice(0, -1); continue; }
        if (char === '\r' || char === '\n') {
          if (char === '\r' && chars[i + 1] === '\n') i++;
          text += '\n';
          if (Buffer.byteLength(text) > MAX_SETUP_CODE_BYTES) return finish(tooLarge());
          if (i === chars.length - 1) settleTimer = setTimeout(() => finish(), TTY_PASTE_SETTLE_MS);
          continue;
        }
        text += char;
        if (Buffer.byteLength(text) > MAX_SETUP_CODE_BYTES) return finish(tooLarge());
      }
    };
    const onEnd = () => {
      text += decoder.decode();
      if (Buffer.byteLength(text) > MAX_SETUP_CODE_BYTES) return finish(tooLarge());
      finish();
    };
    const onError = (error: Error) => finish(error);
    input.on('data', onData); input.once('end', onEnd); input.once('error', onError);
    try { input.setRawMode?.(true); } catch (error) { return finish(error as Error); }
    input.resume();
  });
}

/** Reads the setup code (or copied setup block) without echo from a terminal, or from a pipe. The code never touches argv. */
export async function readSetupCode(input: SetupCodeInput, output: Writable): Promise<string> {
  let code: string;
  if (input.isTTY) {
    output.write(SETUP_CODE_PROMPT);
    code = await readHidden(input, output);
  } else code = await readPiped(input);
  code = code.trim();
  if (!code) throw empty();
  return code;
}
