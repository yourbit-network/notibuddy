/**
 * Node `--import` preload hook for runtime egress auditing & offline fail-closed enforcement.
 *
 * Wraps:
 * - `globalThis.fetch`
 * - `http.request` & `http.get`
 * - `https.request` & `https.get`
 * - `net.connect`, `net.createConnection`, & `net.Socket.prototype.connect`
 * - `tls.connect`
 * - `globalThis.WebSocket`
 *
 * Environment variables:
 * - `NOTIBUDDY_EGRESS_LOG`: path to JSONL audit log file (append-only).
 * - `NOTIBUDDY_EGRESS_BLOCK_NON_LOOPBACK=1`: fails closed on non-loopback targets AFTER logging them.
 * - `NOTIBUDDY_EGRESS_NPM_VERSION`: optional synthetic version returned for
 *   `https://registry.npmjs.org/notibuddy/latest` when blocking non-loopback `fetch` calls.
 */

import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import module from 'node:module';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';

const INSTALL_GUARD = Symbol.for('notibuddy.security.egressPreloadInstalled');

if (!globalThis[INSTALL_GUARD]) {
  globalThis[INSTALL_GUARD] = true;

  const logPath = process.env.NOTIBUDDY_EGRESS_LOG || '';
  const blockNonLoopback = process.env.NOTIBUDDY_EGRESS_BLOCK_NON_LOOPBACK === '1';
  const syntheticNpmVersion = process.env.NOTIBUDDY_EGRESS_NPM_VERSION || '';

  if (logPath) {
    fs.mkdirSync(path.dirname(logPath), { recursive: true });
  }

  /**
   * Appends a single JSONL egress record to `NOTIBUDDY_EGRESS_LOG` if configured.
   */
  function recordEgress(entry) {
    if (!logPath) return;
    try {
      const line = JSON.stringify({ ts: Date.now(), pid: process.pid, ...entry }) + '\n';
      fs.appendFileSync(logPath, line, 'utf8');
    } catch {
      // Never crash the audited child process on log write errors.
    }
  }

  /**
   * Returns true if `host` refers exclusively to a local loopback address.
   */
  function isLoopbackHost(host) {
    if (typeof host !== 'string' || host.length === 0) return false;
    const normalized = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
    if (
      normalized === '127.0.0.1' ||
      normalized === '::1' ||
      normalized === 'localhost' ||
      normalized === '::ffff:127.0.0.1'
    ) {
      return true;
    }
    return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(normalized);
  }

  /**
   * Extracts lowercase header names from Headers, plain objects, or tuple arrays.
   */
  function extractHeaderNames(headers) {
    if (!headers) return [];
    if (headers instanceof Headers) {
      return Array.from(headers.keys()).map((k) => k.toLowerCase()).sort();
    }
    if (Array.isArray(headers)) {
      return Array.from(
        new Set(
          headers
            .filter((pair) => Array.isArray(pair) && typeof pair[0] === 'string')
            .map((pair) => pair[0].toLowerCase()),
        ),
      ).sort();
    }
    if (typeof headers === 'object') {
      return Object.keys(headers).map((k) => k.toLowerCase()).sort();
    }
    return [];
  }

  /**
   * Parses URL metadata safely for logging and loopback checks.
   */
  function parseUrlTarget(rawUrl, defaultProtocol = 'http:') {
    try {
      const parsed = rawUrl instanceof URL ? rawUrl : new URL(String(rawUrl));
      const defaultPort =
        parsed.protocol === 'https:' || parsed.protocol === 'wss:' ? 443 : 80;
      return {
        url: parsed.toString(),
        host: parsed.hostname || null,
        port: parsed.port ? Number(parsed.port) : defaultPort,
      };
    } catch {
      return {
        url: String(rawUrl),
        host: null,
        port: defaultProtocol === 'https:' ? 443 : 80,
      };
    }
  }

  /**
   * Extracts target host/port/url/method/headers from `http(s).request` / `get` arguments.
   */
  function parseHttpRequestArgs(args, defaultProtocol) {
    const first = args[0];
    const second = args[1];
    let url = null;
    let host = null;
    let port = defaultProtocol === 'https:' ? 443 : 80;
    let method = 'GET';
    let headers = [];

    if (typeof first === 'string' || first instanceof URL) {
      const target = parseUrlTarget(first, defaultProtocol);
      url = target.url;
      host = target.host;
      port = target.port;
      if (second && typeof second === 'object') {
        if (second.method) method = String(second.method).toUpperCase();
        if (second.hostname || second.host) host = String(second.hostname || second.host).split(':')[0];
        if (second.port) port = Number(second.port);
        headers = extractHeaderNames(second.headers);
      }
    } else if (first && typeof first === 'object') {
      const proto = first.protocol || defaultProtocol;
      host = first.hostname || (typeof first.host === 'string' ? first.host.split(':')[0] : 'localhost');
      port = first.port ? Number(first.port) : proto === 'https:' ? 443 : 80;
      method = String(first.method || 'GET').toUpperCase();
      headers = extractHeaderNames(first.headers);
      const reqPath = first.path || '/';
      url = `${proto}//${host}:${port}${reqPath}`;
    }

    return { url, host, port, method, headers };
  }

  /**
   * Extracts target host/port (or IPC path) from `net.connect` / `Socket.prototype.connect` / `tls.connect`.
   */
  function parseNetArgs(args) {
    // Node internals often pass normalized `[options, cb]` as args[0].
    const first = Array.isArray(args[0]) ? args[0][0] : args[0];
    const second = Array.isArray(args[0]) ? args[0][1] : args[1];

    if (typeof first === 'string') {
      // Unix domain socket or Windows named pipe (IPC)
      return { isIpc: true, path: first, host: null, port: null };
    }
    if (typeof first === 'number') {
      const host = typeof second === 'string' ? second : 'localhost';
      return { isIpc: false, path: null, host, port: first };
    }
    if (first && typeof first === 'object') {
      if (first.path && !first.port && !first.host && !first.hostname) {
        return { isIpc: true, path: String(first.path), host: null, port: null };
      }
      const host = first.host || first.hostname || first.servername || 'localhost';
      const port = first.port !== undefined ? Number(first.port) : null;
      return { isIpc: false, path: null, host: String(host), port };
    }
    return { isIpc: false, path: null, host: null, port: null };
  }

  // 1. Wrap globalThis.fetch
  if (typeof globalThis.fetch === 'function') {
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async function trackedFetch(input, init) {
      const rawUrl =
        typeof input === 'string'
          ? input
          : input instanceof URL
            ? input.toString()
            : input && typeof input === 'object' && 'url' in input
              ? input.url
              : String(input);
      const method = String(
        init?.method || (input && typeof input === 'object' && 'method' in input ? input.method : 'GET'),
      ).toUpperCase();
      const target = parseUrlTarget(rawUrl);
      const headers = extractHeaderNames(
        init?.headers ?? (input && typeof input === 'object' && 'headers' in input ? input.headers : undefined),
      );
      const blocked = blockNonLoopback && !isLoopbackHost(target.host);

      recordEgress({
        api: 'fetch',
        method,
        url: target.url,
        host: target.host,
        port: target.port,
        headers,
        blocked,
      });

      if (blocked) {
        if (syntheticNpmVersion && target.url === 'https://registry.npmjs.org/notibuddy/latest') {
          return new Response(JSON.stringify({ version: syntheticNpmVersion }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response(
          JSON.stringify({ error: `Non-loopback egress blocked by test harness: ${target.host}` }),
          { status: 503, headers: { 'Content-Type': 'application/json' } },
        );
      }

      return originalFetch.call(this, input, init);
    };
  }

  // 2. Wrap http.request & http.get
  const originalHttpRequest = http.request;
  const originalHttpGet = http.get;

  function wrapHttpCall(apiName, originalFn, defaultProtocol) {
    return function trackedHttpCall(...args) {
      const info = parseHttpRequestArgs(args, defaultProtocol);
      const blocked = blockNonLoopback && !isLoopbackHost(info.host);

      recordEgress({
        api: apiName,
        method: info.method,
        url: info.url,
        host: info.host,
        port: info.port,
        headers: info.headers,
        blocked,
      });

      if (blocked) {
        throw new Error(`Non-loopback ${apiName} blocked by test harness: ${info.host}:${info.port}`);
      }

      return originalFn.apply(this, args);
    };
  }

  http.request = wrapHttpCall('http.request', originalHttpRequest, 'http:');
  http.get = wrapHttpCall('http.get', originalHttpGet, 'http:');

  // 3. Wrap https.request & https.get
  const originalHttpsRequest = https.request;
  const originalHttpsGet = https.get;
  https.request = wrapHttpCall('https.request', originalHttpsRequest, 'https:');
  https.get = wrapHttpCall('https.get', originalHttpsGet, 'https:');

  // 4. Wrap net.connect, net.createConnection & net.Socket.prototype.connect
  const originalNetConnect = net.connect;
  const originalNetCreateConnection = net.createConnection;
  const originalSocketConnect = net.Socket.prototype.connect;

  function wrapNetCall(apiName, originalFn) {
    return function trackedNetCall(...args) {
      const info = parseNetArgs(args);
      if (!info.isIpc) {
        const blocked = blockNonLoopback && !isLoopbackHost(info.host);
        recordEgress({
          api: apiName,
          host: info.host,
          port: info.port,
          blocked,
        });
        if (blocked) {
          throw new Error(`Non-loopback ${apiName} blocked by test harness: ${info.host}:${info.port}`);
        }
      }
      return originalFn.apply(this, args);
    };
  }

  net.connect = wrapNetCall('net.connect', originalNetConnect);
  net.createConnection = wrapNetCall('net.createConnection', originalNetCreateConnection);
  net.Socket.prototype.connect = wrapNetCall('Socket.prototype.connect', originalSocketConnect);

  // 5. Wrap tls.connect
  const originalTlsConnect = tls.connect;
  tls.connect = function trackedTlsConnect(...args) {
    const info = parseNetArgs(args);
    if (!info.isIpc) {
      const blocked = blockNonLoopback && !isLoopbackHost(info.host);
      recordEgress({
        api: 'tls.connect',
        host: info.host,
        port: info.port,
        blocked,
      });
      if (blocked) {
        throw new Error(`Non-loopback tls.connect blocked by test harness: ${info.host}:${info.port}`);
      }
    }
    return originalTlsConnect.apply(this, args);
  };

  // Propagate patched built-in exports to ESM named bindings (`import { request } from 'node:http'`, etc.)
  module.syncBuiltinESMExports();

  // 6. Wrap globalThis.WebSocket if present
  if (typeof globalThis.WebSocket === 'function') {
    const OriginalWebSocket = globalThis.WebSocket;
    class TrackedWebSocket extends OriginalWebSocket {
      constructor(url, protocolsOrOptions) {
        const target = parseUrlTarget(url, 'ws:');
        const headers =
          protocolsOrOptions &&
          typeof protocolsOrOptions === 'object' &&
          !Array.isArray(protocolsOrOptions) &&
          'headers' in protocolsOrOptions
            ? extractHeaderNames(protocolsOrOptions.headers)
            : [];
        const blocked = blockNonLoopback && !isLoopbackHost(target.host);

        recordEgress({
          api: 'WebSocket',
          url: target.url,
          host: target.host,
          port: target.port,
          headers,
          blocked,
        });

        if (blocked) {
          throw new Error(`Non-loopback WebSocket blocked by test harness: ${target.host}:${target.port}`);
        }

        if (protocolsOrOptions !== undefined) {
          super(url, protocolsOrOptions);
        } else {
          super(url);
        }
      }
    }
    globalThis.WebSocket = TrackedWebSocket;
  }
}
