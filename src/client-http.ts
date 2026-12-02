import { randomUUID } from 'node:crypto';
import { ecdsaSign, sha256, toHex } from './crypto.js';
import { normalizeRelay } from './relay-url.js';
import type { NotiBuddyConfig } from './types.js';
import { CLIENT_VERSION, isHomebrewInstall } from './update-check.js';
import { accountIdOf, credentialBinding, recoverCredentials } from './credential-recovery.js';

/** The 32-hex account the relay edge derives from a sender/device bearer token (sha256 of its secret part). */
export function httpSigningAccount(token:string):string {
  return accountIdOf(token);
}
/** `nb2|http|` input: names the account, then method, route, timestamp, nonce and body hash. */
export function httpSigningInput(token:string,method:string,route:string,timestamp:string,nonce:string,bodyHashHex:string):Uint8Array {
  return new TextEncoder().encode(`nb2|http|${httpSigningAccount(token)}|${method}|${route}|${timestamp}|${nonce}|${bodyHashHex}`);
}
export interface CallOptions {signal?:AbortSignal;deadline?:number;onLoadScale?:(scale:number)=>void}
interface RelayCallOptions extends CallOptions {maxResponseBytes?:number}

export const LOAD_SCALE_MIN = 1;
export const LOAD_SCALE_MAX = 10;
export const LOAD_SCALE_DECAY_MS = 5 * 60_000;
export const MAX_RETRY_AFTER_MS = 300_000;
export const DEFAULT_RATE_LIMIT_WAIT_MS = 5_000;

export type ClientSurface = 'CLI' | 'MCP' | 'Hook';
let activeClientSurface: ClientSurface = 'CLI';

export function setClientSurface(surface: ClientSurface): void {
  activeClientSurface = surface;
}

export function getClientSurface(): ClientSurface {
  return activeClientSurface;
}

/** Zero-PII User-Agent carrying surface, package version, OS/arch, Node major, and install channel. */
export function clientUserAgent(surface: ClientSurface = activeClientSurface): string {
  const nodeMajor = process.versions.node.split('.')[0] || 'unknown';
  const channel = isHomebrewInstall() ? 'homebrew' : 'npm';
  return `NotiBuddy-${surface}/${CLIENT_VERSION} (${process.platform}; ${process.arch}; node/${nodeMajor}; ${channel})`;
}

/** Parses `X-NotiBuddy-Load-Scale` header and clamps strictly to `[1, 10]`; returns `undefined` for malformed values. */
export function parseLoadScaleHeader(raw:string|null|undefined):number|undefined {
  if(typeof raw!=='string')return undefined;
  const trimmed=raw.trim();
  if(!/^-?(?:\d+(?:\.\d+)?|\.\d+)$/.test(trimmed))return undefined;
  const parsed=Number(trimmed);
  if(!Number.isFinite(parsed))return undefined;
  return Math.min(LOAD_SCALE_MAX,Math.max(LOAD_SCALE_MIN,parsed));
}

/** Tracks cooperative relay backpressure (`X-NotiBuddy-Load-Scale`), decaying back to `1` after 5 minutes without a higher/sustained value. */
export class LoadScaleTracker {
  private scale=LOAD_SCALE_MIN;
  private updatedAt=0;
  constructor(private readonly decayMs=LOAD_SCALE_DECAY_MS) {}
  current(now=Date.now()):number {
    if(this.scale>LOAD_SCALE_MIN && now-this.updatedAt>=this.decayMs) {
      this.scale=LOAD_SCALE_MIN;
      this.updatedAt=0;
    }
    return this.scale;
  }
  observe(raw:string|number|null|undefined,now=Date.now()):number {
    const parsed=typeof raw==='number'
      ? (Number.isFinite(raw)?Math.min(LOAD_SCALE_MAX,Math.max(LOAD_SCALE_MIN,raw)):undefined)
      : parseLoadScaleHeader(raw);
    const active=this.current(now);
    if(parsed===undefined)return active;
    if(parsed>=active) {
      this.scale=parsed;
      this.updatedAt=parsed>LOAD_SCALE_MIN?now:0;
    }
    return this.scale;
  }
  snapshot(now=Date.now()):{scale:number;updatedAt:number} {
    const scale=this.current(now);
    return {scale,updatedAt:scale>LOAD_SCALE_MIN?this.updatedAt:0};
  }
  merge(scale:number,updatedAt:number,now=Date.now()):number {
    if(!Number.isFinite(scale) || !Number.isFinite(updatedAt) || updatedAt<=0 || now-updatedAt>=this.decayMs) {
      return this.current(now);
    }
    const clamped=Math.min(LOAD_SCALE_MAX,Math.max(LOAD_SCALE_MIN,scale));
    if(clamped<=LOAD_SCALE_MIN)return this.current(now);
    const active=this.current(now);
    if(clamped>active || (clamped===active && updatedAt>this.updatedAt)) {
      this.scale=clamped;
      this.updatedAt=Math.min(updatedAt,now);
    }
    return this.scale;
  }
}

/** Parses HTTP `Retry-After` (delta-seconds or HTTP-date) into bounded milliseconds. */
export function parseRetryAfterMs(header?:string,now=Date.now()):number|undefined {
  if(typeof header!=='string')return undefined;
  const trimmed=header.trim();
  if(!trimmed)return undefined;
  if(/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const seconds=Number(trimmed);
    if(!Number.isFinite(seconds))return undefined;
    return Math.min(MAX_RETRY_AFTER_MS,Math.max(0,Math.round(seconds*1000)));
  }
  const timestamp=Date.parse(trimmed);
  if(!Number.isFinite(timestamp))return undefined;
  return Math.min(MAX_RETRY_AFTER_MS,Math.max(0,Math.round(timestamp-now)));
}
export class DeadlineError extends Error {constructor(){super('Request deadline reached; resume the saved request');}}
export class RelayHTTPError extends Error {
  constructor(
    readonly status:number,
    readonly code?:string,
    readonly hasCode=code!==undefined,
    readonly body?:unknown,
    readonly retryAfter?:string
  ){super(`Relay request failed (${status})${code?' '+code:''}`);}
}

/** The relay's HTTP 426 CLIENT_UPGRADE_REQUIRED answer: this client is below the support floor. */
export class ClientUpgradeRequiredError extends Error {
  constructor(minimumVersion?:unknown) {
    const minimum=typeof minimumVersion==='string' && /^\d+\.\d+\.\d+$/.test(minimumVersion)?minimumVersion:undefined;
    const upgradeCmd = isHomebrewInstall() ? 'brew upgrade notibuddy' : 'npm install -g notibuddy@latest';
    super(`The NotiBuddy relay no longer supports this client (${CLIENT_VERSION}${minimum?`; the minimum is ${minimum}`:''}). Update with: ${upgradeCmd} — or change notibuddy@${CLIENT_VERSION} to notibuddy@latest in your npx command or MCP configuration.`);
    this.name='ClientUpgradeRequiredError';
  }
}

const CREDENTIALS_ROUTE='/v1/sender/credentials';
/** Refreshes a rotated credential for a bound config; false when the config is unbound. */
export async function recoverRotatedCredentials(config:NotiBuddyConfig,options:CallOptions={}):Promise<boolean> {
  const binding=credentialBinding(config);
  if(!binding)return false;
  return recoverCredentials(config,async()=>{
    try {return await relayJSONOnce(config,CREDENTIALS_ROUTE,{},{...options,maxResponseBytes:8192},binding.signingKey);}
    catch(error) {
      if(error instanceof RelayHTTPError && (error.status===401 || error.status===404))return {status:error.status,body:null};
      throw error;
    }
  });
}

/** One bounded relay call; on 409 CREDENTIAL_ROTATED a bound config refreshes its credential and retries once. */
export async function relayJSON(config:NotiBuddyConfig,route:string,init:RequestInit={},options:RelayCallOptions={},signingKey?:CryptoKey):Promise<{status:number;body:any}> {
  try {return await relayJSONOnce(config,route,init,options,signingKey);}
  catch(error) {
    if(!(error instanceof RelayHTTPError) || error.status!==409 || error.code!=='CREDENTIAL_ROTATED' ||
      route.split('?')[0]===CREDENTIALS_ROUTE || !await recoverRotatedCredentials(config,options))throw error;
    return relayJSONOnce(config,route,init,options,signingKey);
  }
}

/** Bounds headers and response-body consumption with the same caller deadline. */
export async function relayJSONOnce(config:NotiBuddyConfig,route:string,init:RequestInit={},options:RelayCallOptions={},signingKey?:CryptoKey):Promise<{status:number;body:any}> {
  const maxBytes=options.maxResponseBytes ?? 524288;
  if(!Number.isSafeInteger(maxBytes) || maxBytes<1 || maxBytes>524288)throw Error('Invalid relay response limit');
  const remaining=Math.min(15000,(options.deadline ?? Date.now()+15000)-Date.now());
  if(remaining<=0)throw new DeadlineError();
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(new DeadlineError()),remaining);
  const upstream=[options.signal,init.signal].filter((s):s is AbortSignal=>!!s);
  const abort=()=>controller.abort(upstream.find(s=>s.aborted)?.reason ?? new DOMException('Cancelled','AbortError'));
  for(const signal of upstream){signal.addEventListener('abort',abort,{once:true});if(signal.aborted)abort();}
  const signal=controller.signal;
  let reader:ReadableStreamDefaultReader<Uint8Array>|undefined;
  let onAbort:()=>void=()=>{};
  const aborted=new Promise<never>((_,reject)=>{onAbort=()=>reject(signal.reason);signal.addEventListener('abort',onAbort,{once:true});});
  void aborted.catch(()=>{});
  try {
    signal.throwIfAborted();
    const headers=new Headers(init.headers);headers.set('Authorization','Bearer '+config.token);headers.set('Content-Type','application/json');
    if(!headers.has('user-agent'))headers.set('User-Agent',clientUserAgent());
    if(signingKey) {
      const stamp=String(Math.floor(Date.now()/1000)),nonce=randomUUID();
      const url=new URL(normalizeRelay(config.relay)+route),body=typeof init.body==='string'?init.body:'';
      const bodyHash=toHex(await sha256(new TextEncoder().encode(body)));
      // The edge strips /v1 before the account object verifies, so v1 routes sign the stripped path.
      const input=httpSigningInput(config.token,(init.method || 'GET').toUpperCase(),`${url.pathname.replace(/^\/v1(?=\/)/,'')}${url.search}`,stamp,nonce,bodyHash);
      headers.set('X-Sender-Key-ID',config.senderKeyId);headers.set('X-Sender-Timestamp',stamp);headers.set('X-Sender-Nonce',nonce);
      headers.set('X-Sender-Signature',await ecdsaSign(signingKey,input));
    }
    signal.throwIfAborted();
    const response=await Promise.race([fetch(normalizeRelay(config.relay)+route,{...init,headers,signal,redirect:'error'}),aborted]);
    const loadScale=parseLoadScaleHeader(response.headers.get('x-notibuddy-load-scale'));
    if(loadScale!==undefined)options.onLoadScale?.(loadScale);
    if(response.status===204)return {status:204,body:null};
    reader=response.body?.getReader();
    if(Number(response.headers.get('content-length'))>maxBytes)throw Error('Relay response exceeds the size limit');
    const chunks:Uint8Array[]=[];let size=0;
    if(reader)for(;;) {
      const {done,value}=await Promise.race([reader.read(),aborted]);if(done)break;
      size+=value.length;if(size>maxBytes)throw Error('Relay response exceeds the size limit');chunks.push(value);
    }
    const text=Buffer.concat(chunks,size).toString('utf8');
    let body:any=null;
    try{if(text)body=JSON.parse(text);}catch{if(response.ok)throw Error('Relay returned invalid JSON');}
    if(response.status===426 && body?.code==='CLIENT_UPGRADE_REQUIRED')throw new ClientUpgradeRequiredError(body.minimumVersion);
    if(!response.ok)throw new RelayHTTPError(response.status,
      typeof body?.code==='string' && /^[A-Z_]{1,80}$/.exec(body.code)?.[0]===body.code?body.code:undefined,
      body!==null && typeof body==='object' && Object.hasOwn(body,'code'),
      body,
      response.headers.get('retry-after') ?? undefined);
    return {status:response.status,body};
  }finally {
    clearTimeout(timer);signal.removeEventListener('abort',onAbort);
    for(const signal of upstream)signal.removeEventListener('abort',abort);
    if(reader)void reader.cancel().catch(()=>{});
  }
}

export async function pollPause(milliseconds:number,signal?:AbortSignal):Promise<void> {
  signal?.throwIfAborted();
  await new Promise<void>((resolve,reject)=>{
    const stop=()=>{clearTimeout(timer);signal?.removeEventListener('abort',stop);reject(signal?.reason);};
    const timer=setTimeout(()=>{signal?.removeEventListener('abort',stop);resolve();},Math.max(0,milliseconds));
    signal?.addEventListener('abort',stop,{once:true});
  });
}
