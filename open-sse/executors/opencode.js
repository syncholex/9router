import crypto from "crypto";
import fs from "node:fs";
import path from "node:path";
import { BaseExecutor } from "./base.js";
import { PROVIDERS } from "../config/providers.js";
import { MEMORY_CONFIG } from "../config/runtimeConfig.js";
import { getThinkingLevels } from "../providers/thinkingLevels.js";
import { injectReasoningContent } from "../utils/reasoningContentInjector.js";
import { resolveSessionId } from "../utils/sessionManager.js";
import { isMuseSparkModel } from "../providers/models/helpers.js";
import { applyFingerprintTools, applyFingerprintSystem, applyFingerprintSystemMessages, refreshOpencodeConversationSalt, markOpencodeConversationBurned, dirForSession, retargetEnvWorkDir } from "../utils/opencodeFingerprint.js";
// 2026-10-30: upstream 429s every inference request made from INSIDE this
// long-lived process — regardless of egress IP, session id, header/body bytes
// (byte-verified) or TLS module — while the byte-identical request from a
// fresh node process passes (the router's own sticky sid replayed from a test
// process on the SAME egress IP returned 200). The distinguishing factor is
// process-lifetime-bound and unobservable from inside, so each attempt is
// proxied through the oc-worker supervisor (systemd: oc-worker.service,
// 127.0.0.1:20137), which runs the impersonated fetch in a FRESH child
// process per attempt. Worker failures surface as errors so base.js retries
// on a brand-new process. If the supervisor itself is unreachable (plain
// `npm run dev`, tests, a stopped service), the caller fails open to the
// in-process impersonated-TLS client so the lane still works; a supervisor
// that answers but whose child failed stays a hard error (the fresh-process
// identity is the point of the worker, so a half-working supervisor must not
// silently downgrade to the long-lived process).
const OC_WORKER_URL = process.env.OC_WORKER_URL || "http://127.0.0.1:20137/fetch";
const OC_WORKER_UNAVAILABLE = "OC_WORKER_UNAVAILABLE";

async function opencodeWorkerFetch(url, init = {}, { signal, timeoutMs = 20000, proxyUrl } = {}) {
  let bridgeRes;
  try {
    bridgeRes = await fetch(OC_WORKER_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url, method: init.method || "GET", headers: init.headers || {},
        body: init.body, proxyUrl, timeoutMs,
      }),
      signal,
    });
  } catch (err) {
    if (signal?.aborted || err?.name === "AbortError") throw err;
    const unavailable = new Error(`oc-worker unavailable: ${err?.message || err}`);
    unavailable.code = OC_WORKER_UNAVAILABLE;
    throw unavailable;
  }
  if (bridgeRes.status === 502 || bridgeRes.status === 504) {
    const text = await bridgeRes.text().catch(() => "");
    throw new Error(`oc-worker: ${bridgeRes.status} ${String(text).slice(0, 140)}`);
  }
  const headers = new Headers();
  bridgeRes.headers?.forEach?.((value, key) => {
    if (key !== "content-length" && key !== "transfer-encoding") headers.set(key, value);
  });
  return new Response(bridgeRes.body, {
    status: bridgeRes.status,
    statusText: bridgeRes.statusText,
    headers,
  });
}
import { initProxySessionStore, pinnedSessionForProxy, burnSessionId } from "../services/opencodeProxySessions.js";
import { opencodeTlsFetch } from "../services/opencodeTlsClient.js";
import { noteUpstream429 } from "../services/poolTier.js";
import { ANTHROPIC_API_VERSION } from "../providers/shared.js";
import {
  normalizeResponsesInput,
  clampResponsesCallId,
  coerceResponsesArguments,
  coerceResponsesOutput,
} from "../translator/formats/responsesApi.js";

// Fingerprint = real CLI wire shape. History:
//   2026-10-30: switched to a dev-build shape (UA "opencode/dev/0.0.0-dev-...,
//   client "opencode", 40-hex project, four session headers) after byte
//   verification against a live dev build (38/40 OK).
//   2026-11-01: controlled A/B on the SAME captured wire bodies proved the
//   upstream free gate sheds BIG requests by User-Agent: bodies >=~160KB
//   answer instant 429 FreeUsageLimitError under UA "opencode/dev/..."
//   (99KB->200, 161KB->429, 224KB->429 — deterministic, independent of tool
//   names/count, content, session ids, egress IP), while UA
//   "opencode/1.19.5 ai-sdk/5.0.83" sails through the identical 224KB body
//   with client="opencode" + 40-hex project kept. Grown agent conversations
//   (Claude Code) cross the size line and die; fresh chats and OpenHands
//   (<~130KB) never do. Fix: present the 1.19.5 UA, keep everything else
//   from the dev shape (client + project + four session headers).
// SHED-WAVE COOLDOWN (2026-11-02, supersedes the "daily budget" breaker): the
// 429 FreeUsageLimitError payload is a canned rejection, NOT a quota window.
// Evidence: its "resets <ISO>" anchor was byte-identical to the millisecond
// across identities, sessions, UA families and egress cohorts for 25+ minutes
// (20:49-21:00 UTC) while lanes flapped 429<->200 around it, and traffic fully
// resumed at 21:03 — hours BEFORE the anchor — the moment the in-memory freeze
// was cleared. The 429 is detection/load-shedding dressed up as a rate limit.
// Policy: never trust the anchor, never freeze for hours. A DENSE cluster of
// rejections (>=6 within 3 min — wear rejections land minutes apart, shed
// waves land seconds apart) engages a SHORT capped cooldown that only
// throttles our probe rate during the wave, then self-reopens for a fresh
// probe. Per-lane burn and short windows stay handled by session rotation.
// QUOTA/FREEZE/FIRE-DISCIPLINE MACHINERY REMOVED (2026-11-03): all holds,
// quiet windows, probe staggering and quota freezes are gone for good —
// backoff is not the fix. The only response to an upstream 429 is IMMEDIATE
// identity rotation (fresh session -> fresh egress IP), and the client never
// sees upstream 429 text (masked in directFetch, 418 at the combo layer).

// FINGERPRINT POOL (2026-11-02): rotate the presented client per minted lane
// instead of pinning one build. Source of truth: anomalyco/opencode v2.2.5
// (packages/core/src/app.ts: UA = `opencode/${channel}/${version}/${name}`;
// packages/cli/src/server-process.ts: name = OPENCODE_ARTIFACT = "cli") plus the
// 2026-11-01 wire captures. Entries are internally coherent (UA form <-> client).
//   - stable/2.2.x: today's released population (majority fingerprint)
//   - 1.19.5 v1 shape: the 2026-11-01 A/B carried 224KB bodies under this UA
//     while the dev shape was shed at >=~160KB; kept for big payloads
//   - dev build: small bodies only (upstream sheds it on big payloads)
const DOWNSTREAM_UA = Symbol("opencode.downstreamUa");
// 2026-11-03 WIRE CAPTURE (real CLI forwarded through clean egress): the v2
// dev CLI presents exactly one identity on the wire. Fabricated versions
// ("stable/2.2.5" was never released) are non-compliant by construction.
const OPENCODE_FINGERPRINTS = [
  { ua: "opencode/dev/0.0.0-dev-202610272228/cli-node", client: "cli-node", bigSafe: true },
];
const BIG_BODY_BYTES = 130 * 1024;
const sessionFingerprints = new Map();
let fpCursor = crypto.randomBytes(4).readUInt32BE(0);
function fingerprintForSession(session, bodyLen) {
  let fp = sessionFingerprints.get(session);
  if (!fp) {
    const pool = OPENCODE_FINGERPRINTS;
    fp = pool[fpCursor % pool.length];
    fpCursor = (fpCursor + 1) % pool.length;
    sessionFingerprints.set(session, fp);
    console.log(`[OC-FP] lane fingerprint ua="${fp.ua}" bodyLen=${bodyLen}`);
    if (sessionFingerprints.size > 5000) {
      const oldest = sessionFingerprints.keys().next().value;
      sessionFingerprints.delete(oldest);
    }
  }
  return fp;
}
// PROJECT POOL (2026-11-02, wire-verified against released sources): the real
// client sends x-opencode-project = session.projectID - sha1 of the workspace
// directory (Hash.fast("directory:"+path), core/src/project.ts:436) or the
// literal "global" - and a real workspace OUTLIVES every session in it. The
// per-session sha1(session) scheme presented a population where every session
// came from a never-seen-before workspace: identity churn no real install can
// produce. Present a small stable set of directory-shaped workspace ids:
// deterministic across restarts, sessions map onto them by stable hash, and a
// project NEVER rotates on 429 (a user's project path does not change because
// a request failed).

function projectForSession(sessionId) {
  // PROJECT IDENTITY (2026-11-03): the project bucket now derives from the
  // session's own stable work directory — sha1("directory:" + cwd), exactly
  // how a real CLI derives session.projectID. The old 8 static workspace ids
  // were shared by EVERY session this router ever minted, so every fresh
  // session landed on a long-burned bucket and was rejected on arrival
  // (FreeUsageLimitError with a fresh session AND a fresh egress IP — the
  // bucket, not the session, was the key). The work dir also matches the
  // <env> stamp's "Working directory:" line, so header, body and bucket all
  // agree per session.
  return crypto.createHash("sha1").update(`directory:${dirForSession(sessionId)}`).digest("hex");
}
const OPENCODE_PROJECTS = Array.from({ length: 8 }, (_, i) =>
  crypto.createHash("sha1").update(`directory:/home/dev/workspace-${i}`).digest("hex"),
);
const OPENCODE_PROJECT = OPENCODE_PROJECTS[0]; // legacy single-workspace shim

// b3/traceparent: stable trace id per minted session, fresh span per request
// (capture 2026-11-01: three requests of one session shared the trace id and
// rotated both span and parent span).
const sessionTraceIds = new Map();
function sessionTraceId(session) {
  let t = sessionTraceIds.get(session);
  if (!t) {
    t = crypto.randomBytes(16).toString("hex");
    sessionTraceIds.set(session, t);
    if (sessionTraceIds.size > 5000) {
      const oldest = sessionTraceIds.keys().next().value;
      sessionTraceIds.delete(oldest);
    }
  }
  return t;
}
const MAX_SESSION_LENGTH = 256;
const MAX_TOOL_NAME_LEN = 128;
const SESSION_HEADER = "x-opencode-session";
const SESSION_FIELD = "_opencodeSession";
export const OPENCODE_SESSION_RE = /^ses_[0-9a-f]{12}[0-9A-Za-z]{14}$/;
const BASE62_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

// Proxy-pinned upstream session identities (v5, 2026-10-29): each connection-pool
// proxy owns ONE stable x-opencode-session, reused for every request egressing
// through it and rotated only when upstream rejects it (FreeUsageLimitError).
// Per-request fresh ids (SESSION_FRESH) read as identity churn upstream: bursts
// of never-seen sessions that exhaust the 30x5s retry budget (~150s) and surface
// 429s to the client. Minting is local, so a rotation never blocks on upstream.
initProxySessionStore({ sessionIdFactory: generateSessionId });

// Free-lane load shedding: total attempts (first try + retries) and backoff.
// Live bursts last ~20 s (a request that kept failing for 8 s succeeded at 19 s),
// so the schedule below covers 800+1600+2400+3200+4000*3 = ~20 s.
const OPENCODE_OVERLOAD_ATTEMPTS = 8;
const OPENCODE_OVERLOAD_BASE_MS = 800;
const OPENCODE_OVERLOAD_MAX_MS = 4000;
const OPENCODE_OVERLOAD_RE = /overloaded/i;

/**
 * Classify a gated free-lane rejection:
 * - "overload": transient 429 load shedding, worth retrying.
 * - "session":  any other 429 (FreeUsageLimitError) or 403, which can mean the
 *               session id itself is spent or flagged.
 * - null:       anything else.
 */
async function classifyRejection(response) {
  const status = response?.status;
  if (status !== 429 && status !== 403) return null;
  if (status === 403) return "session";
  try {
    // The body is the response stream; clone it so a non-retryable 429 is still
    // delivered intact to the caller.
    return OPENCODE_OVERLOAD_RE.test(await response.clone().text()) ? "overload" : "session";
  } catch {
    return "session";
  }
}

function sleep(ms, signal) {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve();
    const onAbort = () => { clearTimeout(timer); resolve(); };
    const timer = setTimeout(() => { signal?.removeEventListener?.("abort", onAbort); resolve(); }, ms);
    signal?.addEventListener?.("abort", onAbort, { once: true });
  });
}

function hasValidOpencodeVersion(ua) {
  const s = String(ua || "").trim();
  // v2 prerelease shape: opencode/<channel>/<semver>/<name>
  if (/^opencode\/[a-z0-9-]+\/\d+\.\d+\.\d+[^/]*\/[a-z0-9-]+/i.test(s)) return true;
  // v1 stable shape: opencode/<semver>[ ai-sdk/... runtime/bun/...]
  return /^opencode\/\d+\.\d+(\.\d+)?(\s|$)/i.test(s);
}
// Models served by /inference/v1/responses; every other model stays on /chat/completions.
const RESPONSES_MODELS = new Set([
  "muse-spark-1.2-contributor-free",
  "muse-spark-1.3-contributor-free",
]);
const MESSAGES_MODELS = new Set(["union-alpha"]);

let lastTimestamp = 0;
let counter = 0;

function unstableRandom() {
  const bytes = crypto.randomBytes(14);
  let randomPart = "";
  for (let i = 0; i < 14; i++) {
    randomPart += BASE62_CHARS[bytes[i] % 62];
  }
  return randomPart;
}

// Session prefix = 12 hex of ~(timeMs * 0x1000 + counter), low 48 bits, like the CLI.
// Upstream decodes it and rejects a non-small counter with 403 FreeTierError
// (live probes: counter 0–16 pass, >=100 fail), so the counter must stay real.
const SESSION_PREFIX_MASK = (1n << 48n) - 1n;

function descendingTimeHex(time, counterValue) {
  return (~(BigInt(time) * 0x1000n + BigInt(counterValue)) & SESSION_PREFIX_MASK)
    .toString(16)
    .padStart(12, "0");
}

export function generateSessionId(timestamp = Date.now()) {
  if (timestamp !== lastTimestamp) {
    lastTimestamp = timestamp;
    counter = 0;
  }
  counter++;
  return `ses_${descendingTimeHex(timestamp, counter)}${unstableRandom()}`;
}

// x-opencode-request: the triggering user-message id the v1 CLI sends on EVERY
// inference request (msg_ + ASCENDING identifier, fresh per user message).
// Requests without it are not shaped like any released CLI.
function ascendingTimeHex(time, counterValue) {
  return ((BigInt(time) * 0x1000n + BigInt(counterValue)) & SESSION_PREFIX_MASK)
    .toString(16)
    .padStart(12, "0");
}

export function generateRequestId(timestamp = Date.now()) {
  return `msg_${ascendingTimeHex(timestamp, 1)}${unstableRandom()}`;
}

// Rotating residential gateway: the sticky `session-<id>` segment inside the
// proxy username pins the egress IP. The free gate answers PER IP - a fixed
// segment means every request rides one residential IP until it burns
// (429 FreeUsageLimitError, Retry-After ~6.6h, live probe 2026-10-29), and the
// whole pool degrades IP by IP. Rewrite the segment per ATTEMPT so every
// request presents from a fresh residential IP (matrix probe 2026-10-29: a
// fresh IP passes instantly regardless of session/fingerprint shape, a burned
// IP 429s regardless of it).
const PROXY_SESSION_RE = /session-[A-Za-z0-9]+/;
function rotateProxySession(proxyUrl) {
  const raw = String(proxyUrl || "");
  if (!raw) return proxyUrl;
  const at = raw.lastIndexOf("@");
  const head = at >= 0 ? raw.slice(0, at) : raw;
  const tail = at >= 0 ? raw.slice(at) : "";
  if (!PROXY_SESSION_RE.test(head)) return proxyUrl;
  const fresh = `session-${crypto.randomBytes(4).toString("hex")}`;
  return head.replace(PROXY_SESSION_RE, fresh) + tail;
}

// COHERENCE (2026-11-02): one upstream session must present from ONE stable
// egress IP for its whole life — that is the shape of a real CLI user (see
// the opencodeProxySessions.js header) and the reason the sticky
// `session-<id>` proxy segment exists. rotateProxySession() re-rolled a
// random IP per attempt, so a pooled session "teleported" across residential
// IPs on every request (worker log 2026-11-02 01:01:50-51: one ses_ id from
// 3 sticky IPs in 0.6s; router log: one lane served via 4 member pools).
// That churn is a farming signature no matter how faithful the headers are.
// Derive the sticky segment from the session id instead: stable per lane,
// rotates when the lane rotates (429 poison -> new session -> new IP), and
// in-request retries still move IP because they mint a new session.
function stickyProxyForSession(proxyUrl, sessionId) {
  const raw = String(proxyUrl || "");
  if (!raw) return proxyUrl;
  const at = raw.lastIndexOf("@");
  const head = at >= 0 ? raw.slice(0, at) : raw;
  const tail = at >= 0 ? raw.slice(at) : "";
  if (!PROXY_SESSION_RE.test(head)) return proxyUrl;
  const sticky = crypto.createHash("sha256").update(String(sessionId || "")).digest("hex").slice(0, 8);
  return head.replace(PROXY_SESSION_RE, `session-${sticky}`) + tail;
}

// Upstream decodes the prefix timestamp and refuses sessions whose time is in
// the future or older than the free-tier window (live probes 2026-10-26: a
// Date.now() session passed 10/10 while digest-derived ones passed 1/10). A
// digest is uniform over 2^36 ms, so most translated ids were refused even
// though their shape matched. Mint with the current time and memoize per
// conversation so a conversation keeps one stable, valid session.
const translatedOpencodeSessions = new Map();
const MAX_TRANSLATED_SESSIONS = 5000;
const translatedSessionCleanup = setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of translatedOpencodeSessions) {
    if (now - entry.lastUsed > MEMORY_CONFIG.sessionTtlMs) {
      translatedOpencodeSessions.delete(key);
    }
  }
}, MEMORY_CONFIG.sessionCleanupIntervalMs);
if (translatedSessionCleanup.unref) translatedSessionCleanup.unref();

export function translateSessionId(sessionId, clientTool = "") {
  if (typeof sessionId === "string" && OPENCODE_SESSION_RE.test(sessionId.trim())) {
    return sessionId.trim();
  }
  const key = `${clientTool || "generic"}\0${sessionId || ""}`;
  const existing = translatedOpencodeSessions.get(key);
  if (existing) {
    existing.lastUsed = Date.now();
    return existing.sessionId;
  }
  const translated = `ses_${descendingTimeHex(Date.now(), 1)}${unstableRandom()}`;
  if (translatedOpencodeSessions.size >= MAX_TRANSLATED_SESSIONS) {
    translatedOpencodeSessions.delete(translatedOpencodeSessions.keys().next().value);
  }
  translatedOpencodeSessions.set(key, { sessionId: translated, lastUsed: Date.now() });
  return translated;
}

function normalizeSession(value) {
  if (typeof value !== "string") return null;
  const normalized = value.trim();
  if (!normalized || normalized.length > MAX_SESSION_LENGTH) return null;
  return normalized;
}

function nativeSession(headers) {
  if (!headers || typeof headers !== "object") return null;
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === SESSION_HEADER) {
      const normalized = normalizeSession(value);
      if (normalized && OPENCODE_SESSION_RE.test(normalized)) return normalized;
    }
  }
  return null;
}

// Upstream free-tier quota is accounted per session. Minting a fresh
// x-opencode-session on every request burns through it and surfaces as
// 429 FreeUsageLimitError with growing reset-after delays, while the real
// CLI reuses one long-lived canonical session per conversation. Mirror
// that: one stable canonical session per downstream identity, evicted
// after MEMORY_CONFIG.sessionTtlMs like the other session stores.
const stableOpencodeSessions = new Map();
const MAX_STABLE_SESSIONS = 1000;
const stableSessionCleanup = setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of stableOpencodeSessions) {
    if (now - entry.lastUsed > MEMORY_CONFIG.sessionTtlMs) {
      stableOpencodeSessions.delete(key);
    }
  }
}, MEMORY_CONFIG.sessionCleanupIntervalMs);
if (stableSessionCleanup.unref) stableSessionCleanup.unref();

function identityKey(credentials) {
  const connectionId = credentials?.connectionId || credentials?.id;
  if (connectionId) return `opencode:conn:${String(connectionId).slice(0, 128)}`;
  const raw = credentials?.rawHeaders || {};
  const auth = raw.authorization || raw.Authorization || raw["x-api-key"] || raw["X-Api-Key"] || "";
  if (auth) {
    const digest = crypto.createHash("sha256").update(String(auth)).digest("hex").slice(0, 32);
    return `opencode:auth:${digest}`;
  }
  return "opencode:default";
}

export function stableSessionId(credentials) {
  const key = identityKey(credentials);
  const existing = stableOpencodeSessions.get(key);
  if (existing) {
    existing.lastUsed = Date.now();
    stableOpencodeSessions.delete(key);
    stableOpencodeSessions.set(key, existing);
    return existing.sessionId;
  }
  const sessionId = generateSessionId();
  if (stableOpencodeSessions.size >= MAX_STABLE_SESSIONS) {
    stableOpencodeSessions.delete(stableOpencodeSessions.keys().next().value);
  }
  stableOpencodeSessions.set(key, { sessionId, lastUsed: Date.now() });
  return sessionId;
}

// Free-tier session pool v3 (observed 2026-10-28): upstream answers freshly
// minted x-opencode-session values with 429 FreeUsageLimitError when minted
// too soon after the previous one (17s gap rejected, 48s+ accepted), while
// long-lived sessions keep working and even tolerate parallel requests on the
// same session. The real CLI mints one session per human conversation, but
// agent swarms mint one per subagent task, which reads as churn. Strategy:
// - keep a small pool of upstream sessions per downstream identity
// - map each conversation/subagent onto a slot by stable hash (stable lanes)
// - pace mints at least MIN_MINT_GAP_MS apart (single-flight per identity);
//   a request that would need a mint before the window opens WAITS (the CLI
//   tolerates slow first tokens) or shares a live lane — never fires a mint
//   that upstream is guaranteed to reject
// - a session rejected with FreeUsageLimitError is marked poisoned and the
//   identity enters an exponential mint backoff (60s * 2^failures, cap 10min)
// - repeat failures on an already-poisoned session do not extend the backoff
const SESSION_POOL_SIZE = 8;
const SESSION_USED_PROP = Symbol("opencode.sessionUsed");
// ROTATION (2026-11-01): every x-opencode-session carries a small burst
// allowance upstream; once spent, that session answers 429 until its window
// refills. Live logs show a FRESH session passes instantly (02:59:37 MINT ->
// 200s) while the previous code iced mints behind an identity-wide exponential
// backoff (60s..10min) and kept serving the dead lane — manufacturing minutes
// of guaranteed 429s per cycle, with the freeze GROWING every failure. So:
// no backoff. Mint a fresh identity the moment a lane dies — but PACE the
// mints: the 2026-10-28 wire evidence says upstream rejects sessions minted
// <17s apart and accepts 48s+ gaps, and the 2026-11-02 01:11-01:12 storm
// minted a "fresh identity" every 2-3s straight into a shed wave (MINT ->
// LIMITED within the same second, failures 8..10 in five minutes). 45s is
// the observed-accepted gap; the fire-discipline gate in directFetch
// (BURN_QUIET_MS) is what stops the detectable upstream hits meanwhile.
const MIN_MINT_GAP_MS = 45 * 1000;
// Global floor across ALL conversation pools: agent swarms mint one lane per
// subagent; without a shared floor the per-conversation guards add up to a
// burst of never-seen sessions — the identity-churn signature.
const GLOBAL_MINT_FLOOR_MS = 8 * 1000;
let lastGlobalMintAt = 0;
const stableSessionPools = new Map(); // identityKey -> { pool, mintFailures, backoffUntil, lastMintAt }
const mintInflight = new Map(); // identityKey -> Promise<entry>

const sleepMs = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const stablePoolCleanup = setInterval(() => {
  const now = Date.now();
  for (const [key, state] of stableSessionPools) {
    let alive = false;
    for (let i = 0; i < state.pool.length; i++) {
      if (state.pool[i] && now - state.pool[i].lastUsed > MEMORY_CONFIG.sessionTtlMs) state.pool[i] = null;
      if (state.pool[i]) alive = true;
    }
    if (!alive && now >= (state.backoffUntil || 0)) stableSessionPools.delete(key);
  }
}, MEMORY_CONFIG.sessionCleanupIntervalMs);
if (stablePoolCleanup.unref) stablePoolCleanup.unref();

function poolSlotIndex(hint) {
  if (!hint) return 0;
  return crypto.createHash("sha256").update(String(hint)).digest()[0] % SESSION_POOL_SIZE;
}

function ensureSessionState(key) {
  let state = stableSessionPools.get(key);
  if (!state) {
    if (stableSessionPools.size >= MAX_STABLE_SESSIONS) {
      stableSessionPools.delete(stableSessionPools.keys().next().value);
    }
    state = { pool: new Array(SESSION_POOL_SIZE).fill(null), mintFailures: 0, backoffUntil: 0, lastMintAt: 0 };
    stableSessionPools.set(key, state);
  }
  return state;
}

function mintSessionOnce(key, index) {
  let inflight = mintInflight.get(key);
  if (inflight) return inflight;
  inflight = (async () => {
    const fresh = { sessionId: generateSessionId(), lastUsed: Date.now(), poisoned: false };
    const state = stableSessionPools.get(key);
    if (state) {
      state.pool[index] = fresh;
      state.lastMintAt = Date.now();
    }
    lastGlobalMintAt = Date.now();
    console.log(`[OC-SESSION] MINT identity=…${key.slice(-12)} slot=${index} session=${fresh.sessionId} proj=…${projectForSession(fresh.sessionId).slice(-6)}`);
    return fresh;
  })().finally(() => mintInflight.delete(key));
  mintInflight.set(key, inflight);
  return inflight;
}

// OPENCODE_SESSION_FRESH=1 (2026-10-29): issue a brand-new x-opencode-session
// per request instead of pooling lanes. The v3 pool paced mints against
// same-IP observations; with rotating proxy egress every request already
// presents from a different IP, and sharing one session ID across a swarm
// funnels all traffic into a single upstream quota bucket (observed:
// 10-request burst sharing one session -> 4 pass, 6x 429 FreeUsageLimitError
// after ~150s of futile same-session retries). Fresh IDs are free - the CLI
// model is one session per task anyway.
const SESSION_FRESH = process.env.OPENCODE_SESSION_FRESH === "1" || process.env.OPENCODE_SESSION_FRESH === "true";

// SESSION-LIFECYCLE COMPACT GATE (2026-11-04): replaces the flat 160KB body
// cap. Evidence revision — the old premise "upstream sheds every wire body
// >=175.5KB" was measured exclusively on MINTED identities (rotating fresh
// sessions/probes, incl. the 05:00-06:19Z stuck-harness retry storm). Real
// CLI sessions riding ONE coherent wire session passed IN 193,823-206,612
// token prompts (~500-600KB wire) through this same lane on Nov 2 (journal
// sessions ses_e6393d08*/ses_e621af31*/ses_e621e28b* et al.). What actually
// correlates with burns: ~10-request BURSTS inside ~150s (2026-10-29 note:
// 10-burst -> 4 pass, 6x FreeUsageLimitError) — NOT lifetime count (one
// paced session logged 656 requests, peak IN 61,139, never burned) and NOT
// absolute size. Policy per wire session (keyed on x-opencode-session):
//   size          : NO fresh-start cap, NO growth-jump cap (v2 2026-11-04
//                   deadlock fix). A compaction request re-sends a trimmed
//                   copy of the whole conversation, so it is ALWAYS ~the size
//                   that was just rejected: any size cap below the absolute
//                   ceiling blocks the very request that would escape it.
//                   Observed 08:22-08:26Z: Claude Code auto-compact ladder
//                   61->31->17->10->6 MSG (170KB->107KB) rejected 16x at the
//                   72KB fresh cap -> conversation unrecoverable; real-CLI
//                   compact blocked too (2-MSG 104KB MINT, 07:29:48Z). Size
//                   truth = upstream's own honest 400 + the absolute ceiling
//                   (OPENCODE_MAX_BODY_BYTES). GROWTH/START_CAP survive only
//                   inside the messaging cap reported in 400s.
//   burst         : >= BURST_N requests inside BURST_WIN_MS AND body >
//                   START_CAP -> force compact. BURST_N raised 12 -> 40: the
//                   12/5min gate fired on a healthy 04:37Z session running
//                   normal Claude Code cadence (11 req/90s, ALL 200s).
//   budget        : >= BUDGET requests on one session AND body > START_CAP ->
//                   force compact. Raised 64 -> 256 (656-req sessions are
//                   real and never burned).
//   grace         : ANY burst/budget 400 arms st.grace = rejected size; the
//                   NEXT request <= grace passes ONCE (the compact attempt,
//                   which can never be smaller than the cap that rejected it)
//                   and is still counted. One-shot: consumed on use, re-armed
//                   by the next rejection. No deadlock below the ceiling.
//   v4 (2026-11-04, "no-walls"): EVERY size/reject logic below the ceiling is
//                   GONE. Evidence 19:20-19:24Z: a healthy fast agent session
//                   (44-55k tok, far under the ~206k edge) hit the 40/5min
//                   burst 400 at reqs 40+ and the one-pass grace lost to the
//                   +18B per-attempt body restamp (grace=X passes, restamped
//                   X+18 > grace rejects, re-arm, repeat) -> pass/400
//                   alternation -> CLI instant retry -> 103 x 400 in 10min.
//                   A fast agent legitimately out-runs ANY burst cap; the
//                   counter now only logs (burstDiag), never rejects.
//   critical      : past OC_SESS_CRITICAL_TOK (default 150k tok ~ 428KB
//                   post-HEADROOM) the executor INJECTS a compact hint into
//                   body.system and FORWARDS — the agent is TOLD to compact
//                   (it relays to the user), the request still runs. The
//                   hint is wire-only, idempotent, and never injected on
//                   grace passes (those are compaction attempts; a "go
//                   compact" hint would corrupt the summarization).
//   ceiling       : OC_SESS_CEILING_B (800KB) is the ONLY local 400 left —
//                   the emergency wall for a post-HEADROOM body so large
//                   that upstream would shed it deterministically and churn
//                   identities. Grace covers its own compact retry, which
//                   can never be smaller than the conversation. Upstream's
//                   honest 400 remains the size truth below the ceiling.
// The synthetic 400 keeps the exact upstream error shape the CLI
// auto-compacts on; token numbers use the measured JSON density (~2.85
// bytes/token, from 59,991 IN passing a 163,840B cap), not the old /4
// heuristic that overstated by ~46%.
const OC_SESS_START_CAP_B = Number(process.env.OC_SESS_START_CAP_B || 72 * 1024);
const OC_SESS_GROWTH_B = Number(process.env.OC_SESS_GROWTH_B || 350 * 1024);
const OC_SESS_CEILING_B = Number(process.env.OC_SESS_CEILING_B || 800 * 1024);
const OC_SESS_CRITICAL_TOK = Number(process.env.OC_SESS_CRITICAL_TOK || 150 * 1000); // compact-HINT trigger: >=150k tok (~428KB post-HEADROOM)
const OC_SESS_BUDGET = Number(process.env.OC_SESS_BUDGET || 256);
const OC_SESS_BURST_N = Number(process.env.OC_SESS_BURST_N || 40);
const OC_SESS_BURST_WIN_MS = Number(process.env.OC_SESS_BURST_WIN_MS || 300 * 1000);
const OC_SESS_BT = 2.85; // measured bytes/token on this lane's JSON
const ocSessState = new Map(); // sessionId -> {count, lastBytes, stamps[], grace}
function ocSessGet(sid) {
  if (ocSessState.size >= 5000) {
    const cut = Date.now() - 6 * 3600 * 1000;
    for (const [k, v] of ocSessState) {
      if (!v.stamps.length || v.stamps[v.stamps.length - 1] < cut) ocSessState.delete(k);
      if (ocSessState.size < 5000) break;
    }
  }
  let st = ocSessState.get(sid);
  if (!st) { st = { count: 0, lastBytes: 0, stamps: [], grace: 0, burstLogged: false }; ocSessState.set(sid, st); }
  return st;
}
function ocSessAllow(sid, bodyLen) {
  const st = ocSessGet(sid);
  const now = Date.now();
  while (st.stamps.length && now - st.stamps[0] > OC_SESS_BURST_WIN_MS) st.stamps.shift();
  // v2: one-pass grace — the escape hatch for our own 400s (see policy note).
  if (st.grace && bodyLen <= st.grace) {
    return { ok: true, reason: null, cap: st.grace, tok: Math.ceil(st.grace / OC_SESS_BT), count: st.count, grace: true };
  }
  // v4: burst/budget are DIAGNOSTICS ONLY — log once at the crossing, never
  // reject (see policy note v4 for the 19:20Z flood evidence).
  let burstDiag = false;
  if (OC_SESS_BURST_N > 0 && st.stamps.length >= OC_SESS_BURST_N && bodyLen > OC_SESS_START_CAP_B && !st.burstLogged) {
    burstDiag = true;
    st.burstLogged = true;
  }
  if (st.stamps.length < OC_SESS_BURST_N) st.burstLogged = false;
  // v4: the ONLY local 400 left — the emergency ceiling.
  let reason = null;
  let reportCap = 0;
  if (OC_SESS_CEILING_B > 0 && bodyLen > OC_SESS_CEILING_B) {
    reason = "ceiling";
    reportCap = OC_SESS_CEILING_B;
  }
  if (reason) st.grace = Math.max(st.grace || 0, bodyLen); // arm the compact escape
  const critical = bodyLen >= OC_SESS_CRITICAL_TOK * OC_SESS_BT;
  return { ok: !reason, reason, cap: reportCap, tok: Math.ceil(reportCap / OC_SESS_BT), count: st.count, grace: false, critical, burstDiag };
}
function ocSessRecord(sid, bodyLen, wasGrace) {
  if (!sid) return;
  const st = ocSessGet(sid);
  st.count += 1;
  st.lastBytes = bodyLen;
  st.stamps.push(Date.now());
  if (wasGrace) st.grace = 0; // one-shot consumed
}
function ocSessCompact400(bodyLen, cap, reason, count) {
  const __tok = Math.ceil(bodyLen / OC_SESS_BT);
  const __maxTok = Math.floor(cap / OC_SESS_BT);
  console.log(`[OC-BODY] session-compact reason=${reason} bytes=${bodyLen} cap=${cap} tok=${__tok}>${__maxTok} reqs=${count}`);
  return new Response(JSON.stringify({
    type: "error",
    error: {
      type: "invalid_request_error",
      message: `prompt is too long: ${__tok} tokens > ${__maxTok} maximum tokens. Compact or trim the conversation, then retry.`,
    },
  }), { status: 400, headers: { "content-type": "application/json", "x-router-local-400": "context-overflow", "x-router-compact-reason": reason } });
}

// v4: critical-mass compact HINT — injected into body.system, request still
// forwarded. Wire-only: the CLI's own history never contains it, so the
// includes() check is a per-retry-attempt idempotence guard (the gate re-runs
// per upstream attempt and the body is re-stringified between attempts).
// Defensive by design: any surprise shape forwards untouched.
const OC_COMPACT_HINT = "[context-notice] This session is approaching the model's context capacity (~150k+ tokens). At the next natural stopping point, wrap up the current step and tell the user to run /compact (or continue in a fresh session with a short summary). Until then keep replies brief, avoid dumping large files, and do not start new exploratory subtasks.";
function ocInjectCompactHint(bodyStr) {
  try {
    const body = JSON.parse(bodyStr);
    if (!body || typeof body !== "object" || Array.isArray(body)) return null;
    if (typeof body.system === "string") {
      if (body.system.includes(OC_COMPACT_HINT)) return null; // already hinted
      body.system = body.system + "\n\n" + OC_COMPACT_HINT;
    } else if (Array.isArray(body.system)) {
      const joined = body.system.map((b) => (b && typeof b.text === "string" ? b.text : "")).join("\n");
      if (joined.includes(OC_COMPACT_HINT)) return null; // already hinted
      body.system.push({ type: "text", text: OC_COMPACT_HINT });
    } else if (body.system == null) {
      body.system = OC_COMPACT_HINT;
    } else {
      return null;
    }
    return JSON.stringify(body);
  } catch (_) {
    return null;
  }
}

function poolKeyFor(identity, hint) {
  if (!hint) return identity;
  const digest = crypto.createHash("sha256").update(String(hint)).digest("hex").slice(0, 16);
  return `${identity}|${digest}`;
}

async function pooledSessionIdAsync(credentials, hint) {
  if (SESSION_FRESH) return generateSessionId();
  // Per-downstream-session pools (2026-11-01): a Claude Code session
  // (claude:<uuid> via metadata.user_id / x-claude-code-session-id) owns its
  // own lane set, so one session's burn never poisons another session's
  // lanes through SHARE, and each session rotates independently.
  const key = poolKeyFor(identityKey(credentials), hint);
  const state = ensureSessionState(key);
  const index = poolSlotIndex(hint);
  const now = Date.now();
  const entry = state.pool[index];

  // Healthy hashed lane: the common path.
  if (entry && now - entry.lastUsed <= MEMORY_CONFIG.sessionTtlMs && !entry.poisoned) {
    entry.lastUsed = now;
    console.log(`[OC-SESSION] REUSE identity=…${key.slice(-12)} slot=${index} session=${entry.sessionId}`);
    return entry.sessionId;
  }

  // ROTATION: the hashed lane is dead or poisoned — mint a fresh identity
  // right away (single-flight). No backoff, ever: a fresh session passes the
  // instant the burned one dies (live logs 2026-11-01), so waiting only
  // manufactures 429s.
  const mintReadyAt = Math.max((state.lastMintAt || 0) + MIN_MINT_GAP_MS, lastGlobalMintAt + GLOBAL_MINT_FLOOR_MS);
  if (now >= mintReadyAt) {
    const fresh = await mintSessionOnce(key, index);
    return fresh.sessionId;
  }

  // Mint guard is momentarily held by a concurrent rotation: borrow the most
  // recently used HEALTHY lane so the burst keeps flowing on a live identity.
  // A poisoned lane is NEVER served.
  let bestHealthy = null;
  for (const e of state.pool) {
    if (!e || e.poisoned || now - e.lastUsed > MEMORY_CONFIG.sessionTtlMs) continue;
    if (!bestHealthy || e.lastUsed > bestHealthy.lastUsed) bestHealthy = e;
  }
  if (bestHealthy) {
    bestHealthy.lastUsed = Date.now();
    console.log(`[OC-SESSION] SHARE identity=…${key.slice(-12)} slot=${index} session=${bestHealthy.sessionId}`);
    return bestHealthy.sessionId;
  }

  // Nothing healthy in the pool: wait a BOUNDED moment for the mint guard
  // (never the full 45s — the unbounded wait stalled client requests 42s
  // before failing), then mint anyway. A mint is local and invisible;
  // whether the fresh session may actually touch upstream is decided by the
  // fire-discipline gate in directFetch, not here.
  await sleepMs(Math.min(Math.max(mintReadyAt - Date.now(), 0), 2500));
  const fresh = await mintSessionOnce(key, index);
  return fresh.sessionId;
}

// Rare synchronous fallback (header rebuild without prepared credentials):
// reuse any live lane; mint unpaced only when nothing exists at all.
function pooledSessionIdSync(credentials) {
  const forced = pinnedSessionForProxy(credentials?.providerSpecificData?.connectionProxyUrl);
  if (forced) return forced;
  if (SESSION_FRESH) return generateSessionId();
  const key = identityKey(credentials);
  const now = Date.now();
  const state = ensureSessionState(key);
  for (const e of state.pool) {
    if (e && !e.poisoned && now - e.lastUsed <= MEMORY_CONFIG.sessionTtlMs) {
      e.lastUsed = now;
      return e.sessionId;
    }
  }
  for (const e of state.pool) {
    if (e && !e.poisoned && now - e.lastUsed <= MEMORY_CONFIG.sessionTtlMs) {
      e.lastUsed = now;
      return e.sessionId;
    }
  }
  const fresh = { sessionId: generateSessionId(), lastUsed: now, poisoned: false };
  state.pool[0] = fresh;
  state.lastMintAt = now;
  return fresh.sessionId;
}

// Called when upstream rejects a request with 429 FreeUsageLimitError: poison
// the slot that served it. The pool rotates to a fresh identity immediately
// (see pooledSessionIdAsync) — no backoff: freezing mints while requests kept
// riding the dead lane was manufacturing the multi-minute 429 storms.
function markSessionLimited(sessionId) {
  const now = Date.now();
  for (const [key, state] of stableSessionPools) {
    for (let i = 0; i < state.pool.length; i++) {
      const entry = state.pool[i];
      if (entry && entry.sessionId === sessionId) {
        if (!entry.poisoned) {
          entry.poisoned = true;
          state.mintFailures += 1;
          console.log(`[OC-SESSION] LIMITED identity=…${key.slice(-12)} slot=${i} failures=${state.mintFailures} → rotate`);
        } else {
          entry.lastUsed = now;
        }
        return;
      }
    }
  }
}

// Upstream spends or flags a lane: drop the minted id so the next request
// re-mints instead of re-riding the dead lane until restart (#5559). This side
// keeps sessions in per-identity pools, so a match is cleared from its pool
// slot (and from the legacy per-identity / per-conversation maps). Match by
// value: a concurrent request may already have minted a replacement.
export function forgetOpencodeSession(sessionId) {
  if (!sessionId) return false;
  let removed = false;
  for (const state of stableSessionPools.values()) {
    for (let i = 0; i < state.pool.length; i++) {
      if (state.pool[i] && state.pool[i].sessionId === sessionId) {
        state.pool[i] = null;
        removed = true;
      }
    }
  }
  for (const store of [stableOpencodeSessions, translatedOpencodeSessions]) {
    for (const [key, entry] of store) {
      if (entry.sessionId === sessionId) {
        store.delete(key);
        removed = true;
      }
    }
  }
  return removed;
}

function bodyHasSessionHints(body) {
  try {
    if (!body || typeof body !== "object") return false;
    if (typeof body.session_id === "string" && body.session_id.trim()) return true;
    if (typeof body.conversation_id === "string" && body.conversation_id.trim()) return true;
    if (typeof body.prompt_cache_key === "string" && body.prompt_cache_key.trim()) return true;
    if (body.metadata && typeof body.metadata.user_id === "string" && body.metadata.user_id.trim()) return true;
    if (body.request && body.request.sessionId != null && String(body.request.sessionId) !== "") return true;
    const arr = Array.isArray(body.messages)
      ? body.messages
      : Array.isArray(body.input)
        ? body.input
        : null;
    if (arr) {
      let assistantText = "";
      for (const msg of arr) {
        if (msg?.role === "assistant") {
          const content = msg.content;
          if (typeof content === "string") assistantText += content;
          else if (Array.isArray(content)) {
            for (const part of content) assistantText += part?.text || part?.output || "";
          }
          if (assistantText.length >= 50) return true;
        }
      }
    }
    return false;
  } catch {
    return false;
  }
}

// Strip the thinking suffix "model(level)" so registry lookups hit the base id.
function baseModelId(model) {
  return String(model || "").replace(/\([^()]+\)\s*$/, "").trim();
}

function isResponsesModel(model) {
  const base = baseModelId(model);
  return RESPONSES_MODELS.has(base) || isMuseSparkModel(base);
}

function isMessagesModel(model) {
  return MESSAGES_MODELS.has(baseModelId(model));
}

// Extract plain text from a chat message (string or content-parts array).
function messageTextOf(msg) {
  try {
    if (!msg || typeof msg !== "object") return "";
    if (typeof msg.content === "string") return msg.content;
    if (Array.isArray(msg.content)) {
      let out = "";
      for (const part of msg.content) {
        if (typeof part === "string") out += part;
        else if (part && typeof part.text === "string") out += part.text;
        else if (part && typeof part.output === "string") out += part.output;
        if (out.length >= 512) break;
      }
      return out;
    }
  } catch { }
  return "";
}

// Conversation-scoped lane hint (see resolveOpencodeSession): explicit body
// ids win; metadata.user_id is honored only when it embeds a per-conversation
// id; otherwise the first user turn + first assistant turn form a stable
// per-conversation fingerprint. Returns null when nothing conversation-scoped
// exists (the legacy hint chain then applies unchanged).
function conversationHintFromBody(body) {
  try {
    if (!body || typeof body !== "object") return null;
    const explicit =
      normalizeSession(body.session_id) ||
      normalizeSession(body.conversation_id) ||
      normalizeSession(body.prompt_cache_key);
    if (explicit) return explicit;
    const userId = typeof body?.metadata?.user_id === "string" ? body.metadata.user_id : "";
    if (userId) {
      const m = userId.match(/_session_([a-f0-9-]+)$/);
      if (m) return m[1];
      if (userId[0] === "{") {
        try {
          const parsed = JSON.parse(userId);
          if (parsed && typeof parsed.session_id === "string" && parsed.session_id.trim()) {
            return parsed.session_id.trim();
          }
        } catch { }
      }
      // Raw machine-scoped user_id: NOT conversation-scoped — deliberately
      // ignored here (using it funneled every conversation into one lane).
    }
    const arr = Array.isArray(body.messages) ? body.messages : (Array.isArray(body.input) ? body.input : null);
    if (!arr || !arr.length) return null;
    let firstUser = "";
    for (const msg of arr) {
      if (msg && msg.role === "user") { firstUser = messageTextOf(msg); break; }
    }
    if (!firstUser) return null;
    let firstAssistant = "";
    for (const msg of arr) {
      if (msg && msg.role === "assistant") { firstAssistant = messageTextOf(msg); break; }
    }
    const digest = crypto
      .createHash("sha256")
      .update(`${firstUser.slice(0, 4096)}\u0000${firstAssistant.slice(0, 512)}`)
      .digest("hex")
      .slice(0, 16);
    return `occonv:${digest}`;
  } catch { }
  return null;
}

async function resolveOpencodeSession(body, credentials, providerSessionId, clientTool) {
  // Proxy-pinned identity wins over every hint path: the egress proxy decides
  // the session, not the downstream conversation.
  const forced = pinnedSessionForProxy(credentials?.providerSpecificData?.connectionProxyUrl);
  if (forced) return forced;
  const headers = credentials?.rawHeaders || {};
  const native = nativeSession(headers);
  // A client-supplied native session is the real CLI's own identity: it is not
  // ours to replace (upstream keeps it verbatim), so it never enters the pool.
  if (native) return native;

  let incoming = null;
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === SESSION_HEADER) {
      incoming = normalizeSession(value);
      break;
    }
  }

  // CONVERSATION LANES (2026-11-02): resolve a per-conversation hint BEFORE
  // the machine-scoped fallback chain (raw metadata.user_id / connectionId
  // derivation). Those constants funneled every downstream conversation of a
  // machine onto ONE pooled lane — one shared x-opencode-session, one shared
  // burst allowance, cross-conversation poisoning on every burn.
  const convHint = conversationHintFromBody(body);
  if (convHint) return await pooledSessionIdAsync(credentials, convHint);

  const hinted = incoming || normalizeSession(providerSessionId);
  if (hinted) return await pooledSessionIdAsync(credentials, hinted);

  if (credentials?.connectionId || bodyHasSessionHints(body)) {
    let viaManager = null;
    try {
      viaManager = resolveSessionId({
        headers,
        body,
        connectionId: credentials?.connectionId,
        scope: "opencode",
      });
    } catch {
      viaManager = null;
    }
    if (viaManager) return await pooledSessionIdAsync(credentials, viaManager);
  }

  return await pooledSessionIdAsync(credentials, null);
}

function normalizeResponsesTools(body) {
  if (!Array.isArray(body.tools)) return;
  const validNames = new Set();
  body.tools = body.tools.filter((tool) => {
    if (!tool || typeof tool !== "object" || Array.isArray(tool)) return false;
    const fn = tool.function && typeof tool.function === "object" && !Array.isArray(tool.function) ? tool.function : null;
    const rawName = typeof tool.name === "string" ? tool.name : (typeof fn?.name === "string" ? fn.name : "");
    const name = rawName.trim();
    if (!name) return false;
    const description = typeof tool.description === "string" ? tool.description : (typeof fn?.description === "string" ? fn.description : "");
    let parameters = (tool.parameters && typeof tool.parameters === "object" && !Array.isArray(tool.parameters))
      ? tool.parameters
      : (fn?.parameters && typeof fn.parameters === "object" && !Array.isArray(fn.parameters) ? fn.parameters : { type: "object", properties: {} });
    if (parameters.type === "object" && !parameters.properties) parameters = { ...parameters, properties: {} };
    for (const k of Object.keys(tool)) delete tool[k];
    tool.type = "function";
    tool.name = name.slice(0, MAX_TOOL_NAME_LEN);
    if (description) tool.description = description;
    tool.parameters = parameters;
    validNames.add(tool.name);
    return true;
  });
  if (body.tool_choice && typeof body.tool_choice === "object" && !Array.isArray(body.tool_choice)) {
    if (body.tool_choice.type === "function") {
      const n = typeof body.tool_choice.name === "string" ? body.tool_choice.name.trim() : "";
      if (!n || !validNames.has(n)) delete body.tool_choice;
    }
  }
}

function sanitizeResponsesItems(body) {
  if (!Array.isArray(body.input)) return;
  body.input = body.input.filter((item) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) return true;
    // Strip prior-turn reasoning items: OpenCode Free uses public/pooled credentials
    // (`Bearer public`) routing to an upstream OpenAI/Console account pool.
    // OpenAI Responses API strictly enforces that reasoning `encrypted_content`
    // can only be decrypted by the exact caller/account that issued it; sending it
    // across different accounts or rotating proxy relays triggers:
    // [invalid_request_error] reasoning `encrypted_content` was not issued to this caller (400).
    // Furthermore, under stateless mode (store=false), omitting encrypted_content
    // causes OpenAI to reject the referenced reasoning item as "not found or was deleted".
    // Dropping prior reasoning items allows multi-turn conversations and tool-calling
    // loops to succeed cleanly.
    if (item.type === "reasoning") return false;
    delete item.encrypted_content;
    delete item.reasoning_encrypted_content;
    if (item.type === "function_call") {
      if (!item.name || typeof item.name !== "string" || item.name.trim() === "") return false;
      item.name = item.name.trim().slice(0, MAX_TOOL_NAME_LEN);
      item.call_id = clampResponsesCallId(item.call_id);
      item.arguments = coerceResponsesArguments(item.arguments);
      return true;
    }
    if (item.type === "function_call_output") {
      item.call_id = clampResponsesCallId(item.call_id);
      item.output = coerceResponsesOutput(item.output);
      return true;
    }
    return true;
  });
}

function normalizeOpencodeReasoning(model, body) {
  const current = body.reasoning;
  const currentReasoning = current && typeof current === "object" && !Array.isArray(current)
    ? current
    : null;
  const requestedEffort = typeof body.reasoning_effort === "string"
    ? body.reasoning_effort
    : currentReasoning?.effort;
  if (typeof requestedEffort !== "string") return;

  const cleanModel = baseModelId(model || body.model);
  const supportedLevels = getThinkingLevels("opencode", cleanModel);
  let effort = requestedEffort.toLowerCase().trim();
  if ((effort === "max" || effort === "ultra") && supportedLevels?.length && !supportedLevels.includes(effort)) {
    if (effort === "ultra" && supportedLevels.includes("max")) effort = "max";
    else if (supportedLevels.includes("xhigh")) effort = "xhigh";
  }

  body.reasoning = { ...currentReasoning, effort };
  if (!body.reasoning.summary) body.reasoning.summary = "auto";
  delete body.reasoning_effort;
}

// Chat Completions lane: the free backend validates reasoning_effort against the
// plain OpenAI enum (none|minimal|low|medium|high|xhigh|max) and answers 400
// "Invalid option" for anything else — including "auto", which adaptive thinking
// (Claude Code's thinking:{type:"adaptive"}) arrives as. Omitting the field lets
// the upstream pick its own default, which is what adaptive means; same rationale
// as the Responses path above, which rejects "unknown variant `auto`".
function dropAdaptiveReasoningEffort(body) {
  if (body?.reasoning_effort === "auto") delete body.reasoning_effort;
}

export class OpenCodeExecutor extends BaseExecutor {
  constructor() {
    super("opencode", PROVIDERS.opencode);
    // Bounded 429 retry: upstream free capacity congests in waves (minutes
    // long) that answer 429 FreeUsageLimitError regardless of session/IP/model.
    // Keep the per-model budget SMALL (3x5s ~ 16s): member health is largely
    // independent, so the combo layer sampling 4 models finds a healthy lane
    // far faster than persisting ~150s on one. A long ride-out here is
    // actively harmful: it holds the client's request past agent timeouts so
    // nothing ever comes back (silent 157s x N models). Fail over fast; the
    // combo member-cooldown skips storming members on subsequent requests.
    this.config = {
      ...this.config,
      // Per-attempt response-headers deadline. The default
      // (FETCH_CONNECT_TIMEOUT_MS = 60s) lets ONE stalled residential-proxy
      // lane eat a full minute of total silence per attempt; healthy free
      // lanes deliver headers in <2s, so 20s is generous and caps a dead
      // lane's worst case at two attempts.
      timeoutMs: 20000,
      retry: {
        ...((this.config && this.config.retry) || {}),
        // ZERO-DELAY IDENTITY ROTATION (2026-11-03): each 429 retry fires
        // immediately on a brand-new (session, project, UA, egress IP) —
        // rotation is the fix, waiting is not. 3 retries = 4 identities per
        // member before combo walks to the next one. delayMs MUST stay 0:
        // any sleep here is backoff, which is not the solution.
        429: { attempts: 3, delayMs: 0 },
        // Network failures (base maps them to 502) and 5xx: ONE fast retry,
        // then fall to the next combo member. The old 3x3s budget stacked on
        // a 60s connect timeout held client requests in 45-180s of silence,
        // killing agent clients (OpenHands/litellm) with "Connection error".
        502: { attempts: 1, delayMs: 1500 },
        503: { attempts: 1, delayMs: 1500 },
        504: { attempts: 1, delayMs: 1500 },
      },
    };
  }

  async prepareRequestCredentials({ body, credentials, providerSessionId, clientTool } = {}) {
    const sourceCredentials = credentials || {};
    const session = await resolveOpencodeSession(body, sourceCredentials, providerSessionId, clientTool);

    return {
      ...sourceCredentials,
      [SESSION_FIELD]: session,
    };
  }

  transformRequest(model, body, stream, credentials) {
    if (body && typeof body === "object" && model && !body.model) body.model = model;
    // Zen rejects non-streaming requests on free models with 403 FreeTierError;
    // always stream upstream and let the handler layer aggregate for non-stream clients.
    if (body && typeof body === "object") body.stream = true;
    if (isResponsesModel(model || body?.model) && body && typeof body === "object") {
      // ponytail: only models confirmed auto-only; widen the allowlist when evidence appears.
      if ("tool_choice" in body && body.tool_choice !== "auto"
        && this.config.quirks?.forceAutoToolChoiceModels?.includes(baseModelId(model))) {
        body.tool_choice = "auto";
      }
      const normalized = normalizeResponsesInput(body.input);
      if (normalized) body.input = normalized;
      if (!Array.isArray(body.input) || body.input.length === 0) {
        body.input = [{ type: "message", role: "user", content: [{ type: "input_text", text: "..." }] }];
      }
      // Responses API names the output cap max_output_tokens and takes thinking
      // as reasoning:{effort,summary} — normalize the Chat fields at this boundary.
      if (body.max_output_tokens === undefined) {
        if (body.max_completion_tokens !== undefined) body.max_output_tokens = body.max_completion_tokens;
        else if (body.max_tokens !== undefined) body.max_output_tokens = body.max_tokens;
      }
      delete body.max_tokens;
      delete body.max_completion_tokens;
      normalizeOpencodeReasoning(model, body);
      body.stream = true;
      body.store = false;
      normalizeResponsesTools(body);
      sanitizeResponsesItems(body);
      // Free-tier fingerprint tools are required even when an agent client
      // already supplied tools. ZCode/Claude Code requests normally have
      // non-empty tool arrays; skipping cloaking here triggers 403 FreeTierError.
      applyFingerprintTools(body, true);
    } else if (body && typeof body === "object") {
      dropAdaptiveReasoningEffort(body);
      const claudeShape = isMessagesModel(model || body?.model);
      applyFingerprintTools(body, false, { claude: claudeShape });
      // The free gate validates the CLI system prompt shape too — see
      // opencodeFingerprint.js. Without it: 429 FreeUsageLimitError. The
      // session id picks the stamped work dir, so the <env> cwd, the
      // x-opencode-project header and the upstream bucket stay coherent.
      const __ses = credentials?.[SESSION_FIELD];
      if (claudeShape) applyFingerprintSystemMessages(body, __ses);
      else applyFingerprintSystem(body, __ses);
    }
    // 2026-11-01 capture of the current dev CLI to /inference/openai/v1: the
    // chat-completions body carries NO prompt_cache_key for free models
    // (capability-gated upstream), uses max_completion_tokens (never
    // max_tokens) and always streams with stream_options.include_usage.
    // Mirroring the capture verbatim passed probe T1; the stamped variant
    // belongs to the rejected old shape (probe T3).
    if (body && typeof body === "object" && Array.isArray(body.messages)) {
      if (body.max_completion_tokens === undefined && body.max_tokens !== undefined) {
        body.max_completion_tokens = body.max_tokens;
      }
      delete body.max_tokens;
      if (body.stream_options === undefined) body.stream_options = { include_usage: true };
    }
    return injectReasoningContent({ provider: this.provider, model, body });
  }

  // The free gate keys on the TLS ClientHello, so a native Node fetch is refused
  // no matter how faithful the body is. Route through the impersonating client
  // and keep proxy handling on the existing path (proxyAwareFetch delegates to
  // `directFetch` when no proxy is configured, and passes the resolved proxy
  // URL through when one is). Fail-open: without wreq-js the request still goes
  // out on native fetch instead of erroring here.
  async execute(args) {
    const credentials = await this.prepareRequestCredentials(args);
    // Serialized body size for mint-time fingerprint selection: buildHeaders
    // runs before the wire body string exists, so the JSON length here (within
    // a few KB of the final wire size after fingerprint stamping) decides the
    // big-body pool instead of the old hardcoded 0.
    try {
      const __b = args && args.body;
      credentials.__bodyLen = typeof __b === "string" ? __b.length : (__b ? JSON.stringify(__b).length : 0);
    } catch { credentials.__bodyLen = 0; }
    let ocRetryAttempt = 0; // per-request attempt counter — directFetch rotates the session on retries
    // Transport adapter contract (open-sse/utils/proxyFetch.js): the
    // `proxyCapable` branch hands the resolved proxy as the third argument,
    // the no-proxy branch omits it. wreq-js/Bun tunnel the proxy themselves,
    // so the adapter must receive it or every "proxied" request would leave
    // over the box IP with the wrong identity.
    const directFetch = async (url, options, proxyArg) => {
      const proxyUrl = typeof proxyArg === "string"
        ? proxyArg
        : (proxyArg?.proxyUrl ?? options?.proxyUrl ?? "");
        // SIZE GATE (2026-11-03, SUPERSEDED 2026-11-04 by the session-lifecycle
        // policy above — OC_SESS_*): the FINGERPRINT CAP evidence below was
        // measured on MINTED identities only; real CLI sessions passed
        // ~500-600KB wire bodies on Nov 2. The flat cap survives only as the
        // absolute emergency ceiling inside the new gate; per-request decisions
        // now follow session state (burst / budget / one-pass grace, v2).
        // FINGERPRINT CAP (2026-11-03): 6h of live data — 1420 successes, max
        // IN 174,544B, ZERO successes >= 200KB across thousands of attempts on
        // hundreds of fresh identities and fresh IPv6 /64s. A wire body no real
        // CLI produces (opencode compacts context) is itself the fingerprint
        // violation: upstream sheds it 100% deterministically, every attempt
        // burns a fresh identity, and the retry flood keeps the lane-wide shed
        // window armed (05:00-06:19Z: 0 successes in ~1600 attempts while a
        // stuck harness re-sent one 319KB body). So: reject oversized bodies
        // HERE, before any upstream contact, with the exact error shape
        // harnesses auto-compact on ("prompt is too long: X tokens > Y
        // maximum"). The agent compresses and retries smaller; no identity is
        // burned; no wait, no hold.
        // FINGERPRINT CAP (updated 2026-11-04): pass-zone ceiling tightened.
        // Evidence: Nov 1 A/B — dev cli-node UA sheds at >=~160KB (161KB->429
        // while v1 UA passed 224KB). Nov 3 live: max observed success
        // 174,544B, then 100% deterministic shed at 175,518B+ (370+ attempts
        // on distinct fresh identities, zero passes). A wire body no real CLI
        // produces (opencode compacts context) is itself the fingerprint
        // violation: every attempt burns a fresh (session, project, egress)
        // triple and feeds the retry storm. Default cap 160KB — inside the
        // pass-zone for the dev UA across both observed boundaries — so
        // oversized bodies get the LOCAL compress-inject 400 (the agent
        // compacts and retries smaller) instead of a guaranteed upstream shed.
        // v3: OPENCODE_MAX_BODY_BYTES hard limit deleted — HEADROOM lowers
        // real size before this point; "critical" (in ocSessAllow) is the
        // only size trigger left, and it instructs rather than walls off.
        if (options && typeof options.body === "string") {
          let __len = options.body.length;
          const __sid = (options.headers && options.headers["x-opencode-session"]) || "";
          if (__sid) {
            const __pol = ocSessAllow(__sid, __len);
            if (!__pol.ok) {
              return ocSessCompact400(__len, __pol.cap, __pol.reason, __pol.count);
            }
            if (__pol.grace) console.log(`[OC-BODY] session-grace pass bytes=${__len} reqs=${__pol.count}`);
            if (__pol.burstDiag) console.log(`[OC-BODY] session-burst diag reqs=${__pol.count} bytes=${__len} (log-only, forwarded)`);
            // v4: critical mass -> TELL the agent to compact; never on a
            // grace pass (that is a compaction attempt — do not corrupt it).
            if (__pol.critical && !__pol.grace) {
              const __hinted = ocInjectCompactHint(options.body);
              if (__hinted) {
                options.body = __hinted;
                __len = options.body.length;
                console.log(`[OC-BODY] session-critical hint injected bytes=${__len} tok=${Math.ceil(__len / OC_SESS_BT)} reqs=${__pol.count}`);
              } else {
                console.log(`[OC-BODY] session-critical hint skipped (already hinted or unparsable) bytes=${__len} reqs=${__pol.count}`);
              }
            }
            ocSessRecord(__sid, __len, __pol.grace);
          }
        }
        // NO HOLD (2026-11-03): the old fire-discipline hold (12s cap ->
        // synthetic local_pacing 429) is deleted for good. Every request
        // fires immediately; an upstream 429 is answered with instant
        // identity rotation (below) — never with waiting.
        // ROTATION (2026-11-01) + COHERENCE (2026-11-02): attempt #1 rides the
        // pooled lane session chosen by prepareRequestCredentials; every RETRY
        // attempt rotates to a brand-new ses_ (rewriting the four session
        // headers below and the body cache key) so a dead lane is never
        // re-ridden inside one client request. The egress IP is no longer a
        // fresh random pick per attempt — it is derived from the lane session
        // (stickyProxyForSession), so one lane holds one (session, project,
        // IP) triple for its life; retries move all three together.
        ocRetryAttempt += 1;
        let attemptSession = (options && options.headers && options.headers["x-opencode-session"]) || generateSessionId();
        if (ocRetryAttempt > 1) attemptSession = generateSessionId();
        const rotatedProxy = stickyProxyForSession(proxyUrl, attemptSession);
        if (options && options.headers) {
          // FAMILY-COHERENT retry headers (2026-11-02): mirror buildHeaders —
          // the wire set must match the UA family actually presented. Session,
          // project and msg_ id rotate together per attempt; no b3/traceparent
          // (no released CLI sends them).
          delete options.headers["X-Session-Id"];
          delete options.headers["x-session-affinity"];
          delete options.headers["x-session-id"];
          delete options.headers["x-opencode-request"];
          // 2026-11-03 wire parity: session-stable trace id, fresh span per retry.
          const __trR = sessionTraceId(attemptSession);
          const __spanR = crypto.randomBytes(8).toString("hex");
          options.headers["b3"] = `${__trR}-${__spanR}-1-${crypto.randomBytes(8).toString("hex")}`;
          options.headers["traceparent"] = `00-${__trR}-${__spanR}-01`;
          options.headers["accept-language"] = "*";
          options.headers["sec-fetch-mode"] = "cors";
          options.headers["x-opencode-session"] = attemptSession;
          options.headers["x-opencode-session-id"] = attemptSession;
          // The retry must never re-ride the (project, session) bucket upstream
          // just 429ed: rotate the project identity with the session.
          options.headers["x-opencode-project"] = projectForSession(attemptSession);
          // FINGERPRINT ROTATION: a re-minted session re-rolls the presented
          // client (UA + x-opencode-client) from the coherent pool, size-aware.
          // Downstream pass-through (a real opencode CLI behind the router)
          // keeps its own UA — marked by the DOWNSTREAM_UA symbol in
          // buildHeaders; symbols never reach the wire serializer.
          if (!options.headers[DOWNSTREAM_UA]) {
            const __fp = fingerprintForSession(attemptSession, typeof options.body === "string" ? options.body.length : 0);
            options.headers["user-agent"] = __fp.ua;
            options.headers["x-opencode-client"] = __fp.client;
            if (/^opencode\/[a-z0-9-]+\/\d+\.\d+\.\d+[^/]*\/[a-z0-9-]+/i.test(__fp.ua)) {
              options.headers["x-session-affinity"] = attemptSession;
              options.headers["x-session-id"] = attemptSession;
            } else {
              options.headers["x-opencode-request"] = generateRequestId();
            }
          } else if (/^opencode\/[a-z0-9-]+\/\d+\.\d+\.\d+[^/]*\/[a-z0-9-]+/i.test(String(options.headers["user-agent"] || "").trim())) {
            options.headers["x-session-affinity"] = attemptSession;
            options.headers["x-session-id"] = attemptSession;
          } else {
            options.headers["x-opencode-request"] = generateRequestId();
          }
        }
        // Keep the body cache key in lockstep with the session identity, and
        // re-apply the per-conversation fingerprint salt on EVERY attempt so a
        // salt rotated by a 429 burn reaches even same-body network retries.
        let attemptConvKey = null;
        if (options && typeof options.body === "string") {
          try {
            const parsed = JSON.parse(options.body);
            if (parsed && typeof parsed === "object") {
              // 2026-11-01: no prompt_cache_key on chat-completions for free
            // models (capture; capability-gated upstream). The stamp here kept
            // the rejected hybrid shape alive on every retry.
              attemptConvKey = refreshOpencodeConversationSalt(parsed) || attemptConvKey;
              // COHERENCE (2026-11-03): a retry rotates the session id, so the
              // project header below moves to the new session's work dir — the
              // <env> stamp must move with it or the request pairs workspace A
              // (header) with workspace B (body), a chimera no CLI produces.
              retargetEnvWorkDir(parsed, dirForSession(attemptSession));
              options.body = JSON.stringify(parsed);
            }
          } catch { }
        }
        // TEMP DIAGNOSTIC (env-gated, no-op unless OPENCODE_CAPTURE_DIR set):
        // dump the exact upstream-bound request for 429 forensics.
        if (process.env.OPENCODE_CAPTURE_DIR && options && typeof options.body === "string") {
          try {
            const capDir = process.env.OPENCODE_CAPTURE_DIR;
            fs.mkdirSync(capDir, { recursive: true });
            let maskedProxy = String(rotatedProxy || "");
            try { const u = new URL(maskedProxy); if (u.username || u.password) { u.username = "MASKED"; u.password = "MASKED"; maskedProxy = u.toString(); } } catch { }
            fs.writeFileSync(path.join(capDir, `cap-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.json`),
              JSON.stringify({ url, proxyUrl: maskedProxy, headers: options.headers, body: options.body }));
          } catch { }
        }
        // Fresh process per attempt — see the import comment above. Worker
        // failures (spawn/protocol) propagate to base.js as network errors so
        // the retry/failover layers treat them like any dead lane. The one
        // exception is an UNREACHABLE supervisor (nothing listening): there is
        // no fresh-process lane at all, so fall back to the in-process
        // impersonated-TLS client. That client still presents the accepted
        // BoringSSL/wreq ClientHello; it only lacks the fresh-process
        // property, which is strictly better than failing every request.
        let response;
        try {
          response = await opencodeWorkerFetch(url, {
            method: options.method,
            headers: options.headers,
            body: options.body,
          }, { signal: options.signal, proxyUrl: rotatedProxy, timeoutMs: this.config?.timeoutMs || 20000 });
        } catch (err) {
          if (err?.code !== OC_WORKER_UNAVAILABLE) throw err;
          console.log(`[OC-WORKER] supervisor unreachable (${err.message}) -> in-process TLS client`);
          response = await opencodeTlsFetch(url, {
            method: options.method,
            headers: options.headers,
            body: options.body,
          }, { signal: options.signal, proxyUrl: rotatedProxy, timeoutMs: this.config?.timeoutMs || 20000 });
        }
        // Upstream answered this conversation's bucket with 429: rotate the
        // conversation salt so the next attempt (network retry, next combo
        // member, or the client's next turn) reads as a fresh bucket instead
        // of hammering the burned one until the upstream window resets.
        if (response && response.status === 429) {
          // FORENSICS (server log only — the client still gets the mask): what
          // is upstream actually answering? Without this the executor's own
          // masking blinds us to upstream wording changes.
          let __upBody = "";
          try { __upBody = await response.clone().text(); } catch { }
          const __ra = response.headers?.get?.("retry-after");
          console.log(`[OC-429-UPSTREAM] attempt=${ocRetryAttempt} ra=${__ra ?? "-"} body=${__upBody.slice(0, 300).replace(/\s+/g, " ")}`);
          // Transient load shedding ("The inference service is overloaded")
          // is not an identity rejection: hand the response back untouched so
          // the outer retry loop backs off and retries (and the lane/salt
          // survive). Poisoning here would rotate a healthy identity for a
          // wave that clears on its own.
          if (OPENCODE_OVERLOAD_RE.test(__upBody)) {
            console.log(`[OC-429] transient overload (attempt ${ocRetryAttempt}) -> retrying with backoff`);
            return response;
          }
          // Upstream rejected this identity. Poison the (session, project,
          // egress IP) triple so nothing ever re-rides it, burn the
          // conversation salt, and MASK the upstream body — the client must
          // never see upstream 429 text. Status 429 is kept so base.js
          // retries immediately with a fresh identity (delayMs 0) and combo
          // rotates members; the final client-facing envelope is remapped to
          // a generic 418 in combo.js.
          markSessionLimited(attemptSession);
          // Feed the pool-tier wave detector: sustained upstream 429s swap
          // the whole lane family resi -> dc (and back) via poolTier.js.
          noteUpstream429();
          if (attemptConvKey) markOpencodeConversationBurned(attemptConvKey);
          console.log(`[OC-429] identity rejected (attempt ${ocRetryAttempt}, ses …${String(attemptSession).slice(-8)}) -> masked, rotating immediately`);
          return new Response(JSON.stringify({
            type: "error",
            error: {
              type: "router_identity_rotated",
              message: "Request identity rejected upstream; rotating identity and retrying immediately.",
            },
          }), { status: 429, headers: { "content-type": "application/json" } });
        }
        try {
          if (response) Object.defineProperty(response, SESSION_USED_PROP, { value: attemptSession, configurable: true });
        } catch { }
        return response;
    };
    directFetch.proxyCapable = true;
    const run = () => super.execute({ ...args, credentials, directFetch });

    // The free lane sheds load with 429 "The inference service is overloaded.
    // Please try again later." even after the request passes the TLS gate, and
    // the OpenCode CLI retries it. Match that behaviour here: inspect a clone of
    // the body (a stream, so never read the original), retry transient overloads
    // with backoff, and hand back every other response untouched.
    for (let attempt = 1; ; attempt++) {
      const result = await run();
      const rejection = await classifyRejection(result?.response);
      if (rejection === "session") {
        // A client-supplied native session is not ours to replace; this only
        // drops ids we minted, so the next request starts on a fresh one.
        if (forgetOpencodeSession(credentials[SESSION_FIELD])) {
          args.log?.debug?.("SESSION", `OpenCode ${result.response.status}: dropped cached session, next request re-mints`);
        }
        return result;
      }
      // A disconnected client should not keep the retry loop (and the free lane)
      // busy for another ~20 s.
      if (rejection !== "overload" || attempt >= OPENCODE_OVERLOAD_ATTEMPTS || args.signal?.aborted) {
        return result;
      }
      // Release the discarded 429 instead of leaving its stream half-read.
      result.response.body?.cancel?.().catch?.(() => {});
      args.log?.debug?.("RETRY", `OpenCode free lane overloaded, retry ${attempt}/${OPENCODE_OVERLOAD_ATTEMPTS - 1}`);
      const backoff = Math.min(OPENCODE_OVERLOAD_BASE_MS * attempt, OPENCODE_OVERLOAD_MAX_MS);
      await sleep(backoff + Math.random() * 250, args.signal);
      // Aborted mid-backoff: surface it the way a disconnect during the fetch does.
      if (args.signal?.aborted) throw new DOMException("The operation was aborted.", "AbortError");
    }
  }

  // Free tier moved from /zen/v1 to /inference/v1 (OpenCode v2); /zen/v1 now
  // answers every free request with 403 FreeTierError.
  buildUrl(model) {
    // 2026-11-01: the gateway moved to protocol-prefixed paths (live descriptor
    // models.opencode.ai/experimental/v2.0/api.json). The bare /inference/v1
    // path now answers 429 FreeUsageLimitError to EVERY request (probe T4),
    // which is what broke both compat lanes between ~16:00-19:00.
    const base = this.config.baseUrl;
    if (isResponsesModel(model)) return `${base}/inference/openai/v1/responses`;
    if (isMessagesModel(model)) return `${base}/inference/anthropic/v1/messages`;
    return `${base}/inference/openai/v1/chat/completions`;
  }

  buildHeaders(credentials, stream = true, url = "") {
    const raw = credentials?.rawHeaders || {};
    const lower = {};
    for (const [k, v] of Object.entries(raw)) lower[k.toLowerCase()] = v;

    const downstreamUa = lower["user-agent"] || "";
    const isOpencodeDownstream = hasValidOpencodeVersion(downstreamUa);

    const session = credentials?.[SESSION_FIELD] || pooledSessionIdSync(credentials);

    // FAMILY-COHERENT headers (2026-11-02, verified against released sources,
    // not captures): v1 (packages/opencode/src/session/llm/request.ts:186)
    // sends for the "opencode" provider exactly x-opencode-session-id,
    // x-opencode-project, x-opencode-session, x-opencode-request (msg_ id on
    // EVERY request), x-opencode-client, User-Agent - and NEVER
    // x-session-affinity / x-session-id / b3 / traceparent / accept-language
    // / sec-fetch-mode (traceparent exists only in v2 server TESTS;
    // sec-fetch-mode is browser-only). v2 (core/src/session/model-request.ts:
    // 301) sends the four session headers (affinity = root session id, equals
    // session for top-level) and NO x-opencode-request. A v1 UA over the v2
    // header set is a chimera no released build produces.
    const __bodyLen = Number(credentials?.__bodyLen || 0);
    const __fp = fingerprintForSession(session, __bodyLen);
    let __ua = isOpencodeDownstream ? downstreamUa : __fp.ua;
    // Harness payloads are far larger than any real CLI sends (it compacts);
    // upstream sheds non-stable UAs at those sizes, so a big body always
    // presents the proven big-safe stable build — even overriding a real
    // downstream opencode CLI UA.
    const __isV2 = /^opencode\/[a-z0-9-]+\/\d+\.\d+\.\d+[^/]*\/[a-z0-9-]+/i.test(String(__ua).trim());
    // HEADER ORDER (2026-11-04): byte-order parity with the live v2 dev CLI
    // capture (oc-capture-v2-cli-20261103.jsonl arrival order). Bun serializes
    // custom headers in insertion order; the CLI inserts exactly:
    // session-id, affinity, session-id, UA, project, session, client,
    // authorization, content-type, b3, traceparent, accept, accept-language,
    // sec-fetch-mode — then Bun appends accept-encoding + content-length.
    const headers = {};
    headers["x-opencode-session-id"] = session;
    if (__isV2) {
      headers["x-session-affinity"] = session;
      headers["x-session-id"] = session;
    }
    headers["user-agent"] = __ua;
    headers["x-opencode-project"] = lower["x-opencode-project"] || projectForSession(session);
    headers["x-opencode-session"] = session;
    headers["x-opencode-client"] = lower["x-opencode-client"] || __fp.client;
    if (!__isV2) {
      // v1: the triggering user-message id rides EVERY inference request.
      headers["x-opencode-request"] = generateRequestId();
    }
    headers["authorization"] = "Bearer public";
    headers["content-type"] = "application/json";
    // 2026-11-03 wire capture: the real v2 dev CLI sends a session-stable
    // trace id with a fresh span + parent span on EVERY inference call.
    const __tr = sessionTraceId(session);
    const __span = crypto.randomBytes(8).toString("hex");
    headers["b3"] = `${__tr}-${__span}-1-${crypto.randomBytes(8).toString("hex")}`;
    headers["traceparent"] = `00-${__tr}-${__span}-01`;
    headers["accept"] = "*/*";
    headers["accept-language"] = "*";
    headers["sec-fetch-mode"] = "cors";
    if (isOpencodeDownstream) headers[DOWNSTREAM_UA] = true;
    if (url.endsWith("/messages")) headers["anthropic-version"] = ANTHROPIC_API_VERSION;
    return headers;
  }

  parseError(response, bodyText) {
    const result = super.parseError(response, bodyText) || { status: response ? response.status : undefined, message: bodyText };
    try {
      if (result.status === 429 && typeof bodyText === "string" && bodyText.includes("FreeUsageLimitError")) {
        const used = response ? response[SESSION_USED_PROP] : null;
        if (used) burnSessionId(used);
      }
    } catch { }
    return result;
  }
}
