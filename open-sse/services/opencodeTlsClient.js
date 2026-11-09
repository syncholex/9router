// TLS-impersonating HTTP client for opencode.ai's free tier.
//
// The free gate keys on the TLS ClientHello, not on headers: a request that
// passes from the OpenCode CLI is refused with 429 FreeUsageLimitError when the
// same body/headers ride Node's OpenSSL fingerprint, and passes again once the
// cipher list matches. Measured 2026-10-26 on one process, one egress IP, three
// transports: node fetch/https/http2 all 429, Bun's BoringSSL fetch 200.
// JA4's cipher hash identifies the list (Bun: 5b57614c22b0), so the match is on
// the cipher-list hash and nothing else — reordering the same list still passes.
//
// wreq-js is an optional dependency; when absent the caller keeps its native
// fetch and stays subject to the gate rather than failing the request here.

import { loadRuntimeDep } from "./lazyRuntime.js";

// BoringSSL/Chrome-family cipher list the upstream accepts, in the order Bun
// sends it. Only the list's hash is compared, so this must stay verbatim.
const OPENCODE_CIPHER_LIST = [
  "TLS_AES_128_GCM_SHA256",
  "TLS_AES_256_GCM_SHA384",
  "TLS_CHACHA20_POLY1305_SHA256",
  "ECDHE-ECDSA-AES128-GCM-SHA256",
  "ECDHE-RSA-AES128-GCM-SHA256",
  "ECDHE-ECDSA-AES256-GCM-SHA384",
  "ECDHE-RSA-AES256-GCM-SHA384",
  "ECDHE-ECDSA-CHACHA20-POLY1305",
  "ECDHE-RSA-CHACHA20-POLY1305",
  "ECDHE-ECDSA-AES128-SHA",
  "ECDHE-RSA-AES128-SHA",
  "ECDHE-ECDSA-AES256-SHA",
  "ECDHE-RSA-AES256-SHA",
  "AES128-GCM-SHA256",
  "AES256-GCM-SHA384",
  "AES128-SHA",
  "AES256-SHA",
].join(":");

const DEFAULT_TIMEOUT_MS = 120000;

// BUN-NATIVE FAST PATH (2026-11-04): when the runtime IS Bun, use native fetch
// directly. Bun's BoringSSL hello IS the real CLI's hello (Bun 1.4.4 native vs
// CLI capture: identical JA3 1523504b38f0fae0d881d4b6554aac1b, JA4
// t13d1713h1_5b57614c22b0_7f527383e249, HTTP/1.1) — byte-for-byte, no
// impersonation gap. wreq's rustls engine cannot emit Bun's full list: it
// rejects sigalg 0807 (rsa_pss_pss_sha512, [INVALID_SIGNATURE_ALGORITHM]), so
// even a tuned wreq session stays one algorithm short (ja4 ext-hash mismatch).
// Bun fetch supports per-request proxies (verified live: egress via
// ipv6resi sticky session, CONNECT + end-to-end BoringSSL). TLS measurement:
// probe fp-diff on 2026-11-04 (peet.ws).
const IS_BUN_RUNTIME = typeof globalThis.Bun !== "undefined";

// PROXY BINDING (2026-11-02): opencodeTlsFetch() silently DROPPED the caller's
// proxyUrl — every "proxied" request went out direct from the box IP, which is
// why egress rotation had no effect on the wire. wreq-js takes the proxy at
// SESSION level (CreateSessionOptions.proxy), so cache one session per proxy
// URL. The worker child is a fresh process per attempt, so a per-attempt proxy
// still gets its own session; non-worker callers (proxyUrl undefined) keep the
// original single direct session.
const sessionPromises = new Map(); // proxyUrl("" = direct) -> Promise<Session>

export class OpencodeTlsUnavailableError extends Error {
  constructor(message) {
    super(message);
    this.name = "OpencodeTlsUnavailableError";
  }
}

async function loadSession(proxyUrl) {
  const key = String(proxyUrl || "");
  let p = sessionPromises.get(key);
  if (!p) {
    p = (async () => {
      const wreq = await loadRuntimeDep("wreq-js");
      if (typeof wreq.createSession !== "function") {
        throw new Error("wreq-js runtime is missing createSession");
      }
      const sessionOptions = {
        // BUN-MATCHING EMULATION (2026-11-04 peet.ws tuning): h1-only ALPN (the
        // CLI speaks HTTP/1.1, not h2), OCSP stapling + SCT (Bun sends both),
        // no GREASE curve (Bun sends none), Bun's exact curve order. Residual,
        // unfixable in rustls: sigalg 0807 rejected by wreq -> ja4 ext-hash
        // differs. This path only runs under Node; the Bun runtime path above
        // is byte-exact.
        emulation: {
          tlsOptions: {
            cipherList: OPENCODE_CIPHER_LIST,
            alpnProtocols: ["HTTP1"],
            enableOcspStapling: true,
            enableSignedCertTimestamps: true,
            greaseEnabled: false,
            curvesList: "X25519MLKEM768:X25519:P-256:P-384",
          },
        },
      };
      if (key) sessionOptions.proxy = key;
      return wreq.createSession(sessionOptions);
    })().catch((error) => {
      sessionPromises.delete(key);
      throw error;
    });
    sessionPromises.set(key, p);
  }
  return p;
}

/** Drop cached sessions so the next call builds fresh ones. */
export function resetOpencodeTlsSession() {
  const pending = [...sessionPromises.values()];
  sessionPromises.clear();
  pending.forEach((p) => p.then((session) => session.close?.()).catch(() => {}));
}

/**
 * Fetch through the impersonated-TLS session. Returns a native Response so
 * downstream `.body` / `.text()` / `.json()` consumers keep working unchanged.
 *
 * Streaming is preserved: the response body is handed over as the live
 * ReadableStream, never buffered.
 */
export async function opencodeTlsFetch(url, init = {}, { signal, timeoutMs = DEFAULT_TIMEOUT_MS, proxyUrl } = {}) {
  // BUN-NATIVE FAST PATH: native fetch = the exact CLI fingerprint on the wire.
  if (IS_BUN_RUNTIME) {
    const opts = {
      method: init.method || "GET",
      headers: init.headers,
      redirect: "follow",
    };
    if (init.body !== undefined) opts.body = init.body;
    if (proxyUrl) opts.proxy = proxyUrl;
    // HEADERS-ONLY DEADLINE (2026-11-04): timeoutMs bounds the wait for
    // response HEADERS, not the body. The old `AbortSignal.timeout(timeoutMs)`
    // armed an abort over the whole request and amputated every streaming
    // body at timeoutMs (measured 01:07Z: pulse-alpha reasoning stream cut at
    // exactly 20.0s -> combo judged "empty (no-content)" and burned a second
    // member; glm's committed answer was truncated at exactly 20.0s too).
    // Shape now: an AbortController cleared the moment headers arrive; the
    // body then runs under the caller's signal and the parent watchdog
    // (timeoutMs + 150s). One child process per attempt, so the abort
    // listener's lifetime is the process lifetime.
    const ac = new AbortController();
    if (signal?.aborted) ac.abort(signal.reason);
    else if (signal) signal.addEventListener("abort", () => ac.abort(signal.reason), { once: true });
    const headersTimer = setTimeout(
      () => ac.abort(new Error(`oc: response-headers deadline ${timeoutMs}ms`)),
      timeoutMs
    );
    try {
      return await fetch(url, { ...opts, signal: ac.signal });
    } finally {
      clearTimeout(headersTimer);
    }
  }

  let session;
  try {
    session = await loadSession(proxyUrl);
  } catch (error) {
    throw new OpencodeTlsUnavailableError(
      `wreq-js unavailable (${error instanceof Error ? error.message : "unknown"}) — install the optional wreq-js dependency to reach the OpenCode free tier`
    );
  }

  // HEADERS-ONLY DEADLINE (2026-11-04): see the Bun path above. wreq's
  // `timeout` spans connect..body-finished (reqwest semantics), so
  // `timeout: timeoutMs` cut streaming bodies at timeoutMs as well. Shape
  // now: the abort controller fires only while headers are outstanding and
  // is cleared the moment they arrive; `timeout` becomes the whole-request
  // backstop matching the parent watchdog (timeoutMs + 150s).
  const ac = new AbortController();
  if (signal?.aborted) ac.abort(signal.reason);
  else if (signal) signal.addEventListener("abort", () => ac.abort(signal.reason), { once: true });
  const headersTimer = setTimeout(
    () => ac.abort(new Error(`oc: response-headers deadline ${timeoutMs}ms`)),
    timeoutMs
  );
  const options = {
    method: init.method || "GET",
    headers: init.headers,
    redirect: "follow",
    timeout: timeoutMs + 150000,
    signal: ac.signal,
  };
  if (init.body !== undefined) options.body = init.body;

  let res;
  try {
    res = await session.fetch(url, options);
  } finally {
    clearTimeout(headersTimer);
  }
  const headers = {};
  res.headers?.forEach?.((value, key) => {
    headers[key] = value;
  });
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

export const __test__ = { OPENCODE_CIPHER_LIST };
