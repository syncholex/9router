// Pool tier wave failover v2 (2026-11-05).
//
// Operator policy (cost-driven): the datacenter tier ("dc") is the PRIMARY
// workhorse — residential egress ("resi") is significantly more expensive
// per GB. Residential is the FALLBACK: it only serves while the dc tier is
// in a 429 wave, and traffic returns to dc as soon as the wave clears.
//
// State machine:
//   mode starts on "dc".
//   A wave (OC_POOL_WAVE_THRESHOLD 429s inside OC_POOL_WAVE_WINDOW_MS) while
//   on dc swaps to resi for OC_POOL_FALLBACK_HOLD_MS (default 8 min).
//   While on resi, a STRONG wave (OC_POOL_STRONG_WAVE) returns to dc early.
//   When the fallback hold expires, traffic returns to dc automatically.
//   OC_POOL_DWELL_MS is the minimum time between swaps (anti-flap).
//
// Fed by the opencode executor (noteUpstream429) at the exact point where it
// masks the upstream body and rotates identities.
//
// Env knobs:
//   OC_POOL_WAVE_THRESHOLD     default 6   (dc -> resi wave size)
//   OC_POOL_STRONG_WAVE        default 12  (resi -> dc early-return wave size)
//   OC_POOL_WAVE_WINDOW_MS     default 90000
//   OC_POOL_FALLBACK_HOLD_MS   default 480000 (8 min resi residency)
//   OC_POOL_DWELL_MS           default 15000
//   OC_POOL_DEBUG              "1" = log every state read

function envInt(name, def, min) {
  const v = parseInt(process.env[name] || "", 10);
  return Number.isFinite(v) && v >= min ? v : def;
}

const WAVE_THRESHOLD = envInt("OC_POOL_WAVE_THRESHOLD", 6, 2);
const STRONG_WAVE = envInt("OC_POOL_STRONG_WAVE", 12, WAVE_THRESHOLD);
const WAVE_WINDOW_MS = envInt("OC_POOL_WAVE_WINDOW_MS", 90000, 10000);
const FALLBACK_HOLD_MS = envInt("OC_POOL_FALLBACK_HOLD_MS", 480000, 30000);
const DWELL_MS = envInt("OC_POOL_DWELL_MS", 15000, 0);
const DEBUG = process.env.OC_POOL_DEBUG === "1";

let mode = "dc";            // "dc" (primary) | "resi" (fallback)
let fallbackUntil = 0;      // hold deadline while mode === "resi"
let lastSwapAt = 0;
const recent429 = [];       // timestamps (ms) inside the wave window

function prune(now) {
  while (recent429.length && now - recent429[0] > WAVE_WINDOW_MS) recent429.shift();
}

function logState(reason) {
  console.log(`[OC-POOL] tier=${mode} wave429=${recent429.length}/${WAVE_THRESHOLD} ${reason}`);
}

// Feed one upstream 429. Called by the opencode executor right where it
// masks the upstream body and rotates identity. Cheap; single-threaded.
export function noteUpstream429() {
  const now = Date.now();
  prune(now);
  recent429.push(now);
  if (recent429.length < WAVE_THRESHOLD) {
    if (DEBUG) logState("below-threshold");
    return mode;
  }
  if (now - lastSwapAt < DWELL_MS) {
    if (DEBUG) logState("dwell-guard");
    return mode; // keep counting; a wave after the dwell window decides
  }
  if (mode === "dc") {
    const n = recent429.length;
    recent429.length = 0;
    lastSwapAt = now;
    mode = "resi";
    fallbackUntil = now + FALLBACK_HOLD_MS;
    console.log(`[OC-POOL] 429 wave on dc (${n} in ${Math.round(WAVE_WINDOW_MS / 1000)}s) -> FALL OVER dc -> resi, hold ${Math.round(FALLBACK_HOLD_MS / 1000)}s`);
  } else if (recent429.length >= STRONG_WAVE) {
    const n = recent429.length;
    recent429.length = 0;
    lastSwapAt = now;
    mode = "dc";
    fallbackUntil = 0;
    console.log(`[OC-POOL] STRONG 429 wave on resi (${n}) -> RETURN dc (primary)`);
  } else if (DEBUG) {
    logState("resi-holding");
  }
  return mode;
}

// Tier the picker should draw from right now. Auto-returns to the dc primary
// when the fallback hold expires. Safe to call once per request.
export function currentPoolTier() {
  const now = Date.now();
  if (mode === "resi" && now >= fallbackUntil) {
    mode = "dc";
    fallbackUntil = 0;
    recent429.length = 0;
    lastSwapAt = now;
    console.log(`[OC-POOL] resi hold expired -> RETURN dc (primary)`);
  }
  if (DEBUG) logState("read");
  return mode;
}

// Observability.
export function poolTierState() {
  return {
    mode,
    fallbackRemainingMs: mode === "resi" ? Math.max(0, fallbackUntil - Date.now()) : 0,
    wave429: recent429.length,
    waveThreshold: WAVE_THRESHOLD,
    strongWave: STRONG_WAVE,
    waveWindowMs: WAVE_WINDOW_MS,
    lastSwapAt: lastSwapAt || null,
  };
}
