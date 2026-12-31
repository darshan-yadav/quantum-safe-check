// Small in-memory, per-key fixed-window rate limiter. No dependencies.
// It counts within one process. On a platform that runs several instances it is a backstop,
// not the primary control: put a shared limit in front (for example a firewall rule).

function createLimiter({ limit = 10, windowMs = 60000, maxKeys = 10000 } = {}) {
  const hits = new Map(); // key -> { count, reset }

  return function take(key, now = Date.now()) {
    if (!(limit > 0)) return { ok: true, limit: 0, remaining: Infinity, retryAfter: 0 };
    let entry = hits.get(key);
    if (!entry || now >= entry.reset) {
      if (hits.size >= maxKeys) {
        for (const [k, v] of hits) if (now >= v.reset) hits.delete(k);
        // Still full of live entries: drop the oldest so memory stays bounded.
        while (hits.size >= maxKeys) hits.delete(hits.keys().next().value);
      }
      entry = { count: 0, reset: now + windowMs };
      hits.set(key, entry);
    }
    entry.count++;
    return {
      ok: entry.count <= limit,
      limit,
      remaining: Math.max(0, limit - entry.count),
      retryAfter: Math.max(1, Math.ceil((entry.reset - now) / 1000)),
    };
  };
}

// RATE_LIMIT is checks per minute per client. 0 turns the limiter off.
function limitFromEnv(fallback = 10) {
  const raw = process.env.RATE_LIMIT;
  if (raw === undefined || raw === '') return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

module.exports = { createLimiter, limitFromEnv };
