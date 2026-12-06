import { pool } from './db.js';

export interface PersistentRateResult {
  allowed: boolean;
  remaining: number;
  resetInSeconds: number;
  count: number;
}

let lastPruneMs = 0;

function maybePruneExpiredBuckets(): void {
  const now = Date.now();
  if (now - lastPruneMs < 15 * 60_000) return;
  lastPruneMs = now;
  pool
    .query(`DELETE FROM ctf_rate_limits WHERE updated_at < NOW() - INTERVAL '48 hours'`)
    .catch(() => {
      // ignore non-critical cleanup errors
    });
}

/**
 * Atomic PostgreSQL-backed sliding-window rate limiter using `ctf_rate_limits`
 * so Render restarts/redeploys never wipe active L1 or daily AI quota counters.
 */
export async function checkPersistentRateLimit(
  bucketKey: string,
  limit: number,
  windowMs: number
): Promise<PersistentRateResult> {
  maybePruneExpiredBuckets();
  const windowSec = Math.max(1, Math.ceil(windowMs / 1000));
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    await client.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [bucketKey]);

    const res = await client.query(
      `SELECT window_hits
       FROM ctf_rate_limits
       WHERE bucket_key = $1`,
      [bucketKey]
    );

    const now = Date.now();
    const cutoff = now - windowMs;
    const rawHits: Array<string | Date> = res.rows[0]?.window_hits || [];
    const freshTimestamps = rawHits
      .map((d) => new Date(d).getTime())
      .filter((ts) => Number.isFinite(ts) && ts > cutoff);

    if (freshTimestamps.length >= limit) {
      const oldest = freshTimestamps[0] || now;
      const resetInSeconds = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      await client.query(
        `INSERT INTO ctf_rate_limits (bucket_key, window_hits, updated_at)
         VALUES ($1, $2::timestamptz[], NOW())
         ON CONFLICT (bucket_key) DO UPDATE
         SET window_hits = EXCLUDED.window_hits, updated_at = NOW()`,
        [bucketKey, freshTimestamps.map((ts) => new Date(ts).toISOString())]
      );
      await client.query('COMMIT');
      return {
        allowed: false,
        remaining: 0,
        resetInSeconds,
        count: freshTimestamps.length,
      };
    }

    freshTimestamps.push(now);
    const oldest = freshTimestamps[0] || now;
    const resetInSeconds = Math.max(1, Math.min(windowSec, Math.ceil((oldest + windowMs - now) / 1000)));

    await client.query(
      `INSERT INTO ctf_rate_limits (bucket_key, window_hits, updated_at)
       VALUES ($1, $2::timestamptz[], NOW())
       ON CONFLICT (bucket_key) DO UPDATE
       SET window_hits = EXCLUDED.window_hits, updated_at = NOW()`,
      [bucketKey, freshTimestamps.map((ts) => new Date(ts).toISOString())]
    );
    await client.query('COMMIT');

    return {
      allowed: true,
      remaining: Math.max(0, limit - freshTimestamps.length),
      resetInSeconds,
      count: freshTimestamps.length,
    };
  } catch (err: any) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // ignore
    }
    console.error('[ZeroBreak RateLimit] DB limiter fallback:', err.message);
    // Fail open only if DB limiter is unreachable so tests/transient network issues don't deadlock
    return { allowed: true, remaining: limit - 1, resetInSeconds: windowSec, count: 1 };
  } finally {
    client.release();
  }
}
