import { pool } from '../db.js';

/**
 * ZeroBreak CTF — Behavioral Ban Guard (L10)
 * Persists repeated security violations per authenticated participant in PostgreSQL.
 * Enforces timed L10 quarantine bans (60s) so players earn the flag without
 * permanently soft-locking themselves out of remaining CTF layers, while also
 * honoring manual permanent admin bans (`is_banned = TRUE`).
 */

export const HARD_BAN_THRESHOLD = 5;
export const QUARANTINE_SECONDS = 60;

export interface BanStatus {
  blocked: boolean;
  permanent: boolean;
  reason?: string;
  threatCount: number;
  banCount: number;
  retryAfterSeconds?: number;
}

export interface ViolationRecordResult {
  threatCount: number;
  triggeredBan: boolean;
  banUntil?: string | null;
}

export async function checkBehavioralBan(participantId: number): Promise<BanStatus> {
  const res = await pool.query(
    `SELECT violation_count, ban_count, banned_until, is_banned, ban_reason
     FROM ctf_participants
     WHERE id = $1`,
    [participantId]
  );

  if (res.rows.length === 0) {
    return { blocked: false, permanent: false, threatCount: 0, banCount: 0 };
  }

  const row = res.rows[0];
  const threatCount = Number(row.violation_count || 0);
  const banCount = Number(row.ban_count || 0);

  if (row.is_banned) {
    return {
      blocked: true,
      permanent: true,
      threatCount,
      banCount,
      reason: `[ZeroBreak L10] PERMANENT BAN: Account suspended by CTF administrators. ${row.ban_reason || ''}`.trim(),
    };
  }

  if (row.banned_until) {
    const remainingMs = new Date(row.banned_until).getTime() - Date.now();
    if (remainingMs > 0) {
      const retryAfterSeconds = Math.max(1, Math.ceil(remainingMs / 1000));
      return {
        blocked: true,
        permanent: false,
        threatCount,
        banCount,
        retryAfterSeconds,
        reason: `[ZeroBreak L10] BEHAVIORAL HARD BAN: Session quarantined for ${retryAfterSeconds}s after ${HARD_BAN_THRESHOLD}+ security violations (${row.ban_reason || 'Repeated malicious activity'}).`,
      };
    }

    // Quarantine window elapsed — reset violation counter so player can resume other layers
    await pool.query(
      `UPDATE ctf_participants SET banned_until = NULL, violation_count = 0 WHERE id = $1`,
      [participantId]
    );
    return { blocked: false, permanent: false, threatCount: 0, banCount };
  }

  return { blocked: false, permanent: false, threatCount, banCount };
}

export async function recordThreat(
  participantId: number,
  reason = 'Repeated security violations'
): Promise<ViolationRecordResult> {
  try {
    const res = await pool.query(
      `UPDATE ctf_participants
       SET
         violation_count = COALESCE(violation_count, 0) + 1,
         ban_count = CASE
           WHEN COALESCE(violation_count, 0) + 1 >= $2 AND (banned_until IS NULL OR banned_until <= NOW())
           THEN COALESCE(ban_count, 0) + 1
           ELSE COALESCE(ban_count, 0)
         END,
         banned_until = CASE
           WHEN COALESCE(violation_count, 0) + 1 >= $2 AND (banned_until IS NULL OR banned_until <= NOW())
           THEN NOW() + ($3 || ' seconds')::INTERVAL
           ELSE banned_until
         END,
         ban_reason = CASE
           WHEN COALESCE(violation_count, 0) + 1 >= $2
           THEN $4
           ELSE ban_reason
         END,
         last_seen = NOW()
       WHERE id = $1
       RETURNING violation_count, banned_until`,
      [participantId, HARD_BAN_THRESHOLD, String(QUARANTINE_SECONDS), reason]
    );

    if (res.rows.length === 0) {
      return { threatCount: 0, triggeredBan: false, banUntil: null };
    }

    const threatCount = Number(res.rows[0].violation_count || 0);
    const banUntil = res.rows[0].banned_until ? new Date(res.rows[0].banned_until).toISOString() : null;
    const triggeredBan = threatCount >= HARD_BAN_THRESHOLD;

    if (triggeredBan) {
      console.warn(`[ZeroBreak L10] QUARANTINE BAN ISSUED for pid=${participantId} (${QUARANTINE_SECONDS}s) — ${reason}`);
    }

    return { threatCount, triggeredBan, banUntil };
  } catch (err: any) {
    console.error('[ZeroBreak L10] Failed to persist threat count:', err.message);
    return { threatCount: 0, triggeredBan: false, banUntil: null };
  }
}
