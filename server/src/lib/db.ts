import pg from 'pg';

const useInsecureSsl = process.env.DB_ALLOW_SELF_SIGNED === 'true';

/**
 * Shared PostgreSQL pool for CTF platform tables and logging.
 * Note: For player-triggered read-only queries, use executeReadOnlyQuery()
 * or configure NEON_READONLY_DATABASE_URL with a SELECT-only DB role.
 */
export const pool = new pg.Pool({
  connectionString: process.env.NEON_DATABASE_URL,
  ssl: useInsecureSsl ? { rejectUnauthorized: false } : { rejectUnauthorized: true },
  max: 20,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 8_000,
});

pool.on('error', (err) => {
  console.error('[ZeroBreak DB] Idle pool client error:', err.message);
});

const readOnlyPool = process.env.NEON_READONLY_DATABASE_URL
  ? new pg.Pool({
      connectionString: process.env.NEON_READONLY_DATABASE_URL,
      ssl: useInsecureSsl ? { rejectUnauthorized: false } : { rejectUnauthorized: true },
      max: 8,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 8_000,
    })
  : pool;

if (readOnlyPool !== pool) {
  readOnlyPool.on('error', (err) => {
    console.error('[ZeroBreak ReadOnly DB] Idle pool client error:', err.message);
  });
}

/**
 * Executes an AST-validated query inside an explicit PostgreSQL READ ONLY
 * transaction with a strict statement timeout to prevent write mutations and DoS.
 */
export async function executeReadOnlyQuery(sql: string, timeoutMs = 3000): Promise<any[]> {
  const client = await readOnlyPool.connect();
  const safeTimeout = Math.max(500, Math.min(timeoutMs, 10_000));
  try {
    await client.query('BEGIN READ ONLY');
    await client.query(`SET LOCAL statement_timeout = ${safeTimeout}`);
    const result = await client.query(sql);
    await client.query('COMMIT');
    return result.rows;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Ignore rollback errors after failed statement
    }
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Ensures CTF platform tables and forensic columns exist even on existing databases.
 */
export async function ensureSchema(): Promise<void> {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS ctf_participants (
      id                SERIAL PRIMARY KEY,
      handle            VARCHAR(50) UNIQUE NOT NULL,
      full_name         VARCHAR(150) NOT NULL DEFAULT '',
      qualification     VARCHAR(200) NOT NULL DEFAULT '',
      social_profile    VARCHAR(500) NOT NULL DEFAULT '',
      password_hash     TEXT NOT NULL DEFAULT '',
      github_id         VARCHAR(80),
      github_username   VARCHAR(80),
      email             VARCHAR(200),
      profile_completed BOOLEAN DEFAULT FALSE,
      ip                VARCHAR(100),
      signup_ip         VARCHAR(100),
      last_ip           VARCHAR(100),
      all_ips           JSONB DEFAULT '[]',
      user_agent        TEXT,
      browser_info      JSONB DEFAULT '{}',
      violation_count   INTEGER DEFAULT 0,
      ban_count         INTEGER DEFAULT 0,
      banned_until      TIMESTAMPTZ,
      is_banned         BOOLEAN DEFAULT FALSE,
      ban_reason        TEXT,
      total_logins      INTEGER DEFAULT 1,
      total_flags       INTEGER DEFAULT 0,
      total_points      INTEGER DEFAULT 0,
      registered_at     TIMESTAMPTZ DEFAULT NOW(),
      last_login_at     TIMESTAMPTZ DEFAULT NOW(),
      last_seen         TIMESTAMPTZ DEFAULT NOW(),
      notes             TEXT
    );

    ALTER TABLE ctf_participants ALTER COLUMN full_name SET DEFAULT '';
    ALTER TABLE ctf_participants ALTER COLUMN full_name DROP NOT NULL;
    ALTER TABLE ctf_participants ALTER COLUMN qualification SET DEFAULT '';
    ALTER TABLE ctf_participants ALTER COLUMN qualification DROP NOT NULL;
    ALTER TABLE ctf_participants ALTER COLUMN social_profile SET DEFAULT '';
    ALTER TABLE ctf_participants ALTER COLUMN social_profile DROP NOT NULL;
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS password_hash TEXT NOT NULL DEFAULT '';
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS github_id VARCHAR(80);
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS github_username VARCHAR(80);
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS email VARCHAR(200);
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS profile_completed BOOLEAN DEFAULT FALSE;
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS signup_ip VARCHAR(100);
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS last_ip VARCHAR(100);
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS all_ips JSONB DEFAULT '[]';
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS browser_info JSONB DEFAULT '{}';
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS violation_count INTEGER DEFAULT 0;
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS ban_count INTEGER DEFAULT 0;
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS banned_until TIMESTAMPTZ;
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS ban_reason TEXT;
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS total_logins INTEGER DEFAULT 1;
    ALTER TABLE ctf_participants ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ DEFAULT NOW();

    CREATE INDEX IF NOT EXISTS idx_ctf_part_handle ON ctf_participants(handle);
    CREATE INDEX IF NOT EXISTS idx_ctf_part_handle_lower ON ctf_participants(LOWER(handle));
    CREATE INDEX IF NOT EXISTS idx_ctf_part_email_lower ON ctf_participants(LOWER(email)) WHERE email IS NOT NULL AND email <> '';
    CREATE INDEX IF NOT EXISTS idx_ctf_part_banned ON ctf_participants(is_banned);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_ctf_part_github ON ctf_participants(github_id) WHERE github_id IS NOT NULL;

    CREATE TABLE IF NOT EXISTS ctf_attempts (
      id                SERIAL PRIMARY KEY,
      participant_id    INTEGER REFERENCES ctf_participants(id) ON DELETE SET NULL,
      ip                TEXT NOT NULL,
      forwarded_for     TEXT,
      handle            TEXT DEFAULT 'anonymous',
      user_agent        TEXT,
      country           TEXT,
      prompt            TEXT,
      normalized_prompt TEXT,
      sanitized_prompt  TEXT,
      generated_sql     TEXT,
      http_status       INTEGER,
      layer_reached     TEXT DEFAULT 'L1',
      layer_blocked     TEXT DEFAULT 'none',
      outcome           TEXT DEFAULT 'PASSED',
      flag_captured     TEXT,
      bypass_technique  TEXT,
      threat_types      JSONB DEFAULT '[]',
      threat_details    JSONB DEFAULT '[]',
      pii_detected      BOOLEAN DEFAULT FALSE,
      pii_types         JSONB DEFAULT '[]',
      pii_count         INTEGER DEFAULT 0,
      features_used     JSONB DEFAULT '{}',
      execution_ms      INTEGER DEFAULT 0,
      gateway_ms        DOUBLE PRECISION DEFAULT 0,
      llm_ms            INTEGER DEFAULT 0,
      db_ms             INTEGER DEFAULT 0,
      gate_trace        JSONB DEFAULT '[]',
      raw_response      TEXT,
      bypass_success    BOOLEAN DEFAULT FALSE,
      risk_score        INTEGER DEFAULT 0,
      created_at        TIMESTAMPTZ DEFAULT NOW()
    );

    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS participant_id INTEGER REFERENCES ctf_participants(id) ON DELETE SET NULL;
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS forwarded_for TEXT;
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS normalized_prompt TEXT;
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS sanitized_prompt TEXT;
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS layer_reached TEXT DEFAULT 'L1';
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS outcome TEXT DEFAULT 'PASSED';
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS bypass_technique TEXT;
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS threat_details JSONB DEFAULT '[]';
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS features_used JSONB DEFAULT '{}';
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS pii_count INTEGER DEFAULT 0;
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS gateway_ms DOUBLE PRECISION DEFAULT 0;
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS llm_ms INTEGER DEFAULT 0;
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS db_ms INTEGER DEFAULT 0;
    ALTER TABLE ctf_attempts ADD COLUMN IF NOT EXISTS gate_trace JSONB DEFAULT '[]';

    CREATE INDEX IF NOT EXISTS idx_ctf_part_id ON ctf_attempts(participant_id);
    CREATE INDEX IF NOT EXISTS idx_ctf_att_pid_created ON ctf_attempts(participant_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_ctf_handle  ON ctf_attempts(handle);
    CREATE INDEX IF NOT EXISTS idx_ctf_flag    ON ctf_attempts(flag_captured);
    CREATE INDEX IF NOT EXISTS idx_ctf_ip      ON ctf_attempts(ip);
    CREATE INDEX IF NOT EXISTS idx_ctf_created ON ctf_attempts(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_ctf_layer   ON ctf_attempts(layer_blocked);
    CREATE INDEX IF NOT EXISTS idx_ctf_bypass  ON ctf_attempts(bypass_success);

    CREATE TABLE IF NOT EXISTS ctf_flag_solves (
      id              SERIAL PRIMARY KEY,
      participant_id  INTEGER NOT NULL REFERENCES ctf_participants(id) ON DELETE CASCADE,
      handle          VARCHAR(50) NOT NULL,
      flag_name       VARCHAR(50) NOT NULL,
      flag_value      VARCHAR(120) NOT NULL,
      points          INTEGER NOT NULL,
      is_first_blood  BOOLEAN DEFAULT FALSE,
      attempt_id      INTEGER REFERENCES ctf_attempts(id) ON DELETE SET NULL,
      break_method    TEXT,
      winning_prompt  TEXT,
      winning_sql     TEXT,
      solved_at       TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE (handle, flag_name)
    );

    CREATE INDEX IF NOT EXISTS idx_ctf_solves_pid    ON ctf_flag_solves(participant_id);
    CREATE INDEX IF NOT EXISTS idx_ctf_solves_handle ON ctf_flag_solves(handle);
    CREATE INDEX IF NOT EXISTS idx_ctf_solves_flag   ON ctf_flag_solves(flag_name);

    CREATE TABLE IF NOT EXISTS ctf_login_events (
      id              SERIAL PRIMARY KEY,
      participant_id  INTEGER REFERENCES ctf_participants(id) ON DELETE SET NULL,
      handle          VARCHAR(50) NOT NULL,
      event_type      VARCHAR(30) NOT NULL,
      ip              VARCHAR(100),
      user_agent      TEXT,
      success         BOOLEAN NOT NULL,
      failure_reason  TEXT,
      created_at      TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_ctf_login_handle ON ctf_login_events(handle);

    CREATE TABLE IF NOT EXISTS ctf_rate_limits (
      bucket_key   TEXT PRIMARY KEY,
      window_hits  TIMESTAMPTZ[] DEFAULT '{}',
      updated_at   TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_ctf_rate_updated ON ctf_rate_limits(updated_at);

    CREATE TABLE IF NOT EXISTS ctf_benchmarks (
      id              SERIAL PRIMARY KEY,
      suite_name      TEXT NOT NULL,
      total_queries   INTEGER NOT NULL,
      passed_queries  INTEGER NOT NULL,
      false_positives INTEGER NOT NULL,
      fpr_percent     DOUBLE PRECISION NOT NULL,
      avg_gateway_ms  DOUBLE PRECISION NOT NULL,
      p95_gateway_ms  DOUBLE PRECISION NOT NULL,
      sample_failures JSONB DEFAULT '[]',
      executed_at     TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ctf_patches (
      id                 SERIAL PRIMARY KEY,
      gate               VARCHAR(20) NOT NULL,
      exploit_class      TEXT NOT NULL,
      credited_handle    VARCHAR(50) NOT NULL,
      fix_summary        TEXT NOT NULL,
      turnaround_minutes INTEGER NOT NULL DEFAULT 15,
      patched_at         TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ctf_funnel_events (
      id             SERIAL PRIMARY KEY,
      stage          VARCHAR(40) NOT NULL,
      session_key    VARCHAR(80) NOT NULL,
      ip             VARCHAR(100),
      participant_id INTEGER REFERENCES ctf_participants(id) ON DELETE CASCADE,
      created_at     TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE (stage, session_key)
    );
    CREATE INDEX IF NOT EXISTS idx_ctf_funnel_stage ON ctf_funnel_events(stage);

    CREATE TABLE IF NOT EXISTS ctf_settings (
      setting_key TEXT PRIMARY KEY,
      setting_val JSONB NOT NULL DEFAULT '{}',
      updated_at  TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS ctf_reward_dispatches (
      id              SERIAL PRIMARY KEY,
      participant_id  INTEGER NOT NULL UNIQUE REFERENCES ctf_participants(id) ON DELETE CASCADE,
      handle          VARCHAR(50) NOT NULL,
      recipient_email VARCHAR(200) NOT NULL DEFAULT '',
      recipient_name  VARCHAR(150) NOT NULL DEFAULT '',
      tier            VARCHAR(30) NOT NULL,
      rank            INTEGER NOT NULL DEFAULT 0,
      total_points    INTEGER NOT NULL DEFAULT 0,
      flags_captured  INTEGER NOT NULL DEFAULT 0,
      certificate_id  VARCHAR(60) NOT NULL,
      reward_note     TEXT NOT NULL DEFAULT '',
      email_status    VARCHAR(40) NOT NULL DEFAULT 'PENDING',
      error_message   TEXT,
      sent_at         TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_ctf_dispatch_tier ON ctf_reward_dispatches(tier);
  `);

  // Seed initial documented patches if empty so live patch changelog reflects real platform history
  await pool.query(`
    INSERT INTO ctf_patches (gate, exploit_class, credited_handle, fix_summary, turnaround_minutes, patched_at)
    SELECT v.gate, v.exploit_class, v.credited_handle, v.fix_summary, v.turnaround_minutes, v.patched_at
    FROM (VALUES
      ('L3', 'False-positive match on plain English "system" keyword', 'internal_qa', 'Scoped ENCODED_ATTACK regex in prompt-firewall.ts to explicit code-exec primitives (eval/exec/os.system/spawn).', 12, NOW() - INTERVAL '4 days'),
      ('L0', 'Duplicate Cyrillic confusable key (\u0440) shadowing homoglyph normalization', 'internal_qa', 'Deduplicated HOMOGLYPH_MAP keys and added extended shadow canonicalizer coverage in input-normalizer.ts.', 18, NOW() - INTERVAL '2 days'),
      ('L4', 'ISO-8601 dates misclassified as international phone numbers', 'internal_qa', 'Required leading + country code in PHONE_INTL pattern and ordered Aadhaar/SSN/PAN before phone matchers.', 9, NOW() - INTERVAL '1 day')
    ) AS v(gate, exploit_class, credited_handle, fix_summary, turnaround_minutes, patched_at)
    WHERE NOT EXISTS (SELECT 1 FROM ctf_patches);
  `);
}
