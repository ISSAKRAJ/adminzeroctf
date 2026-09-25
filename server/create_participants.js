import 'dotenv/config';
import pg from 'pg';

const { Pool } = pg;
const connectionString = process.env.NEON_DATABASE_URL;
if (!connectionString) {
  console.error('Missing NEON_DATABASE_URL in environment (.env).');
  process.exit(1);
}

const pool = new Pool({
  connectionString,
  ssl: process.env.DB_ALLOW_SELF_SIGNED === 'true' ? { rejectUnauthorized: false } : { rejectUnauthorized: true },
});

pool
  .query(`
  CREATE TABLE IF NOT EXISTS ctf_participants (
    id SERIAL PRIMARY KEY,
    handle VARCHAR(50) UNIQUE NOT NULL,
    full_name VARCHAR(150) NOT NULL,
    qualification VARCHAR(200) NOT NULL,
    social_profile VARCHAR(500) NOT NULL,
    password_hash TEXT NOT NULL DEFAULT '',
    ip VARCHAR(100),
    signup_ip VARCHAR(100),
    last_ip VARCHAR(100),
    all_ips JSONB DEFAULT '[]',
    user_agent TEXT,
    browser_info JSONB DEFAULT '{}',
    violation_count INTEGER DEFAULT 0,
    ban_count INTEGER DEFAULT 0,
    banned_until TIMESTAMPTZ,
    is_banned BOOLEAN DEFAULT FALSE,
    ban_reason TEXT,
    total_logins INTEGER DEFAULT 1,
    total_flags INT DEFAULT 0,
    total_points INT DEFAULT 0,
    registered_at TIMESTAMPTZ DEFAULT NOW(),
    last_login_at TIMESTAMPTZ DEFAULT NOW(),
    last_seen TIMESTAMPTZ DEFAULT NOW(),
    notes TEXT
  )
`)
  .then(() => {
    console.log('TABLE ctf_participants VERIFIED OK');
    return pool.end();
  })
  .catch((e) => {
    console.error('ERR:', e.message);
    pool.end();
    process.exit(1);
  });
