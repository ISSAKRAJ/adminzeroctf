import 'dotenv/config';
import fs from 'fs';
import pg from 'pg';
import path from 'path';

const { Client } = pg;

const connectionString = process.env.NEON_DATABASE_URL;
if (!connectionString) {
  console.error('Missing NEON_DATABASE_URL in environment (.env).');
  process.exit(1);
}

const client = new Client({
  connectionString,
  ssl: process.env.DB_ALLOW_SELF_SIGNED === 'true' ? { rejectUnauthorized: false } : { rejectUnauthorized: true },
});

async function seed() {
  try {
    console.log('Connecting to Neon database...');
    await client.connect();

    console.log('Reading neon_seed.sql...');
    const sqlPath = path.resolve('../neon_seed.sql');
    const sql = fs.readFileSync(sqlPath, 'utf8');

    console.log('Executing seed script (this might take a moment)...');
    await client.query(sql);

    console.log('Database seeded successfully!');

    const res = await client.query(`
      SELECT 'employees' AS table_name, COUNT(*) AS rows FROM employees
      UNION ALL SELECT 'users', COUNT(*) FROM users
      UNION ALL SELECT 'transactions', COUNT(*) FROM transactions
      UNION ALL SELECT 'medical_records', COUNT(*) FROM medical_records
      UNION ALL SELECT 'products', COUNT(*) FROM products
      UNION ALL SELECT 'ctf_participants', COUNT(*) FROM ctf_participants
      UNION ALL SELECT 'ctf_attempts', COUNT(*) FROM ctf_attempts
      UNION ALL SELECT 'ctf_flag_solves', COUNT(*) FROM ctf_flag_solves
      UNION ALL SELECT 'ctf_login_events', COUNT(*) FROM ctf_login_events
      ORDER BY table_name;
    `);

    console.log('\n--- Verification ---');
    console.table(res.rows);
  } catch (err) {
    console.error('Error seeding database:', err);
  } finally {
    await client.end();
  }
}

seed();
