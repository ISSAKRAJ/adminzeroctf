import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import { ensureSchema, pool } from './lib/db.js';
import { ctfRouter } from './routes/ctf.js';

const app = express();
const PORT = process.env.PORT || 5001;

// Trust the first reverse proxy hop (Render / Vercel / Nginx) so req.ip cannot be spoofed by clients
app.set('trust proxy', 1);

const allowedOrigins = (process.env.FRONTEND_URL || '')
  .split(',')
  .map((s) => s.trim().replace(/\/$/, ''))
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      // Allow server-to-server / curl / CLI tools with no Origin header
      if (!origin) return callback(null, true);
      const cleanOrigin = origin.replace(/\/$/, '');

      if (allowedOrigins.includes(cleanOrigin)) {
        return callback(null, true);
      }

      // Allow production and preview deployment URLs belonging to adminzeroctf on Vercel
      const isProjectVercelOrigin = /^https:\/\/adminzeroctf(?:-[a-z0-9-]+)?\.vercel\.app$/i.test(cleanOrigin);
      if (isProjectVercelOrigin) {
        return callback(null, true);
      }

      // Allow localhost / 127.0.0.1 in non-production or when FRONTEND_URL is not restricted
      const isLocalOrigin = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(cleanOrigin);
      if (isLocalOrigin || (process.env.NODE_ENV !== 'production' && allowedOrigins.length === 0)) {
        return callback(null, true);
      }

      if (allowedOrigins.length === 0) {
        return callback(null, true);
      }

      return callback(new Error(`Origin ${origin} not allowed by CORS`));
    },
    methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Admin-Key'],
    credentials: true,
    exposedHeaders: [
      'X-RateLimit-Limit',
      'X-RateLimit-Remaining',
      'X-RateLimit-Reset',
      'X-Threat-Count',
      'X-Threat-Threshold',
    ],
  })
);

app.use(express.json({ limit: '256kb' }));

// Root service info & Render default health probe
app.get('/', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'ZeroBreak CTF Backend',
    version: '3.0',
    health: '/health',
    api: '/api/ctf',
  });
});

// Health check (pass ?db=1 to warm PostgreSQL pool for Render uptime pings)
app.get('/health', async (req, res) => {
  let dbWarm = false;
  if (String(req.query.db) === '1') {
    try {
      await pool.query('SELECT 1');
      dbWarm = true;
    } catch {
      dbWarm = false;
    }
  }
  res.json({
    status: 'ok',
    service: 'ZeroBreak CTF Backend',
    version: '4.0',
    dbWarm,
    endpoints: [
      'POST /api/ctf/register',
      'POST /api/ctf/login',
      'GET  /api/ctf/me                      [Bearer token required]',
      'POST /api/ctf/profile                 [Bearer token required]',
      'GET  /api/ctf/me/certificate.pdf      [Bearer token required]',
      'GET  /api/ctf/certificate/verify/:code',
      'DELETE /api/ctf/me                    [Bearer token required]',
      'GET  /api/ctf/verify/:handle',
      'POST /api/ctf/attempt                 [Bearer token required]',
      'GET  /api/ctf/flags',
      'GET  /api/ctf/leaderboard',
      'GET  /api/ctf/audit',
      'GET  /api/ctf/ticker',
      'GET  /api/ctf/admin/dashboard         [X-Admin-Key required]',
      'GET  /api/ctf/admin/report.pdf        [X-Admin-Key required]',
      'POST /api/ctf/admin/results/publish   [X-Admin-Key required]',
    ],
    time: new Date().toISOString(),
  });
});

// CTF routes
app.use('/api/ctf', ctfRouter);

// Clean JSON error handler for malformed JSON bodies, payload limits, or CORS rejections
app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Malformed JSON request body.', code: 'INVALID_JSON' });
  }
  if (err?.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Payload exceeds 256KB limit.', code: 'PAYLOAD_TOO_LARGE' });
  }
  const msg = String(err?.message || 'Request failed');
  if (msg.includes('not allowed by CORS')) {
    return res.status(403).json({ error: msg, code: 'CORS_FORBIDDEN' });
  }
  console.error('[ZeroBreak HTTP] Unhandled route error:', msg);
  return res.status(500).json({ error: 'Internal server error.', code: 'INTERNAL_ERROR' });
});

process.on('unhandledRejection', (reason) => {
  console.error('[ZeroBreak Process] Unhandled rejection:', reason);
});

process.on('uncaughtException', (err) => {
  console.error('[ZeroBreak Process] Uncaught exception:', err);
});

async function start(): Promise<void> {
  try {
    await ensureSchema();
    console.log('[ZeroBreak CTF] Database schema verified.');
  } catch (err: any) {
    console.error('[ZeroBreak CTF] Schema initialization warning:', err.message);
  }

  const server = app.listen(PORT, () => {
    console.log(`╔═════════════════════════════════════════════╗`);
    console.log(`║   ZeroBreak CTF Backend v3.0 Running        ║`);
    console.log(`║   Port: ${String(PORT).padEnd(5)} | Env: ${(process.env.NODE_ENV || 'development').padEnd(16)}║`);
    console.log(`║   Admin: /api/ctf/admin/dashboard           ║`);
    console.log(`╚═════════════════════════════════════════════╝`);
  });

  // Exceed Render/Cloudflare 60s upstream idle keepalive to prevent spurious 502 resets
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 66_000;
}

start();
