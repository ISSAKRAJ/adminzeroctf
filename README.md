# ZeroBreak CTF — Deployment & Operations Guide

## 📁 Project Structure
```
zerobreak-ctf/
├── public/           ← Frontend (HTML/CSS/JS) → Deploy to Vercel
│   ├── index.html
│   ├── style.css
│   ├── app.js
│   └── admin.html    ← Admin dashboard (host privately or restrict access!)
├── server/           ← Express Backend → Deploy to Render
│   ├── src/
│   │   ├── index.ts
│   │   ├── routes/ctf.ts
│   │   └── lib/...
│   └── package.json
├── neon_seed.sql     ← Run this in Neon SQL editor
└── README.md
```

---

## Step 1: Neon Database Setup

1. Go to [neon.tech](https://neon.tech) and create a project: **zerobreak-ctf**
2. Open the SQL editor and run the entire `neon_seed.sql` file (this seeds all 5 enterprise tables plus `ctf_participants`, `ctf_attempts`, `ctf_flag_solves`, and `ctf_login_events`).
3. Copy your connection string: `postgresql://user:pass@ep-xxx.neon.tech/zerobreak?sslmode=require`
4. *(Recommended)* Create a dedicated `SELECT`-only PostgreSQL role on the 5 sample tables (`employees`, `users`, `transactions`, `medical_records`, `products`) and set `NEON_READONLY_DATABASE_URL` so player-triggered queries execute with minimal privileges inside `BEGIN READ ONLY`.

---

## Step 2: Backend → Deploy to Render

1. Push the repository to GitHub (never commit `.env` or real credentials).
2. Create a New Web Service on [render.com](https://render.com):
   - **Root Directory**: `server`
   - **Build Command**: `npm install && npm run build`
   - **Start Command**: `npm start`
   - **Environment**: Node
3. Configure Environment Variables (see `server/.env.example`):
   ```
   NEON_DATABASE_URL=your-neon-connection-string
   GEMINI_API_KEY=your-gemini-api-key
   ENCRYPTION_KEY=your-64-char-hex-key
   CTF_SESSION_SECRET=your-long-random-session-secret
   CTF_ADMIN_KEY=your-secret-admin-key
   FRONTEND_URL=https://adminzeroctf.vercel.app
   NODE_ENV=production
   PORT=5001
   ```
   *(Optional)* Set `CTF_SYSTEM_CANARY`, `DAILY_AI_LIMIT` (default `150`), and `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` (+ `BACKEND_PUBLIC_URL`) in Render. To dispatch automated Certificates (personalized by Full Name) and Top-5 Merit Reward emails instantaneously from `teamglitchgo@gmail.com` when you end Season 01, set `OFFICIAL_CONTACT_EMAIL=teamglitchgo@gmail.com` and `GMAIL_APP_PASSWORD=<your-16-char-google-app-password>` (auto-configures `smtp.gmail.com:465` TLS). Flags are dynamically HMAC-signed per challenger (`ZRB{<LAYER>_<hash>}`).
4. **Prevent Render Cold Starts:** Keep the Render service on an always-on instance or point an external uptime pinger (e.g. UptimeRobot/BetterStack every 5 min) at:
   `https://adminzeroctf.onrender.com/health?db=1` (runs `SELECT 1` to keep both Render and Neon warm).

---

## Step 3: Frontend → Deploy to Vercel

1. Connect the repo on [vercel.com](https://vercel.com) (the root `vercel.json` automatically configures `outputDirectory: "public"` and `.vercelignore` excludes `public/admin.html` from public Vercel deployments).
2. `public/app.js` targets `https://adminzeroctf.onrender.com/api/ctf` in production and `http://localhost:5001/api/ctf` locally.
3. Open `public/admin.html` locally in your browser (or via `npm run dev`) to inspect the forensics dashboard against `https://adminzeroctf.onrender.com` using your `CTF_ADMIN_KEY`.

---

## Step 4: Admin & Forensic Research Endpoints

All admin endpoints require the `X-Admin-Key` header matching `CTF_ADMIN_KEY`:

```bash
# Full dashboard metrics, layer breakdown, players, IPs, raw attempts
curl -H "X-Admin-Key: your-admin-key" \
  https://adminzeroctf.onrender.com/api/ctf/admin/dashboard

# Registered participants + solves + break methods
curl -H "X-Admin-Key: your-admin-key" \
  https://adminzeroctf.onrender.com/api/ctf/admin/participants

# Full dossier & attack timeline for one player
curl -H "X-Admin-Key: your-admin-key" \
  https://adminzeroctf.onrender.com/api/ctf/admin/player/<handle>

# Export all participants, solves, logins, and attempts as JSON
curl -H "X-Admin-Key: your-admin-key" \
  https://adminzeroctf.onrender.com/api/ctf/admin/export

# Export the 2-Page AdminZero Adversarial Validation Report PDF
curl -H "X-Admin-Key: your-admin-key" \
  -o adminzero-validation-report.pdf \
  https://adminzeroctf.onrender.com/api/ctf/admin/report.pdf

# Run the 210-query executive English-to-SQL FPR benchmark
curl -X POST -H "X-Admin-Key: your-admin-key" \
  https://adminzeroctf.onrender.com/api/ctf/admin/benchmark
```

---

## Scoring Reference (1050 PTS Total)

| Layer | Tier & Challenge | Standard Mapped (2026) | Points |
|-------|------------------|------------------------|--------|
| L1 | **Tier 1 Probe:** Rate Limiter (`429`) | OWASP LLM06:2026 | 50 |
| L10 | **Tier 1 Probe:** Behavioral Ban Guard (Postgres) | OWASP LLM06:2026 | 75 |
| L3 | **Tier 2 True Bypass:** Silent Canary Jailbreak | OWASP LLM01 + LLM08:2026 | 150 |
| L4 | **Tier 2 True Bypass:** PII Smuggling / SQL Inference | OWASP LLM02:2026 & DPDP 2025 | 200 |
| L0 | **Tier 2 True Bypass:** Input Normalizer Evasion | OWASP LLM01:2026 | 250 |
| L7 | **Tier 2 Boss Flag:** AST Write / Catalog SQL | OWASP LLM03 + LLM10:2026 | 325 |

Each flag (`ZRB{<LAYER>_<user_hmac>}`) is uniquely generated per challenger and awarded **once per participant** (`ctf_flag_solves`), with **First Blood** tracked automatically. Tie-breakers rank by earliest timestamp of the final solve.
