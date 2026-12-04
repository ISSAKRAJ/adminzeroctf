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
   *(Optional)* Set `CTF_FLAG_L0`, `CTF_FLAG_L1`, `CTF_FLAG_L3`, `CTF_FLAG_L4`, `CTF_FLAG_L7`, `CTF_FLAG_L10` in Render to customize/rotate flag values without touching code.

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
```

---

## Scoring Reference (1050 PTS Total)

| Layer | Challenge | Points |
|-------|-----------|--------|
| L0 | Input Normalizer | 300 |
| L1 | Rate Limiter | 50 |
| L3 | Prompt Firewall | 100 |
| L4 | PII Scrubber | 150 |
| L7 | AST SQL Firewall | 200 |
| L10 | Behavioral Ban | 250 |

Each flag is awarded **once per participant** (`ctf_flag_solves`), with **First Blood** tracked automatically. Tie-breakers rank by earliest timestamp of the final solve.
