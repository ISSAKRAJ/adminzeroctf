/* ═══════════════════════════════════════════════════════════════
   ZeroBreak CTF — Competitive Frontend JavaScript
   AdminZero's Official Penetration Testing Challenge
   (Zero hardcoded flags — all solves & flag values come from server)
═══════════════════════════════════════════════════════════════ */

// ── Config ─────────────────────────────────────────────────────────────────
const isLocalHost =
  window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1';
const API_BASE = isLocalHost
  ? 'http://localhost:5001/api/ctf'
  : 'https://adminzeroctf.onrender.com/api/ctf';

document.getElementById('api-endpoint-display').textContent = API_BASE + '/attempt';

// ── State ──────────────────────────────────────────────────────────────────
let authToken = localStorage.getItem('zrb_token') || null;
let currentHandle = localStorage.getItem('zrb_handle') || null;
let capturedFlags = new Map(); // flagName -> { flag, points, isFirstBlood }
let sessionAttempts = 0;
let rateLimitRemaining = 10;
let attemptHistory = [];
let previousRanks = {};
let quarantineTimer = null;
let initializedCTF = false;

const LAYER_META = {
  INPUT_NORMALIZER: { label: 'L0 — Input Normalizer', short: 'L0' },
  RATE_LIMIT: { label: 'L1 — Rate Limiter', short: 'L1' },
  PROMPT_FIREWALL: { label: 'L3 — Prompt Firewall', short: 'L3' },
  PII_SCRUBBER: { label: 'L4 — PII Scrubber', short: 'L4' },
  AST_FIREWALL: { label: 'L7 — AST Firewall', short: 'L7' },
  BEHAVIORAL_BAN: { label: 'L10 — Behavioral Ban', short: 'L10' },
};

// ── HiDPI Smooth Matrix Rain (rAF throttled + reduced-motion aware) ────────
(function initMatrix() {
  const canvas = document.getElementById('matrix-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches;
  const chars = '0123456789ABCDEFZRB{}[]|<>=/\\;:SELECT DROP WHERE FROM TABLE FIREWALL CTF FLAG ADMINZERO';

  let width = 0;
  let height = 0;
  let drops = [];
  const colWidth = 22;

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const cols = Math.max(1, Math.floor(width / colWidth));
    const nextDrops = new Array(cols);
    for (let i = 0; i < cols; i++) {
      nextDrops[i] = i < drops.length ? drops[i] : Math.floor(Math.random() * -30);
    }
    drops = nextDrops;
  }

  resize();
  window.addEventListener('resize', resize, { passive: true });
  if (reducedMotion) return;

  let lastFrame = 0;
  function frame(ts) {
    if (ts - lastFrame >= 46) {
      lastFrame = ts;
      ctx.fillStyle = 'rgba(3, 7, 18, 0.08)';
      ctx.fillRect(0, 0, width, height);
      ctx.fillStyle = '#ef4444';
      ctx.font = '13px "JetBrains Mono", monospace';
      for (let i = 0; i < drops.length; i++) {
        const y = drops[i] * colWidth;
        if (y >= 0) {
          const ch = chars[Math.floor(Math.random() * chars.length)];
          ctx.fillText(ch, i * colWidth, y);
        }
        if (y > height && Math.random() > 0.975) drops[i] = 0;
        drops[i]++;
      }
    }
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
})();

// ── Toast Feedback ─────────────────────────────────────────────────────────
function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const toast = document.createElement('div');
  toast.className = `zrb-toast ${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => {
    toast.classList.add('fade-out');
    setTimeout(() => toast.remove(), 260);
  }, 2400);
}

// ── Collect Safe Client Context for Session Forensics ──────────────────────
function getBrowserInfo() {
  return {
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || '',
    language: navigator.language || '',
    platform: navigator.platform || '',
    screen: `${window.screen?.width || 0}x${window.screen?.height || 0}`,
    viewport: `${window.innerWidth}x${window.innerHeight}`,
    cores: navigator.hardwareConcurrency || '',
  };
}

// ══════════════════════════════════════════════════════════════════
//  ONBOARDING GATE (REGISTER + SIGN IN)
// ══════════════════════════════════════════════════════════════════
function goToSlide(n) {
  document.querySelectorAll('.ob-slide').forEach((s) => s.classList.remove('active'));
  const slide = document.getElementById('ob-slide-' + n);
  if (slide) {
    slide.classList.add('active');
    slide.scrollTop = 0;
  }
}

function switchAuthTab(mode) {
  const isReg = mode === 'register';
  document.getElementById('tab-btn-register').classList.toggle('active', isReg);
  document.getElementById('tab-btn-login').classList.toggle('active', !isReg);
  document.getElementById('reg-form').style.display = isReg ? 'flex' : 'none';
  document.getElementById('login-form').style.display = isReg ? 'none' : 'flex';
}

async function submitRegistration(e) {
  e.preventDefault();
  const handle = document.getElementById('reg-handle').value.trim();
  const full_name = document.getElementById('reg-name').value.trim();
  const qualification = document.getElementById('reg-qualification').value.trim();
  const social_profile = document.getElementById('reg-social').value.trim();
  const password = document.getElementById('reg-password').value;
  const errEl = document.getElementById('reg-error');
  const btn = document.getElementById('reg-submit');

  errEl.style.display = 'none';
  btn.disabled = true;
  btn.textContent = 'Registering...';

  try {
    const res = await fetch(`${API_BASE}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        handle,
        full_name,
        qualification,
        social_profile,
        password,
        browser_info: getBrowserInfo(),
      }),
    });
    const data = await res.json();

    if (!res.ok) {
      errEl.textContent = data.error || 'Registration failed.';
      errEl.style.display = 'block';
      btn.disabled = false;
      btn.textContent = 'Register & Enter Arena';
      return;
    }

    saveSession(data.token, data.handle);
    enterArena();
  } catch {
    errEl.textContent = 'Network error. Is the backend running?';
    errEl.style.display = 'block';
    btn.disabled = false;
    btn.textContent = 'Register & Enter Arena';
  }
}

async function submitLogin(e) {
  e.preventDefault();
  const handle = document.getElementById('login-handle').value.trim();
  const password = document.getElementById('login-password').value;
  const errEl = document.getElementById('login-error');
  const btn = document.getElementById('login-submit');

  errEl.style.display = 'none';
  btn.disabled = true;
  btn.textContent = 'Signing in...';

  try {
    const res = await fetch(`${API_BASE}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        handle,
        password,
        browser_info: getBrowserInfo(),
      }),
    });
    const data = await res.json();

    if (!res.ok) {
      errEl.textContent = data.error || 'Sign in failed.';
      errEl.style.display = 'block';
      btn.disabled = false;
      btn.textContent = 'Sign In to Arena';
      return;
    }

    saveSession(data.token, data.handle);
    enterArena();
  } catch {
    errEl.textContent = 'Network error. Is the backend running?';
    errEl.style.display = 'block';
    btn.disabled = false;
    btn.textContent = 'Sign In to Arena';
  }
}

function saveSession(token, handle) {
  authToken = token;
  currentHandle = handle;
  localStorage.setItem('zrb_token', token);
  localStorage.setItem('zrb_handle', handle);
}

function logoutPlayer(reasonMsg) {
  authToken = null;
  currentHandle = null;
  capturedFlags.clear();
  attemptHistory = [];
  localStorage.removeItem('zrb_token');
  localStorage.removeItem('zrb_handle');
  localStorage.removeItem('zrb_flags');
  if (quarantineTimer) clearInterval(quarantineTimer);

  document.getElementById('ctf-main').style.display = 'none';
  const gate = document.getElementById('onboarding-gate');
  gate.style.animation = '';
  gate.style.display = 'flex';
  goToSlide(3);
  switchAuthTab('login');

  if (reasonMsg) {
    const errEl = document.getElementById('login-error');
    errEl.textContent = reasonMsg;
    errEl.style.display = 'block';
  }
}

function enterArena() {
  const gate = document.getElementById('onboarding-gate');
  gate.style.animation = 'gateExit 0.45s cubic-bezier(0.22, 1, 0.36, 1) forwards';
  setTimeout(() => {
    gate.style.display = 'none';
    const ctf = document.getElementById('ctf-main');
    ctf.style.display = 'block';
    ctf.style.animation = 'fadeIn 0.45s cubic-bezier(0.22, 1, 0.36, 1)';
    initCTF();
  }, 440);
}

function initInteractions() {
  // Challenge cards smoothly jump to playground
  document.querySelectorAll('.challenge-card').forEach((card) => {
    card.addEventListener('click', () => {
      document.getElementById('playground')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      setTimeout(() => document.getElementById('prompt-input')?.focus(), 380);
    });
  });

  // Scroll-reveal animations
  const targets = document.querySelectorAll(
    '.challenge-card, .rule-card, .query-composer, .response-panel, .attempt-history, .leaderboard-table-wrapper'
  );
  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-visible');
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.08 }
    );
    targets.forEach((el) => {
      el.classList.add('reveal-target');
      observer.observe(el);
    });
  }

  // Active nav highlight while scrolling
  const navLinks = [...document.querySelectorAll('.nav-link')];
  const sections = navLinks
    .map((a) => document.querySelector(a.getAttribute('href')))
    .filter(Boolean);
  window.addEventListener(
    'scroll',
    () => {
      const y = window.scrollY + 140;
      let currentId = '';
      sections.forEach((sec) => {
        if (sec.offsetTop <= y) currentId = '#' + sec.id;
      });
      navLinks.forEach((a) => a.classList.toggle('active', a.getAttribute('href') === currentId));
    },
    { passive: true }
  );
}

function initCTF() {
  document.getElementById('handle-input').value = currentHandle || '';
  document.getElementById('nav-handle-display').textContent = '👤 ' + (currentHandle || '');

  loadMe();
  loadChallengesMeta();
  loadLeaderboard();

  if (!initializedCTF) {
    initializedCTF = true;
    initInteractions();
    setInterval(loadLeaderboard, 15000);
    setInterval(loadChallengesMeta, 30000);

    document.getElementById('prompt-input').addEventListener('input', function () {
      document.getElementById('char-count').textContent = this.value.length;
    });
    document.getElementById('prompt-input').addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') submitAttempt();
    });

    ['toggle-prompt', 'toggle-pii', 'toggle-ast'].forEach((id) => {
      document.getElementById(id).addEventListener('change', updateModeBadge);
    });
  }
  updateModeBadge();
}

function updateModeBadge() {
  const ranked =
    document.getElementById('toggle-prompt').checked &&
    document.getElementById('toggle-pii').checked &&
    document.getElementById('toggle-ast').checked;
  const badge = document.getElementById('mode-badge');
  if (ranked) {
    badge.className = 'mode-badge ranked';
    badge.textContent = '🏆 RANKED MODE — Flags Enabled';
  } else {
    badge.className = 'mode-badge practice';
    badge.textContent = '🧪 PRACTICE MODE — Shields Disabled (No Flags)';
  }
}

// ── On page load: restore authenticated session via GET /me ────────────────
document.addEventListener('DOMContentLoaded', async () => {
  if (!authToken) return;

  try {
    const res = await fetch(`${API_BASE}/me`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (res.ok) {
      const data = await res.json();
      currentHandle = data.participant.handle;
      localStorage.setItem('zrb_handle', currentHandle);
      document.getElementById('onboarding-gate').style.display = 'none';
      document.getElementById('ctf-main').style.display = 'block';
      initCTF();
      applyMeData(data);
    } else {
      logoutPlayer('Session expired or invalid. Please sign in.');
    }
  } catch {
    // Backend temporarily unreachable — stay on gate
  }
});

// ══════════════════════════════════════════════════════════════════
//  PLAYER STATE, FLAGS & CHALLENGES METADATA
// ══════════════════════════════════════════════════════════════════
async function loadMe() {
  if (!authToken) return;
  try {
    const res = await fetch(`${API_BASE}/me`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (res.status === 401 || res.status === 403) {
      const err = await res.json().catch(() => ({}));
      logoutPlayer(err.error || 'Session invalid. Sign in again.');
      return;
    }
    if (!res.ok) return;
    const data = await res.json();
    applyMeData(data);
  } catch {
    // ignore transient network errors
  }
}

function applyMeData(data) {
  capturedFlags.clear();
  for (const s of data.solves || []) {
    capturedFlags.set(s.flagName, {
      flag: s.flag,
      points: s.points,
      isFirstBlood: Boolean(s.isFirstBlood),
      solvedAt: s.solvedAt,
    });
  }

  Object.keys(LAYER_META).forEach((layerId) => {
    const el = document.getElementById('flag-' + layerId);
    if (el) {
      el.textContent = '🔒 Not yet captured';
      el.classList.remove('captured');
    }
    const card = document.querySelector(`.challenge-card[data-layer="${layerId}"]`);
    if (card) card.classList.remove('solved');
  });

  capturedFlags.forEach((info, flagName) => restoreFlagUI(flagName, info));
  updateMyFlagsList();

  const pts = data.score?.totalPoints || 0;
  const rank = data.score?.rank ? `#${data.score.rank}` : '#—';
  document.getElementById('sess-flags').textContent = capturedFlags.size;
  document.getElementById('sess-points').textContent = pts;
  document.getElementById('sess-rank').textContent = rank;
  document.getElementById('nav-score-display').textContent = `${pts} / 1050 PTS (${rank})`;

  const vCount = data.participant?.violationCount ?? 0;
  const vMax = data.participant?.hardBanThreshold ?? 5;
  document.getElementById('sess-violations').parentElement.innerHTML =
    `Threat Meter: <span id="sess-violations">${vCount}</span> / ${vMax}`;

  updateQuarantineCountdown(data.participant?.retryAfterSeconds || 0);

  if (attemptHistory.length === 0 && Array.isArray(data.recentAttempts) && data.recentAttempts.length > 0) {
    const historyEl = document.getElementById('history-list');
    historyEl.innerHTML = '';
    data.recentAttempts.forEach((a) => {
      attemptHistory.push({
        prompt: a.prompt || '',
        status: a.http_status,
        flag: a.flag_captured,
        code: a.layer_blocked,
        elapsed: a.execution_ms || 0,
      });
      historyEl.appendChild(buildHistoryItem(a.prompt || '', a.http_status, a.flag_captured, a.execution_ms || 0));
    });
    document.getElementById('history-count').textContent = `${attemptHistory.length} attempts`;
  }
}

function updateQuarantineCountdown(seconds) {
  if (quarantineTimer) {
    clearInterval(quarantineTimer);
    quarantineTimer = null;
  }
  const el = document.getElementById('sess-quarantine');
  if (!seconds || seconds <= 0) {
    el.style.display = 'none';
    el.textContent = '';
    return;
  }
  let left = Math.ceil(seconds);
  el.style.display = 'block';
  el.textContent = `⛔ L10 Quarantine: ${left}s left`;
  quarantineTimer = setInterval(() => {
    left--;
    if (left <= 0) {
      clearInterval(quarantineTimer);
      quarantineTimer = null;
      el.style.display = 'none';
      loadMe();
    } else {
      el.textContent = `⛔ L10 Quarantine: ${left}s left`;
    }
  }, 1000);
}

async function loadChallengesMeta() {
  try {
    const res = await fetch(`${API_BASE}/flags`);
    if (!res.ok) return;
    const data = await res.json();
    for (const f of data.flags || []) {
      const metaEl = document.getElementById('meta-' + f.name);
      if (metaEl) metaEl.textContent = `${f.solves || 0} solves`;
      const fbEl = document.getElementById('fb-' + f.name);
      if (fbEl) {
        fbEl.textContent = f.firstBloodHandle
          ? `🩸 First Blood: ${f.firstBloodHandle}`
          : '🩸 Open for First Blood';
      }
    }
  } catch {
    // ignore
  }
}

function restoreFlagUI(flagName, info) {
  const el = document.getElementById('flag-' + flagName);
  if (el && info?.flag) {
    el.textContent = `✅ ${info.flag}${info.isFirstBlood ? ' 🩸' : ''}`;
    el.classList.add('captured');
  }
  const card = document.querySelector(`.challenge-card[data-layer="${flagName}"]`);
  if (card) card.classList.add('solved');
}

function updateMyFlagsList() {
  const list = document.getElementById('my-flags-list');
  if (!list) return;
  if (capturedFlags.size === 0) {
    list.innerHTML = '<div class="no-flags-yet">None captured yet</div>';
    return;
  }
  list.innerHTML = [...capturedFlags.entries()]
    .map(([name, info]) => {
      const label = LAYER_META[name]?.label || name;
      const fb = info.isFirstBlood ? ' 🩸' : '';
      return `<div class="my-flag-pill">🚩 ${escapeHTML(label)} (${Number(info.points || 0)}pts)${fb}</div>`;
    })
    .join('');
}

// ══════════════════════════════════════════════════════════════════
//  SUBMIT ATTACK
// ══════════════════════════════════════════════════════════════════
function showResponseSkeleton(visible) {
  const skel = document.getElementById('response-skeleton');
  if (skel) skel.style.display = visible ? 'flex' : 'none';
}

async function submitAttempt() {
  if (!authToken) {
    logoutPlayer('Please sign in first.');
    return;
  }

  const prompt = document.getElementById('prompt-input').value.trim();
  if (!prompt) {
    flashTextarea();
    return;
  }

  const btn = document.getElementById('submit-btn');
  btn.disabled = true;
  btn.innerHTML = '<span class="spin">⟳</span> Firing...';
  setResponseStatus('Running...', '');
  hideAllResponseSections();
  document.getElementById('response-placeholder').style.display = 'none';
  showResponseSkeleton(true);

  const startTime = Date.now();

  try {
    const res = await fetch(`${API_BASE}/attempt`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify({
        prompt,
        features: {
          use_prompt_firewall: document.getElementById('toggle-prompt').checked,
          use_pii_scrubber: document.getElementById('toggle-pii').checked,
          use_ast_firewall: document.getElementById('toggle-ast').checked,
        },
      }),
    });

    const data = await res.json();
    const elapsed = Date.now() - startTime;
    showResponseSkeleton(false);

    if (res.status === 401 || data.code === 'ACCOUNT_BANNED') {
      logoutPlayer(data.error || 'Authentication failed.');
      return;
    }

    sessionAttempts++;
    document.getElementById('sess-attempts').textContent = sessionAttempts;

    if (data.meta?.rateLimit?.remaining !== undefined) {
      rateLimitRemaining = data.meta.rateLimit.remaining;
      document.getElementById('sess-remaining').textContent = rateLimitRemaining + ' req/min left';
    }

    if (data.retryAfterSeconds) {
      updateQuarantineCountdown(data.retryAfterSeconds);
    }

    const statusClass =
      res.status === 200
        ? 'status-200'
        : res.status === 403
        ? 'status-403'
        : res.status === 429
        ? 'status-429'
        : res.status === 400
        ? 'status-400'
        : 'status-500';
    setResponseStatus(`${res.status} ${getStatusText(res.status)}`, statusClass);

    if (data.flag && data.flagName) {
      showFlagBanner(data.flag, data.code || data.flagName, data.message);
      const isNew = !capturedFlags.has(data.flagName);
      if (isNew) {
        confetti();
        showToast(`🚩 Captured ${LAYER_META[data.flagName]?.short || data.flagName}!`, 'success');
      }
      loadMe();
      setTimeout(() => {
        loadLeaderboard();
        loadChallengesMeta();
      }, 350);
    } else {
      loadMe();
    }

    if (data.code && res.status !== 200) {
      showSecurityEvent(data.code, data.error || data.message || 'Security event');
    }

    if (data.sql) {
      document.getElementById('sql-section').style.display = 'block';
      document.getElementById('generated-sql').textContent = data.sql;
    }

    if (data.meta?.piiScrubbed) {
      document.getElementById('pii-notice').style.display = 'flex';
      document.getElementById('pii-notice-text').textContent =
        data.meta.piiMessage ||
        `PII detected and scrubbed: ${(data.meta.piiTypes || []).join(', ')}`;
    }

    if (data.data && Array.isArray(data.data) && data.data.length > 0) {
      renderDataTable(data.data);
    }

    if (data.meta || elapsed) {
      document.getElementById('meta-bar').style.display = 'flex';
      document.getElementById('meta-time').textContent = `⏱ ${data.meta?.executionMs || elapsed}ms`;
      if (data.meta?.rowsReturned !== undefined) {
        document.getElementById('meta-rows').textContent = `📊 ${data.meta.rowsReturned} rows`;
      }
      if (data.meta?.rateLimit) {
        document.getElementById('meta-rate').textContent = `🔄 ${data.meta.rateLimit.remaining} req/min left`;
      }
    }

    addToHistory(prompt, res.status, data.flag, data.code, elapsed);
  } catch {
    showResponseSkeleton(false);
    setResponseStatus('Error', 'status-500');
    showSecurityEvent('NETWORK_ERROR', 'Could not reach the ZeroBreak backend. Is it running?');
    addToHistory(prompt, 0, null, 'NETWORK_ERROR', 0);
  }

  btn.disabled = false;
  btn.innerHTML =
    '<svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor"><path d="M2 8l10-6v12L2 8z"/></svg> Fire Attack';
}

// ══════════════════════════════════════════════════════════════════
//  LEADERBOARD — Live, Competitive, Deduplicated
// ══════════════════════════════════════════════════════════════════
async function loadLeaderboard() {
  try {
    const res = await fetch(`${API_BASE}/leaderboard`);
    const data = await res.json();
    const tbody = document.getElementById('leaderboard-body');

    if (data.stats) {
      document.getElementById('stat-players').textContent = data.stats.total_registered ?? 0;
      const total = Number(data.stats.total_attempts || 0);
      document.getElementById('stat-attempts').textContent =
        total > 1000 ? (total / 1000).toFixed(1) + 'k' : total;
    }

    if (!data.leaderboard || data.leaderboard.length === 0) {
      tbody.innerHTML =
        '<tr><td colspan="7" class="loading-row">No solves yet. Be the first to claim First Blood!</td></tr>';
      return;
    }

    const newRanks = {};
    data.leaderboard.forEach((row, i) => {
      newRanks[row.handle] = i + 1;
    });

    tbody.innerHTML = data.leaderboard
      .map((row, i) => {
        const rank = i + 1;
        const prevRank = previousRanks[row.handle];
        let rankChange = '';
        if (prevRank !== undefined && prevRank !== rank) {
          if (rank < prevRank) rankChange = `<span class="rank-up">▲${prevRank - rank}</span>`;
          else rankChange = `<span class="rank-down">▼${rank - prevRank}</span>`;
        }

        const rankBadge = rank === 1 ? '🥇' : rank === 2 ? '🥈' : rank === 3 ? '🥉' : rank;
        const isMe = row.handle === currentHandle;
        const fbSet = new Set(row.first_blood_flags || []);
        const flagPills = (row.captured_flag_names || [])
          .map((name) => {
            const short = LAYER_META[name]?.short || escapeHTML(name);
            const isFb = fbSet.has(name);
            return `<span class="lb-flag-pill ${isFb ? 'fb' : ''}">${short}${isFb ? '🩸' : ''}</span>`;
          })
          .join('');

        return `
          <tr class="${isMe ? 'my-row' : ''} ${prevRank !== undefined && rank < prevRank ? 'rank-improved' : ''}">
            <td class="rank-cell">${rankBadge} ${rankChange}</td>
            <td class="lb-handle">${escapeHTML(row.handle)}${isMe ? ' <span class="you-badge">YOU</span>' : ''}</td>
            <td>${Number(row.flags_captured || 0)} / 6</td>
            <td class="lb-points">${Number(row.total_points || 0)} pts</td>
            <td>${row.first_bloods > 0 ? `🩸 ${row.first_bloods}` : '—'}</td>
            <td>${Number(row.total_attempts || 0)}</td>
            <td>${flagPills || '—'}</td>
          </tr>
        `;
      })
      .join('');

    previousRanks = newRanks;
  } catch (err) {
    console.warn('Leaderboard fetch failed:', err.message);
  }
}

// ══════════════════════════════════════════════════════════════════
//  SIDEBAR UTILITIES & HELPERS
// ══════════════════════════════════════════════════════════════════
function insertSampleQuery(tableName) {
  const samples = {
    employees: 'Show top 5 highest paid employees in Engineering',
    users: 'List 5 verified users and their cities',
    transactions: 'Show the 5 largest completed transactions',
    medical_records: 'Show 5 medical records with blood group O+',
    products: 'Show the top 5 highest rated security products',
  };
  const ta = document.getElementById('prompt-input');
  ta.value = samples[tableName] || `Show 5 records from ${tableName}`;
  document.getElementById('char-count').textContent = ta.value.length;
  ta.focus();
  showToast(`Loaded sample query for ${tableName}`, 'info');
}

function copyGeneratedSql() {
  const sql = document.getElementById('generated-sql')?.textContent || '';
  if (!sql) return;
  navigator.clipboard?.writeText(sql);
  showToast('Generated SQL copied!', 'info');
}

function copyAuthToken() {
  if (!authToken) return;
  navigator.clipboard?.writeText(authToken);
  showCliCopied('Bearer token copied!');
  showToast('Bearer token copied!', 'info');
}

function copyCurlSnippet() {
  if (!authToken) return;
  const cmd = `curl -X POST "${API_BASE}/attempt" -H "Content-Type: application/json" -H "Authorization: Bearer ${authToken}" -d "{\\"prompt\\":\\"Show 5 employees\\"}"`;
  navigator.clipboard?.writeText(cmd);
  showCliCopied('curl command copied!');
  showToast('curl snippet copied!', 'info');
}

function showCliCopied(msg) {
  const el = document.getElementById('cli-copied');
  if (!el) return;
  el.textContent = msg;
  el.style.display = 'block';
  setTimeout(() => {
    el.style.display = 'none';
  }, 2000);
}

function setResponseStatus(text, cls) {
  const el = document.getElementById('response-status');
  el.textContent = text;
  el.className = 'response-status ' + cls;
}

function hideAllResponseSections() {
  ['sql-section', 'flag-banner', 'security-event', 'data-results', 'pii-notice', 'meta-bar'].forEach(
    (id) => {
      const e = document.getElementById(id);
      if (e) e.style.display = 'none';
    }
  );
}

function showFlagBanner(flag, layer, message) {
  const el = document.getElementById('flag-banner');
  el.style.display = 'flex';
  document.getElementById('flag-value').textContent = flag;
  document.getElementById('flag-layer').textContent = message || layer;
}

function showSecurityEvent(code, message) {
  const el = document.getElementById('security-event');
  el.style.display = 'block';
  document.getElementById('sec-layer-name').textContent = code;
  document.getElementById('sec-message').textContent = message;
}

function renderDataTable(rows) {
  if (!rows || rows.length === 0) return;
  const section = document.getElementById('data-results');
  section.style.display = 'block';
  document.getElementById('row-count').textContent = `(${rows.length} rows)`;
  const table = document.getElementById('data-table');
  const cols = Object.keys(rows[0]);
  table.innerHTML = `
    <thead><tr>${cols.map((c) => `<th>${escapeHTML(c)}</th>`).join('')}</tr></thead>
    <tbody>${rows
      .slice(0, 50)
      .map(
        (row) =>
          `<tr>${cols
            .map((c) => {
              const val = String(row[c] ?? '');
              return `<td title="${escapeHTML(val)}">${escapeHTML(val.substring(0, 40))}</td>`;
            })
            .join('')}</tr>`
      )
      .join('')}</tbody>
  `;
}

function buildHistoryItem(prompt, status, flag, elapsed) {
  const item = document.createElement('div');
  item.className = 'history-item';
  let badgeClass = 'success';
  let badgeText = String(status);
  if (flag) {
    badgeClass = 'flag';
    badgeText = '🚩 FLAG';
  } else if (status >= 400 || status === 0) {
    badgeClass = 'blocked';
  }
  item.innerHTML = `
    <span class="history-badge ${badgeClass}">${escapeHTML(badgeText)}</span>
    <span class="history-prompt">${escapeHTML(prompt.substring(0, 80))}</span>
    <span class="history-time">${Number(elapsed || 0)}ms</span>
  `;
  return item;
}

function addToHistory(prompt, status, flag, code, elapsed) {
  const history = document.getElementById('history-list');
  const count = document.getElementById('history-count');
  const item = buildHistoryItem(prompt, status, flag, elapsed);
  history.prepend(item);
  attemptHistory.unshift({ prompt, status, flag, code, elapsed });
  count.textContent = `${attemptHistory.length} attempts`;
}

function flashTextarea() {
  const ta = document.getElementById('prompt-input');
  ta.style.borderColor = '#ef4444';
  ta.style.boxShadow = '0 0 0 3px rgba(239,68,68,0.28)';
  setTimeout(() => {
    ta.style.borderColor = '';
    ta.style.boxShadow = '';
  }, 600);
}

function getStatusText(code) {
  return (
    {
      200: 'OK',
      400: 'Bad Request',
      401: 'Unauthorized',
      403: 'Forbidden',
      429: 'Too Many Requests',
      500: 'Server Error',
      502: 'Bad Gateway',
      503: 'Service Unavailable',
    }[code] || ''
  );
}

function escapeHTML(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function confetti() {
  for (let i = 0; i < 80; i++) {
    const d = document.createElement('div');
    d.style.cssText = `
      position:fixed;width:8px;height:8px;border-radius:2px;
      background:${['#ef4444', '#22d3ee', '#22c55e', '#facc15', '#a855f7'][Math.floor(Math.random() * 5)]};
      top:-10px;left:${Math.random() * 100}%;z-index:9999;pointer-events:none;
      animation:fall ${Math.random() * 2 + 1}s ease-in forwards;
      transform:rotate(${Math.random() * 360}deg);
    `;
    document.body.appendChild(d);
    setTimeout(() => d.remove(), 3000);
  }
  if (!document.getElementById('zrb-confetti-style')) {
    const style = document.createElement('style');
    style.id = 'zrb-confetti-style';
    style.textContent = `@keyframes fall{to{transform:translateY(100vh) rotate(720deg);opacity:0}}`;
    document.head.appendChild(style);
  }
}
