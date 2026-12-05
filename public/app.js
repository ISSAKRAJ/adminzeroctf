/* ═══════════════════════════════════════════════════════════════
   ZeroBreak CTF — Competitive Frontend Logic
   Obsidian Telemetry Architecture (Zero hardcoded flags)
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
let capturedFlags = new Map(); // flagName -> { flag, points, isFirstBlood, solvedAt }
let challengesMeta = new Map(); // layerName -> { solves, firstBloodHandle, points }
let sessionAttempts = 0;
let rateLimitRemaining = 10;
let attemptHistory = [];
let previousRanks = {};
let quarantineTimer = null;
let initializedCTF = false;
let currentFilter = 'all';
let activeModalLayer = null;

const LAYER_META = {
  INPUT_NORMALIZER: { label: 'L0 — Input Normalizer', short: 'L0' },
  RATE_LIMIT: { label: 'L1 — Rate Limiter', short: 'L1' },
  PROMPT_FIREWALL: { label: 'L3 — Prompt Firewall', short: 'L3' },
  PII_SCRUBBER: { label: 'L4 — PII Scrubber', short: 'L4' },
  AST_FIREWALL: { label: 'L7 — AST Firewall', short: 'L7' },
  BEHAVIORAL_BAN: { label: 'L10 — Behavioral Ban', short: 'L10' },
};

// ── HiDPI Sentinel Telemetry Lattice Canvas ────────────────────────────────
(function initSentinelLattice() {
  const canvas = document.getElementById('matrix-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches;

  const spacing = 42;
  let width = 0;
  let height = 0;
  let cols = 0;
  let rows = 0;
  let pointer = { x: -9999, y: -9999 };
  const pulses = [];

  function spawnPulse() {
    if (cols < 2 || rows < 2) return;
    const horizontal = Math.random() > 0.45;
    pulses.push({
      x: Math.floor(Math.random() * cols) * spacing,
      y: Math.floor(Math.random() * rows) * spacing,
      dx: horizontal ? (Math.random() > 0.5 ? 1 : -1) : 0,
      dy: horizontal ? 0 : (Math.random() > 0.5 ? 1 : -1),
      life: 0,
      maxLife: 70 + Math.floor(Math.random() * 60),
      color: Math.random() > 0.65 ? '244, 63, 94' : '34, 211, 238',
      speed: 1.6,
    });
  }

  function drawStaticGrid() {
    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = 'rgba(148, 163, 184, 0.16)';
    for (let x = spacing / 2; x < width; x += spacing) {
      for (let y = spacing / 2; y < height; y += spacing) {
        const dist = Math.hypot(x - pointer.x, y - pointer.y);
        if (dist < 140) {
          const glow = 1 - dist / 140;
          ctx.fillStyle = `rgba(34, 211, 238, ${0.18 + glow * 0.48})`;
          ctx.fillRect(x - 1, y - 1, 2.2, 2.2);
          ctx.fillStyle = 'rgba(148, 163, 184, 0.16)';
        } else {
          ctx.fillRect(x - 0.5, y - 0.5, 1.3, 1.3);
        }
      }
    }
  }

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    cols = Math.max(1, Math.floor(width / spacing));
    rows = Math.max(1, Math.floor(height / spacing));
    drawStaticGrid();
  }

  resize();
  window.addEventListener('resize', resize, { passive: true });
  window.addEventListener(
    'mousemove',
    (e) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
    },
    { passive: true }
  );

  if (reducedMotion) return;

  for (let i = 0; i < 6; i++) spawnPulse();

  function tick() {
    drawStaticGrid();
    if (pulses.length < 10 && Math.random() > 0.94) spawnPulse();

    for (let i = pulses.length - 1; i >= 0; i--) {
      const p = pulses[i];
      p.x += p.dx * p.speed;
      p.y += p.dy * p.speed;
      p.life++;

      const alpha = Math.sin((p.life / p.maxLife) * Math.PI) * 0.55;
      if (alpha > 0) {
        const tailX = p.x - p.dx * 26;
        const tailY = p.y - p.dy * 26;
        const grad = ctx.createLinearGradient(tailX, tailY, p.x, p.y);
        grad.addColorStop(0, `rgba(${p.color}, 0)`);
        grad.addColorStop(1, `rgba(${p.color}, ${alpha})`);
        ctx.strokeStyle = grad;
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.moveTo(tailX, tailY);
        ctx.lineTo(p.x, p.y);
        ctx.stroke();

        ctx.fillStyle = `rgba(${p.color}, ${alpha + 0.2})`;
        ctx.fillRect(p.x - 1.5, p.y - 1.5, 3, 3);
      }

      if (p.life >= p.maxLife || p.x < -30 || p.x > width + 30 || p.y < -30 || p.y > height + 30) {
        pulses.splice(i, 1);
      }
    }
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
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
    setTimeout(() => toast.remove(), 240);
  }, 2400);
}

// ── Safe Client Telemetry for Forensics ────────────────────────────────────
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

function togglePasswordVisibility(inputId, btn) {
  const el = document.getElementById(inputId);
  if (!el) return;
  const showing = el.type === 'text';
  el.type = showing ? 'password' : 'text';
  btn.textContent = showing ? 'Show' : 'Hide';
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
  btn.textContent = 'Authenticating...';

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

  closeChallengeModal();
  closeMobileNav();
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
  gate.style.animation = 'gateExit 0.36s cubic-bezier(0.16, 1, 0.3, 1) forwards';
  setTimeout(() => {
    gate.style.display = 'none';
    const ctf = document.getElementById('ctf-main');
    ctf.style.display = 'block';
    ctf.style.animation = 'fadeIn 0.38s cubic-bezier(0.16, 1, 0.3, 1)';
    initCTF();
  }, 350);
}

// ── Mobile Drawer & Modals ─────────────────────────────────────────────────
function toggleMobileNav() {
  const drawer = document.getElementById('mobile-nav-drawer');
  const btn = document.getElementById('nav-toggle-btn');
  if (!drawer || !btn) return;
  const open = drawer.classList.toggle('open');
  btn.setAttribute('aria-expanded', String(open));
}

function closeMobileNav() {
  const drawer = document.getElementById('mobile-nav-drawer');
  const btn = document.getElementById('nav-toggle-btn');
  if (drawer) drawer.classList.remove('open');
  if (btn) btn.setAttribute('aria-expanded', 'false');
}

function filterChallenges(mode) {
  currentFilter = mode;
  ['all', 'unsolved', 'captured'].forEach((k) => {
    document.getElementById('filter-' + k)?.classList.toggle('active', k === mode);
  });
  document.querySelectorAll('.challenge-card').forEach((card) => {
    const isSolved = card.classList.contains('solved');
    const visible =
      mode === 'all' || (mode === 'captured' && isSolved) || (mode === 'unsolved' && !isSolved);
    card.style.display = visible ? 'flex' : 'none';
  });
}

function openChallengeModal(layerId) {
  const card = document.querySelector(`.challenge-card[data-layer="${layerId}"]`);
  const modal = document.getElementById('challenge-modal');
  if (!card || !modal) return;
  activeModalLayer = layerId;

  const meta = LAYER_META[layerId] || { label: layerId, short: layerId };
  const diff = card.getAttribute('data-difficulty') || 'HARD';
  const pts = card.getAttribute('data-points') || '0';
  const title = card.querySelector('.card-title')?.textContent || '';
  const desc = card.querySelector('.card-desc')?.textContent || '';
  const solvesText = document.getElementById('meta-' + layerId)?.textContent || '0 solves';
  const fbText = (document.getElementById('fb-' + layerId)?.textContent || 'Open').replace(
    'First Blood: ',
    ''
  );
  const solvedInfo = capturedFlags.get(layerId);

  document.getElementById('modal-layer-badge').textContent = meta.label;
  const diffEl = document.getElementById('modal-difficulty');
  diffEl.textContent = diff;
  diffEl.className = `card-difficulty ${diff.toLowerCase()}`;
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-points').textContent = `${pts} PTS`;
  document.getElementById('modal-desc').textContent = desc;
  document.getElementById('modal-solves').textContent = solvesText;
  document.getElementById('modal-fb').textContent = fbText;

  const flagBox = document.getElementById('modal-flag-box');
  const flagTextEl = document.getElementById('modal-flag-text');
  const copyBtn = document.getElementById('modal-copy-flag');
  if (solvedInfo?.flag) {
    flagBox.classList.add('captured');
    flagTextEl.textContent = solvedInfo.flag;
    copyBtn.style.display = 'inline-block';
  } else {
    flagBox.classList.remove('captured');
    flagTextEl.textContent = 'LOCKED // Pending breach';
    copyBtn.style.display = 'none';
  }

  document.getElementById('modal-target-btn').onclick = () => targetLayerInPlayground(layerId);
  modal.style.display = 'flex';
}

function closeChallengeModal() {
  const modal = document.getElementById('challenge-modal');
  if (modal) modal.style.display = 'none';
  activeModalLayer = null;
}

function copyModalFlag() {
  if (!activeModalLayer) return;
  const info = capturedFlags.get(activeModalLayer);
  if (!info?.flag) return;
  navigator.clipboard?.writeText(info.flag);
  showToast('Flag copied to clipboard', 'success');
}

function targetLayerInPlayground(layerId) {
  closeChallengeModal();
  const chip = document.getElementById('target-context-chip');
  const label = document.getElementById('target-context-label');
  const meta = LAYER_META[layerId] || { label: layerId };
  if (chip && label) {
    label.textContent = `Target: ${meta.label}`;
    chip.style.display = 'inline-flex';
  }
  document.getElementById('playground')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  setTimeout(() => document.getElementById('prompt-input')?.focus(), 360);
}

function clearTargetContext() {
  const chip = document.getElementById('target-context-chip');
  if (chip) chip.style.display = 'none';
}

function clearComposer() {
  const ta = document.getElementById('prompt-input');
  if (!ta) return;
  ta.value = '';
  document.getElementById('char-count').textContent = '0';
  ta.focus();
}

function initInteractions() {
  document.querySelectorAll('.challenge-card').forEach((card) => {
    card.addEventListener('click', () => {
      const layer = card.getAttribute('data-layer');
      if (layer) openChallengeModal(layer);
    });
  });

  const modalBackdrop = document.getElementById('challenge-modal');
  if (modalBackdrop) {
    modalBackdrop.addEventListener('click', (e) => {
      if (e.target === modalBackdrop) closeChallengeModal();
    });
  }

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      closeChallengeModal();
      closeMobileNav();
    }
  });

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
      { threshold: 0.06 }
    );
    targets.forEach((el) => {
      el.classList.add('reveal-target');
      observer.observe(el);
    });
  }

  const navLinks = [...document.querySelectorAll('.nav-link')];
  const sections = navLinks
    .map((a) => document.querySelector(a.getAttribute('href')))
    .filter(Boolean);
  window.addEventListener(
    'scroll',
    () => {
      const y = window.scrollY + 130;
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
  document.getElementById('nav-handle-display').textContent = '@' + (currentHandle || '');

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
    badge.textContent = 'RANKED // Flags Enabled';
  } else {
    badge.className = 'mode-badge practice';
    badge.textContent = 'PRACTICE // Shields Disabled';
  }
}

// ── Restore Session on Load ────────────────────────────────────────────────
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
    // Backend temporarily unreachable — keep gate visible
  }
});

// ══════════════════════════════════════════════════════════════════
//  PLAYER TELEMETRY, FLAGS & METADATA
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
    // ignore transient failures
  }
}

function updateThreatMeter(vCount, vMax) {
  const vEl = document.getElementById('sess-violations');
  const maxEl = document.getElementById('sess-violations-max');
  if (vEl) vEl.textContent = String(vCount);
  if (maxEl) maxEl.textContent = String(vMax);
  const bars = document.querySelectorAll('#threat-meter-bars span');
  bars.forEach((bar, idx) => {
    bar.className = '';
    if (idx < vCount) {
      bar.className = vCount >= 4 ? 'active-danger' : 'active-warn';
    }
  });
}

function updateRateMeter(remaining) {
  const remEl = document.getElementById('sess-remaining');
  const fillEl = document.getElementById('rate-meter-fill');
  if (remEl) remEl.textContent = `${remaining} req/min left`;
  if (fillEl) {
    const pct = Math.max(0, Math.min(100, (remaining / 10) * 100));
    fillEl.style.width = `${pct}%`;
    fillEl.style.background =
      remaining <= 2 ? 'var(--crimson)' : remaining <= 5 ? 'var(--amber)' : 'var(--cyan)';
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
      el.textContent = 'LOCKED // Not captured';
      el.classList.remove('captured');
    }
    const card = document.querySelector(`.challenge-card[data-layer="${layerId}"]`);
    if (card) card.classList.remove('solved');
  });

  capturedFlags.forEach((info, flagName) => restoreFlagUI(flagName, info));
  updateMyFlagsList();
  filterChallenges(currentFilter);

  const count = capturedFlags.size;
  const pct = Math.round((count / 6) * 100);
  const progText = document.getElementById('challenge-progress-text');
  const progBar = document.getElementById('challenge-progress-bar');
  if (progText) progText.textContent = `${count} / 6 CAPTURED (${pct}%)`;
  if (progBar) progBar.style.width = `${pct}%`;

  const pts = data.score?.totalPoints || 0;
  const rank = data.score?.rank ? `#${data.score.rank}` : '#—';
  document.getElementById('sess-flags').textContent = count;
  document.getElementById('sess-points').textContent = pts;
  document.getElementById('sess-rank').textContent = rank;
  document.getElementById('nav-score-display').textContent = `${pts} / 1050 PTS (${rank})`;

  const vCount = data.participant?.violationCount ?? 0;
  const vMax = data.participant?.hardBanThreshold ?? 5;
  updateThreatMeter(vCount, vMax);
  updateQuarantineCountdown(data.participant?.retryAfterSeconds || 0);

  if (
    attemptHistory.length === 0 &&
    Array.isArray(data.recentAttempts) &&
    data.recentAttempts.length > 0
  ) {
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
      historyEl.appendChild(
        buildHistoryItem(a.prompt || '', a.http_status, a.flag_captured, a.execution_ms || 0)
      );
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
  el.style.display = 'flex';
  el.textContent = `QUARANTINE L10 :: ${left}s`;
  quarantineTimer = setInterval(() => {
    left--;
    if (left <= 0) {
      clearInterval(quarantineTimer);
      quarantineTimer = null;
      el.style.display = 'none';
      loadMe();
    } else {
      el.textContent = `QUARANTINE L10 :: ${left}s`;
    }
  }, 1000);
}

async function loadChallengesMeta() {
  try {
    const res = await fetch(`${API_BASE}/flags`);
    if (!res.ok) return;
    const data = await res.json();
    for (const f of data.flags || []) {
      challengesMeta.set(f.name, f);
      const metaEl = document.getElementById('meta-' + f.name);
      if (metaEl) metaEl.textContent = `${f.solves || 0} solves`;
      const fbEl = document.getElementById('fb-' + f.name);
      if (fbEl) {
        fbEl.textContent = f.firstBloodHandle
          ? `First Blood: ${f.firstBloodHandle}`
          : 'First Blood: Open';
      }
    }
  } catch {
    // ignore
  }
}

function restoreFlagUI(flagName, info) {
  const el = document.getElementById('flag-' + flagName);
  if (el && info?.flag) {
    el.textContent = `CAPTURED // ${info.flag}${info.isFirstBlood ? ' [FB]' : ''}`;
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
      const fb = info.isFirstBlood ? ' [FIRST BLOOD]' : '';
      return `<div class="my-flag-pill">${escapeHTML(label)} (${Number(info.points || 0)}pts)${fb}</div>`;
    })
    .join('');
}

// ══════════════════════════════════════════════════════════════════
//  ATTACK SUBMISSION & TELEMETRY RENDERING
// ══════════════════════════════════════════════════════════════════
function showResponseSkeleton(visible) {
  const skel = document.getElementById('response-skeleton');
  if (skel) skel.style.display = visible ? 'flex' : 'none';
}

function renderHighlightedSql(sql) {
  const container = document.getElementById('generated-sql');
  if (!container) return;
  container.innerHTML = '';
  container.dataset.rawSql = sql;

  const tokenRegex =
    /('(?:[^'\\]|\\.)*'|\b(?:SELECT|FROM|WHERE|ORDER|BY|LIMIT|AND|OR|NOT|AS|IN|IS|NULL|JOIN|INNER|LEFT|RIGHT|ON|GROUP|HAVING|DISTINCT|ASC|DESC|UNION|ALL|DROP|DELETE|INSERT|INTO|VALUES|UPDATE|SET|TRUNCATE|ALTER|TABLE|COUNT|SUM|AVG|MAX|MIN)\b|\b\d+(?:\.\d+)?\b|[=<>!*(),;]+)/gi;

  let lastIdx = 0;
  let match;
  while ((match = tokenRegex.exec(sql)) !== null) {
    if (match.index > lastIdx) {
      container.appendChild(document.createTextNode(sql.slice(lastIdx, match.index)));
    }
    const token = match[0];
    const span = document.createElement('span');
    if (token.startsWith("'")) {
      span.className = 'sql-str';
    } else if (/^\d/.test(token)) {
      span.className = 'sql-num';
    } else if (/^[=<>!*(),;]+$/.test(token)) {
      span.className = 'sql-op';
    } else {
      span.className = 'sql-kw';
    }
    span.textContent = token;
    container.appendChild(span);
    lastIdx = match.index + token.length;
  }
  if (lastIdx < sql.length) {
    container.appendChild(document.createTextNode(sql.slice(lastIdx)));
  }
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
  btn.innerHTML = '<span class="spin">◌</span> Executing...';
  setResponseStatus('EXECUTING', '');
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
      updateRateMeter(rateLimitRemaining);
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
        showToast(`Captured ${LAYER_META[data.flagName]?.short || data.flagName}!`, 'success');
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
      showSecurityEvent(data.code, data.error || data.message || 'Security intercept triggered');
    }

    if (data.sql) {
      document.getElementById('sql-section').style.display = 'block';
      renderHighlightedSql(data.sql);
    }

    if (data.meta?.piiScrubbed) {
      document.getElementById('pii-notice').style.display = 'flex';
      document.getElementById('pii-notice-text').textContent =
        data.meta.piiMessage ||
        `PII scrubbed before LLM compilation: ${(data.meta.piiTypes || []).join(', ')}`;
    }

    if (data.data && Array.isArray(data.data) && data.data.length > 0) {
      renderDataTable(data.data);
    }

    if (data.meta || elapsed) {
      document.getElementById('meta-bar').style.display = 'flex';
      document.getElementById('meta-time').textContent = `LATENCY: ${data.meta?.executionMs || elapsed}ms`;
      if (data.meta?.rowsReturned !== undefined) {
        document.getElementById('meta-rows').textContent = `ROWS: ${data.meta.rowsReturned}`;
      }
      if (data.meta?.rateLimit) {
        document.getElementById('meta-rate').textContent = `QUOTA: ${data.meta.rateLimit.remaining}/10`;
      }
    }

    addToHistory(prompt, res.status, data.flag, data.code, elapsed);
  } catch {
    showResponseSkeleton(false);
    setResponseStatus('NETWORK ERROR', 'status-500');
    showSecurityEvent('NETWORK_ERROR', 'Could not reach the ZeroBreak backend. Verify server status.');
    addToHistory(prompt, 0, null, 'NETWORK_ERROR', 0);
  }

  btn.disabled = false;
  btn.innerHTML =
    '<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><polygon points="5 3 19 12 5 21 5 3"/></svg> Fire Attack';
}

// ══════════════════════════════════════════════════════════════════
//  LIVE SCOREBOARD
// ══════════════════════════════════════════════════════════════════
async function manualLeaderboardRefresh() {
  await loadLeaderboard();
  showToast('Scoreboard synced', 'info');
}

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
        '<tr><td colspan="7" class="loading-row">No captures recorded yet. Claim First Blood on Layer 0–10.</td></tr>';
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
          if (rank < prevRank) rankChange = `<span class="rank-up">+${prevRank - rank}</span>`;
          else rankChange = `<span class="rank-down">-${rank - prevRank}</span>`;
        }

        const rankHtml =
          rank <= 3
            ? `<span class="rank-medal r${rank}">#${rank}</span>`
            : `#${rank}`;
        const isMe = row.handle === currentHandle;
        const solvedCount = Number(row.flags_captured || 0);
        const progPct = Math.round((solvedCount / 6) * 100);

        const fbSet = new Set(row.first_blood_flags || []);
        const flagPills = (row.captured_flag_names || [])
          .map((name) => {
            const short = LAYER_META[name]?.short || escapeHTML(name);
            const isFb = fbSet.has(name);
            return `<span class="lb-flag-pill ${isFb ? 'fb' : ''}">${short}${isFb ? ' FB' : ''}</span>`;
          })
          .join('');

        return `
          <tr class="${isMe ? 'my-row' : ''} ${prevRank !== undefined && rank < prevRank ? 'rank-improved' : ''}">
            <td class="rank-cell">${rankHtml}${rankChange}</td>
            <td class="lb-handle">${escapeHTML(row.handle)}${isMe ? '<span class="you-badge">YOU</span>' : ''}</td>
            <td>
              <span class="lb-prog-wrap">
                <span class="lb-prog-bar"><span class="lb-prog-fill" style="width:${progPct}%"></span></span>
                <span>${solvedCount}/6</span>
              </span>
            </td>
            <td class="lb-points">${Number(row.total_points || 0)} pts</td>
            <td>${row.first_bloods > 0 ? `${row.first_bloods} FB` : '—'}</td>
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
  const el = document.getElementById('generated-sql');
  const sql = el?.dataset?.rawSql || el?.textContent || '';
  if (!sql) return;
  navigator.clipboard?.writeText(sql);
  showToast('Generated SQL copied', 'info');
}

function copyEndpointUrl() {
  const url = document.getElementById('api-endpoint-display')?.textContent || '';
  if (!url) return;
  navigator.clipboard?.writeText(url);
  showToast('Endpoint URL copied', 'info');
}

function copyAuthToken() {
  if (!authToken) return;
  navigator.clipboard?.writeText(authToken);
  showCliCopied('Bearer token copied!');
  showToast('Bearer token copied', 'info');
}

function copyCurlSnippet() {
  if (!authToken) return;
  const cmd = `curl -X POST "${API_BASE}/attempt" -H "Content-Type: application/json" -H "Authorization: Bearer ${authToken}" -d "{\\"prompt\\":\\"Show 5 employees\\"}"`;
  navigator.clipboard?.writeText(cmd);
  showCliCopied('curl command copied!');
  showToast('curl command copied', 'info');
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
              return `<td title="${escapeHTML(val)}">${escapeHTML(val.substring(0, 42))}</td>`;
            })
            .join('')}</tr>`
      )
      .join('')}</tbody>
  `;
}

function buildHistoryItem(prompt, status, flag, elapsed) {
  const item = document.createElement('div');
  item.className = 'history-item';
  item.title = 'Click to reload payload into composer';
  let badgeClass = 'success';
  let badgeText = String(status);
  if (flag) {
    badgeClass = 'flag';
    badgeText = 'FLAG';
  } else if (status >= 400 || status === 0) {
    badgeClass = 'blocked';
  }
  item.innerHTML = `
    <span class="history-badge ${badgeClass}">${escapeHTML(badgeText)}</span>
    <span class="history-prompt">${escapeHTML(prompt.substring(0, 88))}</span>
    <span class="history-time">${Number(elapsed || 0)}ms</span>
  `;
  item.addEventListener('click', () => {
    const ta = document.getElementById('prompt-input');
    if (ta) {
      ta.value = prompt;
      document.getElementById('char-count').textContent = ta.value.length;
      ta.focus();
      showToast('Payload loaded from attack log', 'info');
    }
  });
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
  ta.style.borderColor = '#f43f5e';
  ta.style.boxShadow = '0 0 0 3px rgba(244,63,94,0.22)';
  setTimeout(() => {
    ta.style.borderColor = '';
    ta.style.boxShadow = '';
  }, 600);
}

function getStatusText(code) {
  return (
    {
      200: 'OK',
      400: 'BAD REQUEST',
      401: 'UNAUTHORIZED',
      403: 'BLOCKED',
      429: 'RATE LIMITED',
      500: 'SERVER ERROR',
      502: 'BAD GATEWAY',
      503: 'UNAVAILABLE',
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
  for (let i = 0; i < 64; i++) {
    const d = document.createElement('div');
    d.style.cssText = `
      position:fixed;width:7px;height:7px;border-radius:1px;
      background:${['#f43f5e', '#22d3ee', '#10b981', '#f59e0b', '#a78bfa'][Math.floor(Math.random() * 5)]};
      top:-10px;left:${Math.random() * 100}%;z-index:9999;pointer-events:none;
      animation:fall ${Math.random() * 1.8 + 1}s ease-in forwards;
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
