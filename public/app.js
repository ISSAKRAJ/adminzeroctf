/* ═══════════════════════════════════════════════════════════════
   ZeroBreak CTF — Workstation Frontend Logic
   Non-blocking Retro-Brutalist Interface (Zero hardcoded flags)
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
let capturedFlags = new Map();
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

// ── Subtle HiDPI Architectural Crosshair Lattice ───────────────────────────
(function initDraftingOverlay() {
  const canvas = document.getElementById('matrix-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches;

  const gridStep = 72;
  let width = 0;
  let height = 0;
  const tracers = [];

  function spawnTracer() {
    const cols = Math.max(1, Math.floor(width / gridStep));
    const rows = Math.max(1, Math.floor(height / gridStep));
    const horiz = Math.random() > 0.5;
    tracers.push({
      x: Math.floor(Math.random() * cols) * gridStep,
      y: Math.floor(Math.random() * rows) * gridStep,
      dx: horiz ? (Math.random() > 0.5 ? 2 : -2) : 0,
      dy: horiz ? 0 : (Math.random() > 0.5 ? 2 : -2),
      life: 0,
      max: 80 + Math.floor(Math.random() * 50),
      crimson: Math.random() > 0.55,
    });
  }

  function renderFrame() {
    ctx.clearRect(0, 0, width, height);
    ctx.strokeStyle = 'rgba(56, 189, 248, 0.16)';
    ctx.lineWidth = 1;
    for (let x = gridStep; x < width; x += gridStep) {
      for (let y = gridStep; y < height; y += gridStep) {
        ctx.beginPath();
        ctx.moveTo(x - 3, y);
        ctx.lineTo(x + 3, y);
        ctx.moveTo(x, y - 3);
        ctx.lineTo(x, y + 3);
        ctx.stroke();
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
    renderFrame();
  }

  resize();
  window.addEventListener('resize', resize, { passive: true });
  if (reducedMotion) return;

  for (let i = 0; i < 4; i++) spawnTracer();

  function tick() {
    renderFrame();
    if (tracers.length < 6 && Math.random() > 0.96) spawnTracer();
    for (let i = tracers.length - 1; i >= 0; i--) {
      const t = tracers[i];
      t.x += t.dx;
      t.y += t.dy;
      t.life++;
      const a = Math.sin((t.life / t.max) * Math.PI) * 0.45;
      if (a > 0) {
        ctx.fillStyle = t.crimson ? `rgba(255, 87, 71, ${a})` : `rgba(56, 189, 248, ${a})`;
        ctx.fillRect(t.x - 2, t.y - 2, 4, 4);
      }
      if (t.life >= t.max || t.x < 0 || t.x > width || t.y < 0 || t.y > height) {
        tracers.splice(i, 1);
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
    setTimeout(() => toast.remove(), 220);
  }, 2400);
}

// ── Live Workstation Clock & Mouse Telemetry ───────────────────────────────
function initWorkstationWidgets() {
  const clockEl = document.getElementById('live-clock');
  const coordsEl = document.getElementById('mouse-coords');

  function updateClock() {
    if (!clockEl) return;
    const now = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    clockEl.textContent = `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
  }
  updateClock();
  setInterval(updateClock, 1000);

  if (coordsEl) {
    window.addEventListener(
      'mousemove',
      (e) => {
        const spans = coordsEl.querySelectorAll('span');
        if (spans.length === 2) {
          spans[0].textContent = 'X:' + String(Math.round(e.clientX)).padStart(4, '0');
          spans[1].textContent = 'Y:' + String(Math.round(e.clientY)).padStart(4, '0');
        }
      },
      { passive: true }
    );
  }
}

let activeDiagToken = '';

function openDiagGate() {
  const gate = document.getElementById('diag-gate');
  const codeEl = document.getElementById('diag-code');
  const errEl = document.getElementById('diag-err');
  if (!gate || !codeEl) return;
  if (errEl) {
    errEl.style.display = 'none';
    errEl.textContent = '';
  }
  codeEl.value = '';
  gate.style.display = 'flex';
  setTimeout(() => codeEl.focus(), 20);
}

function closeDiagGate() {
  const gate = document.getElementById('diag-gate');
  const codeEl = document.getElementById('diag-code');
  if (codeEl) codeEl.value = '';
  if (gate) gate.style.display = 'none';
}

function closeDiagWorkspace() {
  const ws = document.getElementById('diag-workspace');
  if (ws) {
    ws.innerHTML = '';
    ws.style.display = 'none';
  }
  document.body.style.overflow = '';
  activeDiagToken = '';
  fetch(`${API_BASE}/admin/logout`, { method: 'POST', credentials: 'include' }).catch(() => {});
}

(function initDiagPortal() {
  const clockEl = document.getElementById('live-clock');
  if (clockEl) {
    clockEl.addEventListener('click', () => {
      openDiagGate();
    });
  }

  const gate = document.getElementById('diag-gate');
  const closeBtn = document.getElementById('diag-close-btn');
  const form = document.getElementById('diag-form');
  if (!gate || !form) return;

  if (closeBtn) closeBtn.addEventListener('click', closeDiagGate);
  gate.addEventListener('click', (e) => {
    if (e.target === gate) closeDiagGate();
  });
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && gate.style.display !== 'none') closeDiagGate();
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const codeEl = document.getElementById('diag-code');
    const errEl = document.getElementById('diag-err');
    const submitBtn = document.getElementById('diag-submit');
    const code = (codeEl?.value || '').trim();
    if (!code) return;

    if (errEl) {
      errEl.style.display = 'none';
      errEl.textContent = '';
    }
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = 'VERIFYING...';
    }

    try {
      const loginRes = await fetch(`${API_BASE}/admin/login`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code }),
      });
      const loginData = await loginRes.json().catch(() => ({}));
      if (!loginRes.ok || !loginData?.token) {
        if (errEl) {
          errEl.textContent = loginData?.error || 'Invalid access code.';
          errEl.style.display = 'block';
        }
        return;
      }

      const token = String(loginData.token);
      const consoleRes = await fetch(`${API_BASE}/admin/console`, {
        credentials: 'include',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!consoleRes.ok) {
        if (errEl) {
          errEl.textContent = 'Failed to load console.';
          errEl.style.display = 'block';
        }
        return;
      }

      const html = await consoleRes.text();
      activeDiagToken = token;
      closeDiagGate();

      const ws = document.getElementById('diag-workspace');
      if (!ws) return;
      ws.innerHTML = '';
      ws.style.display = 'block';
      document.body.style.overflow = 'hidden';

      const iframe = document.createElement('iframe');
      iframe.id = 'diag-frame';
      const channel = new MessageChannel();
      channel.port1.onmessage = (ev) => {
        const msg = ev.data;
        if (!msg) return;
        if (msg.type === 'zrb-admin-ready') {
          channel.port1.postMessage({
            type: 'zrb-admin-init',
            apiBase: API_BASE.replace(/\/api\/ctf$/, ''),
            token: activeDiagToken,
          });
        } else if (msg.type === 'zrb-admin-close') {
          closeDiagWorkspace();
        }
      };
      channel.port1.start();

      iframe.addEventListener('load', () => {
        if (iframe.contentWindow) {
          iframe.contentWindow.postMessage({ type: 'zrb-admin-port' }, '*', [channel.port2]);
        }
      });
      iframe.srcdoc = html;
      ws.appendChild(iframe);
    } catch (err) {
      if (errEl) {
        errEl.textContent = err?.message || 'Connection failed.';
        errEl.style.display = 'block';
      }
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = 'UNLOCK';
      }
    }
  });
})();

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
//  NON-BLOCKING AUTH & BRIEFING MODAL
// ══════════════════════════════════════════════════════════════════
function openBriefingModal(slideNum = 3) {
  const gate = document.getElementById('onboarding-gate');
  if (!gate) return;
  gate.style.display = 'flex';
  goToSlide(slideNum);
}

function closeBriefingModal() {
  const gate = document.getElementById('onboarding-gate');
  if (gate) gate.style.display = 'none';
}

function goToSlide(n) {
  document.querySelectorAll('.ob-slide').forEach((s) => s.classList.remove('active'));
  document.querySelectorAll('.ob-step-pill').forEach((p) => p.classList.remove('active'));
  const slide = document.getElementById('ob-slide-' + n);
  const pill = document.getElementById('ob-pill-' + n);
  if (slide) {
    slide.classList.add('active');
    slide.scrollTop = 0;
  }
  if (pill) pill.classList.add('active');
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
  btn.textContent = showing ? 'SHOW' : 'HIDE';
}

function setAuthenticatedUI(isAuthed) {
  const navHandle = document.getElementById('nav-handle-display');
  const navAuthBtn = document.getElementById('nav-auth-btn');
  const navSignoutBtn = document.getElementById('nav-signout-btn');
  const heroAuthBtn = document.getElementById('hero-auth-btn');
  const guestBanner = document.getElementById('guest-banner');
  const handleInput = document.getElementById('handle-input');

  if (isAuthed && currentHandle) {
    if (navHandle) navHandle.textContent = '@' + currentHandle;
    if (navAuthBtn) navAuthBtn.style.display = 'none';
    if (navSignoutBtn) navSignoutBtn.style.display = 'inline-block';
    if (heroAuthBtn) heroAuthBtn.style.display = 'none';
    if (guestBanner) guestBanner.style.display = 'none';
    if (handleInput) handleInput.value = currentHandle;
  } else {
    if (navHandle) navHandle.textContent = 'GUEST';
    if (navAuthBtn) navAuthBtn.style.display = 'inline-block';
    if (navSignoutBtn) navSignoutBtn.style.display = 'none';
    if (heroAuthBtn) heroAuthBtn.style.display = 'inline-flex';
    if (guestBanner) guestBanner.style.display = 'flex';
    if (handleInput) handleInput.value = 'UNAUTHENTICATED';
  }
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
  btn.textContent = 'REGISTERING...';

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
      btn.textContent = 'REGISTER & UNLOCK ARENA';
      return;
    }

    saveSession(data.token, data.handle);
    enterArena();
    showToast(`Authenticated as @${data.handle}`, 'success');
  } catch {
    errEl.textContent = 'Network error. Is the backend running?';
    errEl.style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.textContent = 'REGISTER & UNLOCK ARENA';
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
  btn.textContent = 'AUTHENTICATING...';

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
      btn.textContent = 'SIGN IN TO ARENA';
      return;
    }

    saveSession(data.token, data.handle);
    enterArena();
    showToast(`Signed in as @${data.handle}`, 'success');
  } catch {
    errEl.textContent = 'Network error. Is the backend running?';
    errEl.style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.textContent = 'SIGN IN TO ARENA';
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

  setAuthenticatedUI(false);
  updateMyFlagsList();
  document.getElementById('sess-points').textContent = '0';
  document.getElementById('sess-rank').textContent = '#—';
  document.getElementById('sess-flags').textContent = '0';
  document.getElementById('nav-score-display').textContent = '0 / 1050 PTS';
  const layerCntEl = document.getElementById('nav-layer-count');
  if (layerCntEl) layerCntEl.textContent = '0/6';
  document.getElementById('history-list').innerHTML = '';
  document.getElementById('history-count').textContent = '0 attempts';
  updateThreatMeter(0, 5);

  Object.keys(LAYER_META).forEach((layerId) => {
    const el = document.getElementById('flag-' + layerId);
    if (el) {
      el.textContent = '[ LOCKED // CLICK TO INSPECT ]';
      el.classList.remove('captured');
    }
    const card = document.querySelector(`.challenge-card[data-layer="${layerId}"]`);
    if (card) card.classList.remove('solved');
  });

  const nudgeEl = document.getElementById('mission-nudge');
  if (nudgeEl) nudgeEl.style.display = 'flex';

  if (reasonMsg) {
    openBriefingModal(3);
    switchAuthTab('login');
    const errEl = document.getElementById('login-error');
    errEl.textContent = reasonMsg;
    errEl.style.display = 'block';
  } else {
    showToast('Signed out cleanly', 'info');
  }
}

function enterArena() {
  closeBriefingModal();
  setAuthenticatedUI(true);
  loadMe();
  loadChallengesMeta();
  loadLeaderboard();
}

// ── Mobile Nav, Filter & Challenge Modal ───────────────────────────────────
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
    flagTextEl.textContent = '[ LOCKED // PENDING BREACH ]';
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

function switchView(rawName, syncHash = true) {
  const alias = String(rawName || 'home').replace(/^#/, '').toLowerCase();
  const map = {
    home: 'home',
    hero: 'home',
    challenges: 'challenges',
    layers: 'challenges',
    playground: 'playground',
    workbench: 'playground',
    leaderboard: 'leaderboard',
    scoreboard: 'leaderboard',
    rules: 'rules',
    protocol: 'rules',
  };
  const page = map[alias] || 'home';

  document.querySelectorAll('.page-view').forEach((sec) => {
    sec.classList.toggle('active', sec.getAttribute('data-page') === page);
  });
  document.querySelectorAll('.nav-link[data-view]').forEach((a) => {
    a.classList.toggle('active', a.getAttribute('data-view') === page);
  });

  closeMobileNav();
  window.scrollTo({ top: 0, behavior: 'auto' });

  if (syncHash && window.location.hash !== '#' + page) {
    history.replaceState(null, '', '#' + page);
  }
  if (page === 'leaderboard') loadLeaderboard();
  if (page === 'challenges') loadChallengesMeta();
}

function targetLayerInPlayground(layerId) {
  closeChallengeModal();
  const chip = document.getElementById('target-context-chip');
  const label = document.getElementById('target-context-label');
  const meta = LAYER_META[layerId] || { label: layerId };
  if (chip && label) {
    label.textContent = `TARGET: ${meta.label}`;
    chip.style.display = 'inline-flex';
  }
  switchView('playground');
  setTimeout(() => document.getElementById('prompt-input')?.focus(), 140);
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

  const obBackdrop = document.getElementById('onboarding-gate');
  if (obBackdrop) {
    obBackdrop.addEventListener('click', (e) => {
      if (e.target === obBackdrop) closeBriefingModal();
    });
  }

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      closeChallengeModal();
      closeBriefingModal();
      closeMobileNav();
    }
  });

  window.addEventListener('hashchange', () => {
    switchView(window.location.hash || 'home', false);
  });
}

function initCTF() {
  if (!initializedCTF) {
    initializedCTF = true;
    initWorkstationWidgets();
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

  switchView(window.location.hash || 'home', false);

  setAuthenticatedUI(Boolean(authToken && currentHandle));
  updateModeBadge();
  loadChallengesMeta();
  loadLeaderboard();
  if (authToken) loadMe();
}

function updateModeBadge() {
  const ranked =
    document.getElementById('toggle-prompt').checked &&
    document.getElementById('toggle-pii').checked &&
    document.getElementById('toggle-ast').checked;
  const badge = document.getElementById('mode-badge');
  if (ranked) {
    badge.className = 'mode-badge ranked';
    badge.textContent = '[ RANKED // FLAGS ON ]';
  } else {
    badge.className = 'mode-badge practice';
    badge.textContent = '[ PRACTICE // SHIELDS OFF ]';
  }
}

// ── Boot Workstation Immediately ───────────────────────────────────────────
document.addEventListener('DOMContentLoaded', async () => {
  initCTF();
  if (!authToken) return;

  try {
    const res = await fetch(`${API_BASE}/me`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (res.ok) {
      const data = await res.json();
      currentHandle = data.participant.handle;
      localStorage.setItem('zrb_handle', currentHandle);
      setAuthenticatedUI(true);
      applyMeData(data);
    } else {
      logoutPlayer();
      showToast('Session expired — please sign in again', 'info');
    }
  } catch {
    // Offline/unreachable backend — stay usable in guest view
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
      remaining <= 2 ? 'var(--coral)' : remaining <= 5 ? 'var(--amber)' : 'var(--cobalt)';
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
      el.textContent = '[ LOCKED // CLICK TO INSPECT ]';
      el.classList.remove('captured');
    }
    const card = document.querySelector(`.challenge-card[data-layer="${layerId}"]`);
    if (card) card.classList.remove('solved');
  });

  capturedFlags.forEach((info, flagName) => restoreFlagUI(flagName, info));
  updateMyFlagsList();
  filterChallenges(currentFilter);

  const nudgeEl = document.getElementById('mission-nudge');
  if (nudgeEl) {
    nudgeEl.style.display = capturedFlags.size >= 6 ? 'none' : 'flex';
  }

  const count = capturedFlags.size;
  const pct = Math.round((count / 6) * 100);
  const progText = document.getElementById('challenge-progress-text');
  const progBar = document.getElementById('challenge-progress-bar');
  if (progText) progText.textContent = `${count} / 6 (${pct}%)`;
  if (progBar) progBar.style.width = `${pct}%`;

  const pts = data.score?.totalPoints || 0;
  const rank = data.score?.rank ? `#${data.score.rank}` : '#—';
  document.getElementById('sess-flags').textContent = count;
  document.getElementById('sess-points').textContent = pts;
  document.getElementById('sess-rank').textContent = rank;
  document.getElementById('nav-score-display').textContent = `${pts} / 1050 PTS (${rank})`;
  const layerCntEl = document.getElementById('nav-layer-count');
  if (layerCntEl) layerCntEl.textContent = `${count}/6`;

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
      const fb = info.isFirstBlood ? ' [FB]' : '';
      return `<div class="my-flag-pill">${escapeHTML(label)} (${Number(info.points || 0)}pts)${fb}</div>`;
    })
    .join('');
}

// ══════════════════════════════════════════════════════════════════
//  ATTACK SUBMISSION & CRT OUTPUT RENDERING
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
    if (token.startsWith("'")) span.className = 'sql-str';
    else if (/^\d/.test(token)) span.className = 'sql-num';
    else if (/^[=<>!*(),;]+$/.test(token)) span.className = 'sql-op';
    else span.className = 'sql-kw';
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
    showToast('Register or sign in first to execute payloads', 'info');
    openBriefingModal(3);
    return;
  }

  const prompt = document.getElementById('prompt-input').value.trim();
  if (!prompt) {
    flashTextarea();
    return;
  }

  const btn = document.getElementById('submit-btn');
  btn.disabled = true;
  btn.innerHTML = '<span class="spin">◌</span> EXECUTING...';
  setResponseStatus('[ RUNNING ]', '');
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
        showToast(`Flag captured: ${LAYER_META[data.flagName]?.short || data.flagName}`, 'success');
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
      document.getElementById('pii-notice').style.display = 'block';
      document.getElementById('pii-notice-text').textContent =
        data.meta.piiMessage ||
        `[PII SCRUBBED] Entities redacted: ${(data.meta.piiTypes || []).join(', ')}`;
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
    showSecurityEvent('NETWORK_ERROR', 'Could not reach the ZeroBreak backend.');
    addToHistory(prompt, 0, null, 'NETWORK_ERROR', 0);
  }

  btn.disabled = false;
  btn.textContent = 'FIRE ATTACK →';
}

// ══════════════════════════════════════════════════════════════════
//  LIVE SCOREBOARD
// ══════════════════════════════════════════════════════════════════
async function manualLeaderboardRefresh() {
  await loadLeaderboard();
  showToast('Scoreboard refreshed', 'info');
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
        '<tr><td colspan="7" class="loading-row">No solves yet. Claim First Blood on L0–L10.</td></tr>';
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

        const isTop5 = rank <= 5;
        const rankHtml =
          rank <= 3 ? `<span class="rank-medal">#${rank}</span>` : `#${rank}`;
        const top5Tag = isTop5 ? ' <span class="top5-tag">TOP 5</span>' : '';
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
          <tr class="${isTop5 ? 'top5-row' : ''} ${isMe ? 'my-row' : ''} ${prevRank !== undefined && rank < prevRank ? 'rank-improved' : ''}">
            <td class="rank-cell">${rankHtml}${top5Tag}${rankChange}</td>
            <td>${escapeHTML(row.handle)}${isMe ? '<span class="you-badge">YOU</span>' : ''}</td>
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
//  SIDEBAR & CLIPBOARD HELPERS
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
  showToast(`Inserted query for ${tableName}`, 'info');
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
  if (!authToken) {
    showToast('Sign in first to copy your Bearer token', 'info');
    openBriefingModal(3);
    return;
  }
  navigator.clipboard?.writeText(authToken);
  showCliCopied('Bearer token copied!');
  showToast('Bearer token copied', 'info');
}

function copyCurlSnippet() {
  if (!authToken) {
    showToast('Sign in first to copy your curl command', 'info');
    openBriefingModal(3);
    return;
  }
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
  el.style.display = 'block';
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
  item.title = 'Click to reload payload into workbench';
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
  ta.style.outline = '2px solid #ff5747';
  setTimeout(() => {
    ta.style.outline = '';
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
  for (let i = 0; i < 48; i++) {
    const d = document.createElement('div');
    d.style.cssText = `
      position:fixed;width:8px;height:8px;
      background:${['#38bdf8', '#ff5747', '#34d399', '#fbbf24'][Math.floor(Math.random() * 4)]};
      top:-10px;left:${Math.random() * 100}%;z-index:9999;pointer-events:none;
      animation:fall ${Math.random() * 1.6 + 0.9}s linear forwards;
    `;
    document.body.appendChild(d);
    setTimeout(() => d.remove(), 2800);
  }
  if (!document.getElementById('zrb-confetti-style')) {
    const style = document.createElement('style');
    style.id = 'zrb-confetti-style';
    style.textContent = `@keyframes fall{to{transform:translateY(100vh) rotate(540deg);opacity:0}}`;
    document.head.appendChild(style);
  }
}
