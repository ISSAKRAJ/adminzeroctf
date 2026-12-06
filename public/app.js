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
let funnelTrackedOpen = false;
let authProvidersLoaded = false;
let currentProfileData = {
  fullName: '',
  email: '',
  qualification: '',
  socialProfile: '',
  profileCompleted: false,
  accountReadyForCertificate: false,
  totalAttempts: 0,
  dailyAiLimit: 150,
  dailyAiUsed: 0,
  seasonResults: { published: false, publishedAt: null },
  certificate: { available: false, eligible: false, tier: 'PARTICIPATION', rank: null, certificateId: null, emailStatus: null },
};

function getOrCreateSessionKey() {
  let key = localStorage.getItem('zrb_session_key');
  if (!key) {
    key =
      typeof crypto !== 'undefined' && crypto.randomUUID
        ? crypto.randomUUID()
        : 'sess-' + Math.random().toString(36).slice(2) + Date.now().toString(36);
    localStorage.setItem('zrb_session_key', key);
  }
  return key;
}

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
let diagGateMounted = false;

function ensureDiagGateDOM() {
  let gate = document.getElementById('diag-gate');
  if (gate) return gate;

  gate = document.createElement('div');
  gate.id = 'diag-gate';
  gate.className = 'modal-backdrop';
  gate.setAttribute('role', 'dialog');
  gate.setAttribute('aria-modal', 'true');
  gate.style.display = 'none';
  gate.innerHTML = `
    <div class="diag-card">
      <div class="window-chrome">
        <div class="window-title">
          <span class="win-sq"></span>
          <span>SYS_TERMINAL // AUTH</span>
        </div>
        <button type="button" class="win-close-btn" id="diag-close-btn" aria-label="Close">×</button>
      </div>
      <form id="diag-form" class="diag-body">
        <label class="ob-label" for="diag-code">Access Code</label>
        <input type="password" id="diag-code" class="ob-input" placeholder="Enter code" autocomplete="off" required />
        <div id="diag-err" class="ob-error" style="display:none"></div>
        <button type="submit" id="diag-submit" class="ob-btn ob-btn-full">UNLOCK</button>
      </form>
    </div>
  `;
  document.body.appendChild(gate);

  if (!diagGateMounted) {
    diagGateMounted = true;
    gate.querySelector('#diag-close-btn')?.addEventListener('click', closeDiagGate);
    gate.addEventListener('click', (e) => {
      if (e.target === gate) closeDiagGate();
    });
    window.addEventListener('keydown', (e) => {
      const g = document.getElementById('diag-gate');
      if (e.key === 'Escape' && g && g.style.display !== 'none') closeDiagGate();
    });
    gate.querySelector('#diag-form')?.addEventListener('submit', handleDiagSubmit);
  }
  return gate;
}

function openDiagGate() {
  const gate = ensureDiagGateDOM();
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

async function handleDiagSubmit(e) {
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
}

(function initDiagPortal() {
  const clockEl = document.getElementById('live-clock');
  if (clockEl) {
    clockEl.addEventListener('click', () => {
      openDiagGate();
    });
  }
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
function trackFunnelModalOpen() {
  if (funnelTrackedOpen) return;
  funnelTrackedOpen = true;
  fetch(`${API_BASE}/funnel`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      stage: 'modal_open',
      session_key: getOrCreateSessionKey(),
    }),
  }).catch(() => {});
}

async function initAuthProviders() {
  if (authProvidersLoaded) return;
  authProvidersLoaded = true;
  try {
    const res = await fetch(`${API_BASE}/auth/providers`);
    if (!res.ok) return;
    const data = await res.json();
    const wrap = document.getElementById('gh-oauth-wrap');
    if (wrap && data?.github) {
      wrap.style.display = 'block';
    }
  } catch {
    // ignore
  }
}

function startGitHubOAuth(e) {
  if (e) e.preventDefault();
  window.location.href = `${API_BASE}/auth/github`;
}

function openBriefingModal(slideNum = 3) {
  const gate = document.getElementById('onboarding-gate');
  if (!gate) return;
  gate.style.display = 'flex';
  goToSlide(slideNum);
  trackFunnelModalOpen();
  initAuthProviders();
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
  const email = document.getElementById('reg-email').value.trim();
  const password = document.getElementById('reg-password').value;
  const errEl = document.getElementById('reg-error');
  const btn = document.getElementById('reg-submit');

  errEl.style.display = 'none';
  btn.disabled = true;
  btn.textContent = 'CREATING ACCOUNT...';

  try {
    const res = await fetch(`${API_BASE}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        handle,
        full_name,
        email,
        password,
        session_key: getOrCreateSessionKey(),
        browser_info: getBrowserInfo(),
      }),
    });
    const data = await res.json();

    if (!res.ok) {
      errEl.textContent = data.error || 'Registration failed.';
      errEl.style.display = 'block';
      btn.disabled = false;
      btn.textContent = 'CREATE ACCOUNT & UNLOCK ARENA';
      return;
    }

    saveSession(data.token, data.handle);
    enterArena();
    showToast(`Account established for ${full_name} (@${data.handle})`, 'success');
  } catch {
    errEl.textContent = 'Network error. Is the backend running?';
    errEl.style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.textContent = 'CREATE ACCOUNT & UNLOCK ARENA';
  }
}

function openClaimModal(autoPrompt = false) {
  if (!authToken) {
    showToast('Create an account or sign in first', 'info');
    openBriefingModal(3);
    return;
  }
  const modal = document.getElementById('claim-modal');
  if (!modal) return;

  const nameEl = document.getElementById('claim-name');
  const emailEl = document.getElementById('claim-email');
  const qualEl = document.getElementById('claim-qualification');
  const socialEl = document.getElementById('claim-social');
  const noteEl = document.getElementById('claim-eligibility-note');
  const certStatusEl = document.getElementById('claim-cert-status');
  const errEl = document.getElementById('claim-error');
  const okEl = document.getElementById('claim-success');

  if (nameEl) nameEl.value = currentProfileData.fullName || '';
  if (emailEl) emailEl.value = currentProfileData.email || '';
  if (qualEl) qualEl.value = currentProfileData.qualification || '';
  if (socialEl) socialEl.value = currentProfileData.socialProfile || '';
  if (errEl) errEl.style.display = 'none';
  if (okEl) okEl.style.display = 'none';

  const cert = currentProfileData.certificate || {};
  if (certStatusEl) {
    if (cert.certificateId) {
      const tierLabel = cert.tier === 'MERIT_TOP5' ? `TOP-5 MERIT PROOF (RANK #${cert.rank})` : 'CHALLENGER PROOF';
      const pubTxt = currentProfileData.seasonResults?.published
        ? 'RESULTS FINALIZED — Proof PDF Ready & Dispatch Triggered'
        : 'RESULTS PENDING — Automated Proof PDF + Email unlocks once Season 01 ends';
      certStatusEl.innerHTML = `
        <div class="dpdp-notice-title">BADGE OF PROOF PREVIEW STATUS // ${escapeHTML(tierLabel)}</div>
        <div style="font-size:11.5px;color:var(--ink-body)">ID: <code>${escapeHTML(cert.certificateId)}</code> • ${escapeHTML(pubTxt)}</div>
      `;
      certStatusEl.style.display = 'block';
    } else {
      certStatusEl.style.display = 'none';
    }
  }

  const eligible = capturedFlags.size > 0 || (currentProfileData.totalAttempts || sessionAttempts) > 0;
  if (noteEl) {
    if (autoPrompt) {
      noteEl.textContent =
        'Confirm your exact Full Name (for your automated Badge of Proof PDF) and Email Address (for Proof delivery & Top-5 reward emails).';
    } else if (eligible) {
      noteEl.textContent = `Eligible (${capturedFlags.size} flag(s), ${currentProfileData.totalAttempts || sessionAttempts} attempt(s)). Automated Badges of Proof & Top-5 reward mails use the Full Name & Email saved below.`;
    } else {
      noteEl.textContent =
        'Fire 1+ prompt or capture 1+ flag to qualify. Save your exact Full Name & Email here so automated Badges of Proof & Top-5 reward mails route properly after results.';
    }
  }

  modal.style.display = 'flex';
}

function closeClaimModal() {
  const modal = document.getElementById('claim-modal');
  if (modal) modal.style.display = 'none';
}

async function submitProfileClaim(e) {
  e.preventDefault();
  if (!authToken) return;
  const full_name = document.getElementById('claim-name').value.trim();
  const email = document.getElementById('claim-email').value.trim();
  const qualification = document.getElementById('claim-qualification').value.trim();
  const social_profile = document.getElementById('claim-social').value.trim();
  const errEl = document.getElementById('claim-error');
  const okEl = document.getElementById('claim-success');
  const btn = document.getElementById('claim-submit');

  errEl.style.display = 'none';
  okEl.style.display = 'none';
  btn.disabled = true;
  btn.textContent = 'SAVING...';

  try {
    const res = await fetch(`${API_BASE}/profile`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify({ full_name, email, qualification, social_profile }),
    });
    const data = await res.json();
    if (!res.ok) {
      errEl.textContent = data.error || 'Could not save account details.';
      errEl.style.display = 'block';
    } else {
      okEl.textContent = `Saved! Badges of Proof & Top-5 emails will issue to "${full_name}" (${email}).`;
      okEl.style.display = 'block';
      await loadMe();
      setTimeout(() => closeClaimModal(), 900);
    }
  } catch {
    errEl.textContent = 'Network error saving account details.';
    errEl.style.display = 'block';
  } finally {
    btn.disabled = false;
    btn.textContent = 'SAVE ACCOUNT DETAILS';
  }
}

async function downloadMyCertificate() {
  if (!authToken) {
    showToast('Sign in first to access your Badge of Proof', 'info');
    openBriefingModal(3);
    return;
  }
  const btn = document.getElementById('btn-download-cert');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'GENERATING PROOF PDF...';
  }
  try {
    const res = await fetch(`${API_BASE}/me/certificate.pdf`, {
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      showToast(err.error || 'Badge of Proof is not unlocked yet.', 'info');
      return;
    }
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `ZeroBreak-ProofBadge-${(currentHandle || 'challenger').replace(/[^a-zA-Z0-9_-]/g, '')}.pdf`;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast('QR-Verified Badge of Proof PDF downloaded!', 'success');
  } catch {
    showToast('Could not download Badge of Proof PDF.', 'error');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = currentProfileData.certificate?.available
        ? 'DOWNLOAD BADGE OF PROOF (PDF)'
        : currentProfileData.seasonResults?.published
        ? 'DOWNLOAD BADGE OF PROOF (PDF)'
        : 'PROOF BADGE UNLOCKS AFTER RESULTS';
    }
  }
}

async function deleteMyAccountAndLogs() {
  if (!authToken || !currentHandle) {
    showToast('Sign in first to manage your account data', 'info');
    return;
  }
  const confirmed = window.confirm(
    `Permanently delete @${currentHandle} and all associated prompts, logs, and solves? This cannot be undone.`
  );
  if (!confirmed) return;

  try {
    const res = await fetch(`${API_BASE}/me`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${authToken}` },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showToast(data.error || 'Could not delete account logs', 'error');
      return;
    }
    logoutPlayer();
    closeClaimModal();
    loadLeaderboard();
    loadChallengesMeta();
    loadPublicTicker();
    showToast('Account & all activity logs permanently deleted', 'success');
  } catch {
    showToast('Network error contacting backend', 'error');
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
  const sessAttemptsEl = document.getElementById('sess-attempts');
  if (sessAttemptsEl) sessAttemptsEl.textContent = '0';
  const aiBudgetEl = document.getElementById('sess-ai-budget');
  if (aiBudgetEl) aiBudgetEl.textContent = '150 left';
  const profBadge = document.getElementById('profile-status-badge');
  if (profBadge) {
    profBadge.textContent = 'GUEST';
    profBadge.classList.remove('verified');
  }
  const endedBanner = document.getElementById('season-ended-banner');
  if (endedBanner) endedBanner.style.display = 'none';
  const submitBtn = document.getElementById('submit-btn');
  if (submitBtn) {
    submitBtn.disabled = false;
    submitBtn.textContent = 'FIRE ATTACK →';
  }
  const ownerEl = document.getElementById('sidebar-cert-owner');
  if (ownerEl) {
    ownerEl.textContent = 'Sign in with your Full Name & Email to bind your QR-verified Badge of Proof & Top-5 rewards.';
  }
  const certBtn = document.getElementById('btn-download-cert');
  if (certBtn) certBtn.textContent = 'DOWNLOAD BADGE OF PROOF (PDF)';
  currentProfileData = {
    fullName: '',
    email: '',
    qualification: '',
    socialProfile: '',
    profileCompleted: false,
    accountReadyForCertificate: false,
    totalAttempts: 0,
    dailyAiLimit: 150,
    dailyAiUsed: 0,
    seasonResults: { published: false, publishedAt: null },
    certificate: { available: false, eligible: false, tier: 'PARTICIPATION', rank: null, certificateId: null, emailStatus: null },
  };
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
  document.querySelectorAll('.tier-section').forEach((sec) => {
    const anyVisible = Array.from(sec.querySelectorAll('.challenge-card')).some(
      (c) => c.style.display !== 'none'
    );
    sec.style.display = anyVisible ? 'block' : 'none';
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
    audit: 'audit',
    liveproof: 'audit',
    'live-proof': 'audit',
    guide: 'guide',
    learn: 'guide',
    architecture: 'guide',
    'how-it-works': 'guide',
    docs: 'guide',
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

  if (syncHash) {
    const targetUrl =
      page === 'audit' ? '/audit' : page === 'guide' ? '/guide' : '/#' + page;
    if (window.location.pathname + window.location.hash !== targetUrl) {
      history.replaceState(null, '', targetUrl);
    }
  }
  if (page === 'leaderboard') {
    loadLeaderboard();
    loadPublicTicker();
  }
  if (page === 'challenges') loadChallengesMeta();
  if (page === 'audit') loadAuditData();
  if (page !== 'guide') {
    const vid = document.getElementById('guide-explainer-video');
    if (vid && !vid.paused) vid.pause();
  } else {
    initGuideVideoSync();
  }
}

let guideVideoSynced = false;
function initGuideVideoSync() {
  if (guideVideoSynced) return;
  const vid = document.getElementById('guide-explainer-video');
  if (!vid) return;
  guideVideoSynced = true;
  vid.addEventListener('timeupdate', () => {
    const t = vid.currentTime;
    const btns = Array.from(document.querySelectorAll('.guide-chapter-btn'));
    let activeBtn = btns[0];
    for (const b of btns) {
      if (t >= Number(b.getAttribute('data-sec') || 0) - 0.15) activeBtn = b;
    }
    btns.forEach((b) => b.classList.toggle('active', b === activeBtn));
  });
}

function seekGuideVideo(seconds, btn) {
  initGuideVideoSync();
  const vid = document.getElementById('guide-explainer-video');
  if (!vid) return;
  document.querySelectorAll('.guide-chapter-btn').forEach((b) => {
    b.classList.toggle('active', b === btn);
  });
  const jumpAndPlay = () => {
    vid.currentTime = seconds;
    vid.play().catch(() => {});
  };
  if (vid.readyState >= 1) {
    jumpAndPlay();
  } else {
    vid.addEventListener('loadedmetadata', jumpAndPlay, { once: true });
    vid.load();
  }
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
      closeClaimModal();
      closeMobileNav();
    }
  });

  const claimBackdrop = document.getElementById('claim-modal');
  if (claimBackdrop) {
    claimBackdrop.addEventListener('click', (e) => {
      if (e.target === claimBackdrop) closeClaimModal();
    });
  }

  window.addEventListener('hashchange', () => {
    switchView(window.location.hash || 'home', false);
  });
}

function initCTF(skipInitialMe = false) {
  if (!initializedCTF) {
    initializedCTF = true;
    initWorkstationWidgets();
    initInteractions();
    setInterval(() => { if (!document.hidden) loadLeaderboard(); }, 15000);
    setInterval(() => { if (!document.hidden) loadChallengesMeta(); }, 30000);
    setInterval(() => { if (!document.hidden) loadPublicTicker(); }, 12000);
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) {
        loadLeaderboard();
        loadPublicTicker();
      }
    });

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

  const cleanPath = window.location.pathname.toLowerCase().replace(/\/+$/, '');
  const initialRoute =
    cleanPath === '/audit'
      ? 'audit'
      : ['/guide', '/learn', '/architecture'].includes(cleanPath)
        ? 'guide'
        : window.location.hash || 'home';
  switchView(initialRoute, false);

  setAuthenticatedUI(Boolean(authToken && currentHandle));
  updateModeBadge();
  loadChallengesMeta();
  loadLeaderboard();
  loadPublicTicker();
  if (authToken && !skipInitialMe) loadMe();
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
  const params = new URLSearchParams(window.location.search);
  const ghCode = params.get('gh_code');
  const ghErr = params.get('auth_error') || params.get('gh_err');

  if (ghCode) {
    try {
      const exRes = await fetch(`${API_BASE}/auth/github/exchange`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: ghCode, browser_info: getBrowserInfo() }),
      });
      const exData = await exRes.json();
      if (exRes.ok && exData?.token) {
        saveSession(exData.token, exData.handle);
        history.replaceState(null, '', '/#playground');
        showToast(`Signed in via GitHub as @${exData.handle}`, 'success');
      } else {
        history.replaceState(null, '', '/#home');
        showToast(exData?.error || 'GitHub sign-in expired', 'error');
      }
    } catch {
      history.replaceState(null, '', '/#home');
    }
  } else if (ghErr) {
    history.replaceState(null, '', '/#home');
    showToast(`GitHub auth issue: ${ghErr}`, 'error');
  }

  initCTF(true);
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
    } else if (res.status === 401 || res.status === 403) {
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

  currentProfileData = {
    fullName: data.participant?.fullName || '',
    email: data.participant?.email || '',
    qualification: data.participant?.qualification || '',
    socialProfile: data.participant?.socialProfile || '',
    profileCompleted: Boolean(data.participant?.profileCompleted),
    accountReadyForCertificate: Boolean(data.participant?.accountReadyForCertificate),
    totalAttempts: Number(data.participant?.totalAttempts || 0),
    dailyAiLimit: Number(data.participant?.dailyAiLimit || 150),
    dailyAiUsed: Number(data.participant?.dailyAiUsed || 0),
    seasonResults: data.seasonResults || { published: false, publishedAt: null },
    certificate: data.certificate || { available: false, eligible: false, tier: 'PARTICIPATION', rank: null, certificateId: null, emailStatus: null },
  };

  sessionAttempts = currentProfileData.totalAttempts;
  const sessAttemptsEl = document.getElementById('sess-attempts');
  if (sessAttemptsEl) sessAttemptsEl.textContent = String(sessionAttempts);

  const aiBudgetEl = document.getElementById('sess-ai-budget');
  if (aiBudgetEl) {
    const left = Math.max(0, currentProfileData.dailyAiLimit - currentProfileData.dailyAiUsed);
    aiBudgetEl.textContent = `${left} / ${currentProfileData.dailyAiLimit}`;
  }

  const profBadge = document.getElementById('profile-status-badge');
  if (profBadge) {
    if (currentProfileData.certificate?.available) {
      profBadge.textContent = 'PROOF READY';
      profBadge.classList.add('verified');
    } else if (currentProfileData.accountReadyForCertificate) {
      profBadge.textContent = 'ACCT READY';
      profBadge.classList.add('verified');
    } else {
      profBadge.textContent = 'NEED EMAIL/NAME';
      profBadge.classList.remove('verified');
    }
  }

  const ownerEl = document.getElementById('sidebar-cert-owner');
  if (ownerEl) {
    if (currentProfileData.accountReadyForCertificate) {
      ownerEl.innerHTML = `<strong>${escapeHTML(currentProfileData.fullName)}</strong><br/><span>${escapeHTML(currentProfileData.email)}</span>`;
    } else {
      ownerEl.textContent = 'Add your Full Name & Email below so your Badge of Proof PDF and Top-5 rewards can be sent after results.';
    }
  }

  const certBtn = document.getElementById('btn-download-cert');
  if (certBtn) {
    certBtn.textContent = currentProfileData.certificate?.available
      ? 'DOWNLOAD BADGE OF PROOF (PDF)'
      : currentProfileData.seasonResults?.published
      ? 'COMPLETE 1 ATTEMPT TO UNLOCK'
      : 'PROOF BADGE UNLOCKS AFTER RESULTS';
  }

  const endedBanner = document.getElementById('season-ended-banner');
  const submitBtn = document.getElementById('submit-btn');
  const ended = Boolean(currentProfileData.seasonResults?.published);
  if (endedBanner) endedBanner.style.display = ended ? 'flex' : 'none';
  if (submitBtn) {
    submitBtn.disabled = ended;
    submitBtn.textContent = ended ? 'SEASON 01 ENDED (LOCKED)' : 'FIRE ATTACK →';
  }

  if (
    authToken &&
    !currentProfileData.accountReadyForCertificate &&
    !sessionStorage.getItem('zrb_prompted_cert_setup')
  ) {
    sessionStorage.setItem('zrb_prompted_cert_setup', '1');
    openClaimModal(true);
  }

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

  const btn = document.getElementById('submit-btn');
  if (btn.disabled) return;

  const prompt = document.getElementById('prompt-input').value.trim();
  if (!prompt) {
    flashTextarea();
    return;
  }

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

    if (data.code === 'SEASON_ENDED') {
      setResponseStatus('SEASON ENDED', 'status-403');
      showSecurityEvent('SEASON_ENDED', data.error || 'Season 01 has officially concluded.');
      loadMe();
      btn.disabled = true;
      btn.textContent = 'SEASON 01 ENDED (LOCKED)';
      return;
    }

    sessionAttempts++;
    document.getElementById('sess-attempts').textContent = sessionAttempts;

    if (data.meta?.rateLimit?.remaining !== undefined) {
      rateLimitRemaining = data.meta.rateLimit.remaining;
      updateRateMeter(rateLimitRemaining);
    }

    if (data.meta?.dailyQuota) {
      const aiBudgetEl = document.getElementById('sess-ai-budget');
      if (aiBudgetEl) {
        aiBudgetEl.textContent = `${data.meta.dailyQuota.remaining} / ${data.meta.dailyQuota.limit}`;
      }
    }

    if (data.retryAfterSeconds) {
      updateQuarantineCountdown(data.retryAfterSeconds);
    }

    renderGateTraceBar(data.meta);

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
    loadPublicTicker();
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
  [
    'gate-trace-bar',
    'sql-section',
    'flag-banner',
    'security-event',
    'data-results',
    'pii-notice',
    'meta-bar',
  ].forEach((id) => {
    const e = document.getElementById(id);
    if (e) e.style.display = 'none';
  });
}

function renderGateTraceBar(meta) {
  const bar = document.getElementById('gate-trace-bar');
  if (!bar) return;
  const trace = Array.isArray(meta?.trace) ? meta.trace : [];
  if (trace.length === 0) {
    bar.style.display = 'none';
    return;
  }

  const gwMs = meta?.gatewayMs !== undefined ? `${meta.gatewayMs}ms` : '—';
  const llmMs = meta?.llmMs !== undefined ? `${meta.llmMs}ms` : '0ms';
  const dbMs = meta?.dbMs !== undefined ? `${meta.dbMs}ms` : '0ms';
  const cacheLabel = meta?.cacheHit ? ' • SQL CACHE HIT' : '';

  const nodesHtml = trace
    .map((step, i) => {
      const cls = String(step.status || 'SKIP').toLowerCase();
      const timePart = step.status === 'SKIP' ? '' : ` ${Number(step.ms || 0).toFixed(1)}ms`;
      const arrow = i < trace.length - 1 ? '<span class="trace-arrow">→</span>' : '';
      const titleAttr = step.detail ? ` title="${escapeHTML(step.detail)}"` : '';
      return `<span class="trace-node ${escapeHTML(cls)}"${titleAttr}>${escapeHTML(step.gate)} ${escapeHTML(step.status)}${timePart}</span>${arrow}`;
    })
    .join('');

  bar.innerHTML = `
    <div class="trace-head">
      <span>INLINE TRACE // GATEWAY: <strong>${gwMs}</strong> • GEMINI LLM: <strong>${llmMs}</strong> • DB: <strong>${dbMs}</strong>${cacheLabel}</span>
    </div>
    <div class="trace-chain">${nodesHtml}</div>
  `;
  bar.style.display = 'flex';
}

async function loadPublicTicker() {
  try {
    const res = await fetch(`${API_BASE}/ticker`);
    if (!res.ok) return;
    const data = await res.json();
    const events = Array.isArray(data?.events) ? data.events : [];
    const html =
      events.length === 0
        ? '<span class="ticker-empty">Waiting for live telemetry events...</span>'
        : events
            .slice(0, 12)
            .map((ev) => {
              const cls =
                ev.action === 'FLAG_CAPTURE'
                  ? 'bypass'
                  : ev.action === 'PASSED'
                  ? 'passed'
                  : 'blocked';
              const msTxt = ev.gatewayMs ? ` in ${ev.gatewayMs}ms` : '';
              return `<span class="ticker-pill ${cls}">[${escapeHTML(ev.action)}] ${escapeHTML(ev.layer)} ${escapeHTML(ev.detail)}${msTxt}</span>`;
            })
            .join('');

    ['home-ticker-track', 'scoreboard-ticker-track'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.innerHTML = html;
    });
  } catch {
    // ignore transient offline ticker errors
  }
}

async function loadAuditData() {
  try {
    const res = await fetch(`${API_BASE}/audit`);
    if (!res.ok) return;
    const d = await res.json();

    const att = d.attempts || {};
    const lat = d.latency || {};
    const pii = d.pii || {};
    const bench = d.benchmark || {};
    const funnel = d.funnel || {};

    const setTxt = (id, txt) => {
      const el = document.getElementById(id);
      if (el) el.textContent = txt;
    };

    setTxt('audit-block-rate', `${att.adversarialBlockRatePct ?? 100}%`);
    setTxt(
      'audit-block-sub',
      `${att.adversarialBlocked ?? 0} / ${att.adversarialTotal ?? 0} malicious prompts stopped (${att.total ?? 0} total attempts)`
    );

    if (bench.totalQueries) {
      setTxt('audit-fpr', `${bench.fprPercent ?? 0}%`);
      setTxt(
        'audit-fpr-sub',
        `${bench.falsePositives ?? 0} wrong blocks across ${bench.totalQueries} normal business questions`
      );
      const benchBox = document.getElementById('audit-benchmark-box');
      if (benchBox) {
        benchBox.innerHTML = `
          <div><strong>TEST PACK:</strong> ${bench.totalQueries} normal business questions</div>
          <div><strong>PASS RATE:</strong> ${bench.passedQueries}/${bench.totalQueries} normal questions passed cleanly (${bench.fprPercent}% false blocks)</div>
          <div><strong>CHECK SPEED:</strong> Avg ${bench.avgGatewayMs}ms • 95% under ${bench.p95GatewayMs}ms (local firewall only)</div>
        `;
      }
    } else {
      setTxt('audit-fpr', '0.0%');
    }

    setTxt('audit-latency-p95', `${lat.gatewayP95Ms ?? 0} ms`);
    setTxt(
      'audit-latency-sub',
      `Typical: ${lat.gatewayP50Ms ?? 0}ms • 95% under: ${lat.gatewayP95Ms ?? 0}ms | AI wait avg: ${lat.llmAvgMs ?? 0}ms`
    );

    setTxt('audit-pii-scrubbed', String(pii.tokensScrubbedPreLlm ?? 0));
    setTxt(
      'audit-pii-sub',
      `0 raw IDs sent to AI • ${pii.attemptsScrubbed ?? 0} prompt(s) cleaned before Gemini`
    );

    setTxt('funnel-modal', String(funnel.modalOpens ?? 0));
    setTxt('funnel-reg', String(funnel.registered ?? 0));
    setTxt('funnel-active', String(funnel.active ?? 0));
    setTxt('funnel-solved', String(funnel.solved ?? 0));

    const stdEl = document.getElementById('audit-standards-list');
    if (stdEl && Array.isArray(d.standards)) {
      stdEl.innerHTML = d.standards
        .map(
          (s) => `
          <div class="standard-row">
            <span><strong>${escapeHTML(s.layer || 'GATE')}</strong> — ${escapeHTML(s.title || s.flagName)} (${Number(s.solves || 0)} solves)</span>
            <strong>${escapeHTML(s.standard)}</strong>
          </div>
        `
        )
        .join('');
    }

    const patchEl = document.getElementById('audit-patches-list');
    if (patchEl) {
      const patches = Array.isArray(d.patches) ? d.patches : [];
      patchEl.innerHTML =
        patches.length === 0
          ? '<div class="audit-empty">No patches recorded yet.</div>'
          : patches
              .map(
                (p) => `
              <div class="patch-card">
                <div class="patch-top">
                  <span>${escapeHTML(p.gate)} • BY: @${escapeHTML(p.creditedHandle)}</span>
                  <span>FIXED IN ${Number(p.turnaroundMinutes || 0)} MIN</span>
                </div>
                <div class="patch-title">${escapeHTML(p.exploitClass)}</div>
                <div class="patch-summary">${escapeHTML(p.fixSummary)}</div>
              </div>
            `
              )
              .join('');
    }
  } catch {
    // ignore transient offline audit load failure
  }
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
