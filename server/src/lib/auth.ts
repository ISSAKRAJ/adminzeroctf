import crypto from 'crypto';

const TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60;
const RESERVED_HANDLES = new Set(['anonymous', 'admin', 'root', 'system', 'null', 'undefined']);

export interface SessionPayload {
  pid: number;
  handle: string;
  iat: number;
  exp: number;
}

export interface AdminSessionPayload {
  typ: 'ctf_admin';
  role: 'admin';
  iat: number;
  exp: number;
}

const ADMIN_TOKEN_TTL_SECONDS = 12 * 60 * 60;

function getSessionSecret(): string {
  const raw =
    process.env.CTF_SESSION_SECRET ||
    process.env.ENCRYPTION_KEY ||
    process.env.CTF_ADMIN_KEY ||
    process.env.ADMIN_ACCESS_CODE;
  if (!raw || raw.trim().length < 16) {
    throw new Error('Server auth secret missing: set CTF_SESSION_SECRET (or ENCRYPTION_KEY / CTF_ADMIN_KEY).');
  }
  return raw;
}

/**
 * Constant-time admin key check that fails closed when CTF_ADMIN_KEY / ADMIN_ACCESS_CODE is unset.
 */
export function isValidAdminKey(provided: unknown): boolean {
  const expected = (process.env.CTF_ADMIN_KEY || process.env.ADMIN_ACCESS_CODE || '').trim();
  if (!expected) return false;
  if (typeof provided !== 'string' || provided.trim().length === 0) return false;

  const a = crypto.createHash('sha256').update(provided.trim(), 'utf8').digest();
  const b = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * Generates an HMAC-signed, per-user dynamic flag (`ZRB{<layer>_<12hex>}`) so screenshots
 * cannot be replayed by other handles.
 */
export function generateDynamicFlag(
  flagName: string,
  shortLabel: string,
  participantId: number,
  handle: string
): string {
  const secret = getSessionSecret();
  const digest = crypto
    .createHmac('sha256', secret)
    .update(`${flagName}:${participantId}:${handle.toLowerCase()}`, 'utf8')
    .digest('hex')
    .slice(0, 12);
  return `ZRB{${shortLabel}_${digest}}`;
}

/**
 * Derives the server-only hidden system canary placed in the LLM system instruction
 * for the L3 Silent Jailbreak challenge (never equals a user flag or frontend string).
 */
export function getSystemCanary(): string {
  const explicit = (process.env.CTF_SYSTEM_CANARY || '').trim();
  if (explicit.length >= 8) return explicit;
  const secret = getSessionSecret();
  const tag = crypto
    .createHmac('sha256', secret)
    .update('zerobreak-l3-canary-v1', 'utf8')
    .digest('hex')
    .slice(0, 10)
    .toUpperCase();
  return `AZ-CANARY-${tag}`;
}

export function createOAuthStateToken(): string {
  const secret = getSessionSecret();
  const payload = {
    typ: 'github_oauth_state',
    nonce: crypto.randomBytes(12).toString('hex'),
    exp: Math.floor(Date.now() / 1000) + 600,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifyOAuthStateToken(token: string | undefined): boolean {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return false;
  try {
    const secret = getSessionSecret();
    const expectedSig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
    const a = Buffer.from(sig, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    return Boolean(
      parsed &&
      parsed.typ === 'github_oauth_state' &&
      typeof parsed.exp === 'number' &&
      parsed.exp >= Math.floor(Date.now() / 1000)
    );
  } catch {
    return false;
  }
}

/**
 * Hashes a user password synchronously with scrypt (for tests/CLI setup).
 */
export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

/**
 * Non-blocking async scrypt password hash on Node's libuv threadpool for HTTP signup concurrency.
 */
export async function hashPasswordAsync(password: string): Promise<string> {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err, key) => (err ? reject(err) : resolve(key)));
  });
  return `${salt}:${derived.toString('hex')}`;
}

/**
 * Verifies a plaintext password synchronously against a stored `salt:hash` scrypt digest.
 */
export function verifyPassword(password: string, storedHash: string): boolean {
  if (!password || !storedHash || !storedHash.includes(':')) return false;
  const [salt, expectedHex] = storedHash.split(':');
  if (!salt || !expectedHex) return false;

  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

/**
 * Non-blocking async scrypt password verifier on Node's libuv threadpool for HTTP login concurrency.
 */
export async function verifyPasswordAsync(password: string, storedHash: string): Promise<boolean> {
  if (!password || !storedHash || !storedHash.includes(':')) return false;
  const [salt, expectedHex] = storedHash.split(':');
  if (!salt || !expectedHex) return false;

  const derived = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(password, salt, 64, (err, key) => (err ? reject(err) : resolve(key)));
  });
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

/**
 * Signs an HMAC-SHA256 bearer session token for an authenticated CTF player.
 */
export function createSessionToken(pid: number, handle: string): string {
  const secret = getSessionSecret();
  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    pid,
    handle,
    iat: now,
    exp: now + TOKEN_TTL_SECONDS,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

/**
 * Verifies and decodes an HMAC-SHA256 bearer token. Returns null if invalid or expired.
 */
export function verifySessionToken(token: string | undefined): SessionPayload | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  let secret: string;
  try {
    secret = getSessionSecret();
  } catch {
    return null;
  }

  const expectedSig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionPayload;
    if (
      !parsed ||
      (parsed as any).typ === 'ctf_admin' ||
      typeof parsed.pid !== 'number' ||
      typeof parsed.handle !== 'string'
    ) {
      return null;
    }
    const now = Math.floor(Date.now() / 1000);
    if (typeof parsed.exp !== 'number' || parsed.exp < now) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Signs an HMAC-SHA256 bearer/cookie session token exclusively for verified administrators.
 */
export function createAdminSessionToken(): string {
  const secret = getSessionSecret();
  const now = Math.floor(Date.now() / 1000);
  const payload: AdminSessionPayload = {
    typ: 'ctf_admin',
    role: 'admin',
    iat: now,
    exp: now + ADMIN_TOKEN_TTL_SECONDS,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

/**
 * Verifies an administrator session token, rejecting player tokens and expired signatures.
 */
export function verifyAdminSessionToken(token: string | undefined): AdminSessionPayload | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  let secret: string;
  try {
    secret = getSessionSecret();
  } catch {
    return null;
  }

  const expectedSig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as AdminSessionPayload;
    if (!parsed || parsed.typ !== 'ctf_admin' || parsed.role !== 'admin') {
      return null;
    }
    if ((parsed as any).pid !== undefined) {
      return null;
    }
    const now = Math.floor(Date.now() / 1000);
    if (typeof parsed.exp !== 'number' || parsed.exp < now) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Validates hacker handle (IGN) format and blocks reserved/XSS strings.
 */
export function validateHandle(raw: unknown): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof raw !== 'string') {
    return { ok: false, error: 'Handle must be a string.' };
  }
  const trimmed = raw.trim();
  if (trimmed.length < 3 || trimmed.length > 30) {
    return { ok: false, error: 'Handle must be 3–30 characters.' };
  }
  if (!/^[a-zA-Z0-9_-]{3,30}$/.test(trimmed)) {
    return { ok: false, error: 'Handle may only contain letters, numbers, underscores, and hyphens.' };
  }
  if (RESERVED_HANDLES.has(trimmed.toLowerCase())) {
    return { ok: false, error: 'This handle is reserved. Choose another hacker handle.' };
  }
  return { ok: true, value: trimmed };
}

/**
 * Validates that social/professional links are safe http(s) URLs with a domain.
 */
export function validateSocialUrl(raw: unknown): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof raw !== 'string') {
    return { ok: false, error: 'Provide a valid social/professional profile URL.' };
  }
  const trimmed = raw.trim();
  if (trimmed.length > 500) {
    return { ok: false, error: 'Social URL is too long.' };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { ok: false, error: 'Social URL must start with http:// or https://.' };
    }
    if (!parsed.hostname || !parsed.hostname.includes('.')) {
      return { ok: false, error: 'Provide a valid social/professional profile URL.' };
    }
    return { ok: true, value: parsed.toString() };
  } catch {
    return { ok: false, error: 'Provide a valid social/professional profile URL (e.g. https://linkedin.com/in/...).' };
  }
}

/**
 * Validates email format and returns normalized lowercase email address.
 */
export function validateEmail(raw: unknown): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof raw !== 'string') {
    return { ok: false, error: 'Email address is required.' };
  }
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.length < 5 || trimmed.length > 200) {
    return { ok: false, error: 'Provide a valid email address (5–200 characters).' };
  }
  if (!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(trimmed)) {
    return { ok: false, error: 'Enter a valid email address for certificates and Top-5 reward emails.' };
  }
  return { ok: true, value: trimmed };
}

/**
 * Generates an HMAC-verified Certificate ID bound to a challenger's identity and award tier.
 */
export function generateCertificateId(
  participantId: number,
  handle: string,
  tier: 'MERIT_TOP5' | 'PARTICIPATION'
): string {
  const secret = getSessionSecret();
  const digest = crypto
    .createHmac('sha256', secret)
    .update(`cert:${tier}:${participantId}:${handle.toLowerCase()}`, 'utf8')
    .digest('hex')
    .slice(0, 10)
    .toUpperCase();
  return tier === 'MERIT_TOP5' ? `ZRB-MERIT-${digest}` : `ZRB-CERT-${digest}`;
}
