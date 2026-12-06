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
 * Hashes a user password with scrypt and a random 16-byte salt.
 */
export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

/**
 * Verifies a plaintext password against a stored `salt:hash` scrypt digest.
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
