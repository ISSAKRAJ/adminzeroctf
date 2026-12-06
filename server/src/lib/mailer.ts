import net from 'net';
import tls from 'tls';
import crypto from 'crypto';

/**
 * Zero-dependency transactional email dispatcher for ZeroBreak CTF:
 * Automatically uses RESEND_API_KEY (HTTPS), BREVO_API_KEY (HTTPS), or
 * standard SMTP (SMTP_HOST / SMTP_PORT / SMTP_USER / SMTP_PASS via Node tls/net).
 */

export interface MailAttachment {
  filename: string;
  content: Buffer;
  contentType: string;
}

export interface SendMailOptions {
  to: string;
  toName: string;
  subject: string;
  text: string;
  html: string;
  attachment?: MailAttachment;
}

export interface MailerStatus {
  configured: boolean;
  provider: 'gmail_webhook' | 'resend' | 'brevo' | 'smtp' | 'none';
  from: string;
}

export function getOfficialContactEmail(): string {
  return (process.env.OFFICIAL_CONTACT_EMAIL || 'teamglitchgo@gmail.com').trim();
}

export function resolveSmtpConfig(): {
  configured: boolean;
  host: string;
  port: number;
  secure: boolean;
  user: string;
  pass: string;
} {
  const appPassRaw = (process.env.GMAIL_APP_PASSWORD || '').trim();
  const rawPass = (appPassRaw || process.env.SMTP_PASS || '').trim();
  const user = (
    process.env.SMTP_USER ||
    (rawPass ? getOfficialContactEmail() : '')
  ).trim();
  const isGmail =
    Boolean(appPassRaw) ||
    (!process.env.SMTP_HOST?.trim() && /@gmail\.com$/i.test(user));
  const host = (process.env.SMTP_HOST || (isGmail ? 'smtp.gmail.com' : '')).trim();
  const port = Number(process.env.SMTP_PORT || (host === 'smtp.gmail.com' ? 465 : 587));
  const secure =
    process.env.SMTP_SECURE === 'false'
      ? false
      : port === 465 || process.env.SMTP_SECURE === 'true';
  // Google displays App Passwords in 4-character groups separated by spaces; strip spaces for Gmail
  const pass =
    appPassRaw || host === 'smtp.gmail.com' ? rawPass.replace(/\s+/g, '') : rawPass;

  return {
    configured: Boolean(host && user && pass),
    host,
    port,
    secure,
    user,
    pass,
  };
}

export function getMailerStatus(): MailerStatus {
  const contact = getOfficialContactEmail();
  const smtpCfg = resolveSmtpConfig();
  const defaultAddr = smtpCfg.user || contact;
  const from = (
    process.env.MAIL_FROM || `ZeroBreak CTF - GlitchGo <${defaultAddr}>`
  ).trim();

  if (process.env.GMAIL_WEBHOOK_URL?.trim()) {
    return { configured: true, provider: 'gmail_webhook', from };
  }
  if (process.env.RESEND_API_KEY?.trim()) {
    return { configured: true, provider: 'resend', from };
  }
  if (process.env.BREVO_API_KEY?.trim()) {
    return { configured: true, provider: 'brevo', from };
  }
  if (smtpCfg.configured) {
    return { configured: true, provider: 'smtp', from };
  }
  return { configured: false, provider: 'none', from };
}

function escapeHtml(s: string): string {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function extractEmailAddress(formatted: string): { name: string; email: string } {
  const match = formatted.match(/^(.*?)\s*<([^>]+)>$/);
  if (match) {
    return { name: match[1].trim().replace(/^"|"$/g, ''), email: match[2].trim() };
  }
  return { name: 'ZeroBreak CTF', email: formatted.trim() };
}

function wrapBase64(b64: string): string {
  return b64.replace(/(.{76})/g, '$1\r\n');
}

function buildMimeMessage(opts: {
  from: string;
  to: string;
  subject: string;
  text: string;
  html: string;
  attachment?: MailAttachment;
}): string {
  const mixedBoundary = `----=_Mixed_${crypto.randomBytes(12).toString('hex')}`;
  const altBoundary = `----=_Alt_${crypto.randomBytes(12).toString('hex')}`;
  const safeSubject = opts.subject.replace(/[\r\n]+/g, ' ');
  const fromParsed = extractEmailAddress(opts.from);
  const msgDomain = fromParsed.email.split('@')[1] || 'gmail.com';
  const msgId = `<${crypto.randomUUID()}@${msgDomain}>`;

  const lines: string[] = [
    `From: ${opts.from}`,
    `Reply-To: ${getOfficialContactEmail()}`,
    `To: ${opts.to}`,
    `Subject: =?UTF-8?B?${Buffer.from(safeSubject, 'utf8').toString('base64')}?=`,
    `Message-ID: ${msgId}`,
    `Date: ${new Date().toUTCString()}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/mixed; boundary="${mixedBoundary}"`,
    '',
    `--${mixedBoundary}`,
    `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
    '',
    `--${altBoundary}`,
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: base64',
    '',
    wrapBase64(Buffer.from(opts.text, 'utf8').toString('base64')),
    '',
    `--${altBoundary}`,
    'Content-Type: text/html; charset="UTF-8"',
    'Content-Transfer-Encoding: base64',
    '',
    wrapBase64(Buffer.from(opts.html, 'utf8').toString('base64')),
    '',
    `--${altBoundary}--`,
  ];

  if (opts.attachment) {
    const safeFilename = opts.attachment.filename.replace(/["\r\n]/g, '');
    lines.push(
      '',
      `--${mixedBoundary}`,
      `Content-Type: ${opts.attachment.contentType}; name="${safeFilename}"`,
      'Content-Transfer-Encoding: base64',
      `Content-Disposition: attachment; filename="${safeFilename}"`,
      '',
      wrapBase64(opts.attachment.content.toString('base64'))
    );
  }

  lines.push('', `--${mixedBoundary}--`, '');
  return lines.join('\r\n');
}

async function sendViaSmtp(opts: SendMailOptions, from: string): Promise<void> {
  const { host, port, secure: useImplicitTls, user, pass } = resolveSmtpConfig();

  const fromParsed = extractEmailAddress(from);
  const mime = buildMimeMessage({
    from,
    to: opts.toName ? `"${opts.toName.replace(/"/g, '')}" <${opts.to}>` : opts.to,
    subject: opts.subject,
    text: opts.text,
    html: opts.html,
    attachment: opts.attachment,
  });

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    let socket: net.Socket | tls.TLSSocket = useImplicitTls
      ? tls.connect({ host, port, servername: host })
      : net.connect({ host, port });

    const done = (err?: Error) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      if (err) reject(err);
      else resolve();
    };

    socket.setTimeout(15000, () => done(new Error('SMTP connection timed out')));

    let buffer = '';
    let pendingResolve: ((resp: { code: number; lines: string[] }) => void) | null = null;
    let pendingReject: ((err: Error) => void) | null = null;

    const attachReader = (sock: net.Socket | tls.TLSSocket) => {
      sock.on('error', (err) => done(err));
      sock.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        while (true) {
          const idx = buffer.indexOf('\r\n');
          if (idx === -1) break;
          const line = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          if (/^\d{3} /.test(line)) {
            const code = Number(line.slice(0, 3));
            const res = { code, lines: [line] };
            const r = pendingResolve;
            pendingResolve = null;
            pendingReject = null;
            if (r) r(res);
          }
        }
      });
    };

    const readReply = (): Promise<{ code: number; lines: string[] }> =>
      new Promise((res, rej) => {
        pendingResolve = res;
        pendingReject = rej;
      });

    const sendCmd = async (cmd: string, expectedCodes: number[]) => {
      socket.write(cmd + '\r\n');
      const reply = await readReply();
      if (!expectedCodes.includes(reply.code)) {
        throw new Error(`SMTP rejected "${cmd.split(' ')[0]}": ${reply.lines.join(' ')}`);
      }
      return reply;
    };

    attachReader(socket);

    (async () => {
      const greeting = await readReply();
      if (greeting.code !== 220) {
        throw new Error(`SMTP bad greeting: ${greeting.lines.join(' ')}`);
      }

      const ehloHost = fromParsed.email.split('@')[1] || 'glitchgo.tech';
      await sendCmd(`EHLO ${ehloHost}`, [250]);

      if (!useImplicitTls && (port === 587 || process.env.SMTP_STARTTLS === 'true')) {
        await sendCmd('STARTTLS', [220]);
        socket.removeAllListeners('data');
        socket.removeAllListeners('error');
        buffer = '';
        socket = tls.connect({ socket, servername: host });
        attachReader(socket);
        await sendCmd(`EHLO ${ehloHost}`, [250]);
      }

      await sendCmd('AUTH LOGIN', [334]);
      await sendCmd(Buffer.from(user, 'utf8').toString('base64'), [334]);
      await sendCmd(Buffer.from(pass, 'utf8').toString('base64'), [235]);

      await sendCmd(`MAIL FROM:<${fromParsed.email}>`, [250]);
      await sendCmd(`RCPT TO:<${opts.to}>`, [250, 251]);
      await sendCmd('DATA', [354]);

      const dotStuffed = mime.replace(/^\./gm, '..');
      socket.write(dotStuffed + '\r\n.\r\n');
      const dataReply = await readReply();
      if (dataReply.code !== 250) {
        throw new Error(`SMTP DATA rejected: ${dataReply.lines.join(' ')}`);
      }

      try {
        await sendCmd('QUIT', [221]);
      } catch {
        // ignore QUIT close noise
      }
      done();
    })().catch((err) => {
      if (pendingReject) pendingReject(err);
      done(err);
    });
  });
}

async function fetchMailApiWithRetry(url: string, init: RequestInit): Promise<globalThis.Response> {
  let lastErr: unknown;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await fetch(url, {
        ...init,
        signal: AbortSignal.timeout(15_000),
      });
      if ((res.status === 429 || res.status >= 500) && attempt === 0) {
        await new Promise((r) => setTimeout(r, 750));
        continue;
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (attempt === 0) {
        await new Promise((r) => setTimeout(r, 750));
        continue;
      }
      throw err;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error('Mail delivery request failed');
}

export async function sendEmailWithAttachment(opts: SendMailOptions): Promise<{
  provider: string;
  id?: string;
}> {
  const status = getMailerStatus();
  if (!status.configured) {
    throw new Error('Email provider not configured (set RESEND_API_KEY, BREVO_API_KEY, or SMTP_* env vars).');
  }

  if (status.provider === 'gmail_webhook') {
    const webhookUrl = process.env.GMAIL_WEBHOOK_URL!.trim();
    const webhookSecret = (process.env.GMAIL_WEBHOOK_SECRET || '').trim();
    const res = await fetchMailApiWithRetry(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      redirect: 'follow',
      body: JSON.stringify({
        secret: webhookSecret,
        to: opts.to,
        toName: opts.toName,
        replyTo: getOfficialContactEmail(),
        subject: opts.subject,
        text: opts.text,
        html: opts.html,
        pdfFilename: opts.attachment?.filename || null,
        pdfBase64: opts.attachment ? opts.attachment.content.toString('base64') : null,
      }),
    });
    const raw = await res.text().catch(() => '');
    if (/<html/i.test(raw) && /ServiceLogin|accounts\.google\.com|You need access/i.test(raw)) {
      throw new Error('Apps Script denied access — deploy Web App with "Who has access: Anyone".');
    }
    let parsed: any = null;
    try {
      parsed = raw ? JSON.parse(raw) : null;
    } catch {
      parsed = null;
    }
    if (!res.ok || (parsed && parsed.ok === false)) {
      throw new Error(parsed?.error || `Gmail webhook HTTP ${res.status}`);
    }
    return { provider: 'gmail_webhook', id: parsed?.id };
  }

  if (status.provider === 'resend') {
    const apiKey = process.env.RESEND_API_KEY!.trim();
    const res = await fetchMailApiWithRetry('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: status.from,
        reply_to: getOfficialContactEmail(),
        to: [opts.to],
        subject: opts.subject,
        text: opts.text,
        html: opts.html,
        attachments: opts.attachment
          ? [
              {
                filename: opts.attachment.filename,
                content: opts.attachment.content.toString('base64'),
              },
            ]
          : undefined,
      }),
    });
    const data: any = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data?.message || `Resend HTTP ${res.status}`);
    }
    return { provider: 'resend', id: data?.id };
  }

  if (status.provider === 'brevo') {
    const apiKey = process.env.BREVO_API_KEY!.trim();
    const fromParsed = extractEmailAddress(status.from);
    const res = await fetchMailApiWithRetry('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': apiKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        sender: { name: fromParsed.name, email: fromParsed.email },
        replyTo: { email: getOfficialContactEmail(), name: 'GlitchGo Security' },
        to: [{ email: opts.to, name: opts.toName }],
        subject: opts.subject,
        textContent: opts.text,
        htmlContent: opts.html,
        attachment: opts.attachment
          ? [
              {
                name: opts.attachment.filename,
                content: opts.attachment.content.toString('base64'),
              },
            ]
          : undefined,
      }),
    });
    const data: any = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data?.message || `Brevo HTTP ${res.status}`);
    }
    return { provider: 'brevo', id: data?.messageId };
  }

  await sendViaSmtp(opts, status.from);
  return { provider: 'smtp' };
}

export function buildTop5RewardEmail(params: {
  fullName: string;
  handle: string;
  rank: number;
  totalPoints: number;
  flagsCaptured: number;
  firstBloods: number;
  certificateId: string;
  verifyUrl: string;
  wajoNote?: string;
  wajoInviteUrl?: string;
}): { subject: string; text: string; html: string } {
  const contactEmail = getOfficialContactEmail();
  const wajoInviteUrl = (
    params.wajoInviteUrl?.trim() ||
    process.env.WAJO_INVITE_URL?.trim() ||
    'https://wajo.ai/join?code=5X6MAZGK&utm_source=referral&utm_medium=invite_link&wajo_invite=personal'
  );
  const wajoDetail =
    params.wajoNote?.trim() ||
    'Free Wajo AI OG Fo Plan (exclusive invite link included below for Top 5 Winners).';
  const subject = `🏆 Top 5 Winner (#${params.rank}) — ZeroBreak Season 01 Merit Badge of Proof & Rewards (@${params.handle})`;

  const text = [
    `Hi ${params.fullName} (@${params.handle}),`,
    '',
    `Congratulations! ZeroBreak CTF Season 01 has officially concluded, and you finished at Rank #${params.rank} against GlitchGo's AdminZero AI Security Gateway — scoring ${params.totalPoints} / 1050 PTS (${params.flagsCaptured}/6 security gates breached, ${params.firstBloods} First Bloods).`,
    '',
    'YOUR TOP-5 REWARDS & VERIFIED PROOF PACKAGE:',
    `1. Verified Merit Badge of Proof: Personalized PDF attached under "${params.fullName}" with live QR verification.`,
    `2. Original GlitchGo Hall of Fame: Permanent Top-5 Winner spotlight on https://www.glitchgo.tech/ & Official GlitchGo LinkedIn announcement.`,
    `3. Wajo AI — Free OG Fo Plan: ${wajoDetail}`,
    `   Claim Your Free Wajo AI OG Fo Plan Here: ${wajoInviteUrl}`,
    '',
    `To finalize your Original GlitchGo Hall of Fame feature, simply reply directly to ${contactEmail} with your preferred LinkedIn URL / bio line (optional).`,
    '',
    `Proof Badge ID: ${params.certificateId}`,
    `Verify live anytime: ${params.verifyUrl}`,
    '',
    `— GlitchGo Security Research Division (Govt. of India MSME • UDYAM-AP-17-0080333 • https://www.glitchgo.tech/ • ${contactEmail})`,
  ].join('\n');

  const html = `
    <div style="font-family:Arial,sans-serif;background:#09090b;color:#e2e8f0;padding:28px;border:1px solid #27272a;max-width:640px">
      <div style="color:#f97316;font-weight:700;font-size:12px;letter-spacing:1.5px;margin-bottom:8px">ZEROBREAK CTF SEASON 01 // TOP 5 MERIT REWARDS &amp; PROOF</div>
      <h2 style="color:#ffffff;margin:0 0 12px">Congratulations, ${escapeHtml(params.fullName)}!</h2>
      <p style="line-height:1.6;color:#cbd5e1">
        ZeroBreak Season 01 has officially concluded. You placed <strong>Rank #${params.rank}</strong> as <strong>@${escapeHtml(params.handle)}</strong> with <strong>${params.totalPoints} / 1050 PTS</strong>
        (${params.flagsCaptured}/6 AdminZero gates breached, ${params.firstBloods} First Bloods).
      </p>
      <div style="background:#15161d;border:1px solid #f97316;border-radius:8px;padding:18px;margin:18px 0">
        <div style="color:#fb923c;font-weight:700;margin-bottom:10px">YOUR TOP-5 REWARDS PACKAGE</div>
        <ul style="margin:0;padding-left:18px;line-height:1.7;color:#f1f5f9">
          <li><strong>Verified Merit Badge of Proof PDF:</strong> Attached directly under <em>${escapeHtml(params.fullName)}</em> (with live QR verification).</li>
          <li><strong>Original GlitchGo Hall of Fame:</strong> Permanent Rank #${params.rank} Winner spotlight on <a href="https://www.glitchgo.tech/" style="color:#60a5fa">glitchgo.tech</a> &amp; Official GlitchGo LinkedIn announcement.</li>
          <li><strong>Wajo AI — Free OG Fo Plan:</strong> ${escapeHtml(wajoDetail)}</li>
        </ul>
        <div style="margin-top:16px">
          <a href="${escapeHtml(wajoInviteUrl)}" style="display:inline-block;background:#f97316;color:#ffffff;font-weight:700;text-decoration:none;padding:11px 18px;border-radius:6px;font-size:13px">Activate Free Wajo AI OG Fo Plan →</a>
        </div>
        <div style="font-size:11px;color:#94a3b8;margin-top:8px;word-break:break-all">
          Direct Invite Link: <a href="${escapeHtml(wajoInviteUrl)}" style="color:#60a5fa">${escapeHtml(wajoInviteUrl)}</a>
        </div>
      </div>
      <p style="color:#cbd5e1;font-size:13px">
        For your <strong>GlitchGo Hall of Fame</strong> spotlight, reply directly to <a href="mailto:${escapeHtml(contactEmail)}" style="color:#60a5fa">${escapeHtml(contactEmail)}</a> with your LinkedIn URL (if not already added).
      </p>
      <p style="font-size:12px;color:#94a3b8">
        Proof Badge ID: <code>${escapeHtml(params.certificateId)}</code><br/>
        Live Verification Link: <a href="${escapeHtml(params.verifyUrl)}" style="color:#60a5fa">${escapeHtml(params.verifyUrl)}</a>
      </p>
      <p style="font-size:12px;color:#64748b;margin-top:20px">— GlitchGo Security Research Division • Govt. of India MSME (UDYAM-AP-17-0080333 • glitchgo.tech • ${escapeHtml(contactEmail)})</p>
    </div>
  `;

  return { subject, text, html };
}

export function buildParticipationCertEmail(params: {
  fullName: string;
  handle: string;
  rank: number | null;
  totalPoints: number;
  flagsCaptured: number;
  certificateId: string;
  verifyUrl: string;
}): { subject: string; text: string; html: string } {
  const contactEmail = getOfficialContactEmail();
  const subject = `Your ZeroBreak Season 01 Badge of Proof — ${params.fullName} (@${params.handle})`;
  const rankStr = params.rank ? `Rank #${params.rank}` : 'Active Challenger';

  const text = [
    `Hi ${params.fullName} (@${params.handle}),`,
    '',
    `ZeroBreak CTF Season 01 has officially concluded! Thank you for adversarial testing against GlitchGo's AdminZero AI Security Gateway.`,
    `Final Standing: ${rankStr} | ${params.totalPoints} / 1050 PTS | ${params.flagsCaptured}/6 Security Gates Breached.`,
    '',
    `Your personalized Verified Badge of Proof PDF is attached (issued under "${params.fullName}" with QR verification).`,
    `Proof Badge ID: ${params.certificateId}`,
    `Verify live anytime: ${params.verifyUrl}`,
    '',
    `Questions? Reach us at ${contactEmail}.`,
    `— GlitchGo Security Research Division (Govt. of India MSME • UDYAM-AP-17-0080333 • https://www.glitchgo.tech/)`,
  ].join('\n');

  const html = `
    <div style="font-family:Arial,sans-serif;background:#0a0c12;color:#e2e8f0;padding:28px;border:1px solid #2c354b;max-width:640px">
      <div style="color:#38bdf8;font-weight:700;font-size:12px;letter-spacing:1.5px;margin-bottom:8px">ZEROBREAK CTF SEASON 01 // VERIFIED BADGE OF PROOF</div>
      <h2 style="color:#ffffff;margin:0 0 12px">Thank you, ${escapeHtml(params.fullName)}!</h2>
      <p style="line-height:1.6;color:#cbd5e1">
        ZeroBreak Season 01 has officially concluded. Your red-team probes and payloads against <strong>AdminZero</strong> helped harden our AI firewall, PII scrubbing, and SQL AST defenses.
      </p>
      <div style="background:#111520;border:1px solid #38bdf8;padding:14px;margin:16px 0;color:#f1f5f9">
        <strong>Final Standing:</strong> ${escapeHtml(rankStr)} • <strong>Score:</strong> ${params.totalPoints} / 1050 PTS • <strong>Gates:</strong> ${params.flagsCaptured}/6
      </div>
      <p style="color:#cbd5e1">Your personalized <strong>Verified Badge of Proof PDF</strong> (issued under <strong>${escapeHtml(params.fullName)}</strong> with scannable QR proof) is attached.</p>
      <p style="font-size:12px;color:#94a3b8">
        Proof Badge ID: <code>${escapeHtml(params.certificateId)}</code><br/>
        Live Verification Link: <a href="${escapeHtml(params.verifyUrl)}" style="color:#38bdf8">${escapeHtml(params.verifyUrl)}</a>
      </p>
      <p style="font-size:12px;color:#64748b;margin-top:20px">— GlitchGo Security Research Division • Govt. of India MSME (UDYAM-AP-17-0080333 • glitchgo.tech • ${escapeHtml(contactEmail)})</p>
    </div>
  `;

  return { subject, text, html };
}
