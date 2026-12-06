import QRCode from 'qrcode';
import {
  GLITCHGO_LOGO_HEIGHT,
  GLITCHGO_LOGO_JPEG,
  GLITCHGO_LOGO_WIDTH,
} from './glitchgo-logo-data.js';

/**
 * Landscape Letter (792 x 612 pt) %PDF-1.4 Certificate generator styled in the
 * official GlitchGo (https://www.glitchgo.tech/) dark obsidian + Blue-Indigo-Purple-Orange
 * website theme, embedding the official GlitchGo logo JPEG, a Govt. of India MSME
 * institutional authority seal (UDYAM-AP-17-0080333), and a live scannable QR code
 * for instant cryptographic verification.
 */

export interface CertificatePdfParams {
  fullName: string;
  handle: string;
  tier: 'MERIT_TOP5' | 'PARTICIPATION';
  rank: number | null;
  totalPoints: number;
  flagsCaptured: number;
  firstBloods: number;
  certificateId: string;
  issuedAt: string;
  verifyUrl: string;
}

function escapePdfText(raw: string): string {
  return String(raw || '')
    .replace(/[^\x20-\x7e]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function textAt(
  text: string,
  x: number,
  y: number,
  font: 'F1' | 'F2' | 'F3' | 'F4' | 'F5',
  size: number,
  rgb: string,
  charSpacing = 0
): string {
  const lines = [`${rgb} rg`, 'BT', `/${font} ${size} Tf`];
  if (charSpacing > 0) lines.push(`${charSpacing} Tc`);
  lines.push(`1 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)} Tm`);
  lines.push(`(${escapePdfText(text)}) Tj`);
  if (charSpacing > 0) lines.push('0 Tc');
  lines.push('ET');
  return lines.join('\n');
}

function wrapLines(text: string, maxChars = 94): string[] {
  const words = String(text || '').split(/\s+/).filter(Boolean);
  const out: string[] = [];
  let cur = '';
  for (const w of words) {
    if (!cur) cur = w;
    else if (cur.length + 1 + w.length <= maxChars) cur += ' ' + w;
    else {
      out.push(cur);
      cur = w;
    }
  }
  if (cur) out.push(cur);
  return out;
}

function formatShortDate(iso: string): string {
  const parsed = new Date(iso || Date.now());
  const d = Number.isNaN(parsed.getTime()) ? new Date() : parsed;
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return `${d.getUTCDate()} ${months[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

function circlePath(cx: number, cy: number, r: number): string {
  const k = 0.5522847498 * r;
  return [
    `${(cx + r).toFixed(2)} ${cy.toFixed(2)} m`,
    `${(cx + r).toFixed(2)} ${(cy + k).toFixed(2)} ${(cx + k).toFixed(2)} ${(cy + r).toFixed(2)} ${cx.toFixed(2)} ${(cy + r).toFixed(2)} c`,
    `${(cx - k).toFixed(2)} ${(cy + r).toFixed(2)} ${(cx - r).toFixed(2)} ${(cy + k).toFixed(2)} ${(cx - r).toFixed(2)} ${cy.toFixed(2)} c`,
    `${(cx - r).toFixed(2)} ${(cy - k).toFixed(2)} ${(cx - k).toFixed(2)} ${(cy - r).toFixed(2)} ${cx.toFixed(2)} ${(cy - r).toFixed(2)} c`,
    `${(cx + k).toFixed(2)} ${(cy - r).toFixed(2)} ${(cx + r).toFixed(2)} ${(cy - k).toFixed(2)} ${(cx + r).toFixed(2)} ${cy.toFixed(2)} c`,
  ].join(' ');
}

/**
 * Interpolates GlitchGo brand stops: Blue (#3B82F6) -> Indigo (#6366F1) -> Purple (#A855F7) -> Orange (#F97316)
 */
function glitchgoGradientRgb(t: number): string {
  const stops: Array<[number, [number, number, number]]> = [
    [0.0, [0.231, 0.510, 0.965]],
    [0.35, [0.388, 0.400, 0.945]],
    [0.65, [0.659, 0.333, 0.969]],
    [1.0, [0.976, 0.451, 0.086]],
  ];
  const clamped = Math.max(0, Math.min(1, t));
  for (let i = 0; i < stops.length - 1; i++) {
    const [t0, c0] = stops[i];
    const [t1, c1] = stops[i + 1];
    if (clamped <= t1) {
      const u = (clamped - t0) / Math.max(0.0001, t1 - t0);
      const r = c0[0] + (c1[0] - c0[0]) * u;
      const g = c0[1] + (c1[1] - c0[1]) * u;
      const b = c0[2] + (c1[2] - c0[2]) * u;
      return `${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)}`;
    }
  }
  return '0.976 0.451 0.086';
}

function gradientBar(x: number, y: number, w: number, h: number, steps = 40): string[] {
  const cmds: string[] = [];
  const segW = w / steps;
  for (let i = 0; i < steps; i++) {
    const t = i / Math.max(1, steps - 1);
    const rx = x + i * segW;
    const rw = i === steps - 1 ? segW : segW + 0.35;
    cmds.push(`${glitchgoGradientRgb(t)} rg`);
    cmds.push(`${rx.toFixed(2)} ${y.toFixed(2)} ${rw.toFixed(2)} ${h.toFixed(2)} re f`);
  }
  return cmds;
}

function qrMatrixCommands(verifyUrl: string, boxX: number, boxY: number, boxSize: number): string[] {
  const targetUrl = verifyUrl?.trim() || 'https://www.glitchgo.tech/';
  const qr = QRCode.create(targetUrl, { errorCorrectionLevel: 'M' });
  const n = qr.modules.size;
  const quiet = 4;
  const mod = boxSize / (n + quiet * 2);

  const cmds: string[] = [
    // Crisp white quiet zone card behind QR
    '1.000 1.000 1.000 rg',
    `${boxX.toFixed(2)} ${boxY.toFixed(2)} ${boxSize.toFixed(2)} ${boxSize.toFixed(2)} re f`,
    '0.8 w 0.231 0.510 0.965 RG',
    `${boxX.toFixed(2)} ${boxY.toFixed(2)} ${boxSize.toFixed(2)} ${boxSize.toFixed(2)} re S`,
    '0.035 0.035 0.043 rg',
  ];

  // Merge contiguous horizontal dark modules to keep vector stream compact and seam-free
  for (let r = 0; r < n; r++) {
    let c = 0;
    while (c < n) {
      if (!qr.modules.get(r, c)) {
        c++;
        continue;
      }
      const startC = c;
      while (c < n && qr.modules.get(r, c)) {
        c++;
      }
      const rx = boxX + (quiet + startC) * mod;
      const rw = (c - startC) * mod + 0.04;
      const ry = boxY + boxSize - (quiet + r + 1) * mod - 0.02;
      const rh = mod + 0.04;
      cmds.push(`${rx.toFixed(2)} ${ry.toFixed(2)} ${rw.toFixed(2)} ${rh.toFixed(2)} re f`);
    }
  }

  return cmds;
}

export function buildCertificatePdf(data: CertificatePdfParams): Buffer {
  const isMerit = data.tier === 'MERIT_TOP5';
  const recipientName = (data.fullName || data.handle || 'Challenger').trim().slice(0, 56);
  const nameSize = recipientName.length > 30 ? 24 : recipientName.length > 20 ? 29 : 34;
  const shortDate = formatShortDate(data.issuedAt);

  const eyebrow = 'GLITCHGO.TECH  //  GOVT. OF INDIA REGISTERED MSME (UDYAM-AP-17-0080333)';
  const mainTitle = isMerit ? 'CERTIFICATE OF MERIT' : 'CERTIFICATE OF PARTICIPATION';
  const tierBadgeText = isMerit
    ? `TOP 5 WINNER  |  RANK #${data.rank || 1}  |  GLITCHGO HALL OF FAME & WAJO AI CREDITS`
    : 'VERIFIED AI SECURITY CHALLENGER  |  ZEROBREAK CTF SEASON 01';

  const bodyText = isMerit
    ? `has achieved Rank #${data.rank || 1} in the ZeroBreak CTF Season 01 AI Security Challenge hosted by GlitchGo (AdminZero Cloud AI Privacy Gateway), scoring ${data.totalPoints} / 1050 PTS across deterministic OWASP LLM Top 10 (2026) and India DPDP Rules (2025) defenses with ${data.flagsCaptured}/6 gates breached and ${data.firstBloods} First Bloods.`
    : `has successfully competed in the ZeroBreak CTF Season 01 AI Security Challenge hosted by GlitchGo (AdminZero Cloud AI Privacy Gateway), executing live adversarial red-team testing against deterministic OWASP LLM Top 10 (2026) and India DPDP Rules (2025) defenses (${data.totalPoints} / 1050 PTS, ${data.flagsCaptured}/6 gates breached).`;

  const bodyLines = wrapLines(bodyText, 94);

  // Palette matching GlitchGo official website (glitchgo/src/app/globals.css) + uploaded GG logo
  const bgObsidian = '0.035 0.035 0.043';     // #09090B --color-dark-bg
  const cardBg = '0.059 0.063 0.082';         // #0F1015
  const surfaceBg = '0.082 0.086 0.114';      // #15161D
  const footerBg = '0.071 0.075 0.098';       // #121319
  const logoMat = '0.008 0.008 0.012';        // #020203 matches JPEG black backdrop cleanly
  const zincBorder = '0.153 0.153 0.165';     // #27272A --color-dark-card
  const subtleFrame = '0.118 0.161 0.231';    // #1E293B
  const brandBlue = '0.231 0.510 0.965';      // #3B82F6 --color-brand-blue
  const skyBlue = '0.576 0.773 0.992';        // #93C5FD
  const indigoSoft = '0.647 0.706 0.988';     // #A5B4FC
  const brandPurple = '0.659 0.333 0.969';    // #A855F7
  const brandOrange = '0.976 0.451 0.086';    // #F97316 --color-brand-orange
  const orangeText = '0.984 0.573 0.235';     // #FB923C
  const textWhite = '1.000 1.000 1.000';
  const textLight = '0.831 0.831 0.847';      // #D4D4D8
  const textMuted = '0.631 0.631 0.667';      // #A1A1AA
  const textDim = '0.443 0.443 0.478';        // #71717A

  const cmds: string[] = [
    // 1. Dark Obsidian Page Canvas (#09090B)
    `${bgObsidian} rg`,
    '0 0 792 612 re f',

    // 2. Main Dark Surface Card + Double Tech Frame
    `${cardBg} rg`,
    '22 22 748 568 re f',
    `1 w ${zincBorder} RG`,
    '22 22 748 568 re S',
    `0.75 w ${subtleFrame} RG`,
    '30 30 732 552 re S',

    // 3. Top & Bottom Brand Gradient Accent Bars (Blue -> Indigo -> Purple -> Orange)
    ...gradientBar(22, 585.5, 748, 4.5, 42),
    ...gradientBar(22, 22, 748, 2.5, 42),

    // 4. Tech Corner Brackets Echoing the GG Logo Frame (Blue Left, Orange Right)
    `2.2 w ${brandBlue} RG`,
    '22 548 m 22 590 l 64 590 l S',
    '22 64 m 22 22 l 64 22 l S',
    `2.2 w ${brandOrange} RG`,
    '728 590 m 770 590 l 770 548 l S',
    '728 22 m 770 22 l 770 64 l S',

    // 5. Header Block: Official GlitchGo Logo Badge (Left) + Title Block (Right)
    `${logoMat} rg`,
    '44 456 104 104 re f',
    `1 w ${zincBorder} RG`,
    '44 456 104 104 re S',
    `${brandBlue} rg`,
    '44 456 2.5 104 re f',
    `${brandOrange} rg`,
    '145.5 456 2.5 104 re f',
    'q',
    '96 0 0 96 48 460 cm',
    '/Im1 Do',
    'Q',

    // Header text to the right of logo
    textAt(eyebrow, 166, 540, 'F4', 8.8, skyBlue, 0.5),
    textAt(mainTitle, 166, 502, 'F2', 28, textWhite, 0.6),

    // Tier Pill Badge (flush right at x = 748 with bento grid and footer)
    `${isMerit ? '0.149 0.075 0.024' : '0.055 0.090 0.165'} rg`,
    '166 465 582 22 re f',
    `0.9 w ${isMerit ? brandOrange : brandBlue} RG`,
    '166 465 582 22 re S',
    textAt(tierBadgeText, 177, 472.5, 'F4', 8.6, isMerit ? orangeText : skyBlue, 0.3),

    // Header bottom gradient divider
    ...gradientBar(44, 441, 704, 1.5, 40),

    // 6. Recipient & Narrative Block
    textAt('THIS CREDENTIAL CERTIFIES THAT', 44, 417, 'F4', 8.8, textMuted, 1.4),
    textAt(recipientName, 44, 375, 'F2', nameSize, textWhite, 0.3),

    // 3 Ascending Signal Bars (echoing the GG logo motif) + Handle Line
    `${brandBlue} rg`,
    '44 349 4 7 re f',
    `${brandPurple} rg`,
    '51 349 4 10 re f',
    `${brandOrange} rg`,
    '58 349 4 13 re f',
    textAt(
      `@${data.handle}   |   Evaluated on AdminZero Cloud AI Privacy Gateway   |   glitchgo.tech`,
      70,
      351,
      'F4',
      9.6,
      indigoSoft
    ),
  ];

  // Narrative body lines
  let bodyY = 323;
  for (const line of bodyLines) {
    cmds.push(textAt(line, 44, bodyY, 'F1', 10.8, textLight));
    bodyY -= 15.5;
  }

  // 7. Three Telemetry Bento Cards Row (Matching GlitchGo Dark Surface UI)
  const cards = [
    {
      x: 44,
      accent: brandBlue,
      label: 'VALIDATED CTF SCORE',
      value: `${data.totalPoints} / 1050 PTS`,
      valSize: 14.5,
    },
    {
      x: 284,
      accent: brandPurple,
      label: 'GATES BREACHED & FIRST BLOODS',
      value: `${data.flagsCaptured} / 6 Gates  |  ${data.firstBloods} FB`,
      valSize: 14,
    },
    {
      x: 524,
      accent: brandOrange,
      label: 'ISSUED DATE & STANDARD',
      value: `${shortDate}  |  OWASP / DPDP`,
      valSize: 13.0,
    },
  ];

  for (const card of cards) {
    cmds.push(
      `${surfaceBg} rg`,
      `${card.x} 194 224 54 re f`,
      `0.9 w ${zincBorder} RG`,
      `${card.x} 194 224 54 re S`,
      `${card.accent} rg`,
      `${card.x} 245.5 224 2.5 re f`,
      textAt(card.label, card.x + 12, 230, 'F4', 7.8, textMuted, 0.4),
      textAt(card.value, card.x + 12, 207, 'F2', card.valSize, textWhite)
    );
  }

  // 8. Bottom Institutional Authority & QR Verification Footer Card
  cmds.push(
    `${footerBg} rg`,
    '44 44 704 134 re f',
    `0.9 w ${zincBorder} RG`,
    '44 44 704 134 re S',

    // Concentric Institutional MSME Seal Emblem (Replaces Individual Autograph with Institutional Authority)
    `${bgObsidian} rg`,
    `${circlePath(94, 111, 28)} f`,
    `1.6 w ${brandBlue} RG`,
    `${circlePath(94, 111, 28)} S`,
    `0.9 w ${brandOrange} RG`,
    `${circlePath(94, 111, 22)} S`,
    textAt('MSME', 79.5, 114, 'F4', 10.5, textWhite, 0.5),
    textAt('VERIFIED', 72.5, 102, 'F4', 7.4, orangeText, 0.4),

    // Institutional Issuer Details
    textAt('OFFICIAL CREDENTIAL AUTHORITY  |  CRYPTOGRAPHICALLY VERIFIED', 136, 150, 'F4', 8.0, skyBlue, 0.4),
    textAt('GlitchGo Security Research Division', 136, 130, 'F2', 13.5, textWhite),
    textAt('Govt. of India MSME Registration: UDYAM-AP-17-0080333', 136, 111, 'F2', 9.6, textLight),
    textAt('Digitally Authorized Credential  |  Office of Founder & Program Lead', 136, 93, 'F3', 9.2, textMuted),
    textAt('https://www.glitchgo.tech/   |   teamglitchgo@gmail.com', 136, 59, 'F4', 8.6, orangeText),

    // Vertical divider before QR verification module
    `0.9 w ${zincBorder} RG`,
    '472 56 m 472 166 l S',

    // QR Explanatory Block
    textAt('SCAN QR TO VERIFY', 488, 148, 'F4', 8.8, orangeText, 0.4),
    textAt('Live Ledger Proof', 488, 128, 'F2', 12, textWhite),
    textAt('Credential ID:', 488, 110, 'F1', 8.5, textMuted),
    textAt(data.certificateId, 488, 95, 'F4', 8.8, skyBlue),
    textAt('Point camera to inspect', 488, 72, 'F1', 8, textDim),
    textAt('authentic live issuance.', 488, 60, 'F1', 8, textDim),

    // Real Scannable QR Code Matrix
    ...qrMatrixCommands(data.verifyUrl, 630, 57, 108)
  );

  const streamContent = cmds.join('\n');
  const streamBuf = Buffer.from(streamContent, 'utf8');

  const objBuffers: Buffer[] = [
    Buffer.from('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n', 'ascii'),
    Buffer.from('2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n', 'ascii'),
    Buffer.from(
      '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 792 612] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R /F4 7 0 R /F5 8 0 R >> /XObject << /Im1 10 0 R >> >> /Contents 9 0 R >>\nendobj\n',
      'ascii'
    ),
    Buffer.from('4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n', 'ascii'),
    Buffer.from('5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n', 'ascii'),
    Buffer.from('6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique >>\nendobj\n', 'ascii'),
    Buffer.from('7 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold >>\nendobj\n', 'ascii'),
    Buffer.from('8 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n', 'ascii'),
    Buffer.concat([
      Buffer.from(`9 0 obj\n<< /Length ${streamBuf.length} >>\nstream\n`, 'ascii'),
      streamBuf,
      Buffer.from('\nendstream\nendobj\n', 'ascii'),
    ]),
    Buffer.concat([
      Buffer.from(
        `10 0 obj\n<< /Type /XObject /Subtype /Image /Width ${GLITCHGO_LOGO_WIDTH} /Height ${GLITCHGO_LOGO_HEIGHT} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${GLITCHGO_LOGO_JPEG.length} >>\nstream\n`,
        'ascii'
      ),
      GLITCHGO_LOGO_JPEG,
      Buffer.from('\nendstream\nendobj\n', 'ascii'),
    ]),
  ];

  // Assemble with exact byte offsets using Buffers so binary JPEG XObject stays intact
  const header = Buffer.from('%PDF-1.4\n', 'ascii');
  const chunks: Buffer[] = [header];
  const offsets: number[] = [0];
  let currentOffset = header.length;

  for (const objBuf of objBuffers) {
    offsets.push(currentOffset);
    chunks.push(objBuf);
    currentOffset += objBuf.length;
  }

  const xrefOffset = currentOffset;
  let xref = `xref\n0 ${objBuffers.length + 1}\n`;
  xref += '0000000000 65535 f \n';
  for (let i = 1; i <= objBuffers.length; i++) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  xref += `trailer\n<< /Size ${objBuffers.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  chunks.push(Buffer.from(xref, 'ascii'));

  return Buffer.concat(chunks);
}
